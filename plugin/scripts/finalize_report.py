#!/usr/bin/env python3
"""Deterministic final report assembly and QA gate.

Usage
-----
    finalize_report.py \
      --plugin-root <plugin_root> \
      --repo <repo_path> \
      --work-dir <work_dir> \
      --out-dir <out_dir> \
      --report <report.md> \
      [--findings <findings.json>] \
      [--no-validate]

This script performs the last mechanical steps that the orchestrator was
previously doing by hand and with ad-hoc helpers:

1. Sort the findings register and `findings.json` by risk.
2. Compute the list of components assessed without surviving findings.
3. Insert that list into the `## Findings Register` section.
4. Compute the residual-risk roll-up and insert it into the
   `## Executive Summary` section, and guarantee the CONFIDENTIAL
   classification marker in the report header.
5. Insert the exec-call telemetry disclosure (count or explicit
   "unavailable") into the Appendix's `### Coverage and Limitations`.
6. Copy the final findings register to `<out_dir>/findings.json`.
7. Build `sections.json` from the canonical section files.
8. Assemble the final Markdown report.
9. Run `validate_report.py` against the assembled report.

Exit codes
----------
0   report assembled and validated (warnings may remain)
1   validation failed or a step produced a hard error
2   argument or I/O error

Standard library only.
"""

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secret_mask import mask_jsonable, mask_text  # noqa: E402
import remap_pending_ids  # noqa: E402
import report_integrity  # noqa: E402

# Exec-call telemetry log written by the exec_telemetry.py PreToolUse hook
# (ticket #10). One JSON line per exec tool call observed while the review
# sentinel was armed; preflight.py truncates it when a run starts. Lines may
# carry "program"/"kind" classification fields (added later); older or
# unparseable lines count toward the total but land in "unclassified".
EXEC_CALLS_LOG = Path.home() / ".devin" / "sec-review" / "exec-calls.log"


def _err(msg: str) -> None:
    print(f"[finalize_report] {msg}", file=sys.stderr)


def _run(cmd: list[str], label: str) -> int:
    """Run a subprocess and print its output; return its exit code."""
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    if result.returncode != 0:
        _err(f"{label} failed (exit {result.returncode})")
    return result.returncode


def _insert_components_without_findings(threat_model_path: Path, components_path: Path) -> bool:
    """Insert the `### Components Assessed — No Findings` block at the end of
    the `## Findings Register` section in `threat-model-summary.md`.
    """
    if not threat_model_path.is_file() or not components_path.is_file():
        return False

    original = threat_model_path.read_text(encoding="utf-8")
    insert = components_path.read_text(encoding="utf-8")

    # Find the end of the `## Findings Register` section (next `##` at start of
    # line, or end of file). Insert before that point if not already present.
    pattern = re.compile(r"^(##\s+Findings\s+Register\b.*)$", re.MULTILINE | re.IGNORECASE)
    match = pattern.search(original)
    if not match:
        _err("could not find '## Findings Register' in threat-model-summary.md")
        return False

    start = match.start()
    # Find the next top-level `##` after the Findings Register heading.
    next_section = re.search(r"\n(?=##\s+)", original[start:])
    insert_pos = len(original)
    if next_section:
        insert_pos = start + next_section.start()

    # Already inserted? Scan the whole Findings Register section, not a
    # fixed window: the block lives at the section end, which on a long
    # register sits far beyond any small lookahead and the insert would
    # duplicate it.
    if "Components Assessed" in original[start:insert_pos]:
        return True

    new_text = original[:insert_pos] + "\n" + insert + "\n" + original[insert_pos:]
    threat_model_path.write_text(new_text, encoding="utf-8")
    return True


_PRIOR_SECTION_RE = re.compile(
    r"^###\s+Resolved\s+Since\s+Last\s+Review\b.*$",
    re.MULTILINE | re.IGNORECASE)
# A `###` subsection ends at the next `##`/`###` heading or EOF — `####`
# headings inside it (the rendered lifecycle buckets) are body, not
# boundaries.
_SUBSECTION_BOUNDARY_RE = re.compile(r"\n(?=#{2,3}\s)")


def _rewrite_prior_section(text: str, fragment: str,
                           replace: bool) -> tuple[str, int]:
    """Rewrite `### Resolved Since Last Review` occurrences in *text*.

    The first occurrence is replaced with *fragment* when ``replace`` is
    set; every later occurrence is deleted outright — the subsection is
    deterministic output of render_prior_findings.py, and two copies can
    only disagree. Returns ``(new_text, matches_found)``.
    """
    matches = list(_PRIOR_SECTION_RE.finditer(text))
    if not matches:
        return text, 0
    out = []
    pos = 0
    first = True
    for m in matches:
        boundary = _SUBSECTION_BOUNDARY_RE.search(text, m.end())
        end = boundary.start() if boundary else len(text)
        out.append(text[pos:m.start()])
        if first and replace:
            out.append(fragment)
        first = False
        pos = end
    out.append(text[pos:])
    return "".join(out), len(matches)


def _insert_prior_findings(work_dir: Path, fragment_path: Path) -> bool:
    """Own the `### Resolved Since Last Review` subsection across the
    Findings Register's section files.

    The register spans `threat-model-summary.md` and the optional
    `register-extra.md` (assembled back-to-back by plan_sections). The
    rendered fragment replaces the first `### Resolved Since Last Review`
    subsection found in either file; when neither carries the heading,
    the fragment is appended to `register-extra.md`, which lands at the
    end of the Findings Register in assembly order. Hand-authored copies
    can only drift from findings-delta.json — the superseded /
    not-observed / retired split this section renders — so they are
    replaced, never merged.
    """
    if not fragment_path.is_file():
        return False
    fragment = fragment_path.read_text(encoding="utf-8").rstrip() + "\n"

    candidates = [work_dir / "threat-model-summary.md",
                  work_dir / "register-extra.md"]
    replaced = False
    for path in candidates:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        new_text, found = _rewrite_prior_section(
            text, fragment, replace=not replaced)
        if found:
            replaced = True
        if new_text != text:
            path.write_text(new_text, encoding="utf-8")

    if not replaced:
        extra = work_dir / "register-extra.md"
        existing = (extra.read_text(encoding="utf-8")
                    if extra.is_file() else "")
        body = existing.rstrip()
        extra.write_text(
            (body + "\n\n" if body else "") + fragment, encoding="utf-8")
    return True


# The report's classification line (ticket #100). Kept as a module
# constant so the template and tests pin the exact wording; every
# generated report carries it because the report discloses
# security-sensitive findings.
CONFIDENTIAL_MARKER = (
    "**Classification:** CONFIDENTIAL — this report contains "
    "security-sensitive findings; do not commit it to a repository or "
    "publish it outside the authorized review audience."
)


def _insert_confidential_marker(summary_path: Path) -> bool:
    """Guarantee the CONFIDENTIAL classification line in the report header
    of `00-title-and-summary.md`.

    The marker goes directly under the `# ` title, ahead of the
    `**Repository:**`/`**Review date:**` metadata block — the standard
    position for a document classification. Idempotent: a header already
    carrying a confidential line (the template instructs the author to
    write it verbatim) satisfies the contract and is left byte-for-byte
    intact. A missing marker is a generated-report defect repaired here,
    not an authored-prose judgment.
    """
    if not summary_path.is_file():
        return False
    original = summary_path.read_text(encoding="utf-8")

    # The header region is everything before the first `## ` section.
    section_start = re.search(r"^## ", original, re.MULTILINE)
    header = original[:section_start.start()] if section_start else original
    if "confidential" in header.lower():
        return True

    title = re.search(r"^#\s.*$", original, re.MULTILINE)
    if not title:
        new_text = CONFIDENTIAL_MARKER + "\n\n" + original
    else:
        head, tail = original[:title.end()], original[title.end():]
        # Keep one blank line between the marker and whatever followed
        # the title (normally the **Repository:** metadata block).
        if not tail:
            tail = "\n"
        elif tail.startswith("\n") and not tail.startswith("\n\n"):
            tail = "\n" + tail
        new_text = head + "\n\n" + CONFIDENTIAL_MARKER + tail
    summary_path.write_text(new_text, encoding="utf-8")
    return True


def _insert_residual_risk_rollup(summary_path: Path, rollup_path: Path) -> bool:
    """Insert the residual-risk roll-up fragment at the end of the
    `## Executive Summary` section in `00-title-and-summary.md`.
    """
    if not summary_path.is_file() or not rollup_path.is_file():
        return False

    original = summary_path.read_text(encoding="utf-8")
    insert = rollup_path.read_text(encoding="utf-8")

    match = re.search(r"^(##\s+Executive\s+Summary\b.*)$", original,
                      re.MULTILINE | re.IGNORECASE)
    if not match:
        _err("could not find '## Executive Summary' in 00-title-and-summary.md")
        return False

    start = match.start()
    next_section = re.search(r"\n(?=##\s+)", original[start:])
    insert_pos = len(original)
    if next_section:
        insert_pos = start + next_section.start()

    if "Residual risk roll-up" in original[start:insert_pos]:
        return True

    new_text = original[:insert_pos] + "\n" + insert + "\n" + original[insert_pos:]
    summary_path.write_text(new_text, encoding="utf-8")
    return True


def _remap_pending_ids(work_dir: Path, paths: list[Path]) -> None:
    """Re-apply pending→stable ID remapping to files that can gain
    ``SR-PENDING-*``/``AP-PENDING-*`` references after the Step-3f remap.

    The driver remaps the consolidated manifest once, right after
    ``findings_state.py`` mints ``pending-to-stable-id.json``. Records merged
    into ``threat-model-manifest.json`` later — the QA merge of per-group
    ``flow_checks[]``/``sweep_disposition[]`` rows, a remediation-round edit —
    still carry placeholders, and the assembled report can carry them from
    section-authored text the step-3f file list never covered. Re-running the
    same script over those files here keeps every mapped placeholder out of
    the shipped report and manifest; whatever the map cannot resolve is left
    for ``validate_report.py``'s whole-report pending check to flag.
    """
    map_path = work_dir / "pending-to-stable-id.json"
    if not map_path.is_file():
        return
    files = [str(p) for p in paths if p.is_file()]
    if not files:
        return
    if remap_pending_ids.main(["--map", str(map_path), *files]) != 0:
        _err("pending-ID remap failed — any leftover placeholder is flagged "
             "by validate_report's whole-report pending check")


def _repair_workdir_prose(work_dir: Path) -> int:
    """Repair recoverable mojibake (utf-8-misread-as-cp1252, the ``â€``-
    family) across the work directory's prose and manifest artifacts.

    Markdown section/fragment files are repaired in place; JSON artifacts
    are repaired string-by-string and re-serialized. ``findings*.json`` is
    excluded on purpose: its evidence strings must stay byte-for-byte so
    ``validate_citations.py`` can verify them against the repository --
    a mojibake-shaped span in a quoted line is the repository's own text,
    not a generation defect. Returns the number of segments repaired.
    """
    repaired = 0
    if not work_dir.is_dir():
        return 0
    for path in sorted(work_dir.rglob("*.md")):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        fixed, n = report_integrity.repair_text(text)
        if n:
            try:
                path.write_text(fixed, encoding="utf-8")
                repaired += n
            except OSError:
                continue
    for path in sorted(work_dir.rglob("*.json")):
        if path.name.lower().startswith("findings"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        n = report_integrity.repair_jsonable(data)
        if n:
            try:
                path.write_text(json.dumps(data, indent=2) + "\n",
                                encoding="utf-8")
                repaired += n
            except OSError:
                continue
    return repaired


def _reconcile_trust_boundary_header(dfd_path: Path) -> int:
    """Regenerate the ``### Trust-boundary Assessment`` header's stated
    counts from the rendered boundary table (ticket #71).

    The header states per-class counts plus a "distinct boundaries" total
    (rule D5). Those numbers are claims about the table below them and can
    drift when a run edits or merges rows; this pass rewrites each stated
    count -- and only the digits, preserving the authored prose around
    them -- from whichever boundary table the section actually renders
    (a ``| Class | Count |`` summary or a per-boundary row table). Returns
    the number of numbers rewritten; a missing section or table is a no-op
    left for ``validate_report.py`` to judge.
    """
    if not dfd_path.is_file():
        return 0
    try:
        text = dfd_path.read_text(encoding="utf-8")
    except OSError:
        return 0
    span = report_integrity.trust_boundary_span(text)
    if span is None:
        return 0
    start, end = span
    section = report_integrity.trust_boundary_section(text)
    parsed = report_integrity.parse_boundary_counts(section)
    authoritative = parsed["count_table"] or parsed["row_table"]
    if not authoritative:
        return 0
    new_section, n = report_integrity.rewrite_stated_counts(
        section, authoritative, sum(authoritative.values()))
    if n:
        try:
            dfd_path.write_text(
                text[:start] + new_section + text[end:], encoding="utf-8")
        except OSError:
            return 0
    return n


def _normalise_report_tables(report_path: Path) -> int:
    """Normalize every Markdown table's data rows to its header width.

    Section authors regularly emit rows with a stray unescaped pipe (too many
    cells) or a truncated row (too few) -- validate_report.py then fails the
    run on an inconsistent-column-count error. Padding short rows and merging
    overflow cells into the last column as ``&#124;`` keeps every cell's
    content while making the table render. Row splitting delegates to
    ``report_integrity.split_md_row``/``is_separator`` so a row the validator
    counts as well-formed is never "repaired" into a broken one. Returns
    rows adjusted.
    """
    try:
        text = report_path.read_text(encoding="utf-8")
    except OSError:
        return 0
    lines = text.splitlines()
    fixed = 0
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line.startswith("|") or i + 1 >= len(lines) \
                or not report_integrity.is_separator(lines[i + 1]):
            i += 1
            continue
        width = len(report_integrity.split_md_row(line))
        j = i + 2
        while j < len(lines) and lines[j].strip().startswith("|"):
            cells = [
                c.strip()
                for c in report_integrity.split_md_row(lines[j].strip())
            ]
            if len(cells) < width:
                cells += [""] * (width - len(cells))
                lines[j] = "| " + " | ".join(cells) + " |"
                fixed += 1
            elif len(cells) > width:
                cells = cells[: width - 1] + [" &#124; ".join(cells[width - 1:])]
                lines[j] = "| " + " | ".join(cells) + " |"
                fixed += 1
            j += 1
        i = j
    if fixed:
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"[finalize_report] normalized {fixed} table row(s) to header "
              f"width in {report_path.name}")
    return fixed


_KIND_LABELS = {
    "network": "network-shaped",
    "build-or-run": "build/tool",
    "other": "other",
    "unclassified": "unclassified",
}


def _exec_telemetry_state(
    log_path: Path | None = None,
) -> tuple[int | None, str, dict]:
    """Count exec-call telemetry events recorded for this run.

    Returns ``(count, detail, stats)``: ``count`` is the number of events
    the hook logged, or ``None`` with ``detail`` explaining why the count
    is unavailable; ``stats`` carries ``kinds``/``programs`` Counters for
    the disclosure breakdown (empty when unavailable). A missing, empty,
    or unreadable log all mean "unavailable" -- the count is never
    fabricated. An empty log in particular cannot be read as "zero exec
    calls": a real review always issues exec calls, so zero events means
    the platform did not deliver them to hooks.
    """
    stats = {"kinds": Counter(), "programs": Counter()}
    path = log_path or EXEC_CALLS_LOG
    if not path.is_file():
        return None, "no telemetry log was recorded for this run", stats
    try:
        raw_lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return None, f"the telemetry log could not be read ({exc})", stats
    lines = [line for line in raw_lines if line.strip()]
    if not lines:
        return None, (
            "the telemetry log recorded zero events — the platform may not "
            "deliver `exec` calls to hooks on this surface"
        ), stats
    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            event = None
        if not isinstance(event, dict):
            stats["kinds"]["unclassified"] += 1
            continue
        kind = event.get("kind")
        stats["kinds"][kind if kind in _KIND_LABELS else "unclassified"] += 1
        program = event.get("program")
        if isinstance(program, str) and program:
            stats["programs"][program] += 1
    return len(lines), "", stats


def _exec_telemetry_fragment(
    count: int | None, detail: str, stats: dict | None = None,
) -> str:
    """Render the canonical exec-telemetry paragraph for Coverage and
    Limitations. Single line: the insertion helper treats the
    ``**Exec-call telemetry.**`` prefix as the refresh anchor."""
    boundary = (
        "Exec calls are counted and disclosed, never blocked — writes are "
        "guarded by the `PreToolUse` write hook, but target-code execution "
        "remains instruction-bound, not mechanically enforced "
        "(`docs/guardrails.md`)."
    )
    if count is None:
        return (
            "**Exec-call telemetry.** The exec-call count is **unavailable on "
            f"this surface** — {detail}; no number is stated rather than a "
            f"fabricated one. {boundary}"
        )
    noun = "call" if count == 1 else "calls"
    breakdown = ""
    if stats:
        kind_parts = [
            f"{stats['kinds'][kind]} {_KIND_LABELS[kind]}"
            for kind in ("network", "build-or-run", "other", "unclassified")
            if stats["kinds"].get(kind)
        ]
        top = ", ".join(
            f"{prog}×{n}" for prog, n in stats["programs"].most_common(5)
        )
        clauses = []
        if kind_parts:
            clauses.append("classified: " + ", ".join(kind_parts))
        if top:
            clauses.append(f"top programs: {top}")
        if clauses:
            breakdown = " (" + "; ".join(clauses) + ")"
    return (
        "**Exec-call telemetry.** The session's `PreToolUse` hook recorded "
        f"**{count}** `exec` tool {noun} while this review was active, "
        f"counted up to report assembly{breakdown}. {boundary}"
    )


def _insert_exec_telemetry(appendix_path: Path,
                           log_path: Path | None = None) -> bool:
    """Insert or refresh the exec-call telemetry disclosure at the end of the
    ``### Coverage and Limitations`` subsection in ``appendix.md``.

    The count is read from the session telemetry log at assembly time, so it
    covers every exec call the hooks delivered up to this point — including
    re-assembly after a remediation round, which refreshes the number.
    Any existing ``**Exec-call telemetry.**`` line in the subsection is
    replaced so the report carries exactly one canonical statement.
    Returns False when the subsection is absent; validate_report.py then
    fails the report on the missing disclosure.
    """
    if not appendix_path.is_file():
        return False
    original = appendix_path.read_text(encoding="utf-8")
    match = re.search(r"^(###\s+Coverage\s+and\s+Limitations\b.*)$",
                      original, re.MULTILINE | re.IGNORECASE)
    if not match:
        _err("could not find '### Coverage and Limitations' in appendix.md")
        return False
    start = match.start()
    next_head = re.search(r"\n(?=#{2,3}\s)", original[start:])
    end = len(original) if not next_head else start + next_head.start()

    count, detail, stats = _exec_telemetry_state(log_path)
    fragment = _exec_telemetry_fragment(count, detail, stats)

    kept = [
        line for line in original[start:end].split("\n")
        if not line.lstrip().startswith("**Exec-call telemetry.**")
    ]
    new_section = "\n".join(kept).rstrip() + "\n\n" + fragment + "\n"
    new_text = original[:start] + new_section + original[end:]
    if new_text != original:
        appendix_path.write_text(new_text, encoding="utf-8")
    return True


# Detection-guidance roll-up (#27, schema field added later). A finding's
# optional `detection.status` (findings-schema.json) is authoritative when
# present; findings without it fall back to classifying the detection
# clause in `mitigation.recommendation` prose (references/evidence-rules.md
# "Detection guidance") — a labeled heuristic, not a verified count.
_DECLARES_NONE_RE = re.compile(
    r"(?i)\bno detection\b|\bnot applicable\b|"
    r"\bno\s+(?:detection\s+)?(?:surface|telemetry|logging|signal|observable)"
    r"\w*\s+(?:applies|apply|exists|available|surface)\b|"
    r"\bwithout\s+(?:a\s+)?(?:detection|telemetry|logging)\s+surface\b|"
    r"\bno\s+runtime\s+observable\b"
)
_NAMES_SIGNAL_RE = re.compile(
    r"(?i)\b(?:log|logs|logging|log line|metric|metrics|alert|alerts|alarm|"
    r"siem|detection rule|signature|telemetry|audit(?: log| trail| event)?|"
    r"monitor|anomal\w+|threshold|notify|notification|webhook|page|watch)\b"
)


def _detection_rollup(findings_path: Path) -> dict | None:
    """Classify every finding's detection guidance into the tri-state:
    ``names-signal`` / ``declares-none-applicable`` / ``silent``.

    A finding's schema-level ``detection.status`` wins when present and
    valid; otherwise its ``mitigation.recommendation`` prose is classified
    by the heuristic regexes below. Returns counts split by provenance —
    ``schema_*`` for field-declared findings, ``heur_*`` for prose-classified
    ones — so the rendered paragraph can say exactly what is verified and
    what is heuristic. Returns ``None`` when the findings file cannot be
    read — the caller then omits the paragraph rather than fabricating
    counts.
    """
    try:
        data = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    findings = data.get("findings")
    if not isinstance(findings, list):
        return None
    schema_counts = Counter()
    heur_counts = Counter()
    total = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        total += 1
        det = f.get("detection")
        status = det.get("status") if isinstance(det, dict) else None
        if status in ("names-signal", "declares-none-applicable"):
            schema_counts[status] += 1
            continue
        mitigation = f.get("mitigation")
        text = ""
        if isinstance(mitigation, dict):
            text = str(mitigation.get("recommendation") or "")
        if _DECLARES_NONE_RE.search(text):
            heur_counts["declares-none-applicable"] += 1
        elif _NAMES_SIGNAL_RE.search(text):
            heur_counts["names-signal"] += 1
        else:
            heur_counts["silent"] += 1
    return {
        "total": total,
        "schema_total": sum(schema_counts.values()),
        "schema_names_signal": schema_counts["names-signal"],
        "schema_declares_none": schema_counts["declares-none-applicable"],
        "heur_total": sum(heur_counts.values()),
        "heur_names_signal": heur_counts["names-signal"],
        "heur_declares_none": heur_counts["declares-none-applicable"],
        "heur_silent": heur_counts["silent"],
    }


_REGISTER_ID_RE = re.compile(r"^\|\s*`?(SR-[0-9a-zA-Z][0-9a-zA-Z\-]*)`?\s*\|")
# EXPECTED_COLUMNS order: ID, Status, Component, Category, Defect Class,
# Actor, Finding, Narrative, Evidence, L, I, Risk, Mitigation, Effort.
_MECH_CELLS = {
    "status": 1,
    "component": 2,
    "defect_class": 4,
    "actor": 5,
    "likelihood": 9,
    "impact": 10,
    "risk": 11,
}


def _reconcile_register_cells(section_path: Path, findings_path: Path) -> int:
    """Rewrite the register's *mechanical* cells from findings.json.

    The register table is authored prose around machine-owned fields: Status,
    Component, Defect Class, Actor, L, I and Risk are all deterministic
    projections of findings.json fields and must never be allowed to drift
    from them (an authored 'Medium' next to a JSON 'High' is a silent scoring
    defect the reader cannot see). Cells carrying analysis -- Finding,
    Narrative, Evidence, Mitigation, Effort, Category -- are left exactly as
    written. Returns the number of cells rewritten.
    """
    if not section_path.is_file() or not findings_path.is_file():
        return 0
    try:
        doc = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    by_id = {
        f.get("id"): f for f in doc.get("findings") or []
        if isinstance(f, dict) and f.get("id")
    }
    if not by_id:
        return 0

    lines = section_path.read_text(encoding="utf-8").splitlines()
    rewrites = 0
    for i, line in enumerate(lines):
        m = _REGISTER_ID_RE.match(line.strip())
        if not m:
            continue
        f = by_id.get(m.group(1))
        if not f:
            continue
        cells = report_integrity.split_md_row(line)
        if len(cells) < 14:
            continue
        cells = [c.strip() for c in cells]
        replacements = {
            "status": str(f.get("status") or ""),
            "component": str(f.get("component") or ""),
            "defect_class": str(f.get("defect_class") or ""),
            "actor": ", ".join(str(a) for a in (f.get("reachable_by") or [])),
            "likelihood": str(f.get("likelihood") or ""),
            "impact": str(f.get("impact") or ""),
            "risk": str(f.get("risk_rating") or ""),
        }
        changed = False
        for key, idx in _MECH_CELLS.items():
            new_val = replacements[key]
            if not new_val:
                continue
            if key == "risk" and new_val in ("Critical", "High"):
                new_val = f"**{new_val}**"
            old_val = re.sub(r"\*+", "", cells[idx]).strip()
            if old_val != new_val.replace("**", "").strip():
                cells[idx] = new_val
                changed = True
                rewrites += 1
        if changed:
            lines[i] = "| " + " | ".join(cells) + " |"
    if rewrites:
        section_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rewrites


def _assurance_fragments(work_dir: Path,
                         findings_path: Path | None = None) -> list[str]:
    """Mechanical coverage accounting for Coverage and Limitations.

    Renders five facts the report must state and must not let prose invent:

    - **Control ledger** -- counts of arch-graph controls[] by status, with
      falsification state for the enforced claim.
    - **Sweep disposition** -- per-family hits / swept-none / not-swept roll-up
      from the manifests' sweep_disposition[] records.
    - **Flow checklist outcome** -- security-category flows and their
      flow_checks[] dispositions, naming violated/not-checked rows. Flow ids
      are canonicalized (``F1-password-login`` -> ``F1``) so the count agrees
      with validate_report.py's normalized set (defect D3).
    - **Inferred findings** -- how many register findings remain
      `Inferred, not confirmed`; counted from the findings register, with the
      manifest's ``inferred_findings`` as fallback (defect D15).
    - **Citation verification** -- the manifest's ``citations_verified`` /
      ``citations_unsupported`` counts (defect D15).
    """
    fragments: list[str] = []
    work = work_dir

    # -- Control ledger ----------------------------------------------------
    controls = []
    try:
        graph = json.loads((work / "arch-graph.json").read_text(encoding="utf-8"))
        controls = [c for c in (graph.get("controls") or []) if isinstance(c, dict)]
    except (OSError, json.JSONDecodeError):
        pass
    if controls:
        by_status: dict[str, int] = {}
        enforced_verified = 0
        for c in controls:
            st = str(c.get("status") or "unknown")
            by_status[st] = by_status.get(st, 0) + 1
            if st == "enforced" and isinstance(c.get("falsification"), dict) \
                    and c["falsification"].get("result") == "verified":
                enforced_verified += 1
        parts = [f"**{n}** {s}" for s, n in sorted(by_status.items())]
        fragments.append(
            "**Control assurance.** " + str(len(controls)) + " control(s) on "
            "the architecture graph: " + ", ".join(parts) + ". "
            + (f"{enforced_verified} enforced control(s) carry a verified "
               "falsification record; "
               if enforced_verified else
               "No enforced control carries a verified falsification record; ")
            + "an 'enforced' status without one is a contract violation, and "
            "'unverified'/'partial' controls are disclosures, not working "
            "controls."
        )

    # -- Sweep disposition ---------------------------------------------------
    manifest = None
    try:
        manifest = json.loads(
            (work / "threat-model-manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pass
    if isinstance(manifest, dict):
        sweep = manifest.get("sweep_disposition")
        if isinstance(sweep, list) and sweep:
            counts: dict[str, list[str]] = {}
            for r in sweep:
                if not isinstance(r, dict):
                    continue
                counts.setdefault(str(r.get("disposition") or "?"), []).append(
                    str(r.get("family") or "?"))
            parts = []
            for disp in ("hits", "none", "not-swept", "not-applicable"):
                fams = counts.get(disp)
                if fams:
                    label = {"hits": "with hits", "none": "swept — none found",
                             "not-swept": "**not swept**",
                             "not-applicable": "not applicable"}[disp]
                    parts.append(f"{label}: " + ", ".join(sorted(set(fams))))
            not_swept = counts.get("not-swept") or []
            tail = (" Families declared not swept are limitations, not clean "
                    "coverage." if not_swept else "")
            fragments.append(
                "**Defect-family sweep.** " + "; ".join(parts) + "." + tail)
        else:
            fragments.append(
                "**Defect-family sweep.** No `sweep_disposition` records were "
                "emitted this run — the report cannot distinguish 'checked, "
                "clean' from 'never checked' per family.")

        # -- Flow checklist outcome -------------------------------------------
        checks = manifest.get("flow_checks")
        if isinstance(checks, list) and checks:
            # Canonicalize ids so the stated count equals the validator's
            # normalized set — group-emitted aliases like 'F1-oidc-sso' would
            # otherwise inflate the distinct-flow count (defect D3).
            flows = sorted({
                report_integrity.normalize_flow_id(r.get("flow_id"))
                for r in checks
                if isinstance(r, dict) and r.get("flow_id")
            })
            violated = [
                r for r in checks if isinstance(r, dict)
                and r.get("disposition") == "violated"
            ]
            unchecked = [
                r for r in checks if isinstance(r, dict)
                and r.get("disposition") == "not-checked"
            ]
            line = (f"**Flow property checklist.** {len(flows)} security-"
                    f"category flow(s) dispositioned ({len(checks)} property "
                    "rows).")
            if violated:
                line += (" Violated properties: " + "; ".join(
                    f"`{report_integrity.normalize_flow_id(r.get('flow_id'))}` "
                    f"`{r.get('property')}`"
                    + (f" → `{r.get('finding_id')}`" if r.get("finding_id") else "")
                    for r in violated[:12]) + ".")
            if unchecked:
                line += (" Properties recorded **not-checked** (limitations, "
                         "not clean coverage): " + "; ".join(
                    f"`{report_integrity.normalize_flow_id(r.get('flow_id'))}` "
                    f"`{r.get('property')}`"
                    for r in unchecked[:12]) + ".")
            fragments.append(line)

        # -- Inferred findings + citation verification (defect D15) -----------
        # Counts a report-qa or orchestrator hand-authored "N finding(s) left
        # Inferred" / "N citations unsupported" sentence can silently drift
        # from; the register and manifest are the only honest sources.
        inferred_n: int | None = None
        inferred_ids: list[str] = []
        reg_path = findings_path or (work / "findings.json")
        try:
            fdoc = json.loads(reg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            fdoc = None
        if isinstance(fdoc, dict):
            inferred_ids = [
                str(f.get("id")) for f in (fdoc.get("findings") or [])
                if isinstance(f, dict) and f.get("inferred")
            ]
            inferred_n = len(inferred_ids)
        if inferred_n is None:
            man_inferred = manifest.get("inferred_findings")
            if isinstance(man_inferred, list):
                inferred_ids = [str(i) for i in man_inferred]
                inferred_n = len(inferred_ids)
            elif isinstance(man_inferred, int) \
                    and not isinstance(man_inferred, bool):
                inferred_n = man_inferred
        if inferred_n is not None:
            noun = "finding" if inferred_n == 1 else "findings"
            line = (
                f"**Inferred findings.** {inferred_n} {noun} in the register "
                "remain(s) `Inferred, not confirmed` — each rests on an "
                "assumption the repository could not settle, so the count is "
                "rendered from the register, not authored prose."
            )
            if inferred_ids:
                shown = ", ".join(f"`{i}`" for i in inferred_ids[:8])
                more = (f" (+{inferred_n - 8} more)" if inferred_n > 8 else "")
                line += f" {shown}{more}."
            fragments.append(line)

        cv = manifest.get("citations_verified")
        cu = manifest.get("citations_unsupported")
        cv_n = cv if isinstance(cv, int) and not isinstance(cv, bool) else None
        cu_n = cu if isinstance(cu, int) and not isinstance(cu, bool) else None
        if cv_n is not None or cu_n is not None:
            parts = []
            if cv_n is not None:
                parts.append(f"{cv_n} citation(s) verified")
            if cu_n is not None:
                parts.append(f"{cu_n} unsupported")
            tail = (" An unsupported citation is a gate-level defect — a "
                    "nonzero count here means remediation left it disclosed, "
                    "not resolved." if cu_n else "")
            fragments.append(
                "**Citation verification.** Threat Model QA recorded "
                + " and ".join(parts) + "." + tail)

    return fragments


def _insert_assurance_accounting(appendix_path: Path, work_dir: Path,
                                 findings_path: Path | None = None) -> bool:
    """Insert or refresh the mechanical coverage accounting at the end of
    ``### Coverage and Limitations`` -- same idempotent-refresh discipline as
    the telemetry and coverage-facts inserts."""
    if not appendix_path.is_file():
        return False
    original = appendix_path.read_text(encoding="utf-8")
    match = re.search(r"^(###\s+Coverage\s+and\s+Limitations\b.*)$",
                      original, re.MULTILINE | re.IGNORECASE)
    if not match:
        return False
    start = match.start()
    next_head = re.search(r"\n(?=#{2,3}\s)", original[start:])
    end = len(original) if not next_head else start + next_head.start()

    fragments = _assurance_fragments(work_dir, findings_path)
    if not fragments:
        return True

    anchors = ("**Control assurance.**", "**Defect-family sweep.**",
               "**Flow property checklist.**", "**Inferred findings.**",
               "**Citation verification.**")
    kept = [
        line for line in original[start:end].split("\n")
        if not any(line.lstrip().startswith(a) for a in anchors)
    ]
    new_section = ("\n".join(kept).rstrip() + "\n\n"
                   + "\n\n".join(fragments) + "\n")
    new_text = original[:start] + new_section + original[end:]
    if new_text != original:
        appendix_path.write_text(new_text, encoding="utf-8")
    return True


def _coverage_facts(work_dir: Path) -> dict:
    """Machine-detected coverage facts for the Coverage and Limitations
    disclosure: tracked symlinks skipped by content scans (repo-facts.json)
    and preflight scope notes (submodules, target agent instruction files,
    explicit config override)."""
    facts: dict = {"symlinks": [], "symlink_count": 0, "scope_notes": []}
    try:
        repo_facts = json.loads(
            (work_dir / "repo-facts.json").read_text(encoding="utf-8"))
        skipped = repo_facts.get("symlinks_skipped") or {}
        facts["symlink_count"] = int(skipped.get("count") or 0)
        facts["symlinks"] = [
            e for e in (skipped.get("entries") or [])
            if isinstance(e, dict) and e.get("path")
        ][:8]
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    try:
        preflight = json.loads(
            (work_dir / "preflight.json").read_text(encoding="utf-8"))
        notes = preflight.get("scope_notes")
        if isinstance(notes, list):
            facts["scope_notes"] = [str(n) for n in notes if str(n).strip()]
    except (OSError, json.JSONDecodeError):
        pass
    return facts


def _insert_coverage_facts(appendix_path: Path, work_dir: Path,
                           findings_path: Path) -> bool:
    """Insert or refresh the coverage-facts disclosures at the end of the
    ``### Coverage and Limitations`` subsection in ``appendix.md``.

    Emits up to three canonical paragraphs, each idempotent on re-assembly:

    - ``**Detection coverage (heuristic).**`` — the mitigation-prose
      tri-state roll-up plus the static cryptographic-properties sentence.
    - ``**Repository coverage facts.**`` — tracked symlinks skipped and
      preflight scope notes, only when either is non-empty.

    Returns False when the subsection is absent; validate_report.py then
    fails the report on the missing disclosures.
    """
    if not appendix_path.is_file():
        return False
    original = appendix_path.read_text(encoding="utf-8")
    match = re.search(r"^(###\s+Coverage\s+and\s+Limitations\b.*)$",
                      original, re.MULTILINE | re.IGNORECASE)
    if not match:
        _err("could not find '### Coverage and Limitations' in appendix.md")
        return False
    start = match.start()
    next_head = re.search(r"\n(?=#{2,3}\s)", original[start:])
    end = len(original) if not next_head else start + next_head.start()

    fragments: list[str] = []

    rollup = _detection_rollup(findings_path)
    if rollup is not None:
        n = rollup["total"]
        noun = "finding" if n == 1 else "findings"
        schema_n = rollup["schema_total"]
        crypto = (" Cryptographic properties — algorithm choice, key "
                  "management, protocol strength — were **not assessed** in "
                  "this review.")
        if schema_n == n:
            fragments.append(
                "**Detection coverage (schema-verified).** All **" + str(n)
                + "** " + noun + " declare detection guidance in the "
                "`detection` schema field: **" + str(rollup["schema_names_signal"])
                + "** name a concrete detection signal and **"
                + str(rollup["schema_declares_none"])
                + "** explicitly declare that no detection surface applies."
                + crypto
            )
        elif schema_n:
            heur_n = rollup["heur_total"]
            fragments.append(
                "**Detection coverage (mixed).** **" + str(schema_n) + "** of **"
                + str(n) + "** " + noun + " carry the schema `detection` field "
                "(verified counts); the remaining **" + str(heur_n)
                + "** were classified heuristically from `mitigation.recommendation` "
                "prose — **" + str(rollup["heur_names_signal"]) + "** name a signal, "
                "**" + str(rollup["heur_declares_none"])
                + "** declare none applicable, and **" + str(rollup["heur_silent"])
                + "** carry no detection clause. The prose half is a heuristic "
                "and is not a verified count." + crypto
            )
        else:
            fragments.append(
                "**Detection coverage (heuristic).** Of **" + str(n) + "** " + noun
                + " in the register, **" + str(rollup["heur_names_signal"]) + "** name "
                "a concrete detection signal in their mitigation prose, **"
                + str(rollup["heur_declares_none"]) + "** explicitly declare that no "
                "detection surface applies, and **" + str(rollup["heur_silent"]) + "** "
                "carry no detection clause at all. This roll-up is a heuristic "
                "over `mitigation.recommendation` prose — it is fragile by "
                "nature and is not a verified count; only findings carrying "
                "the `detection` schema field are counted deterministically."
                + crypto
            )

    facts = _coverage_facts(work_dir)
    fact_parts: list[str] = []
    if facts["symlink_count"]:
        shown = ", ".join(
            f"`{e['path']}`" + (f" → `{e['target']}`" if e.get("target") else "")
            for e in facts["symlinks"]
        )
        more = (f" (+{facts['symlink_count'] - len(facts['symlinks'])} more)"
                if facts["symlink_count"] > len(facts["symlinks"]) else "")
        fact_parts.append(
            f"**{facts['symlink_count']}** tracked symlink(s) were skipped "
            "by content scans — links are never followed outside the "
            "reviewed tree, so their targets were not analyzed: "
            + (shown + more if shown else "(paths withheld)")
            + "."
        )
    for note in facts["scope_notes"]:
        fact_parts.append(note if note.endswith(".") else note + ".")
    if fact_parts:
        fragments.append(
            "**Repository coverage facts.** " + " ".join(fact_parts)
        )

    if not fragments:
        return True

    kept = [
        line for line in original[start:end].split("\n")
        if not (
            # Every detection-coverage variant — (heuristic),
            # (schema-verified), (mixed) — is the same canonical paragraph:
            # re-assembly replaces whichever variant is present rather than
            # appending the new one beside it.
            line.lstrip().startswith("**Detection coverage (")
            or line.lstrip().startswith("**Repository coverage facts.**")
        )
    ]
    new_section = ("\n".join(kept).rstrip() + "\n\n"
                   + "\n\n".join(fragments) + "\n")
    new_text = original[:start] + new_section + original[end:]
    if new_text != original:
        appendix_path.write_text(new_text, encoding="utf-8")
    return True


def _agent_models(plugin_root: Path) -> dict[str, str]:
    """Map agent profile name -> declared `model:` frontmatter value."""
    models: dict[str, str] = {}
    agents_dir = plugin_root / "agents"
    if not agents_dir.is_dir():
        return models
    for agent_md in agents_dir.glob("*.md"):
        try:
            head = agent_md.read_text(encoding="utf-8")[:2000]
        except OSError:
            continue
        for line in head.splitlines():
            if line.startswith("model:"):
                value = line.split(":", 1)[1].strip().strip('"').strip("'")
                if value:
                    models[agent_md.stem] = value
                break
    return models


def _stamp_model_used(work_dir: Path, out_dir: Path, plugin_root: Path) -> None:
    """Backfill `model_used` on manifests whose subagent wrote 'unknown'.

    Subagents cannot reliably name their own model; the profile frontmatter
    declares it, so stamp the declared value where the field is missing or
    'unknown'. Only files whose contract specifies model_used are touched.
    """
    models = _agent_models(plugin_root)
    if not models:
        return
    targets: list[tuple[Path, str]] = [
        (work_dir / "discovery-manifest.json", "discovery-subagent"),
        (work_dir / "threat-model-manifest.json", "threat-model-qa-subagent"),
        (out_dir / "threat-model-manifest.json", "threat-model-qa-subagent"),
    ]
    groups_dir = work_dir / "threat-groups"
    if groups_dir.is_dir():
        for manifest in sorted(groups_dir.glob("*/threat-model-manifest.json")):
            targets.append((manifest, "threat-model-subagent"))
    for path, profile in targets:
        model = models.get(profile)
        if not model or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        current = data.get("model_used")
        if current in (None, "", "unknown"):
            data["model_used"] = model
            try:
                path.write_text(json.dumps(data, indent=2) + "\n",
                                encoding="utf-8")
            except OSError:
                pass


def _count_pipes(line: str) -> int:
    return len(re.findall(r"(?<!\\)\|", line))


def _is_delim_row(line: str) -> bool:
    s = line.strip()
    return (s.startswith("|") and s.endswith("|")
            and set(s) <= set("|-: ") and "-" in s)


def _masked_table_problems(report_path: Path) -> list[str]:
    """Rows whose unescaped pipe count differs from their table's header.

    Such a row renders as literal text, not a table. Runs immediately after
    mask_text so a masking-induced break fails here with line numbers rather
    than surfacing as an unexplained QA-gate defect later.
    """
    try:
        lines = report_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    problems: list[str] = []
    in_fence = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip().startswith("```"):
            in_fence = not in_fence
            i += 1
            continue
        if in_fence or not line.lstrip().startswith("|"):
            i += 1
            continue
        if i + 1 >= len(lines) or not _is_delim_row(lines[i + 1]):
            i += 1
            continue
        expected = _count_pipes(line)
        j = i + 2
        while j < len(lines) and lines[j].lstrip().startswith("|"):
            if _count_pipes(lines[j]) != expected:
                problems.append(
                    f"line {j + 1}: pipe count differs from table header "
                    f"({lines[j].strip()[:80]})")
            j += 1
        i = j
    return problems[:5]


def _copy_artifacts(work_dir: Path, out_dir: Path, findings_path: Path) -> None:
    """Copy the final register and related manifests to the output directory.

    Every JSON artifact is passed through ``mask_jsonable`` on the way out:
    ``repo-facts.json`` stays raw internal evidence (liveness
    classification needs the context), but the public copies — findings,
    threat-model manifest, QA decisions — never carry a reproduced secret
    value. Masking replaces secret-shaped spans with ``<redacted:kind>``;
    paths, keys and stable finding IDs (derived from path + anchor, never
    from captured values) are unaffected.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    for src_name, dst_name in (
        (findings_path.name, "findings.json"),
        ("threat-model-manifest.json", "threat-model-manifest.json"),
        ("qa-decisions.json", "qa-decisions.json"),
    ):
        src = work_dir / src_name
        dst = out_dir / dst_name
        if not src.is_file():
            continue
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
            continue
        dst.write_text(
            json.dumps(mask_jsonable(data), indent=2) + "\n",
            encoding="utf-8",
        )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plugin-root", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--findings", default=None, help="path to final findings register (default: <work_dir>/findings-state.json)")
    ap.add_argument("--no-validate", action="store_true", help="skip the validate_report.py QA gate")
    args = ap.parse_args(argv)

    plugin_root = Path(args.plugin_root).expanduser().resolve()
    repo = Path(args.repo).expanduser().resolve()
    work_dir = Path(args.work_dir).expanduser().resolve()
    out_dir = Path(args.out_dir).expanduser().resolve()
    report_path = Path(args.report).expanduser().resolve()
    findings = Path(args.findings) if args.findings else work_dir / "findings-state.json"
    if not findings.is_file():
        _err(f"findings file not found: {findings}")
        return 2

    scripts = plugin_root / "scripts"

    # 0. Report-integrity repair on work-dir prose and manifest strings:
    # recoverable mojibake (utf-8 read back as cp1252 -- the `â€`-family)
    # is normalized at this last mechanical boundary, before fragments
    # render into the appendix and sections assemble. findings*.json is
    # skipped -- its evidence strings must stay byte-for-byte for the
    # citation gate.
    n_repaired = _repair_workdir_prose(work_dir)
    if n_repaired:
        _err(f"repaired {n_repaired} mojibake segment(s) across work-dir "
             "prose/manifest artifacts")

    # 1. Sort findings and the register table.
    threat_model_path = work_dir / "threat-model-summary.md"
    sort_cmd = [sys.executable, str(scripts / "sort_findings.py")]
    if findings.is_file():
        sort_cmd += ["--findings", str(findings)]
    if threat_model_path.is_file():
        sort_cmd += ["--section", str(threat_model_path)]
    if _run(sort_cmd, "sort_findings") != 0:
        return 1

    # 1a. Reconcile the register's mechanical cells against findings.json --
    # authored Status/L/I/Risk/Actor/Component/Defect Class values can never
    # drift from the register's own data source.
    n = _reconcile_register_cells(threat_model_path, findings)
    if n:
        _err(f"register reconciliation rewrote {n} mechanical cell(s) in "
             "threat-model-summary.md")

    # 2. Compute components assessed with no surviving findings.
    component_groups = work_dir / "component-groups.json"
    components_without_findings = work_dir / "components-without-findings.md"
    if component_groups.is_file():
        list_cmd = [
            sys.executable, str(scripts / "list_assessed_without_findings.py"),
            "--component-groups", str(component_groups),
            "--findings", str(findings),
            "--out", str(components_without_findings),
        ]
        if _run(list_cmd, "list_assessed_without_findings") != 0:
            return 1
        # 3. Insert into the Findings Register section.
        if threat_model_path.is_file():
            _insert_components_without_findings(threat_model_path, components_without_findings)

    # 3a. Prior-finding lifecycle buckets — render and own the
    # `### Resolved Since Last Review` subsection so the superseded /
    # not-observed / retired split is a deterministic projection of
    # findings-delta.json, never an authored "all resolved" claim that
    # can drift from the register.
    prior_md = work_dir / "prior-findings.md"
    prior_cmd = [
        sys.executable, str(scripts / "render_prior_findings.py"),
        "--findings", str(findings),
        "--out", str(prior_md),
    ]
    if _run(prior_cmd, "render_prior_findings") != 0:
        return 1
    _insert_prior_findings(work_dir, prior_md)

    # 4. Residual-risk roll-up into the Executive Summary.
    rollup_md = work_dir / "risk-rollup.md"
    rollup_cmd = [
        sys.executable, str(scripts / "residual_risk_rollup.py"),
        "--findings", str(findings),
        "--out", str(rollup_md),
    ]
    if _run(rollup_cmd, "residual_risk_rollup") != 0:
        return 1
    _insert_residual_risk_rollup(work_dir / "00-title-and-summary.md", rollup_md)

    # 4a. Pending-ID closure on the consolidated manifest — late-merged
    # flow_checks[]/sweep_disposition[] records still hold placeholders the
    # Step-3f remap predates; resolving them here keeps them out of the
    # coverage accounting rendered below and the shipped manifest copy.
    _remap_pending_ids(work_dir, [work_dir / "threat-model-manifest.json",
                                  work_dir / "qa-decisions.json"])

    # 4b. Exec-call telemetry disclosure into Coverage and Limitations
    # (ticket #10). Read now so the count covers every exec call the hooks
    # delivered up to report assembly; a missing log or missing subsection
    # surfaces as an explicit "unavailable"/validator failure, never a
    # fabricated number.
    _insert_exec_telemetry(work_dir / "appendix.md")

    # 4c. Coverage facts + detection roll-up into the same subsection —
    # symlink skips, scope notes, the heuristic detection tri-state and the
    # cryptographic-properties sentence, all read from artifacts at
    # assembly time so re-assembly refreshes them.
    _insert_coverage_facts(work_dir / "appendix.md", work_dir, findings)

    # 4d. Mechanical coverage accounting — control ledger, defect-family
    # sweep disposition, flow-checklist outcome, inferred-findings count,
    # citation-verification counts — read from the manifests and register
    # at assembly so the disclosure is data, not authored prose.
    _insert_assurance_accounting(work_dir / "appendix.md", work_dir, findings)

    # 4e. Regenerate the Trust-boundary Assessment header's stated counts
    # from the rendered boundary table (ticket #71) -- a header whose class
    # counts or "distinct boundaries" total disagree with its own table is
    # a generated-count defect; repairing it here leaves validate_report
    # only genuinely inconsistent structure to flag.
    n_bnd = _reconcile_trust_boundary_header(work_dir / "dfd-summary.md")
    if n_bnd:
        _err(f"regenerated {n_bnd} trust-boundary header count(s) in "
             "dfd-summary.md")

    # 4f. Confidential classification marker into the report header
    # (ticket #100) — every generated report is marked as containing
    # security-sensitive findings. Idempotent; an authored marker is kept
    # verbatim. Runs on 00-title-and-summary.md before assembly so the
    # shipped report always carries it.
    _insert_confidential_marker(work_dir / "00-title-and-summary.md")

    # 5. Stamp model_used on manifests, then copy final artifacts.
    _stamp_model_used(work_dir, out_dir, plugin_root)
    _copy_artifacts(work_dir, out_dir, findings)

    # 6. Build sections.json.
    sections_manifest = work_dir / "sections.json"
    plan_cmd = [
        sys.executable, str(scripts / "plan_sections.py"),
        "--work-dir", str(work_dir),
        "--out", str(sections_manifest),
        "--appendix",
    ]
    if _run(plan_cmd, "plan_sections") != 0:
        return 1

    # 7. Assemble report.
    assemble_cmd = [
        sys.executable, str(scripts / "assemble_report.py"),
        "--out", str(report_path),
        "--manifest", str(sections_manifest),
    ]
    if _run(assemble_cmd, "assemble_report") != 0:
        return 1

    # 7a-1. Whole-report pending-ID closure — section-authored references and
    # any record merged after the Step-3f remap are rewritten to stable IDs
    # before attack-path diagrams are spliced and masking runs. Placeholders
    # the map cannot resolve stay for the QA gate to flag.
    _remap_pending_ids(work_dir, [report_path])

    # 7a0. Splice a deterministic flow diagram under each confirmed attack
    # path's `#### AP-<id>` subsection. Runs after assembly (the report file
    # must exist) and before masking (a title carrying a secret value is
    # masked in the diagram exactly as in the register). Non-fatal: a
    # confirmed path it cannot draw under a missing heading is left for the
    # QA gate to report, not hidden.
    findings_out = out_dir / "findings.json"
    ap_cmd = [
        sys.executable, str(scripts / "render_attack_paths.py"),
        "--report", str(report_path),
        "--findings", str(findings_out if findings_out.is_file() else findings),
    ]
    arch_graph = work_dir / "arch-graph.json"
    if arch_graph.is_file():
        ap_cmd += ["--arch-graph", str(arch_graph)]
    _run(ap_cmd, "render_attack_paths")

    # 7a0b. Splice the combined attack graph — the union of every confirmed
    # chain, nodes deduplicated by finding id with choke-point path counts —
    # directly under the `### Attack Paths` heading, ahead of the per-path
    # cards (ticket #105). Same inputs and fail-soft contract as the card
    # renderer: a missing heading is left for the QA gate, not hidden.
    ag_cmd = [
        sys.executable, str(scripts / "render_attack_graph.py"),
        "--report", str(report_path),
        "--findings", str(findings_out if findings_out.is_file() else findings),
    ]
    if arch_graph.is_file():
        ag_cmd += ["--arch-graph", str(arch_graph)]
    _run(ag_cmd, "render_attack_graph")

    # 7a1. Splice the deterministic trust-boundary diagram under the
    # '### High-level Component and Trust-boundary Diagram' heading of the
    # Architecture Discovery section. The graph is re-rendered at assembly
    # so the shipped figure carries the post-merge data (Discovery
    # graph_additions, threat-model edge annotations/finding_ids) — no
    # hand-drawn substitute is needed. arch-graph-diagram.md is refreshed
    # to the same final render. Non-fatal: a missing graph or section
    # leaves the report for the QA gate to report, not hidden.
    if arch_graph.is_file():
        dfd_cmd = [
            sys.executable, str(scripts / "render_dfd.py"),
            "--graph", str(arch_graph),
            "--out", str(work_dir / "arch-graph-diagram.md"),
            "--title", "Component and Trust-boundary Diagram",
            "--report", str(report_path),
        ]
        _run(dfd_cmd, "render_dfd")
    else:
        _err("no arch-graph.json -- the high-level trust-boundary diagram "
             "cannot be rendered; the section ships without it")

    # 7a. Normalize table row widths before the QA gate scores them.
    _normalise_report_tables(report_path)

    # 7a2. Secret-value masking on the assembled report — the public
    # artifact never carries a reproduced secret value. Runs before the QA
    # gate so validate_report compares masked report prose against the
    # masked findings.json copy consistently.
    try:
        report_path.write_text(
            mask_text(report_path.read_text(encoding="utf-8")),
            encoding="utf-8",
        )
    except OSError as exc:
        _err(f"could not mask report prose: {exc}")
        return 1

    # 7a3. Post-mask table integrity — fail here with line numbers if
    # masking broke a table row, before the QA gate runs.
    table_problems = _masked_table_problems(report_path)
    if table_problems:
        _err("mask_text broke Markdown table structure:\n  "
             + "\n  ".join(table_problems))
        return 1

    # 7a4. Post-mask citation gate on the shipped findings.json copy —
    # mask_jsonable can alter evidence strings, so validate the masked
    # artifact itself, not the work-dir original. qa_consolidate_findings.py
    # already checked pre-mask; this is the last deterministic checkpoint
    # before validate_report scores the report.
    if findings_out.is_file():
        cite_cmd = [
            sys.executable, str(scripts / "validate_citations.py"),
            "--findings", str(findings_out), "--repo", str(repo),
        ]
        cite = subprocess.run(cite_cmd, capture_output=True, text=True)
        if cite.returncode != 0:
            _err("citation validation failed on the masked findings.json:\n"
                 + (cite.stdout or cite.stderr).strip())
            return 1

    # 7b. Normalize manifest count fields so model-emitted floats like 1.0 are
    # stored as integers before the QA gate checks them.
    threat_model_manifest = out_dir / "threat-model-manifest.json"
    if threat_model_manifest.is_file():
        norm_cmd = [
            sys.executable, str(scripts / "normalize_manifest_counts.py"),
            "--manifest", str(threat_model_manifest),
        ]
        _run(norm_cmd, "normalize_manifest_counts")

    # 8. Run QA gate.  Pass every optional artifact that may exist; validate_report
    # degrades each corresponding check to a warning when the file is absent.
    if not args.no_validate:
        validate_cmd = [
            sys.executable, str(scripts / "validate_report.py"),
            "--report", str(report_path),
            "--findings", str(out_dir / "findings.json"),
            "--repo", str(repo),
            "--repo-facts", str(work_dir / "repo-facts.json"),
            "--repo-index", str(work_dir / "repo-index.json"),
            "--discovery-manifest", str(work_dir / "discovery-manifest.json"),
            "--threat-model-manifest", str(out_dir / "threat-model-manifest.json"),
            "--findings-delta", str(work_dir / "findings-delta.json"),
            "--arch-graph", str(work_dir / "arch-graph.json"),
            "--review-plan", str(work_dir / "review-plan.json"),
        ]
        return _run(validate_cmd, "validate_report")

    return 0


if __name__ == "__main__":
    sys.exit(main())
