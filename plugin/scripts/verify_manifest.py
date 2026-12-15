#!/usr/bin/env python3
"""verify_manifest.py — verify and optionally repair a subagent handoff.

Checks that the section Markdown file and the manifest JSON file both exist and
are non-empty, that the manifest is valid JSON, and that the manifest's own
path pointers match the files supplied on the command line.

With `--repair`, common subagent output defects are fixed in place (or written
to `--out`):

- Trailing non-JSON text after the first top-level JSON object is stripped.
- Missing `section_file`, `manifest_file`, or `model_used` are populated from
  the command-line defaults.
- Double-encoded (cp1252-mangled) UTF-8 in manifest string values is reverted —
  e.g. pointer headings emitted as `â€"` instead of `—`, which otherwise can
  never match the assembled report's headings.

As the post-discovery gate (spec #87 — D7, D8, D9, D14-early) it also validates
the section files and the discovery manifest's candidate schema, so defects the
final report gate would only flag later fail here instead, where the driver can
still re-drive the subagent:

- Required contract headings in `discovery-summary.md` and its companion
  `dfd-summary.md` (looked up in the same directory when the section file is
  named `discovery-summary.md` or the manifest carries DFD fields).
- Contract table headers — `### Component and Technology Inventory` must carry
  `| Component | Surface | Type and Technology | Evidence |` and
  `### Tenancy Model` must carry
  `| Data Store | Isolation Mechanism | Negative Test Result | Finding |`.
- `security_finding_candidates[].confidence` must be one of `confirmed`,
  `inferred`, `needs_verification` — a serialized `'None'` or a repo-facts
  signal label (`'candidate'`, `'high'`) is rejected, not warned on — and every
  unpromoted candidate must carry `question_to_verify`. (A candidate is
  promoted when it declares `promoted: true` or a `promoted_to`/`finding_id`
  pointer; nothing promotes a discovery candidate today.)
- Non-ASCII inside ```mermaid fences is repaired in place under `--repair`
  (the `render_attack_paths._ASCII_MAP` punctuation map, then NFKD-fold and
  drop the remainder); without `--repair` it is an error.
- When `repo-facts.json` (sibling of the manifest, or `--repo-facts`) carries
  MFE/shared-runtime signals and `dfd-summary.md` lacks
  `### Micro-Frontend / Shared Runtime Flows`, `--repair` inserts a contract
  stub subsection stating the signals resolved to no traced flows; without
  `--repair` the missing heading is an error.

Exit behavior: exit 0 only when the handoff passes every check. Any contract
failure — missing heading, contract table shape, candidate schema, or a needed
repair `--repair` did not run — appends to `errors` (exit 1) and sets
`contract_failure: true` in the JSON result; per-file detail lands under
`section_checks`. A later driver ticket wires `contract_failure` to one
discovery re-drive, after which the residual degrades to Outstanding QA
Defects in the assembled report.

This script is intentionally small and cross-platform: no shell pipelines,
no POSIX-only utilities, and no assumption about the working directory.
"""

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import render_attack_paths  # noqa: E402
import report_integrity  # noqa: E402

REQUIRED_KEYS = ("section_file", "manifest_file", "model_used")


def _demojibake(value: str) -> str:
    """Undo cp1252 double-encoding of UTF-8 text, sequence by sequence.

    Delegates to ``report_integrity.repair_text`` -- the shared segment-
    scoped repair -- so a corrupted pointer inside otherwise clean prose is
    fixed even when the whole string cannot round-trip through cp1252, and
    sequences the old ``â€|Ã[\\x80-\\xbf]|Â\\xa0`` signature missed (e.g. a
    latin-1 misread surfacing raw C1 chars) are repaired too. Unrecoverable
    text is left for validate_report.py to flag.
    """
    fixed, _ = report_integrity.repair_text(value)
    return fixed


def _repair_mojibake(obj: object) -> list[str]:
    """Walk a decoded JSON structure, repairing mojibake in string values.
    Returns a list of change descriptions.

    Delegates to ``report_integrity.repair_jsonable`` -- the shared
    traversal -- with its per-field change collection, so the repair and
    the accounting cannot drift from the other repair seams."""
    changes: list[str] = []
    report_integrity.repair_jsonable(obj, changes=changes)
    return changes


def _repair_collections(manifest: dict, changes: list[str]) -> None:
    """Normalise drifted field names in the discovery manifest's collections.

    Subagents sometimes emit alias keys (`id`, `verification_question`,
    `title`, `data_classification`, `candidates`) where the contract names
    `candidate_id`, `question_to_verify`, `title_hint`, `data_class` and
    `candidate_ids`. The canonical key is set from the alias; the alias is
    left in place so nothing downstream that happened to read it breaks.
    No values are invented — a missing canonical field with no alias stays
    missing and is still reported by validate_report.
    """
    flows = manifest.get("flows")
    if isinstance(flows, list):
        for i, flow in enumerate(flows):
            if not isinstance(flow, dict):
                continue
            if "flow_id" not in flow and "id" in flow:
                flow["flow_id"] = flow["id"]
                changes.append(f"flows[{i}]: id -> flow_id")
            if "data_class" not in flow and "data_classification" in flow:
                flow["data_class"] = flow["data_classification"]
                changes.append(f"flows[{i}]: data_classification -> data_class")
            cands = flow.get("candidates")
            if ("candidate_ids" not in flow and isinstance(cands, list)
                    and all(isinstance(x, str) for x in cands)):
                flow["candidate_ids"] = cands
                changes.append(f"flows[{i}]: candidates -> candidate_ids")

    candidates = manifest.get("security_finding_candidates")
    if isinstance(candidates, list):
        aliases = (
            ("candidate_id", "id"),
            ("question_to_verify", "verification_question"),
            ("title_hint", "title"),
        )
        for i, cand in enumerate(candidates):
            if not isinstance(cand, dict):
                continue
            for canonical, alias in aliases:
                if canonical not in cand and alias in cand:
                    cand[canonical] = cand[alias]
                    changes.append(
                        f"security_finding_candidates[{i}]: {alias} -> {canonical}")

    _assign_missing_ids(manifest, changes)


def _numeric_ids(values) -> set[int]:
    """Integer suffixes of `PREFIX-<n>` / `PREFIX<n>` style IDs."""
    out = set()
    for v in values:
        m = re.fullmatch(r"[A-Za-z]+-?(\d+)", str(v or ""))
        if m:
            out.add(int(m.group(1)))
    return out


def _assign_missing_ids(manifest: dict, changes: list[str]) -> None:
    """Deterministically assign candidate_id/flow_id where neither the
    canonical key nor an alias survived.

    Suffixes continue after the highest numeric ID already present and skip
    numbers a flow's candidate_ids already references, so an assigned ID can
    never collide with — or silently steal — a reference the subagent wrote.
    """
    candidates = manifest.get("security_finding_candidates")
    flows = manifest.get("flows")

    referenced: set[int] = set()
    if isinstance(flows, list):
        for flow in flows:
            if not isinstance(flow, dict):
                continue
            cids = flow.get("candidate_ids") or flow.get("candidates")
            if isinstance(cids, list):
                referenced |= _numeric_ids(cids)

    if isinstance(candidates, list):
        existing = _numeric_ids(
            c.get("candidate_id") or c.get("id")
            for c in candidates if isinstance(c, dict))
        taken = existing | referenced
        nxt = 1
        for i, cand in enumerate(candidates):
            if not isinstance(cand, dict) or cand.get("candidate_id"):
                continue
            while nxt in taken:
                nxt += 1
            cand["candidate_id"] = f"DC-{nxt}"
            taken.add(nxt)
            changes.append(
                f"security_finding_candidates[{i}]: assigned candidate_id DC-{nxt}")
            nxt += 1

    if isinstance(flows, list):
        existing = _numeric_ids(
            f.get("flow_id") or f.get("id")
            for f in flows if isinstance(f, dict))
        nxt = 1
        for i, flow in enumerate(flows):
            if not isinstance(flow, dict) or flow.get("flow_id"):
                continue
            while nxt in existing:
                nxt += 1
            flow["flow_id"] = f"F{nxt}"
            existing.add(nxt)
            changes.append(f"flows[{i}]: assigned flow_id F{nxt}")
            nxt += 1


def _extract_first_json(text: str) -> tuple[dict, str | None]:
    """Try to parse the first top-level JSON object from text.

    Returns (manifest, None) on success, or ({}, error_message) on failure.
    """
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        if "Extra data" in str(exc):
            # Try to decode the first top-level JSON value, ignoring trailing text.
            decoder = json.JSONDecoder()
            try:
                value, _ = decoder.raw_decode(text)
                if isinstance(value, dict):
                    return value, None
                return {}, "manifest first value is not a JSON object"
            except json.JSONDecodeError as nested_exc:
                return {}, f"manifest first JSON object is not valid: {nested_exc}"
    return {}, "manifest is not valid JSON"


def _repair_manifest(manifest: dict, section_path: Path, manifest_path: Path) -> tuple[dict, list[str]]:
    changes: list[str] = []
    if "section_file" not in manifest:
        manifest["section_file"] = str(section_path)
        changes.append(f"added section_file: {section_path}")
    if "manifest_file" not in manifest:
        manifest["manifest_file"] = str(manifest_path)
        changes.append(f"added manifest_file: {manifest_path}")
    if "model_used" not in manifest:
        manifest["model_used"] = "unknown"
        changes.append("added model_used: unknown")
    return manifest, changes


# ---------------------------------------------------------------------------
# Post-discovery contract checks (spec #87 -- D7, D8, D9, D14-early)
# ---------------------------------------------------------------------------

# The candidate-manifest enum (references/discovery/security-control-taxonomy.md)
# -- deliberately not the repo-facts/hygiene signal vocabulary ('candidate',
# 'high', 'observed'), which means something different and must never be copied
# into a candidate's confidence field.
CANDIDATE_CONFIDENCE = {"confirmed", "inferred", "needs_verification"}

_DISCOVERY_REQUIRED_HEADINGS = (
    ("##", "Architecture Discovery"),
    ("###", "Component and Technology Inventory"),
    ("###", "Secrets and Credentials"),
    ("###", "Deployment and Configuration Plane"),
    ("###", "High-level Component and Trust-boundary Diagram"),
    ("###", "Layered Technology and Dependency Architecture"),
    ("###", "Tenancy Model"),
    ("###", "Data Classification and Handling"),
    ("###", "Evidence Log — Architecture Discovery"),
)

_DFD_REQUIRED_HEADINGS = (
    ("##", "Data Flow Diagrams"),
    ("###", "Flow Inventory by Category"),
    ("###", "Trust-boundary Assessment"),
    ("###", "Evidence Log — Data Flow Diagrams"),
)

# Canonical subsection order from the output contract -- used to position an
# inserted stub where the contract sequence says it belongs.
_DFD_SUBSECTION_ORDER = (
    "Flow Inventory by Category",
    "Authentication Flows",
    "Authorization Flows",
    "API Consumption / CRUD Flows",
    "Micro-Frontend / Shared Runtime Flows",
    "Realtime and Async Flows",
    "Webhook Flows",
    "Third-party and SaaS Outbound Flows",
    "Tenant Lifecycle Flows",
    "Operational and Pipeline Flows",
    "Trust-boundary Assessment",
    "Evidence Log — Data Flow Diagrams",
)
_MFE_HEADING = "Micro-Frontend / Shared Runtime Flows"
_MFE_ORDER_INDEX = _DFD_SUBSECTION_ORDER.index(_MFE_HEADING)

# Same heading-alias tolerance validate_report.py's DFD-category matcher uses
# (UK spelling, the "MFE /" shorthand, "shared runtime").
_MFE_HEADING_RE = re.compile(
    r"micro[\s-]?frontend|\bmfe\b|shared\s*runtime", re.IGNORECASE)

# Fixed-column contracts the assembled report validates (references/
# report-template.md). Checked here so a drifted table fails at the
# retry-capable discovery gate, not after the whole pipeline ran.
_CONTRACT_TABLES = {
    "Component and Technology Inventory": (
        ("component", "surface", "type and technology", "evidence"),
        "| Component | Surface | Type and Technology | Evidence |"),
    "Tenancy Model": (
        ("data store", "isolation mechanism", "negative test result", "finding"),
        "| Data Store | Isolation Mechanism | Negative Test Result | Finding |"),
}

_SECTION_CONTRACTS = {
    "discovery-summary.md": {
        "headings": _DISCOVERY_REQUIRED_HEADINGS,
        "tables": _CONTRACT_TABLES,
    },
    "dfd-summary.md": {
        "headings": _DFD_REQUIRED_HEADINGS,
        "tables": {},
    },
}

_MERMAID_OPEN = re.compile(r"^\s*```mermaid\b")
_FENCE = re.compile(r"^\s*```")


def _candidate_schema_errors(manifest: dict) -> list[str]:
    """Reject schema-invalid security_finding_candidates (D9).

    `confidence` must be the taxonomy enum -- a serialized Python None
    ('None') or a repo-facts signal label is an intake error, not a
    report-time warning. An unpromoted candidate must carry the
    `question_to_verify` the threat-model step answers.
    """
    errors: list[str] = []
    candidates = manifest.get("security_finding_candidates")
    if candidates is None:
        return errors
    if not isinstance(candidates, list):
        return ["security_finding_candidates is not a list"]
    for i, cand in enumerate(candidates):
        if not isinstance(cand, dict):
            errors.append(f"security_finding_candidates[{i}] is not an object")
            continue
        cid = cand.get("candidate_id") or f"index {i}"
        confidence = cand.get("confidence")
        if not isinstance(confidence, str) or confidence not in CANDIDATE_CONFIDENCE:
            errors.append(
                f"security_finding_candidates[{i}] ({cid}): invalid "
                f"confidence {confidence!r} -- allowed: 'confirmed', "
                "'inferred', 'needs_verification' (repo-facts signal labels "
                "such as 'candidate'/'high' are a different vocabulary and a "
                "serialized 'None' is not a confidence value)")
        promoted = (cand.get("promoted") or cand.get("promoted_to")
                    or cand.get("finding_id"))
        if not promoted and not cand.get("question_to_verify"):
            errors.append(
                f"security_finding_candidates[{i}] ({cid}): unpromoted "
                "candidate has no question_to_verify -- the threat-model "
                "step needs the question that would change the risk")
    return errors


def _heading_present(text: str, level: str, name: str) -> bool:
    """Case-insensitive exact-match on `##`/`###` heading lines, the same
    tolerance validate_report.py's subsection matcher uses."""
    return re.search(
        rf"^{re.escape(level)}\s+{re.escape(name)}\s*$",
        text, re.MULTILINE | re.IGNORECASE) is not None


def _subsection_text(text: str, heading: str) -> str:
    """Body of `### <heading>` through the next ##/### heading, or ''."""
    pattern = re.compile(
        rf"^###\s+{re.escape(heading)}\s*$", re.MULTILINE | re.IGNORECASE)
    m = pattern.search(text)
    if not m:
        return ""
    start = m.end()
    m2 = re.compile(r"^#{2,3}\s+.*$", re.MULTILINE).search(text, start)
    return text[start:m2.start() if m2 else len(text)]


def _contract_table_errors(text: str, heading: str,
                           required: tuple[str, ...], canonical: str) -> list[str]:
    section = _subsection_text(text, heading)
    header_match = re.search(r"^\|.*\|\s*$", section, re.MULTILINE)
    if not header_match:
        return [
            f"'### {heading}' has no Markdown table -- the contract fixes "
            f"the column order: '{canonical}'"]
    cells = [c.strip().lower()
             for c in report_integrity.split_md_row(header_match.group(0))]
    missing = [c for c in required if c not in cells]
    if missing:
        return [
            f"'### {heading}' table is missing column(s) {missing} -- the "
            f"contract fixes the column order: '{canonical}'"]
    return []


def _ascii_fold(text: str) -> str:
    """Map common non-ASCII punctuation to ASCII -- reusing the
    ``render_attack_paths._ASCII_MAP`` pattern (arrows, dashes, quotes carry
    meaning, so replace rather than discard) -- then NFKD-fold and drop any
    remaining non-ASCII. Output inside a ```mermaid fence must be ASCII-only
    (references/dfd/mermaid-conventions.md)."""
    for src, dst in render_attack_paths._ASCII_MAP.items():
        text = text.replace(src, dst)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return text.encode("ascii", "ignore").decode("ascii")


def _mermaid_nonascii_lines(lines: list[str]) -> list[int]:
    """Indices of non-ASCII lines inside ```mermaid fences (D8)."""
    inside = False
    bad: list[int] = []
    for i, line in enumerate(lines):
        if _MERMAID_OPEN.match(line):
            inside = True
            continue
        if inside and _FENCE.match(line):
            inside = False
            continue
        if inside and any(ord(c) > 127 for c in line):
            bad.append(i)
    return bad


def _repair_mermaid_ascii(path: Path, lines: list[str],
                          changes: list[str]) -> int:
    bad = _mermaid_nonascii_lines(lines)
    for i in bad:
        lines[i] = _ascii_fold(lines[i])
    if bad:
        path.write_text("\n".join(lines), encoding="utf-8")
        changes.append(
            f"{path.name}: mapped/dropped non-ASCII in {len(bad)} "
            "```mermaid line(s)")
    return len(bad)


def _mfe_signal(facts: dict | None) -> tuple[int, int] | None:
    """(module_count, runtime_count) when repo-facts carries MFE/shared-runtime
    signals, else None -- mirrors validate_report.check_dfd_categories."""
    mfe = facts.get("mfe_boundaries") if isinstance(facts, dict) else None
    if not isinstance(mfe, dict):
        return None
    modules = mfe.get("mfe_modules") or []
    runtimes = mfe.get("shared_frontend_runtimes") or []
    if not modules and not runtimes:
        return None
    return len(modules), len(runtimes)


def _mfe_stub_lines(modules: int, runtimes: int) -> list[str]:
    """The honest contract stub for a signal-required category with no traced
    flow: the heading must exist and the body must say the signals resolved to
    nothing traced -- a stated gap, not a silent absence (D14)."""
    return [
        f"### {_MFE_HEADING}",
        "",
        "No qualifying flows were traced for this category. Repository "
        "signals indicate micro-frontend / shared-runtime surfaces exist "
        f"(repo-facts `mfe_boundaries`: {modules} module(s), {runtimes} "
        "shared runtime(s)), but no flow was traced for them -- a stated "
        "coverage gap, not evidence of absence.",
        "",
    ]


def _insert_subsection_stub(lines: list[str], order_index: int,
                            stub: list[str]) -> list[str]:
    """Insert `stub` before the first `### ` heading that sorts after the
    stub's slot in the canonical subsection order; append when none does."""
    after = set(_DFD_SUBSECTION_ORDER[order_index + 1:])
    for i, line in enumerate(lines):
        m = re.match(r"^###\s+(.+?)\s*$", line)
        if m and m.group(1) in after:
            return lines[:i] + stub + lines[i:]
    return lines + stub


def _wants_dfd_companion(section_path: Path, manifest: dict | None) -> bool:
    """Whether the handoff's contract covers `dfd-summary.md` too: the section
    is the discovery summary, or the manifest carries DFD fields (the merged
    manifest covers both sections)."""
    if section_path.name == "dfd-summary.md":
        return False
    if section_path.name == "discovery-summary.md":
        return True
    if isinstance(manifest, dict):
        return any(k in manifest for k in (
            "flows", "dfd_summary_pointers",
            "flow_categories_documented", "diagrams"))
    return False


def _check_section_file(path: Path, repair: bool, facts: dict | None,
                        changes: list[str]) -> tuple[dict, list[str]]:
    """Run the section-shape contract checks on one section .md file.

    Returns (detail, errors): `detail` is the per-file block reported under
    result['section_checks']; `errors` is appended to the handoff's errors
    (each marks contract_failure). Mechanical fixes -- mermaid ASCII and the
    signal-driven stub -- are applied in place only under --repair; without
    it they are reported as errors so the driver can re-drive the subagent.
    """
    detail: dict = {
        "missing_headings": [],
        "contract_table_errors": [],
        "mermaid_nonascii_lines": 0,
        "stubs_inserted": [],
    }
    errors: list[str] = []
    contract = _SECTION_CONTRACTS.get(path.name)
    if contract is None:
        return detail, errors
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return detail, [f"cannot read section file {path}: {exc}"]
    lines = text.split("\n")

    for level, name in contract["headings"]:
        if not _heading_present(text, level, name):
            detail["missing_headings"].append(f"{level} {name}")
            errors.append(
                f"{path.name}: missing required heading '{level} {name}'")

    for heading, (required, canonical) in contract["tables"].items():
        if not _heading_present(text, "###", heading):
            continue  # the missing-heading error above already covers it
        for msg in _contract_table_errors(text, heading, required, canonical):
            detail["contract_table_errors"].append(msg)
            errors.append(f"{path.name}: {msg}")

    bad = _mermaid_nonascii_lines(lines)
    if bad:
        if repair:
            detail["mermaid_nonascii_lines"] = _repair_mermaid_ascii(
                path, lines, changes)
        else:
            detail["mermaid_nonascii_lines"] = len(bad)
            errors.append(
                f"{path.name}: {len(bad)} line(s) inside ```mermaid fences "
                "contain non-ASCII characters -- renderer support varies; "
                "re-run with --repair to map/drop them in place")

    if path.name == "dfd-summary.md":
        signal = _mfe_signal(facts)
        if signal is not None:
            has_heading = any(
                _MFE_HEADING_RE.search(m.group(1))
                for m in (re.match(r"^###\s+(.+?)\s*$", line)
                          for line in lines) if m)
            if not has_heading:
                if repair:
                    stub = _mfe_stub_lines(*signal)
                    new_lines = _insert_subsection_stub(
                        lines, _MFE_ORDER_INDEX, stub)
                    path.write_text("\n".join(new_lines), encoding="utf-8")
                    changes.append(
                        f"{path.name}: inserted '### {_MFE_HEADING}' "
                        "contract stub (repo-facts MFE/shared-runtime "
                        "signals)")
                    detail["stubs_inserted"].append(f"### {_MFE_HEADING}")
                else:
                    detail["missing_headings"].append(f"### {_MFE_HEADING}")
                    errors.append(
                        f"{path.name}: missing '### {_MFE_HEADING}' despite "
                        "repo-facts MFE/shared-runtime signals")

    return detail, errors


def _load_repo_facts(args, manifest_path: Path) -> dict | None:
    facts_path = (Path(args.repo_facts) if getattr(args, "repo_facts", None)
                  else manifest_path.parent / "repo-facts.json")
    if not facts_path.is_file():
        return None
    try:
        data = json.loads(facts_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify a subagent section/manifest handoff."
    )
    parser.add_argument(
        "--section", required=True, help="path to the section Markdown file"
    )
    parser.add_argument(
        "--manifest", required=True, help="path to the manifest JSON file"
    )
    parser.add_argument(
        "--findings",
        help="optional findings.json to validate threat-model manifest counts",
    )
    parser.add_argument(
        "--repair", action="store_true",
        help="repair common manifest defects and overwrite the manifest"
    )
    parser.add_argument(
        "--out",
        help="path to write the repaired manifest (default: overwrite --manifest)"
    )
    parser.add_argument(
        "--expected-model",
        help="fail if the manifest's model_used does not match this value (use to detect subagent model swaps)"
    )
    parser.add_argument(
        "--model",
        help="with --repair, stamp model_used when it is missing or 'unknown'"
    )
    parser.add_argument(
        "--repo-facts",
        help="repo-facts.json for signal-driven section checks "
             "(default: repo-facts.json next to --manifest)"
    )
    args = parser.parse_args()

    errors = []
    result = {
        "ok": False,
        "section_file": args.section,
        "manifest_file": args.manifest,
        "errors": [],
        "repaired": False,
        "changes": [],
        "contract_failure": False,
        "section_checks": {},
    }
    contract_failure = False

    section_path = Path(args.section)
    manifest_path = Path(args.manifest)
    out_path = Path(args.out) if args.out else manifest_path

    if not section_path.is_file():
        errors.append(f"section file not found: {section_path}")
    elif section_path.stat().st_size == 0:
        errors.append(f"section file is empty: {section_path}")

    manifest = None
    if not manifest_path.is_file():
        errors.append(f"manifest file not found: {manifest_path}")
    else:
        try:
            raw = manifest_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"cannot read manifest {manifest_path}: {exc}")
        else:
            manifest, parse_error = _extract_first_json(raw)
            if parse_error:
                errors.append(f"manifest is not valid JSON ({manifest_path}): {parse_error}")
            else:
                result["manifest"] = manifest
                missing = [k for k in REQUIRED_KEYS if k not in manifest]
                if args.repair:
                    manifest, changes = _repair_manifest(manifest, section_path, manifest_path)
                    _repair_collections(manifest, changes)
                    changes.extend(_repair_mojibake(manifest))
                    if args.model and manifest.get("model_used") in (None, "", "unknown"):
                        manifest["model_used"] = args.model
                        changes.append(f"model_used -> {args.model}")
                    if changes:
                        result["changes"] = changes
                        try:
                            out_path.parent.mkdir(parents=True, exist_ok=True)
                            out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
                            result["repaired"] = True
                        except OSError as exc:
                            errors.append(f"cannot write repaired manifest {out_path}: {exc}")
                    missing = [k for k in REQUIRED_KEYS if k not in manifest]
                if missing:
                    errors.append(f"manifest missing required keys: {missing}")
                manifest_section = manifest.get("section_file")
                if manifest_section and Path(manifest_section) != section_path:
                    errors.append(
                        f"manifest section_file {manifest_section!r} "
                        f"does not match --section {section_path}"
                    )
                manifest_manifest = manifest.get("manifest_file")
                if manifest_manifest and Path(manifest_manifest) != manifest_path:
                    errors.append(
                        f"manifest manifest_file {manifest_manifest!r} "
                        f"does not match --manifest {manifest_path}"
                    )

                if args.expected_model:
                    actual = str(manifest.get("model_used") or "")
                    if actual != args.expected_model:
                        errors.append(
                            f"manifest model_used {actual!r} does not match "
                            f"--expected-model {args.expected_model!r}"
                        )

                # D9: candidate-schema checks run after --repair's alias
                # normalization so a repaired verification_question counts.
                cand_errors = _candidate_schema_errors(manifest)
                if cand_errors:
                    errors.extend(cand_errors)
                    contract_failure = True

            if args.findings:
                try:
                    findings_path = Path(args.findings)
                    findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                    if (
                        isinstance(findings_data, dict)
                        and isinstance(findings_data.get("findings"), list)
                    ):
                        actual_total = len(findings_data["findings"])
                        declared_total = manifest.get("findings_total") if manifest else None
                        if isinstance(declared_total, int) and declared_total != actual_total:
                            errors.append(
                                f"manifest findings_total {declared_total} does not match "
                                f"{actual_total} entries in {findings_path}"
                            )
                        if isinstance(declared_total, float) and declared_total.is_integer():
                            if int(declared_total) != actual_total:
                                errors.append(
                                    f"manifest findings_total {declared_total} does not match "
                                    f"{actual_total} entries in {findings_path}"
                                )
                except (OSError, json.JSONDecodeError) as exc:
                    errors.append(f"could not validate against findings file: {exc}")

    # ---- Section contract checks (D7/D8/D14-early) --------------------------
    # The merged discovery manifest covers both section files; check each one
    # for required headings and contract table headers, and --repair the
    # mechanically-fixable defects (mermaid ASCII, signal-driven stub).
    section_paths = [section_path]
    if _wants_dfd_companion(section_path, manifest):
        companion = section_path.with_name("dfd-summary.md")
        if companion.is_file():
            section_paths.append(companion)
        elif companion != section_path:
            errors.append(
                f"companion section file not found: {companion} -- the "
                "merged manifest covers both sections")
            contract_failure = True

    facts = _load_repo_facts(args, manifest_path)
    manifest_change_count = len(result["changes"])
    all_changes = list(result["changes"])
    for sp in section_paths:
        if not sp.is_file():
            continue  # the not-found/empty errors above already cover it
        detail, section_errors = _check_section_file(
            sp, args.repair, facts, all_changes)
        result["section_checks"][str(sp)] = detail
        if section_errors:
            errors.extend(section_errors)
            contract_failure = True
    if all_changes:
        result["changes"] = all_changes
    result["contract_failure"] = contract_failure
    if len(all_changes) > manifest_change_count:
        # Section repairs write .md files in place; mark repaired even when
        # the manifest itself needed no rewrite.
        result["repaired"] = True

    result["errors"] = errors
    result["ok"] = not errors
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
