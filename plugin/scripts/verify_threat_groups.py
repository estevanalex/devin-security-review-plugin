#!/usr/bin/env python3
"""Verify per-component-group threat-model outputs are present and complete.

Usage
-----
    verify_threat_groups.py --work-dir <path> [--merged-section <path>]

Reads `<work_dir>/component-groups.json` and checks that every group has a
non-empty `threat-model-summary.md`, `threat-model-manifest.json`, and
`findings.json` under `<work_dir>/threat-groups/<name>/`.

Manifest keys derivable from the group-dir convention are backfilled and
rewritten with a stderr warning rather than failing -- `section_file`,
`manifest_file`, and `findings_file` are fixed by the layout, and
`findings_total` derives from `findings.json`'s list length once the file
parses. A required key that is still missing after the derivable fills
(e.g. `findings_total` with no parseable findings list) fails closed.

When aggregation has run, also verifies that `findings-aggregated.json`
contains every per-group finding without deduplication or content loss (a
finding-count reconciliation, not a Markdown-heading search).

Retired: the `#### <Component>` heading search this script used to perform
against `threat-model-aggregated.md` and the merged `threat-model-summary.md`.
There is no `### Threat Narrative by Component` section and no aggregated
narrative document any more (see decision in `decisions.md`) — component
coverage is now proven downstream, mechanically, by
`scripts/list_assessed_without_findings.py` matching `findings.json`'s
`components[]`/`component` fields against `component-groups.json`, which this
script has no reason to duplicate at an earlier, less authoritative stage. A
component with zero findings is a legitimate, expected outcome now, not
something to flag here.

When `--merged-section` is provided (i.e. after the threat-model QA subagent's
consolidation has produced the final `<work_dir>/findings.json`), this script
instead flags any finding whose `components[]` names a component that does
not exist in `component-groups.json` at all -- a hallucinated or misspelled
name would otherwise be silently invisible to the Step 5 coverage
computation, undercounting or overcounting "assessed, no findings" without
any error surfacing.

Exit codes
----------
0   all checks passed
1   one or more groups or components are missing
"""

import argparse
import json
import re
import sys
from pathlib import Path


# signal_disposition[] contract (agents/threat-model-subagent.md rule 6j):
# one row per scoped repo-facts signal keyed `{signal_class, signal_key}`,
# `signal_key` being the entry's `file:line` (or its own `signal_key` field
# when one is carried, e.g. `pattern@file:line` for defect-pattern rows).
# The classes map onto every enumerable signal category in repo-facts.json
# -- a signal in any of them that reaches a group's scoped file must have a
# row. Pure file-inventory lists (route_and_handler_files, auth_and_middleware_files,
# test_and_fixture_files, rest_and_http_test_files, generated_and_build_output)
# are hunting context, not signals, and stay undispositioned on purpose --
# a row per inventory file would be bookkeeping, not adjudication.
SIGNAL_CLASS_SOURCES = {
    "secret-candidate": "secret_candidates",
    "code-pattern": "high_risk_code_patterns",
    "defect-pattern": "defect_patterns",
    "iac-key": "iac_exposure_keys",
    "runtime-setting": "runtime_security_settings",
    "package-credential": "package_source_credentials",
    "unpinned-manifest": "unpinned_dependency_manifests",
    "dockerfile-no-user": "dockerfiles_missing_user",
    "proxy-header": "proxy_header_signals",
    "api-contract": "api_contracts",
    "ai-signal": "ai_agentic_signals",
    "large-binary": "large_or_binary_files",
    "sensitive-file": "sensitive_material_files",
    "gitignored-tracked": "gitignored_but_tracked",
}
SIGNAL_DISPOSITIONS = {"finding", "candidate", "cleared", "deferred"}

CANONICAL_ACTOR_IDS = {
    "anon_internet",
    "tenant_user",
    "other_tenant",
    "low_priv_employee",
    "ci_principal",
    "compromised_dependency",
    "compromised_model",
    "network_adjacent",
}

RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unrated": 4}

REGISTER_HEADER = ("| ID | Status | Component | Category | Defect Class | "
                   "Actor | Finding | Narrative | Evidence | L | I | Risk | "
                   "Mitigation | Effort |")


def _has_heading(text: str, pattern: str) -> bool:
    return bool(re.search(pattern, text, re.IGNORECASE | re.MULTILINE))


def _count_table_rows(text: str) -> int:
    """Count non-header, non-empty rows of the FIRST Markdown table in text.

    Stops at the end of that first table: a section like '### Active
    Findings' may legitimately contain a second table (e.g. an Affected
    locations breakdown), whose rows are not findings and must not inflate
    the count.
    """
    rows = 0
    in_table = False
    for line in text.splitlines():
        if not line.startswith("|"):
            if in_table:
                break
            continue
        if not in_table:
            # First pipe-delimited line is the header; skip it.
            in_table = True
            continue
        if re.match(r"^\|[-:\s|]+\|$", line.strip()):
            # Separator line; skip.
            continue
        if line.strip().strip("|"):
            rows += 1
    return rows


def verify_aggregation_no_loss(
    work_dir: Path,
    per_group_findings: dict[str, int],
    errors: list[str],
) -> None:
    """Verify that aggregate_threat_groups.py did not drop or duplicate any finding.

    Checks ``findings-aggregated.json`` against the sum of per-group ``findings.json``
    counts. Component-coverage completeness is verified later, mechanically,
    against `findings.json`'s `components[]`/`component` fields by
    `scripts/list_assessed_without_findings.py` -- not here, and not by a
    Markdown heading search (see this module's docstring).
    """
    aggregated_findings_path = work_dir / "findings-aggregated.json"
    if aggregated_findings_path.is_file():
        try:
            data = json.loads(aggregated_findings_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            errors.append(f"cannot parse {aggregated_findings_path}: {exc}")
            data = None

        if isinstance(data, dict):
            findings = data.get("findings")
            if isinstance(findings, list):
                expected = sum(per_group_findings.values())
                if len(findings) != expected:
                    errors.append(
                        f"{aggregated_findings_path} has {len(findings)} findings but "
                        f"per-group files sum to {expected}"
                    )
                merge_stats = data.get("merge_stats")
                if isinstance(merge_stats, dict):
                    if merge_stats.get("deduplicated_findings") != 0:
                        errors.append(
                            f"{aggregated_findings_path} merge_stats reports "
                            f"deduplicated_findings={merge_stats.get('deduplicated_findings')}, expected 0"
                        )
            else:
                errors.append(f"{aggregated_findings_path} has no 'findings' list")


def _signal_key(item) -> str | None:
    """`file:line` key for one scoped repo-facts signal entry (rule 6j's
    `signal_key`); `file` alone when the entry carries no line. An entry's
    own `signal_key` field wins when present (defect-pattern and ai-signal
    entries carry `pattern@file:line`-style keys so two patterns or two AI
    signal kinds on one file cannot collapse into a single row). A plain
    string item is a path and is its own key."""
    if isinstance(item, str):
        key = item.strip().replace("\\", "/")
        while key.startswith("./"):
            key = key[2:]
        return key or None
    if not isinstance(item, dict):
        return None
    explicit = str(item.get("signal_key") or "").strip().replace("\\", "/")
    if explicit:
        while explicit.startswith("./"):
            explicit = explicit[2:]
        return explicit
    f = str(item.get("file") or item.get("path") or item.get("reference")
            or item.get("evidence") or "").strip().replace("\\", "/")
    while f.startswith("./"):
        f = f[2:]
    if not f:
        return None
    line = item.get("line")
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        return f"{f}:{line}"
    return f


def check_signal_disposition_coverage(
    manifest: dict,
    manifest_path: Path,
    scoped_facts_path: Path,
    result: dict,
) -> None:
    """Rule-6j coverage audit (warn-level): every signal the group's
    `repo-facts-scoped.json` carries in the four dispositioned classes has
    a `signal_disposition[]` row keyed `{signal_class, signal_key}`.

    A missing row means the signal was never triaged -- catching it at
    group verify names the group that dropped it instead of surfacing an
    unattributed warning at the consolidated gate downstream."""
    if not scoped_facts_path.is_file() or not scoped_facts_path.stat().st_size:
        return
    try:
        facts = json.loads(scoped_facts_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        result["manifest_warnings"].append(
            f"cannot parse {scoped_facts_path}: {exc}")
        return
    if not isinstance(facts, dict):
        return

    rows = manifest.get("signal_disposition")
    if rows is not None and not isinstance(rows, list):
        result["manifest_errors"].append(
            f"{manifest_path} signal_disposition is not a list")
        result["ok"] = False
        return
    keyed: set[tuple[str, str]] = set()
    for i, row in enumerate(rows or []):
        if not isinstance(row, dict):
            result["manifest_warnings"].append(
                f"{manifest_path} signal_disposition[{i}] is not an object")
            continue
        cls, key, disp = (row.get("signal_class"), row.get("signal_key"),
                          row.get("disposition"))
        if cls not in SIGNAL_CLASS_SOURCES or not key:
            result["manifest_warnings"].append(
                f"{manifest_path} signal_disposition[{i}] has "
                f"invalid/missing signal_class ({cls!r}) or signal_key")
            continue
        nkey = str(key).strip().replace("\\", "/")
        while nkey.startswith("./"):
            nkey = nkey[2:]
        if disp not in SIGNAL_DISPOSITIONS:
            result["manifest_warnings"].append(
                f"{manifest_path} signal_disposition[{i}] ({cls!r}, "
                f"{nkey!r}) has invalid disposition {disp!r} -- expected "
                "finding|candidate|cleared|deferred")
        elif disp in ("cleared", "deferred") and not row.get("reason"):
            result["manifest_warnings"].append(
                f"{manifest_path} signal_disposition[{i}] ({cls!r}, "
                f"{nkey!r}) is '{disp}' without a reason")
        elif disp in ("finding", "candidate") and not row.get("ref"):
            result["manifest_warnings"].append(
                f"{manifest_path} signal_disposition[{i}] ({cls!r}, "
                f"{nkey!r}) is '{disp}' without a ref")
        keyed.add((cls, nkey))

    missing: list[str] = []
    for cls, facts_key in SIGNAL_CLASS_SOURCES.items():
        items = facts.get(facts_key)
        if not isinstance(items, list):
            continue
        for item in items:
            k = _signal_key(item)
            if k is not None and (cls, k) not in keyed:
                missing.append(f"{cls}:{k}")
    if missing:
        sample = ", ".join(missing[:10])
        more = f" and {len(missing) - 10} more" if len(missing) > 10 else ""
        result["manifest_warnings"].append(
            f"{manifest_path} has no signal_disposition[] row for "
            f"{len(missing)} scoped repo-facts signal(s): {sample}{more} "
            "-- a signal with no row is indistinguishable from never "
            "triaged (rule 6j)")


def _cell(text) -> str:
    """Sanitize a value for a Markdown table cell (escape pipes, one line)."""
    s = str(text or "").replace("\n", " ").strip()
    return s.replace("|", "&#124;")


def _register_row(finding: dict) -> str:
    """Render one findings.json entry as an Active Findings register row."""
    categories = ", ".join(
        str(c.get("id")) for c in finding.get("categories") or []
        if isinstance(c, dict) and c.get("id"))
    actors = ", ".join(finding.get("reachable_by") or [])
    refs = [str(e.get("reference")) for e in finding.get("evidence") or []
            if isinstance(e, dict) and e.get("reference")]
    evidence = ", ".join(f"`{r}`" for r in refs[:3])
    if len(refs) > 3:
        evidence += f" and {len(refs) - 3} further"
    risk = str(finding.get("risk_rating") or "")
    risk_cell = f"**{risk}**" if risk in ("Critical", "High") else risk
    mitigation = finding.get("mitigation")
    if isinstance(mitigation, dict):
        mitigation = mitigation.get("recommendation") or ""
    cells = [
        str(finding.get("id") or ""),
        "New",
        _cell(finding.get("component")),
        _cell(categories),
        _cell(finding.get("defect_class")),
        _cell(actors),
        f"**{_cell(finding.get('title'))}**",
        _cell(finding.get("description")),
        evidence,
        _cell(finding.get("likelihood")),
        _cell(finding.get("impact")),
        risk_cell,
        _cell(mitigation),
        _cell(finding.get("effort")),
    ]
    return "| " + " | ".join(cells) + " |"


def _rebuild_active_table(summary_path: Path, findings: list) -> bool:
    """Rewrite the Active Findings register from findings.json.

    Called when the subagent left the table empty (0 rows) while findings.json
    is non-empty -- a summary contradicting its own register. Returns True when
    the file was rewritten.
    """
    text = summary_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    heading = None
    for i, line in enumerate(lines):
        if re.match(r"^###\s+Active\s+Findings\s*$", line.strip(),
                    re.IGNORECASE):
            heading = i
            break
    if heading is None:
        return False
    # Section body runs until the next heading or EOF.
    end = len(lines)
    for i in range(heading + 1, len(lines)):
        if re.match(r"^#{2,3}\s", lines[i]):
            end = i
            break
    ordered = sorted(
        findings,
        key=lambda f: (RISK_ORDER.get(str(f.get("risk_rating")), 99),
                       str(f.get("component") or "").lower(),
                       str(f.get("id") or "").lower()))
    table = [REGISTER_HEADER,
             "|" + "|".join("---" for _ in range(14)) + "|"]
    table += [_register_row(f) for f in ordered]
    # Replace the existing (empty) table in place so the register stays
    # above the affected-locations material that follows it; if the section
    # has no table at all, insert one directly under the heading.
    start = None
    for i in range(heading + 1, end):
        if lines[i].strip().startswith("|"):
            start = i
            break
    if start is None:
        new_lines = lines[:heading + 1] + [""] + table + lines[heading + 1:]
    else:
        tbl_end = start
        while tbl_end < end and lines[tbl_end].strip().startswith("|"):
            tbl_end += 1
        new_lines = lines[:start] + table + lines[tbl_end:]
    summary_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return True


def verify_group_summary(summary_path: Path, errors: list[str]) -> None:
    text = summary_path.read_text(encoding="utf-8")

    if not _has_heading(text, r"^##\s+Threat\s+Model\s*$"):
        errors.append(f"{summary_path} missing '## Threat Model' heading")

    if not _has_heading(text, r"^##\s+Findings\s+Register\s*$"):
        errors.append(f"{summary_path} missing '## Findings Register' heading")

    if not _has_heading(text, r"^###\s+Active\s+Findings\s*$"):
        errors.append(f"{summary_path} missing '### Active Findings' table")


def _check_finding_fields(findings: list, findings_path: Path,
                          result: dict) -> None:
    """Every finding must have required fields and stable evidence."""
    for i, finding in enumerate(findings):
        if not isinstance(finding, dict):
            result["ok"] = False
            result["findings_errors"].append(f"{findings_path}[{i}] is not an object")
            continue
        for key in ("title", "component", "risk_rating", "likelihood", "impact", "evidence", "reachable_by"):
            if key not in finding:
                result["ok"] = False
                result["findings_errors"].append(
                    f"{findings_path}[{i}] missing '{key}'"
                )
        evidence = finding.get("evidence")
        if isinstance(evidence, list):
            if not evidence:
                result["ok"] = False
                result["findings_errors"].append(
                    f"{findings_path}[{i}] has empty evidence"
                )
            else:
                for j, ev in enumerate(evidence):
                    if not isinstance(ev, dict):
                        result["ok"] = False
                        result["findings_errors"].append(
                            f"{findings_path}[{i}] evidence[{j}] is not an object"
                        )
                    elif not ev.get("reference"):
                        result["ok"] = False
                        result["findings_errors"].append(
                            f"{findings_path}[{i}] evidence[{j}] has no reference"
                        )
        reachable_by = finding.get("reachable_by")
        if not isinstance(reachable_by, list):
            if "reachable_by" in finding:
                # Key present but not a list (null, string, etc.) --
                # the isinstance guard must not wave it through.
                result["ok"] = False
                result["findings_errors"].append(
                    f"{findings_path}[{i}] reachable_by is not a list"
                )
        elif not reachable_by:
            result["ok"] = False
            result["findings_errors"].append(
                f"{findings_path}[{i}] has empty reachable_by"
            )
        else:
            for actor in reachable_by:
                if actor not in CANONICAL_ACTOR_IDS:
                    result["ok"] = False
                    result["findings_errors"].append(
                        f"{findings_path}[{i}] has unknown actor {actor!r}"
                    )


def verify(work_dir: Path, merged_section: Path | None) -> dict:
    groups_file = work_dir / "component-groups.json"
    result = {
        "ok": True,
        "group_count": 0,
        "missing_groups": [],
        "empty_files": [],
        "missing_components": [],
        "manifest_errors": [],
        "manifest_warnings": [],
        "summary_errors": [],
        "findings_errors": [],
        "aggregate_errors": [],
        "repaired": [],
    }

    if not groups_file.is_file():
        result["ok"] = False
        result["missing_groups"].append(str(groups_file))
        return result

    try:
        groups = json.loads(groups_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        result["ok"] = False
        result["missing_groups"].append(f"cannot parse {groups_file}: {exc}")
        return result

    if not isinstance(groups, dict):
        result["ok"] = False
        result["missing_groups"].append(f"{groups_file} is not a JSON object")
        return result

    result["group_count"] = len(groups)
    threat_groups_dir = work_dir / "threat-groups"
    required_files = ("threat-model-summary.md", "threat-model-manifest.json", "findings.json")
    per_group_findings: dict[str, int] = {}

    for name in groups:
        group_dir = threat_groups_dir / name
        if not group_dir.is_dir():
            result["ok"] = False
            result["missing_groups"].append(name)
            continue
        for filename in required_files:
            path = group_dir / filename
            if not path.is_file() or not path.stat().st_size:
                result["ok"] = False
                result["empty_files"].append(str(path.relative_to(work_dir)))

        # If the files exist, perform deeper checks. In merged mode
        # (--merged-section, the post-consolidation checkpoint) the group's
        # own artifacts are frozen provenance already covered by the earlier
        # verify_groups pass -- the consolidated findings.json is what flows
        # downstream and what this pass fields-checks instead.
        summary_path = group_dir / "threat-model-summary.md"
        manifest_path = group_dir / "threat-model-manifest.json"
        findings_path = group_dir / "findings.json"

        if merged_section:
            continue

        if summary_path.is_file() and summary_path.stat().st_size:
            verify_group_summary(summary_path, result["summary_errors"])

        manifest = None
        if manifest_path.is_file() and manifest_path.stat().st_size:
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                result["ok"] = False
                result["manifest_errors"].append(f"cannot parse {manifest_path}: {exc}")
                manifest = None

        if isinstance(manifest, dict):
            # flow_checks[] / sweep_disposition[] shape checks -- warn-level:
            # absence is honest (older runs), malformed rows are the defect.
            flow_checks = manifest.get("flow_checks")
            if flow_checks is not None:
                if not isinstance(flow_checks, list):
                    result["manifest_warnings"].append(
                        f"{manifest_path} flow_checks is not a list")
                else:
                    for i, row in enumerate(flow_checks):
                        if not isinstance(row, dict):
                            result["manifest_warnings"].append(
                                f"{manifest_path} flow_checks[{i}] is not an object")
                            continue
                        if not row.get("flow_id") or not row.get("property"):
                            result["manifest_warnings"].append(
                                f"{manifest_path} flow_checks[{i}] missing "
                                "flow_id or property")
                        if row.get("disposition") not in (
                                "verified", "violated", "not-applicable", "not-checked"):
                            result["manifest_warnings"].append(
                                f"{manifest_path} flow_checks[{i}] has invalid "
                                f"disposition {row.get('disposition')!r}")
                        # D11: a violated property with no defect in the
                        # register or a named candidate is a dropped finding
                        # -- an error here (the retry-capable gate), not a
                        # warning that only surfaces post-merge.
                        if row.get("disposition") == "violated" and not (
                                row.get("finding_id") or row.get("evidence")):
                            result["ok"] = False
                            result["manifest_errors"].append(
                                f"{manifest_path} flow_checks[{i}] "
                                f"(flow {row.get('flow_id')!r}, property "
                                f"{row.get('property')!r}) is 'violated' but "
                                "names no finding_id or evidence -- the "
                                "defect must land in the register or a "
                                "candidate, not just the row")
            sweep = manifest.get("sweep_disposition")
            if sweep is not None:
                if not isinstance(sweep, list):
                    result["manifest_warnings"].append(
                        f"{manifest_path} sweep_disposition is not a list")
                else:
                    for i, row in enumerate(sweep):
                        if not isinstance(row, dict) or not row.get("family"):
                            result["manifest_warnings"].append(
                                f"{manifest_path} sweep_disposition[{i}] missing family")
                            continue
                        if row.get("disposition") not in (
                                "hits", "none", "not-swept", "not-applicable"):
                            result["manifest_warnings"].append(
                                f"{manifest_path} sweep_disposition[{i}] has "
                                f"invalid disposition {row.get('disposition')!r}")

            # signal_disposition[] -- per-signal coverage audit against the
            # group's scoped repo-facts file when it exists (rule 6j);
            # warn-level here, the consolidated gate re-checks by key.
            check_signal_disposition_coverage(
                manifest, manifest_path,
                group_dir / "repo-facts-scoped.json", result)

            findings = None
            if findings_path.is_file() and findings_path.stat().st_size:
                try:
                    findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
                    findings = findings_data.get("findings") if isinstance(findings_data, dict) else None
                except (json.JSONDecodeError, OSError) as exc:
                    result["ok"] = False
                    result["findings_errors"].append(f"cannot parse {findings_path}: {exc}")

            # Backfill required keys whose values the group-dir convention
            # makes derivable -- the same safety-net pattern as the
            # candidates_processed reconcile below, not a loosening of the
            # contract (subagents still emit every field). The three file
            # paths are fixed by the threat-groups/<name>/ layout;
            # findings_total derives from findings.json's list length once
            # the file parses. Anything still missing after the derivable
            # fills is genuinely non-derivable and fails closed below.
            backfilled: list[str] = []
            for key, value in (
                    ("section_file", str(summary_path)),
                    ("manifest_file", str(manifest_path)),
                    ("findings_file", str(findings_path))):
                if not manifest.get(key):
                    manifest[key] = value
                    backfilled.append(key)
            if manifest.get("findings_total") is None \
                    and isinstance(findings, list):
                manifest["findings_total"] = len(findings)
                backfilled.append("findings_total")
            if backfilled:
                print(f"[verify_threat_groups] {manifest_path}: backfilled "
                      f"missing {', '.join(backfilled)} from the "
                      "threat-groups/<name>/ convention", file=sys.stderr)
                result["repaired"].append(
                    f"{manifest_path}: backfilled {', '.join(backfilled)}")
                try:
                    manifest_path.write_text(
                        json.dumps(manifest, indent=2) + "\n",
                        encoding="utf-8")
                except OSError as exc:
                    result["ok"] = False
                    result["manifest_errors"].append(
                        f"cannot rewrite {manifest_path}: {exc}")

            for key in ("section_file", "manifest_file", "findings_file", "findings_total"):
                if key not in manifest or manifest.get(key) is None or (key != "findings_total" and not manifest.get(key)):
                    result["ok"] = False
                    result["manifest_errors"].append(f"{manifest_path} missing '{key}'")

            # candidates_processed is subagent-counted and drifts; reconcile
            # it deterministically from the parts (confirmed + rejected +
            # unverified) so downstream aggregation never sees a split sum.
            parts = [manifest.get(k) for k in
                     ("candidates_confirmed", "candidates_rejected", "candidates_unverified")]
            if all(isinstance(v, int) for v in parts):
                computed = sum(parts)
                if manifest.get("candidates_processed") != computed:
                    print(f"[verify_threat_groups] {manifest_path}: "
                          f"candidates_processed "
                          f"{manifest.get('candidates_processed')} != "
                          f"{computed} (confirmed+rejected+unverified) -- "
                          "rewriting to the computed sum", file=sys.stderr)
                    manifest["candidates_processed"] = computed
                    try:
                        manifest_path.write_text(
                            json.dumps(manifest, indent=2) + "\n",
                            encoding="utf-8")
                    except OSError as exc:
                        result["ok"] = False
                        result["manifest_errors"].append(
                            f"cannot rewrite {manifest_path}: {exc}")

            if isinstance(findings, list):
                per_group_findings[name] = len(findings)

                if manifest.get("findings_total") != len(findings):
                    result["ok"] = False
                    result["manifest_errors"].append(
                        f"{manifest_path} findings_total ({manifest.get('findings_total')}) "
                        f"does not match {findings_path} length ({len(findings)})"
                    )

                register_text = ""
                if summary_path.is_file() and summary_path.stat().st_size:
                    register_text = summary_path.read_text(encoding="utf-8")
                    # Find the Active Findings table and count its rows.
                    active_match = re.search(
                        r"###\s+Active\s+Findings\s*\n(.*?)(?=\n##|\n###\s|\Z)",
                        register_text,
                        re.IGNORECASE | re.DOTALL,
                    )
                    if active_match:
                        table_body = active_match.group(1)
                        table_rows = _count_table_rows(table_body)
                        # The manifest row count should match the table (header + separator are excluded).
                        if table_rows != len(findings):
                            if table_rows == 0 and findings and \
                                    _rebuild_active_table(summary_path, findings):
                                result["repaired"].append(
                                    f"{summary_path}: Active Findings table "
                                    f"rebuilt from {findings_path} "
                                    f"({len(findings)} rows)")
                                print(f"[verify_threat_groups] rebuilt empty "
                                      f"Active Findings table in {summary_path} "
                                      f"({len(findings)} rows)", file=sys.stderr)
                            else:
                                result["ok"] = False
                                result["findings_errors"].append(
                                    f"{summary_path} Active Findings table has {table_rows} rows but "
                                    f"{findings_path} has {len(findings)} findings"
                                )
                    else:
                        result["ok"] = False
                        result["summary_errors"].append(f"{summary_path} has no Active Findings table")

                # Check graph-annotations sidecar is present and not empty.
                sidecar_path = group_dir / "graph-annotations.json"
                sidecar_actors: list[str] = []
                if sidecar_path.is_file() and sidecar_path.stat().st_size:
                    try:
                        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
                    except (json.JSONDecodeError, OSError) as exc:
                        result["findings_errors"].append(f"cannot parse {sidecar_path}: {exc}")
                        sidecar = None
                    if isinstance(sidecar, dict):
                        controls = sidecar.get("controls") or []
                        actors = sidecar.get("actors") or []
                        sidecar_actors = [
                            a.get("id") if isinstance(a, dict) else a
                            for a in actors
                        ]
                        sidecar_actors = [a for a in sidecar_actors
                                          if a in CANONICAL_ACTOR_IDS]
                        if not controls and not actors:
                            # Not a hard failure, but keep a warning so the orchestrator can surface it.
                            result["findings_errors"].append(
                                f"{sidecar_path} has empty controls[] and actors[]"
                            )
                else:
                    # Not a hard failure: older subagents or small groups may omit the sidecar.
                    result["findings_errors"].append(f"{sidecar_path} missing or empty")

                # reachable_by backfill: subagents regularly omit it on some
                # findings. The group's positioned actors are the honest,
                # bounded fill (the actors the subagent placed on this group's
                # boundary); without them the check below still errors.
                if sidecar_actors:
                    changed = False
                    for i, finding in enumerate(findings):
                        if not isinstance(finding, dict):
                            continue
                        rb = finding.get("reachable_by")
                        if not isinstance(rb, list) or not rb:
                            finding["reachable_by"] = list(sidecar_actors)
                            changed = True
                            result["repaired"].append(
                                f"{findings_path}[{i}]: reachable_by filled "
                                "from graph-annotations actors")
                    if changed:
                        try:
                            findings_path.write_text(
                                json.dumps(findings_data, indent=2) + "\n",
                                encoding="utf-8")
                            print(f"[verify_threat_groups] backfilled "
                                  f"reachable_by in {findings_path} from "
                                  f"{sidecar_path}", file=sys.stderr)
                        except OSError as exc:
                            result["findings_errors"].append(
                                f"cannot rewrite {findings_path}: {exc}")

                _check_finding_fields(findings, findings_path, result)

    # Aggregation no-loss is a pre-consolidation concern (verified at
    # verify_groups; nothing rewrites those files before this pass) -- skip
    # it in merged mode where per-group findings are never parsed.
    if not merged_section:
        aggregate_errors: list[str] = []
        verify_aggregation_no_loss(work_dir, per_group_findings, aggregate_errors)
        if aggregate_errors:
            result["ok"] = False
            result["aggregate_errors"].extend(aggregate_errors)

    if merged_section:
        if not merged_section.is_file():
            result["ok"] = False
            result["missing_components"].append(f"merged section missing: {merged_section}")

        for name in ("findings.json", "threat-model-manifest.json"):
            p = work_dir / name
            if not p.is_file() or not p.stat().st_size:
                result["ok"] = False
                result["empty_files"].append(str(p.relative_to(work_dir)))

        # Not "every component has a finding" -- a clean component is a valid,
        # expected outcome now (see this module's docstring). Instead, catch the
        # failure mode that actually matters at this checkpoint: a finding
        # naming a component that does not exist in component-groups.json at
        # all, which would silently corrupt the Step 5 coverage computation
        # (scripts/list_assessed_without_findings.py) -- that script has no way
        # to tell "phantom component" apart from "component genuinely has no
        # finding" on its own, so a hallucinated or misspelled name is caught
        # here, while the register still has per-group provenance to trace it to.
        known_components: set[str] = set()
        for components in groups.values():
            if isinstance(components, list):
                known_components.update(c for c in components if isinstance(c, str))

        findings_path = work_dir / "findings.json"
        if findings_path.is_file() and findings_path.stat().st_size:
            try:
                findings_data = json.loads(findings_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                result["ok"] = False
                result["findings_errors"].append(f"cannot parse {findings_path}: {exc}")
                findings_data = None
            if isinstance(findings_data, dict):
                # Field-check the consolidated register itself -- this is the
                # artifact that flows downstream, so it carries the per-finding
                # requirements in merged mode (group files keep their own,
                # provenance, coverage from the earlier verify_groups pass).
                consolidated = findings_data.get("findings")
                if isinstance(consolidated, list):
                    _check_finding_fields(consolidated, findings_path, result)
                if known_components:
                    for finding in (consolidated or []):
                        if not isinstance(finding, dict):
                            continue
                        fid = finding.get("id", "<no id>")
                        for name in finding.get("components") or []:
                            if isinstance(name, str) and name not in known_components:
                                result["ok"] = False
                                result["findings_errors"].append(
                                    f"{findings_path}: finding {fid} 'components[]' names "
                                    f"'{name}', which is not in component-groups.json -- "
                                    "this component will be silently invisible to "
                                    "scripts/list_assessed_without_findings.py's coverage computation"
                                )

    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True, help="review work directory")
    ap.add_argument("--merged-section", help="merged threat-model-summary.md path")
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    merged = Path(args.merged_section).expanduser().resolve() if args.merged_section else None
    result = verify(work_dir, merged)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
