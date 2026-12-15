#!/usr/bin/env python3
r"""Regression tests for the two defects recorded in evaluation/baseline.json
(2026-09-16) that had no verified fix when baselined.

Asserts:

1. verify_threat_groups.py counts only the FIRST table in `### Active
   Findings`: a legitimate second table (e.g. an 'Affected locations'
   breakdown inside the same section) must not inflate the row count and
   produce a false "summary contradicts register" error -- the false
   positive hit ~8 group summaries across the baseline runs.
2. finalize_report.py's _insert_components_without_findings detects an
   existing `### Components Assessed` block anywhere inside the Findings
   Register section, not only within the old 5000-char window after the
   heading -- a long register pushed the existing block past the window and
   the insert duplicated it on 3/5 baseline runs. The counter-case (block
   genuinely absent) must still insert, once, at the section end.
3. verify_manifest.py --repair normalizes double-encoded (cp1252) mojibake
   in manifest string values -- the discovery manifest's pointer strings
   emitted "\u00e2\u20ac\u201d" for an em dash on the agentic-langgraph run,
   so validate_report's pointer check could never match them.

A passing reproduction closes the recorded defect and this test
guards the fix.

Usage
-----
    python tests/test_pipeline_defects_baseline.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "tools"))

import evaluate  # noqa: E402
import finalize_report  # noqa: E402
import sec_review  # noqa: E402


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


REGISTER_HEADER = (
    "| ID | Status | Component | Category | Defect Class | "
    "Actor | Finding | Narrative | Evidence | L | I | Risk | "
    "Mitigation | Effort |"
)
REGISTER_SEP = "|---|" * 14

# Minimal contract-conformant discovery section pair -- verify_manifest.py's
# post-discovery contract checks (spec #87) require these headings/tables.
_DISCOVERY_SECTION = """## Architecture Discovery

### Component and Technology Inventory

| Component | Surface | Type and Technology | Evidence |
|---|---|---|---|
| API | public HTTP API | FastAPI | `src/main.py:1` |

### Secrets and Credentials
### Deployment and Configuration Plane
### High-level Component and Trust-boundary Diagram
### Layered Technology and Dependency Architecture
### Tenancy Model

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| db | tenant_id | none found | — |

### Data Classification and Handling
### Evidence Log — Architecture Discovery
"""

_DFD_SECTION = """## Data Flow Diagrams

### Flow Inventory by Category
### Trust-boundary Assessment
### Evidence Log — Data Flow Diagrams
"""


def _finding(fid: str) -> dict:
    return {
        "id": fid,
        "title": f"Finding {fid}",
        "component": "svc",
        "risk_rating": "High",
        "likelihood": "Likely",
        "impact": "High",
        "evidence": [{"reference": "src/app.py:10"}],
        "reachable_by": ["anon_internet"],
    }


def test_active_findings_ignores_subtables(tmp: Path) -> None:
    work = tmp / "work"
    gdir = work / "threat-groups" / "g1"
    gdir.mkdir(parents=True)
    (work / "component-groups.json").write_text(json.dumps({"g1": ["a"]}))

    # Two findings, then a second table inside the same ### Active Findings
    # section -- the recorded failure counted its 3 rows as register rows.
    summary = (
        "## Threat Model\n\nBody.\n\n"
        "## Findings Register\n\n"
        "### Active Findings\n\n"
        f"{REGISTER_HEADER}\n{REGISTER_SEP}\n"
        "| SR-1 | Active | svc | cat | cls | anon | f1 | n | e | L | I | High | m | S |\n"
        "| SR-2 | Active | svc | cat | cls | anon | f2 | n | e | L | I | High | m | S |\n\n"
        "Affected locations:\n\n"
        "| Location | File |\n|---|---|\n"
        "| orders api | src/api.py |\n"
        "| web front | src/web.ts |\n"
        "| worker | src/worker.py |\n"
    )
    (gdir / "threat-model-summary.md").write_text(summary)
    (gdir / "findings.json").write_text(json.dumps({
        "findings": [_finding("SR-1"), _finding("SR-2")],
    }))
    (gdir / "threat-model-manifest.json").write_text(json.dumps({
        "section_file": "threat-model-summary.md",
        "manifest_file": "threat-model-manifest.json",
        "findings_file": "findings.json",
        "findings_total": 2,
    }))
    (gdir / "graph-annotations.json").write_text(json.dumps({
        "controls": [{"id": "auth-gateway"}],
        "actors": [{"id": "anon_internet"}],
    }))

    r = _run("verify_threat_groups.py", ["--work-dir", str(work)])
    assert r.returncode == 0, r.stderr
    result = json.loads(r.stdout)
    row_errors = [e for e in result["findings_errors"]
                  if "Active Findings table has" in e]
    assert not row_errors, row_errors
    assert result["ok"], result


def test_components_assessed_dedup_beyond_window(tmp: Path) -> None:
    # The existing block sits >5000 chars after '## Findings Register' --
    # inside the section but past the old fixed lookahead.
    filler = "".join(
        f"| SR-{i:04d} | Active | svc | cat | cls | anon | long finding "
        f"narrative padding {i} | e | L | I | High | m | S |\n"
        for i in range(60)
    )
    assert len(filler) > 5000
    existing = "### Components Assessed — No Findings\n\n- comp-a\n"
    summary = (
        "## Threat Model\n\nBody.\n\n"
        "## Findings Register\n\n"
        f"{REGISTER_HEADER}\n{REGISTER_SEP}\n{filler}\n"
        f"{existing}\n"
        "## Appendix\n"
    )
    tm = tmp / "threat-model-summary.md"
    tm.write_text(summary, encoding="utf-8")
    insert = tmp / "components-without-findings.md"
    insert.write_text(existing, encoding="utf-8")

    assert finalize_report._insert_components_without_findings(tm, insert)
    text = tm.read_text(encoding="utf-8")
    assert text.count("Components Assessed") == 1, \
        "existing block beyond the old window was duplicated"

    # Counter-case: block genuinely absent -> insert once, before the next
    # top-level section.
    tm2 = tmp / "threat-model-summary-2.md"
    tm2.write_text(summary.replace(existing, ""), encoding="utf-8")
    assert finalize_report._insert_components_without_findings(tm2, insert)
    text2 = tm2.read_text(encoding="utf-8")
    assert text2.count("Components Assessed") == 1
    assert text2.index("Components Assessed") < text2.index("## Appendix")


def test_manifest_flag_shapes_and_framework_dedup(tmp: Path) -> None:
    # Recorded on the agentic-langgraph corpus run (2026-10-05): the
    # discovery subagent emitted ai_ml_components/agentic_components as
    # component lists, and the driver's `.lower()` crashed
    # compute_action mid-run. A non-empty list/dict means yes.
    assert sec_review._yes("yes")
    assert sec_review._yes(["LangGraph research loop"])
    assert sec_review._yes({"a": 1})
    assert not sec_review._yes("no")
    assert not sec_review._yes([])
    assert not sec_review._yes(None)

    # Same run: the emitted --applicable-frameworks carried llm/atlas/
    # agentic entries twice because the manifest's prefixed paths and the
    # driver's bare names never compared equal. Dedupe by basename.
    frameworks = ["references/frameworks/owasp-llm-top10.md",
                  "references/frameworks/stride-per-element.md"]
    sec_review._add_frameworks(
        frameworks, ["owasp-llm-top10.md", "mitre-atlas-techniques.md"])
    assert frameworks == [
        "references/frameworks/owasp-llm-top10.md",
        "references/frameworks/stride-per-element.md",
        "mitre-atlas-techniques.md",
    ], frameworks


def test_manifest_mojibake_repaired(tmp: Path) -> None:
    # Recorded on the agentic-langgraph corpus run (2026-10-05): the
    # discovery subagent emitted summary_pointers/dfd_summary_pointers with
    # double-encoded em dashes ("\u00e2\u20ac\u201d" instead of "—"), so the
    # headings never matched the report and validate_report warned. Under
    # --repair the manifest must be normalized in place.
    section = tmp / "discovery-summary.md"
    section.write_text(_DISCOVERY_SECTION, encoding="utf-8")
    (tmp / "dfd-summary.md").write_text(_DFD_SECTION, encoding="utf-8")
    manifest_path = tmp / "discovery-manifest.json"
    manifest_path.write_text(json.dumps({
        "section_file": str(section),
        "manifest_file": str(manifest_path),
        "model_used": "test-model",
        "summary_pointers": [
            "### Evidence Log â€” Architecture Discovery",
            "### Components Assessed",
        ],
        "dfd_summary_pointers": ["### Evidence Log â€” Data Flow Diagrams"],
    }), encoding="utf-8")

    r = _run("verify_manifest.py", [
        "--section", str(section), "--manifest", str(manifest_path),
        "--repair",
    ])
    assert r.returncode == 0, r.stdout + r.stderr
    result = json.loads(r.stdout)
    assert result["repaired"], result
    repaired = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert repaired["summary_pointers"][0] == \
        "### Evidence Log — Architecture Discovery", repaired
    assert repaired["dfd_summary_pointers"] == \
        ["### Evidence Log — Data Flow Diagrams"]
    # Untouched strings stay verbatim.
    assert repaired["summary_pointers"][1] == "### Components Assessed"


def test_mnf_line_scoped_anchors(tmp: Path) -> None:
    # Recorded on the dotnet-solution corpus run (2026-10-05): MNF-1 and MF-1
    # share OrderRepository.cs — a file-level must_not_find anchor makes the
    # correct finding unfailable. Line-scoped MNF anchors (path:start-end)
    # express "the safe region inside this file".
    finding = {"defect_class": "sql-injection-sink",
               "evidence": [{"reference": "src/OrderRepository.cs:44"}]}
    # The safe methods' window does not catch the defect at line 44.
    assert not evaluate._finding_matches_mnf(finding, {
        "defect_class": "sql-injection-sink",
        "anchor": "src/OrderRepository.cs:49-81"})
    # A window covering line 44 does trigger.
    assert evaluate._finding_matches_mnf(finding, {
        "defect_class": "sql-injection-sink",
        "anchor": "src/OrderRepository.cs:40-45"})
    assert evaluate._finding_matches_mnf(finding, {
        "defect_class": "sql-injection-sink",
        "anchor": "src/OrderRepository.cs:44"})
    # File-level (unscoped) anchors keep their old behavior.
    assert evaluate._finding_matches_mnf(finding, {
        "defect_class": "sql-injection-sink",
        "anchor": "src/OrderRepository.cs"})
    # A finding without line info cannot trip a line-scoped exclusion.
    assert not evaluate._finding_matches_mnf(
        {"defect_class": "sql-injection-sink",
         "evidence": [{"reference": "src/OrderRepository.cs"}]},
        {"defect_class": "sql-injection-sink",
         "anchor": "src/OrderRepository.cs:49-81"})


def main() -> int:
    tests = [
        test_active_findings_ignores_subtables,
        test_components_assessed_dedup_beyond_window,
        test_manifest_flag_shapes_and_framework_dedup,
        test_manifest_mojibake_repaired,
        test_mnf_line_scoped_anchors,
    ]
    failures = 0
    for t in tests:
        with tempfile.TemporaryDirectory() as td:
            try:
                t(Path(td))
                print(f"[PASS] {t.__name__}")
            except AssertionError as exc:
                failures += 1
                print(f"[FAIL] {t.__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
