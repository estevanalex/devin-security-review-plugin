#!/usr/bin/env python3
"""Regression tests for the P1 deterministic-repair batch (pre-1.0.0 live
field review).

Asserts:

1. verify_threat_groups.py backfills a missing/empty `reachable_by` from the
   group's graph-annotations.json actors and rewrites findings.json.
2. verify_threat_groups.py rebuilds a 0-row Active Findings table from
   findings.json instead of flagging a summary/register contradiction.
3. A missing reachable_by with no usable sidecar actors still fails -- the
   backfill is bounded, not unconditional forgiveness.
4. validate_report.py's _parse_reference tolerates "path:#key" (stray colon
   before the fragment) -- the live payroll defect that produced five
   "cites a missing file" errors on files that exist.
5. qa_consolidate_findings.py nulls a rationale.asset_id that is not in
   arch-graph assets[] (the live accountant-suite defect).
6. finalize_report.py's _normalise_report_tables pads short rows and merges
   overflow cells so column counts match the header.

Usage
-----
    python tests/test_p1_repairs.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import finalize_report
import qa_consolidate_findings as qc
import validate_report
import verify_threat_groups as vtg


# ------------------------------------------------------------------ fixtures

SUMMARY = """# Threat Model — g1

## Threat Model

Narrative.

## Findings Register

### Active Findings

{table}
"""

TABLE_EMPTY = """| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
"""

TABLE_TWO_ROWS = TABLE_EMPTY + (
    "| SR-PENDING-g1-aaaa | New | comp-a | S | missing-tenant-predicate | anon_internet | **T1.** | d. | `a.py:1` | High | High | **High** | fix | S |\n"
    "| SR-PENDING-g1-bbbb | New | comp-a | T | x | anon_internet | **T2.** | d. | `b.py:2` | Medium | Medium | Medium | fix | S |\n"
)


def _finding(**over) -> dict:
    f = {
        "id": "SR-PENDING-g1-aaaa",
        "title": "T1",
        "component": "comp-a",
        "risk_rating": "High",
        "likelihood": "High",
        "impact": "High",
        "defect_class": "missing-tenant-predicate",
        "description": "d.",
        "evidence": [{"reference": "a.py:1"}],
        "mitigation": "fix",
        "effort": "S",
        "reachable_by": ["anon_internet"],
    }
    f.update(over)
    return f


def _write_group(tmp: Path, name: str, findings: list, table_md: str,
                 sidecar: dict | None) -> Path:
    work = tmp / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "component-groups.json").write_text(
        json.dumps({name: ["comp-a"]}), encoding="utf-8")
    g = work / "threat-groups" / name
    g.mkdir(parents=True, exist_ok=True)
    (g / "threat-model-summary.md").write_text(
        SUMMARY.format(table=table_md), encoding="utf-8")
    (g / "threat-model-manifest.json").write_text(json.dumps({
        "section_file": str(g / "threat-model-summary.md"),
        "manifest_file": str(g / "threat-model-manifest.json"),
        "findings_file": str(g / "findings.json"),
        "findings_total": len(findings),
        "candidates_confirmed": len(findings),
        "candidates_rejected": 0,
        "candidates_unverified": 0,
        "candidates_processed": len(findings),
    }), encoding="utf-8")
    (g / "findings.json").write_text(
        json.dumps({"findings": findings}), encoding="utf-8")
    if sidecar is not None:
        (g / "graph-annotations.json").write_text(
            json.dumps(sidecar), encoding="utf-8")
    return work


# --------------------------------------------------------------------- tests

def test_reachable_by_backfilled_from_sidecar():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(reachable_by=None),
                    _finding(id="SR-PENDING-g1-bbbb", reachable_by=[])]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet", "tenant_user"],
                             "controls": [{"id": "c1"}]})
        result = vtg.verify(work, None)
        assert result["ok"], result
        assert result["repaired"], result
        written = json.loads(
            (work / "threat-groups" / "g1" / "findings.json").read_text())
        for f in written["findings"]:
            assert f["reachable_by"] == ["anon_internet", "tenant_user"], f


def test_empty_active_table_rebuilt():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_EMPTY,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        result = vtg.verify(work, None)
        assert result["ok"], result
        assert any("Active Findings table rebuilt" in r
                   for r in result["repaired"]), result
        summary = (work / "threat-groups" / "g1" /
                   "threat-model-summary.md").read_text()
        assert summary.count("SR-PENDING-g1-") == 2, summary


def test_no_actors_still_errors():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(reachable_by=None)]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": [], "controls": [{"id": "c1"}]})
        result = vtg.verify(work, None)
        assert not result["ok"], result
        assert any("reachable_by" in e for e in result["findings_errors"]), result


def test_parse_reference_colon_fragment():
    # "path:#key" -- stray colon before the fragment; path must resolve.
    path, line, key = validate_report._parse_reference(
        "api/appsettings.json:#OpenAI.Endpoint")
    assert path == "api/appsettings.json", (path, line, key)
    assert key == "OpenAI.Endpoint", (path, line, key)
    # Unchanged shapes stay unchanged.
    assert validate_report._parse_reference("a/b.ts:10-20") == ("a/b.ts", "10-20", None)
    assert validate_report._parse_reference("a/b.json#K") == ("a/b.json", None, "K")


def test_qa_consolidate_drops_dangling_asset_id():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        agg = tmp / "agg.json"
        agg.write_text(json.dumps({"findings": [_finding(
            rationale={"likelihood": "l", "impact": "i",
                       "asset_id": "asset:bogus"})]}))
        graph = tmp / "graph.json"
        graph.write_text(json.dumps({
            "assets": [{"id": "asset:real"}], "nodes": []}))
        out = tmp / "out.json"
        rc = qc.main(["--findings-aggregated", str(agg),
                      "--arch-graph", str(graph),
                      "--work-dir", str(tmp),
                      "--out-findings", str(out)])
        assert rc == 0, rc
        data = json.loads(out.read_text())
        assert data["findings"][0]["rationale"]["asset_id"] is None, data


def test_normalise_report_tables():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        report = tmp / "r.md"
        report.write_text(
            "Text.\n\n"
            "| A | B | C |\n|---|---|---|\n"
            "| 1 | 2 |\n"                # short row -> padded
            "| 1 | 2 | 3 | extra | more |\n"  # long row -> overflow merged
            "\nNext.\n", encoding="utf-8")
        fixed = finalize_report._normalise_report_tables(report)
        assert fixed == 2, fixed
        lines = report.read_text().splitlines()
        assert lines[4] == "| 1 | 2 |  |", lines
        assert lines[5] == "| 1 | 2 | 3 &#124; extra &#124; more |", lines


def main() -> int:
    tests = [
        test_reachable_by_backfilled_from_sidecar,
        test_empty_active_table_rebuilt,
        test_no_actors_still_errors,
        test_parse_reference_colon_fragment,
        test_qa_consolidate_drops_dangling_asset_id,
        test_normalise_report_tables,
    ]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"ok - {t.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL - {t.__name__}: {exc}")
    if failed:
        print(f"{failed}/{len(tests)} tests failed")
        return 1
    print(f"all {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
