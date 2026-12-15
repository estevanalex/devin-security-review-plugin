#!/usr/bin/env python3
"""Regression tests for the deterministic-repair batch.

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

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS))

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

# Minimal contract-conformant discovery section pair — verify_manifest.py's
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


def _drop_manifest_keys(work: Path, group: str, *keys: str) -> Path:
    mpath = work / "threat-groups" / group / "threat-model-manifest.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    for key in keys:
        manifest.pop(key, None)
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return mpath


def test_manifest_file_backfilled_and_warned():
    """A manifest missing manifest_file gets its own path written back --
    warn and rewrite, not error (the live-run defect)."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        mpath = _drop_manifest_keys(work, "g1", "manifest_file")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = vtg.verify(work, None)
        assert result["ok"], result
        assert "backfilled" in err.getvalue(), err.getvalue()
        assert "manifest_file" in err.getvalue(), err.getvalue()
        written = json.loads(mpath.read_text(encoding="utf-8"))
        assert written["manifest_file"] == str(mpath), written
        assert any("manifest_file" in r for r in result["repaired"]), result


def test_section_and_findings_file_backfilled():
    """section_file/findings_file are fixed by the threat-groups/<name>/
    convention, so both backfill to the conventional paths."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        mpath = _drop_manifest_keys(work, "g1", "section_file",
                                    "findings_file")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = vtg.verify(work, None)
        assert result["ok"], result
        gdir = mpath.parent
        written = json.loads(mpath.read_text(encoding="utf-8"))
        assert written["section_file"] == str(gdir / "threat-model-summary.md"), written
        assert written["findings_file"] == str(gdir / "findings.json"), written
        assert any("section_file" in r and "findings_file" in r
                   for r in result["repaired"]), result


def test_findings_total_backfilled():
    """findings_total is derivable once findings.json parses -- backfill the
    list length, warn, and rewrite."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        mpath = _drop_manifest_keys(work, "g1", "findings_total")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = vtg.verify(work, None)
        assert result["ok"], result
        written = json.loads(mpath.read_text(encoding="utf-8"))
        assert written["findings_total"] == 2, written
        assert any("findings_total" in r for r in result["repaired"]), result


def test_findings_total_nonderivable_still_errors():
    """findings_total with no parseable findings list is genuinely
    non-derivable -- it must still fail closed, not fabricate a count."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        _drop_manifest_keys(work, "g1", "findings_total")
        # findings.json exists and is non-empty (no empty_files noise), but
        # its 'findings' is not a list -- nothing to count.
        fpath = work / "threat-groups" / "g1" / "findings.json"
        fpath.write_text(json.dumps({"findings": "not-a-list"}),
                         encoding="utf-8")
        result = vtg.verify(work, None)
        assert not result["ok"], result
        assert any("missing 'findings_total'" in e
                   for e in result["manifest_errors"]), result


def test_candidates_processed_reconcile_unaffected():
    """The backfill must not swallow the existing candidates_processed
    reconcile: a drifted sum is still rewritten from its parts, alongside
    a backfilled manifest_file."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings = [_finding(), _finding(id="SR-PENDING-g1-bbbb")]
        work = _write_group(tmp, "g1", findings, TABLE_TWO_ROWS,
                            {"actors": ["anon_internet"],
                             "controls": [{"id": "c1"}]})
        mpath = _drop_manifest_keys(work, "g1", "manifest_file")
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        manifest["candidates_processed"] = 99
        mpath.write_text(json.dumps(manifest), encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            result = vtg.verify(work, None)
        assert result["ok"], result
        written = json.loads(mpath.read_text(encoding="utf-8"))
        assert written["candidates_processed"] == 2, written
        assert written["manifest_file"] == str(mpath), written
        assert "candidates_processed" in err.getvalue(), err.getvalue()
        assert "backfilled" in err.getvalue(), err.getvalue()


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


def test_qa_consolidate_inherits_rejected_candidates():
    """--group-manifest's rejected_candidates[] carries into the consolidated
    manifest on the single-group fast path."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        agg = tmp / "agg.json"
        agg.write_text(json.dumps({"findings": [_finding()]}))
        graph = tmp / "graph.json"
        graph.write_text(json.dumps({"assets": [], "nodes": []}))
        group_manifest = tmp / "group-manifest.json"
        group_manifest.write_text(json.dumps({
            "candidates_processed": 10, "candidates_confirmed": 2,
            "candidates_rejected": 8, "candidates_unverified": 0,
            "flows_used": 3,
            "rejected_candidates": [
                {"class": "test-fixture-placeholder", "count": 7,
                 "reason": "fixture values", "refs": ["tests/x.ts"]},
                {"candidate_ref": "DC-4", "reason": "doc example"},
            ],
        }))
        out = tmp / "out.json"
        manifest_out = tmp / "manifest.json"
        rc = qc.main(["--findings-aggregated", str(agg),
                      "--arch-graph", str(graph),
                      "--work-dir", str(tmp),
                      "--out-findings", str(out),
                      "--group-manifest", str(group_manifest),
                      "--out-manifest", str(manifest_out)])
        assert rc == 0, rc
        manifest = json.loads(manifest_out.read_text())
        assert manifest["candidates_rejected"] == 8
        assert manifest["rejected_candidates"] == [
            {"class": "test-fixture-placeholder", "count": 7,
             "reason": "fixture values", "refs": ["tests/x.ts"]},
            {"candidate_ref": "DC-4", "reason": "doc example"},
        ], manifest.get("rejected_candidates")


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


def _run_script(script: str, args: list) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *[str(a) for a in args]],
        capture_output=True, text=True)


def test_verify_manifest_repairs_aliases_and_model():
    """--repair normalizes legacy alias keys and --model stamps model_used."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        section = tmp / "discovery-summary.md"
        section.write_text(_DISCOVERY_SECTION, encoding="utf-8")
        (tmp / "dfd-summary.md").write_text(_DFD_SECTION, encoding="utf-8")
        manifest = tmp / "discovery-manifest.json"
        manifest.write_text(json.dumps({
            "section_file": str(section),
            "manifest_file": str(manifest),
            "model_used": "unknown",
            "flows": [{"id": "F1", "candidates": ["DC-1", "DC-9"],
                       "data_classification": "pii"},
                      {"name": "flow with no id"}],
            "security_finding_candidates": [
                {"id": "DC-1", "title": "t", "verification_question": "q?",
                 "confidence": "confirmed"},
                {"title": "candidate with no id",
                 "verification_question": "q2?",
                 "confidence": "inferred"}],
        }), encoding="utf-8")
        proc = _run_script("verify_manifest.py",
                           ["--section", section, "--manifest", manifest,
                            "--repair", "--model", "swe-2-1-high"])
        assert proc.returncode == 0, proc.stdout + proc.stderr
        data = json.loads(manifest.read_text(encoding="utf-8"))
        assert data["model_used"] == "swe-2-1-high", data["model_used"]
        flow = data["flows"][0]
        assert flow["flow_id"] == "F1"
        assert flow["candidate_ids"] == ["DC-1", "DC-9"]
        assert flow["data_class"] == "pii"
        cand = data["security_finding_candidates"][0]
        assert cand["candidate_id"] == "DC-1"
        assert cand["question_to_verify"] == "q?"
        assert cand["title_hint"] == "t"
        # deterministic assignment: alias-less candidate/flow get collision-
        # free IDs; DC-9 is skipped because a flow already references it
        assert data["security_finding_candidates"][1]["candidate_id"] == "DC-2"
        assert data["flows"][1]["flow_id"] == "F2"


def test_masked_table_problems_flags_broken_row():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bad = tmp / "bad.md"
        bad.write_text(
            "| A | B |\n|---|---|\n| 1 | 2 | 3 |\n\n"
            "```\n| not | a | table |\n```\n", encoding="utf-8")
        problems = finalize_report._masked_table_problems(bad)
        assert problems and "line 3" in problems[0], problems
        good = tmp / "good.md"
        good.write_text("| A | B |\n|---|---|\n| 1 | 2 |\n",
                        encoding="utf-8")
        assert finalize_report._masked_table_problems(good) == []


def test_stamp_model_used_backfills_from_agent_frontmatter():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        plugin_root = tmp / "plugin"
        agents = plugin_root / "agents"
        agents.mkdir(parents=True)
        (agents / "discovery-subagent.md").write_text(
            "---\nname: discovery-subagent\nmodel: test-model-9\n---\n",
            encoding="utf-8")
        (agents / "threat-model-subagent.md").write_text(
            "---\nname: threat-model-subagent\nmodel: tm-model-7\n---\n",
            encoding="utf-8")
        (agents / "threat-model-qa-subagent.md").write_text(
            "---\nname: threat-model-qa-subagent\nmodel: qa-model-5\n---\n",
            encoding="utf-8")
        work = tmp / "work"
        gdir = work / "threat-groups" / "g1"
        gdir2 = work / "threat-groups" / "g2"
        gdir.mkdir(parents=True)
        gdir2.mkdir(parents=True)
        (work / "discovery-manifest.json").write_text(
            json.dumps({"model_used": "unknown"}), encoding="utf-8")
        (work / "threat-model-manifest.json").write_text(
            json.dumps({"model_used": ""}), encoding="utf-8")
        (gdir / "threat-model-manifest.json").write_text(
            json.dumps({"model_used": "unknown"}), encoding="utf-8")
        (gdir2 / "threat-model-manifest.json").write_text(
            json.dumps({"model_used": "real-model-3"}), encoding="utf-8")
        out = tmp / "out"
        out.mkdir()
        finalize_report._stamp_model_used(work, out, plugin_root)
        assert json.loads((work / "discovery-manifest.json").read_text(
            encoding="utf-8"))["model_used"] == "test-model-9"
        # work-level consolidated manifest belongs to the QA subagent
        assert json.loads((work / "threat-model-manifest.json").read_text(
            encoding="utf-8"))["model_used"] == "qa-model-5"
        # per-group manifests belong to the threat-model subagent
        assert json.loads((gdir / "threat-model-manifest.json").read_text(
            encoding="utf-8"))["model_used"] == "tm-model-7"
        # a manifest that already names a real model is left alone
        assert json.loads((gdir2 / "threat-model-manifest.json").read_text(
            encoding="utf-8"))["model_used"] == "real-model-3"


def test_cleanup_review_sweeps_device_name_junk():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        work = tmp / "work"
        work.mkdir()
        if os.name == "nt":
            # 'nul' cannot be created through normal Win32 APIs — the same
            # constraint that lets the junk file exist at all.
            prefix = chr(92) * 2 + "?" + chr(92)
            with open(prefix + os.path.abspath(str(work)) + os.sep + "nul",
                      "w", encoding="utf-8") as fh:
                fh.write("")
        else:
            (work / "nul").write_text("", encoding="utf-8")
        (work / "nul.txt").write_text("x", encoding="utf-8")
        (work / "console.log").write_text("keep", encoding="utf-8")
        (work / "keep.txt").write_text("keep", encoding="utf-8")
        proc = _run_script("cleanup_review.py",
                           ["--sentinel", tmp / "no-sentinel.json",
                            "--receipts", tmp / "no-receipts",
                            "--exec-calls-log", tmp / "no-log",
                            "--work-dir", work])
        assert proc.returncode == 0, proc.stdout + proc.stderr
        # 'nul' resolves to the NUL device under Win32 — check the real
        # directory entries, not the path API.
        assert "nul" not in os.listdir(work)
        assert not (work / "nul.txt").exists()
        assert (work / "console.log").is_file()
        assert (work / "keep.txt").is_file()
        out = json.loads(proc.stdout)
        assert "nul" in out["junk_removed"], out


def _qa_fixture(base: Path, evidence_ref: str):
    base.mkdir(parents=True, exist_ok=True)
    repo = base / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "real.py").write_text("x\n" * 10, encoding="utf-8")
    agg = base / "agg.json"
    agg.write_text(json.dumps({"findings": [{
        "id": "SR-PENDING-g1-aaaa", "title": "Citation test",
        "component": "comp-a", "description": "d.",
        "evidence": [{"reference": evidence_ref}],
        "reachable_by": ["anon_internet"],
        "risk_rating": "High", "likelihood": "High", "impact": "High",
    }]}), encoding="utf-8")
    graph = base / "graph.json"
    graph.write_text(json.dumps({"nodes": [], "edges": [], "assets": []}),
                     encoding="utf-8")
    work = base / "work"
    work.mkdir()
    out = base / "out.json"
    return repo, agg, graph, work, out


def test_qa_consolidate_repo_citation_gate():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        # Broken citation -> exit 1, findings still written, errors reported.
        repo, agg, graph, work, out = _qa_fixture(tmp / "bad", "src/missing.py:5")
        proc = _run_script("qa_consolidate_findings.py", [
            "--findings-aggregated", agg, "--arch-graph", graph,
            "--work-dir", work, "--out-findings", out, "--repo", repo])
        assert proc.returncode == 1, (proc.returncode, proc.stdout, proc.stderr)
        summary = json.loads(proc.stdout.strip().splitlines()[-1])
        assert summary["citation_errors"], summary
        assert out.is_file() and json.loads(out.read_text())["findings"]

        # Valid citation -> exit 0, no citation_errors key.
        repo2, agg2, graph2, work2, out2 = _qa_fixture(tmp / "good", "src/real.py:3")
        proc2 = _run_script("qa_consolidate_findings.py", [
            "--findings-aggregated", agg2, "--arch-graph", graph2,
            "--work-dir", work2, "--out-findings", out2, "--repo", repo2])
        assert proc2.returncode == 0, proc2.stdout + proc2.stderr
        summary2 = json.loads(proc2.stdout.strip().splitlines()[-1])
        assert "citation_errors" not in summary2, summary2


def main() -> int:
    tests = [
        test_reachable_by_backfilled_from_sidecar,
        test_empty_active_table_rebuilt,
        test_no_actors_still_errors,
        test_manifest_file_backfilled_and_warned,
        test_section_and_findings_file_backfilled,
        test_findings_total_backfilled,
        test_findings_total_nonderivable_still_errors,
        test_candidates_processed_reconcile_unaffected,
        test_parse_reference_colon_fragment,
        test_qa_consolidate_drops_dangling_asset_id,
        test_qa_consolidate_inherits_rejected_candidates,
        test_normalise_report_tables,
        test_verify_manifest_repairs_aliases_and_model,
        test_masked_table_problems_flags_broken_row,
        test_stamp_model_used_backfills_from_agent_frontmatter,
        test_cleanup_review_sweeps_device_name_junk,
        test_qa_consolidate_repo_citation_gate,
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
