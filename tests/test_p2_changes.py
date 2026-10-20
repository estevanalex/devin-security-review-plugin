#!/usr/bin/env python3
"""Regression tests for the P2 batch (pre-1.0.0 live field review).

Asserts:

1. verify_threat_groups.py merged mode (--merged-section) field-checks the
   consolidated findings.json and does NOT re-litigate raw group artefacts
   -- a defect a QA pass repaired in the consolidated copy no longer keeps
   the checkpoint red.
2. The same merged mode still fails on a defect in the consolidated file
   itself (it validates what ships, not just existence).
3. group_components.py disambiguates generic type keys ("component",
   "other") with the first member's slug instead of a bare number.
4. qa_consolidate_findings.py fuses exact duplicates (same normalised
   title, defect_class, evidence path set) and unions components[].
5. Near-dups that differ in defect_class are NOT fused (they are
   adjudication candidates, not mechanical merges).
6. scout_repo's pnpm-lock.yaml seeder emits importer->package depends_on
   edges and snapshot package nodes.
7. aggregate_threat_groups.py emits duplicate_clusters for same-evidence /
   similar-title findings (the attache-next 13-dup class).

Usage
-----
    python tests/test_p2_changes.py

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

import group_components as gc
import qa_consolidate_findings as qc
import scout_repo
import verify_threat_groups as vtg
from aggregate_threat_groups import _duplicate_clusters


def _finding(**over) -> dict:
    f = {
        "id": "SR-PENDING-g1-aaaa",
        "title": "T",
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


def _work_dir(tmp: Path, group_findings: list, consolidated: list) -> Path:
    work = tmp / "work"
    g = work / "threat-groups" / "g1"
    g.mkdir(parents=True)
    (work / "component-groups.json").write_text(
        json.dumps({"g1": ["comp-a"]}))
    (g / "threat-model-summary.md").write_text("## Threat Model\nx\n")
    (g / "threat-model-manifest.json").write_text(
        json.dumps({"findings_total": len(group_findings)}))
    (g / "findings.json").write_text(
        json.dumps({"findings": group_findings}))
    (work / "findings.json").write_text(
        json.dumps({"findings": consolidated}))
    (work / "threat-model-manifest.json").write_text(json.dumps({"x": 1}))
    (work / "threat-model-summary.md").write_text("merged\n")
    return work


def test_merged_mode_checks_consolidated_not_group():
    """Group raw file has a defect (missing reachable_by -- QA repaired the
    consolidated copy only); merged mode must not re-flag it."""
    with tempfile.TemporaryDirectory() as td:
        work = _work_dir(
            Path(td),
            group_findings=[_finding(reachable_by=None)],   # raw defect
            consolidated=[_finding()])
        result = vtg.verify(work, work / "threat-model-summary.md")
        assert result["ok"], result


def test_merged_mode_catches_consolidated_defects():
    with tempfile.TemporaryDirectory() as td:
        work = _work_dir(
            Path(td),
            group_findings=[_finding()],
            consolidated=[_finding(reachable_by=None)])
        result = vtg.verify(work, work / "threat-model-summary.md")
        assert not result["ok"], result
        assert any("reachable_by" in e for e in result["findings_errors"]), result


def test_generic_group_key_gets_member_slug():
    components = [
        {"name": "pay-micropay-leave", "service": "frontends", "type": "component"},
        {"name": "pay-micropay-general", "service": "frontends", "type": "component"},
    ]
    # Exercise the real main() via manifest file.
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        manifest = tmp / "m.json"
        manifest.write_text(json.dumps({"components": components}))
        out = tmp / "g.json"
        sys.argv = ["group_components.py", "--manifest", str(manifest),
                    "--out", str(out)]
        assert gc.main() == 0
        groups = json.loads(out.read_text())
        key = "frontends__component-pay-micropay-leave"
        assert key in groups, groups
        assert groups[key] == ["pay-micropay-leave", "pay-micropay-general"], groups


def test_qa_consolidate_merges_exact_duplicates():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        dup_a = _finding(id="F1", component="comp-a",
                         title="Pin MFE origin integrity")
        dup_b = _finding(id="F2", component="comp-b",
                         title="pin mfe origin integrity!")
        agg = tmp / "agg.json"
        agg.write_text(json.dumps({"findings": [dup_a, dup_b]}))
        graph = tmp / "graph.json"
        graph.write_text(json.dumps({"assets": [], "nodes": []}))
        out = tmp / "out.json"
        rc = qc.main(["--findings-aggregated", str(agg),
                      "--arch-graph", str(graph),
                      "--work-dir", str(tmp),
                      "--out-findings", str(out)])
        assert rc == 0, rc
        data = json.loads(out.read_text())
        assert len(data["findings"]) == 1, data
        merged = data["findings"][0]
        assert sorted(merged.get("components") or []) == ["comp-a", "comp-b"], merged


def test_qa_consolidate_keeps_different_defect_class():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        a = _finding(id="F1", defect_class="unpinned-exposure-property")
        b = _finding(id="F2", defect_class="data-protection-other")
        agg = tmp / "agg.json"
        agg.write_text(json.dumps({"findings": [a, b]}))
        graph = tmp / "graph.json"
        graph.write_text(json.dumps({"assets": [], "nodes": []}))
        out = tmp / "out.json"
        rc = qc.main(["--findings-aggregated", str(agg),
                      "--arch-graph", str(graph),
                      "--work-dir", str(tmp),
                      "--out-findings", str(out)])
        assert rc == 0, rc
        assert len(json.loads(out.read_text())["findings"]) == 2


def test_pnpm_lockfile_seeding():
    lock = """lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      react:
        specifier: ^18.0.0
        version: 18.3.1
    devDependencies:
      husky:
        specifier: ^9.0.0
        version: 9.1.7
  src/mfe/foo:
    dependencies:
      '@scope/dep':
        specifier: ^1.0.0
        version: 1.0.0(react@18.3.1)

snapshots:
  react@18.3.1:
  '@scope/dep@1.0.0(react@18.3.1)':
  transitive@2.0.0:
"""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "pnpm-lock.yaml").write_text(lock)
        (repo / "package.json").write_text("{}")
        (repo / "src/mfe/foo").mkdir(parents=True)
        (repo / "src/mfe/foo/package.json").write_text("{}")
        files_set = {"pnpm-lock.yaml", "package.json",
                     "src/mfe/foo/package.json"}
        nodes, edges = {}, {}

        def add_node(nid, kind, name, ev, confidence="confirmed", **kw):
            nodes.setdefault(nid, {"kind": kind}).update(kw)

        def add_edge(f, t, k, ev):
            edges[(f, t)] = k

        scout_repo._detect_pnpm_lockfile_deps(
            repo, {"lockfiles": ["pnpm-lock.yaml"]}, files_set,
            add_node, add_edge)
        assert "pkg:npm:react@18.3.1" in nodes, nodes.keys()
        assert "pkg:npm:@scope/dep@1.0.0" in nodes, nodes.keys()
        assert "pkg:npm:transitive@2.0.0" in nodes, nodes.keys()
        assert ("package.json", "pkg:npm:react@18.3.1") in edges, edges
        assert ("src/mfe/foo/package.json",
                "pkg:npm:@scope/dep@1.0.0") in edges, edges
        # Transitive snapshot entries get nodes but no edges.
        assert not any(t == "pkg:npm:transitive@2.0.0" for _, t in edges), edges


def test_duplicate_clusters_on_aggregated():
    findings = [
        _finding(id="F1", title="Pin MFE origin and artefact integrity",
                 evidence=[{"reference": "lib/mfe.ts:10"}]),
        _finding(id="F2", title="Pin MFE origin integrity",
                 evidence=[{"reference": "lib/mfe.ts:20"}]),
        _finding(id="F3", title="Unrelated finding about JWT",
                 evidence=[{"reference": "lib/auth.ts:1"}]),
    ]
    clusters = _duplicate_clusters(findings)
    assert len(clusters) == 1, clusters
    assert sorted(clusters[0]["members"]) == ["F1", "F2"], clusters


def main() -> int:
    tests = [
        test_merged_mode_checks_consolidated_not_group,
        test_merged_mode_catches_consolidated_defects,
        test_generic_group_key_gets_member_slug,
        test_qa_consolidate_merges_exact_duplicates,
        test_qa_consolidate_keeps_different_defect_class,
        test_pnpm_lockfile_seeding,
        test_duplicate_clusters_on_aggregated,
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
