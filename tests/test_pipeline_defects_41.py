#!/usr/bin/env python3
r"""Regression tests for the Phase-4 pipeline defect fixes.

Asserts:

1. scope_graph.py seeds groups whose component names don't path-match graph
   nodes when the discovery manifest supplies `root_path`/`entry_point`
   hints, and falls back to normalised token overlap — every group must
   produce a non-empty scoped graph (previously 3/4 groups silently fell
   back to the full graph).
2. repair_citations.py: the extensionless fallback must not match inside a
   larger token (`b.github/workflows/ci.yml:19` embedded in prose), a
   single-line `:19` suffix must not expand to `:19-19`, non-citation
   tokens like `0.0.0.0:8080` must be left untouched, and wrapped citations
   like `(.github/workflows/ci.yml:19)` are repaired cleanly.
3. qa_consolidate_findings.py leaves `rationale.asset_id` null when the
   anchored graph node stores no asset — no fallback to the whole asset
   list by class overlap.
4. verify_threat_groups.py and normalize_manifest_counts.py reconcile a
   drifting `candidates_processed` to confirmed+rejected+unverified.

Usage
-----
    python tests/test_pipeline_defects_41.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


def test_scope_graph_discovery_hints(tmp: Path) -> None:
    # Graph nodes carry file evidence but their ids/names share no path
    # prefix with the component names — the failure mode that produced
    # empty scoped graphs on clean-repo.
    graph = {
        "nodes": [
            {"id": "deployable:orders-db", "name": "PostgreSQL orders store",
             "type": "deployable", "evidence": ["deploy/db/statefulset.yaml:1"]},
            {"id": "deployable:web", "name": "web api",
             "type": "deployable", "evidence": ["src/api/server.py:1"]},
            {"id": "external:stripe", "name": "Stripe API",
             "type": "external", "evidence": ["src/api/pay.py:3"]},
        ],
        "edges": [
            {"from": "deployable:web", "to": "deployable:orders-db"},
            {"from": "deployable:web", "to": "external:stripe"},
        ],
        "assets": [], "controls": [], "actors": [],
    }
    graph_path = tmp / "arch-graph.json"
    graph_path.write_text(json.dumps(graph))

    groups = {"orders__data-store": ["orders data store"],
              "orders__web-api": ["orders web api"]}
    groups_path = tmp / "component-groups.json"
    groups_path.write_text(json.dumps(groups))

    # Discovery manifest gives structured hints for the group that shares
    # no tokens with its node ("orders data store" vs "PostgreSQL orders
    # store" shares tokens, so this covers both hint and token paths).
    discovery = {
        "components": [
            {"name": "orders data store", "root_path": "deploy/db",
             "entry_point": "deploy/db/statefulset.yaml"},
            {"name": "orders web api", "root_path": "src/api",
             "entry_point": "src/api/server.py"},
        ]
    }
    disc_path = tmp / "discovery-manifest.json"
    disc_path.write_text(json.dumps(discovery))

    out_dir = tmp / "threat-groups"
    r = _run("scope_graph.py", [
        "--arch-graph", str(graph_path),
        "--component-groups", str(groups_path),
        "--all-groups",
        "--out", str(out_dir),
        "--discovery-manifest", str(disc_path),
    ])
    assert r.returncode == 0, r.stderr
    for name in groups:
        scoped = out_dir / name / "arch-graph-scoped.json"
        assert scoped.is_file(), f"missing {scoped}"
        data = json.loads(scoped.read_text())
        assert data.get("nodes"), f"{name}: scoped graph is empty"
    # The web-api group's BFS should reach the db node through the edge.
    web = json.loads((out_dir / "orders__web-api" / "arch-graph-scoped.json").read_text())
    web_ids = {n["id"] for n in web["nodes"]}
    assert "deployable:web" in web_ids, web_ids
    assert "deployable:orders-db" in web_ids, web_ids


def test_repair_citations_fallback_guards(tmp: Path) -> None:
    repo = tmp / "repo"
    repo.mkdir()
    (repo / "app").mkdir()
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "app" / "main.py").write_text("x = 1\n" * 40)
    (repo / ".github" / "workflows" / "ci.yml").write_text("on: push\n" * 5)

    findings = {
        "findings": [{
            "id": "SR-PENDING-x",
            "title": "t",
            "component": "svc",
            "description": (
                # Match starting mid-token must NOT be spliced or repaired --
                # the regex can begin matching at `/workflows/...` inside the
                # longer token; the boundary guard must reject it.
                "The glob abc(.github/workflows/ci.yml:19 is prose. "
                # Single-line suffix must stay single (no :19-19 expansion).
                "See app/main.py:19 for detail. "
                # Non-citation address:port must not be italicised.
                "Binds 0.0.0.0:8080 on all interfaces. "
                # Wrapped citation gets repaired cleanly.
                "Pipeline ref (.github/workflows/ci.yml:2) is real. "
                # Wrong-directory path resolves via unique basename.
                "Broken ref ops/main.py:5 repairs."
            ),
            "evidence": [{"reference": "app/main.py:19"}],
            "mitigation": {"recommendation": "x"},
        }]
    }
    fp = tmp / "findings.json"
    fp.write_text(json.dumps(findings))
    idx = tmp / "repo-index.json"
    idx.write_text(json.dumps({"files": ["app/main.py",
                                         ".github/workflows/ci.yml"]}))
    out = tmp / "out.json"
    r = _run("repair_citations.py", ["--findings", str(fp), "--repo", str(repo),
                                     "--repo-index", str(idx), "--out", str(out)])
    assert r.returncode == 0, r.stderr
    desc = json.loads(out.read_text())["findings"][0]["description"]
    assert "abc(.github/workflows/ci.yml:19" in desc, desc
    assert ":19-19" not in desc, desc
    assert "0.0.0.0:8080" in desc and "*0.0.0.0*" not in desc, desc
    assert ".github/workflows/ci.yml:2" in desc, desc
    # ops/main.py does not exist; basename resolves to the only main.py.
    assert "app/main.py:5" in desc, desc
    assert "ops/main.py" not in desc, desc


def test_qa_consolidate_no_asset_fallback(tmp: Path) -> None:
    # Node stores no asset; the only asset lives elsewhere. asset_id must
    # stay null rather than being anchored by class overlap.
    graph = {
        "nodes": [
            {"id": "deployable:web", "type": "deployable",
             "evidence": ["src/api/server.py:1"]},
            {"id": "deployable:db", "type": "deployable",
             "evidence": ["deploy/db.yaml:1"]},
        ],
        "edges": [],
        "assets": [
            {"id": "asset:bearer-tokens", "data_classes": ["credentials"],
             "stored_in": ["deployable:db"]},
        ],
        "controls": [], "actors": [],
    }
    graph_path = tmp / "arch-graph.json"
    graph_path.write_text(json.dumps(graph))

    aggregated = {
        "findings": [{
            "id": "TM-1",
            "title": "Unauthenticated endpoint",
            "component": "src/api/server.py",
            "defect_class": "unauthenticated-entry-point",
            "evidence": [{"reference": "src/api/server.py:12"}],
            "reachable_by": ["anon_internet"],
            "rationale": {},
        }]
    }
    agg_path = tmp / "findings-aggregated.json"
    agg_path.write_text(json.dumps(aggregated))

    work = tmp / "work"
    work.mkdir()
    out = tmp / "findings.json"
    r = _run("qa_consolidate_findings.py", [
        "--findings-aggregated", str(agg_path),
        "--arch-graph", str(graph_path),
        "--work-dir", str(work),
        "--out-findings", str(out),
    ])
    assert r.returncode == 0, r.stderr
    finding = json.loads(out.read_text())["findings"][0]
    assert finding["rationale"].get("asset_id") in (None, ""), \
        finding["rationale"]
    # The node anchor itself is still legitimate.
    assert finding["rationale"].get("graph_node") == "deployable:web", \
        finding["rationale"]


def test_candidates_processed_reconciled(tmp: Path) -> None:
    # --- verify_threat_groups.py path -------------------------------------
    work = tmp / "work"
    gdir = work / "threat-groups" / "g1"
    gdir.mkdir(parents=True)
    (work / "component-groups.json").write_text(json.dumps({"g1": ["a"]}))
    (gdir / "threat-model-summary.md").write_text("## Findings Register\n")
    (gdir / "findings.json").write_text(json.dumps({"findings": [
        {"id": "SR-x", "title": "t"},
    ]}))
    manifest = {
        "section_file": "threat-model-summary.md",
        "manifest_file": "threat-model-manifest.json",
        "findings_file": "findings.json",
        "findings_total": 1,
        "candidates_processed": 9,   # drifted: should be 8
        "candidates_confirmed": 6,
        "candidates_rejected": 1,
        "candidates_unverified": 1,
    }
    mpath = gdir / "threat-model-manifest.json"
    mpath.write_text(json.dumps(manifest))

    r = _run("verify_threat_groups.py", ["--work-dir", str(work)])
    out = json.loads(r.stdout)
    rewritten = json.loads(mpath.read_text())
    assert rewritten["candidates_processed"] == 8, rewritten
    assert "candidates_processed" in r.stderr, r.stderr

    # --- normalize_manifest_counts.py path --------------------------------
    tm_manifest = tmp / "threat-model-manifest.json"
    tm_manifest.write_text(json.dumps({
        "candidates_processed": 23.0,
        "candidates_confirmed": 15,
        "candidates_rejected": 6,
        "candidates_unverified": 1,
    }))
    r = _run("normalize_manifest_counts.py", ["--manifest", str(tm_manifest)])
    assert r.returncode == 0, r.stderr
    data = json.loads(tm_manifest.read_text())
    assert data["candidates_processed"] == 22, data


def main() -> int:
    tests = [
        test_scope_graph_discovery_hints,
        test_repair_citations_fallback_guards,
        test_qa_consolidate_no_asset_fallback,
        test_candidates_processed_reconciled,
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
