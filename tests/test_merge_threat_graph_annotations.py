#!/usr/bin/env python3
"""Regression test for merge_threat_graph_annotations.py.

Usage
-----
    python tests/test_merge_threat_graph_annotations.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
MERGE = SCRIPTS_DIR / "merge_threat_graph_annotations.py"


def _arch_graph() -> dict:
    return {
        "schema_version": "1.0",
        "repo_path": "/repo",
        "generated_at": "2026-01-01T00:00:00Z",
        "commit_sha": "abc123",
        "nodes": [
            {"id": "public", "kind": "trust_zone", "name": "Public internet", "evidence": ["context.json"], "confidence": "confirmed", "trust_zone": "public"},
            {"id": "api", "kind": "component", "name": "API", "evidence": ["src/api.py"], "confidence": "confirmed", "trust_zone": "public", "internet_facing": True},
            {"id": "datastore:db", "kind": "data_store", "name": "DB", "evidence": ["docker-compose.yml"], "confidence": "inferred", "trust_zone": "data"},
        ],
        "edges": [
            {"from": "public", "to": "api", "kind": "http", "evidence": ["src/api.py"], "crosses_boundary": True, "boundary_class": "enforced"},
            {"from": "api", "to": "datastore:db", "kind": "write", "evidence": ["src/api.py:40"]},
        ],
    }


def _sidecar(controls: list[dict], actors: list[dict], edges: list[dict] | None = None) -> dict:
    sidecar = {"controls": controls, "actors": actors}
    if edges is not None:
        sidecar["edges"] = edges
    return sidecar


def _run(arch_graph: dict, sidecars: list[tuple[Path, dict]], tmp_path: Path) -> tuple[int, dict]:
    arch_graph_path = tmp_path / "arch-graph.json"
    arch_graph_path.write_text(json.dumps(arch_graph), encoding="utf-8")

    for i, (sidecar_path, sidecar) in enumerate(sidecars):
        sidecar_path.parent.mkdir(parents=True, exist_ok=True)
        sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")

    out_path = tmp_path / "arch-graph-merged.json"
    if sidecars:
        args = [sys.executable, str(MERGE), "--arch-graph", str(arch_graph_path), "--annotations"]
        args.extend(str(p) for p, _ in sidecars)
    else:
        args = [sys.executable, str(MERGE), "--arch-graph", str(arch_graph_path)]
    args.extend(["--out", str(out_path)])

    proc = subprocess.run(args, capture_output=True, text=True)
    merged = {}
    if out_path.is_file():
        merged = json.loads(out_path.read_text(encoding="utf-8"))
    return proc.returncode, merged


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # 1. Merge controls and actors from two sidecars. The enforced claim
        # survives because s1 carries a verified falsification record.
        s1 = _sidecar(
            controls=[{
                "id": "ctl-auth",
                "name": "JWT validation",
                "kind": "authn",
                "status": "enforced",
                "guarantee": "requests without a valid signature are rejected",
                "falsification": {
                    "attempt": "sent request with forged signature",
                    "result": "verified",
                    "evidence": ["src/auth.py:14"],
                },
                "evidence": ["src/auth.py:10"],
                "enforces_edges": ["public->api:http"],
            }],
            actors=[{
                "id": "anon_internet",
                "starts_in": "public",
                "credentials_held": ["none"],
            }],
        )
        s2 = _sidecar(
            controls=[{
                "name": "JWT validation",
                "kind": "authn",
                "status": "unpinned",
                "evidence": ["src/auth.py:20"],
                "enforces_edges": ["public->api:http"],
            }],
            actors=[{
                "id": "anon_internet",
                "starts_in": "public",
                "credentials_held": ["public request"],
            }],
        )
        rc, merged = _run(_arch_graph(), [
            (tmp_path / "g1" / "graph-annotations.json", s1),
            (tmp_path / "g2" / "graph-annotations.json", s2),
        ], tmp_path)
        if rc != 0:
            failures.append(f"case 1: expected exit 0, got {rc}")
        if len(merged.get("controls", [])) != 1:
            failures.append(f"case 1: expected 1 control, got {len(merged.get('controls', []))}")
        else:
            c = merged["controls"][0]
            if c["status"] != "enforced":
                failures.append(f"case 1: expected status 'enforced', got {c['status']}")
            if set(c["evidence"]) != {"src/auth.py:10", "src/auth.py:20"}:
                failures.append(f"case 1: unexpected evidence {c['evidence']}")
        if len(merged.get("actors", [])) != 1:
            failures.append(f"case 1: expected 1 actor, got {len(merged.get('actors', []))}")
        else:
            a = merged["actors"][0]
            if set(a["credentials_held"]) != {"none", "public request"}:
                failures.append(f"case 1: unexpected credentials {a['credentials_held']}")

        # 2. Malformed sidecar is skipped, valid one is kept.
        s_bad = "not json"
        s_good = _sidecar(
            controls=[{
                "id": "ctl-rate",
                "name": "Rate limit",
                "kind": "rate-limit",
                "status": "enforced",
                "evidence": ["src/limit.py:5"],
                "enforces_edges": ["public->api:http"],
            }],
            actors=[],
        )
        bad_path = tmp_path / "bad" / "graph-annotations.json"
        bad_path.parent.mkdir(parents=True, exist_ok=True)
        bad_path.write_text(s_bad, encoding="utf-8")
        rc2, merged2 = _run(_arch_graph(), [
            (tmp_path / "good" / "graph-annotations.json", s_good),
            (bad_path, {}),
        ], tmp_path)
        if rc2 != 0:
            failures.append(f"case 2: expected exit 0 despite bad sidecar, got {rc2}")
        control_ids = {c.get("id") for c in merged2.get("controls", [])}
        if "ctl-rate" not in control_ids:
            failures.append("case 2: valid control from good sidecar was not merged")

        # 3a. Falsification cap: an enforced claim with no verified
        # falsification record merges down to unverified, not enforced.
        s_cap = _sidecar(
            controls=[{
                "id": "ctl-auth2",
                "name": "JWT validation",
                "kind": "authn",
                "status": "enforced",
                "evidence": ["src/auth.py:10"],
                "enforces_edges": ["public->api:http"],
            }],
            actors=[],
        )
        rc_cap, merged_cap = _run(_arch_graph(), [
            (tmp_path / "cap" / "graph-annotations.json", s_cap),
        ], tmp_path)
        if rc_cap != 0:
            failures.append(f"case 3a: expected exit 0, got {rc_cap}")
        statuses = {c["status"] for c in merged_cap.get("controls", [])}
        if statuses != {"unverified"}:
            failures.append(
                f"case 3a: enforced-without-falsification should cap to "
                f"'unverified', got {statuses}")

        # 3b. Violated falsification caps even lower — 'partial'.
        s_viol = _sidecar(
            controls=[{
                "name": "JWT validation",
                "kind": "authn",
                "status": "enforced",
                "guarantee": "requests without a valid signature are rejected",
                "falsification": {
                    "attempt": "sent request with forged signature",
                    "result": "violated",
                    "evidence": ["src/auth.py:14"],
                },
                "evidence": ["src/auth.py:10"],
                "enforces_edges": ["public->api:http"],
            }],
            actors=[],
        )
        rc_viol, merged_viol = _run(_arch_graph(), [
            (tmp_path / "viol" / "graph-annotations.json", s_viol),
        ], tmp_path)
        if rc_viol != 0:
            failures.append(f"case 3b: expected exit 0, got {rc_viol}")
        statuses = {c["status"] for c in merged_viol.get("controls", [])}
        if statuses != {"partial"}:
            failures.append(
                f"case 3b: violated falsification should cap to 'partial', "
                f"got {statuses}")

        # 3. Missing arch-graph fails.
        missing_path = tmp_path / "missing.json"
        proc = subprocess.run(
            [sys.executable, str(MERGE), "--arch-graph", str(missing_path), "--out", str(tmp_path / "out.json")],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 2:
            failures.append(f"case 3: expected exit 2 for missing arch-graph, got {proc.returncode}")

        # 4. Edge annotations: finding_ids/evidence merge onto a matching edge,
        # a resolvable new edge is added, an evidence-less edge and an unknown
        # boundary_class are rejected, and a dangling annotation is dropped.
        s_edges = _sidecar(
            controls=[],
            actors=[],
            edges=[
                # Annotates the fixture's unclassified api->datastore:db:write edge.
                {
                    "from": "api", "to": "datastore:db", "kind": "write",
                    "finding_ids": ["SR-PENDING-1", "SR-PENDING-2"],
                    "evidence": ["src/api.py:41"],
                    "boundary_class": "partial",
                },
                # A new edge whose endpoints resolve: added outright.
                {
                    "from": "public", "to": "datastore:db", "kind": "read",
                    "finding_ids": ["SR-PENDING-9"],
                    "evidence": ["src/api.py:99"],
                },
                # Rejected: evidence is the grounding contract -- an
                # evidence-less edge annotation is an assertion.
                {
                    "from": "api", "to": "public", "kind": "read",
                    "finding_ids": ["SR-PENDING-3"],
                    "evidence": [],
                },
                # Rejected: boundary_class outside the schema enum is an
                # unknown control class.
                {
                    "from": "api", "to": "public", "kind": "invoke",
                    "evidence": ["src/api.py:50"],
                    "boundary_class": "strong",
                },
                # Dangling: 'ghost' is not a node.
                {
                    "from": "api", "to": "ghost", "kind": "invoke",
                    "evidence": ["src/api.py:77"],
                },
            ],
        )
        rc4, merged4 = _run(_arch_graph(), [
            (tmp_path / "e1" / "graph-annotations.json", s_edges),
        ], tmp_path)
        if rc4 != 0:
            failures.append(f"case 4: expected exit 0, got {rc4}")
        edges4 = {(e["from"], e["to"], e["kind"]): e for e in merged4.get("edges", [])}
        ann = edges4.get(("api", "datastore:db", "write"))
        if ann is None:
            failures.append("case 4: fixture edge missing after merge")
        else:
            if set(ann.get("finding_ids") or []) != {"SR-PENDING-1", "SR-PENDING-2"}:
                failures.append(f"case 4: finding_ids not merged: {ann}")
            if "src/api.py:41" not in (ann.get("evidence") or []):
                failures.append(f"case 4: evidence not merged: {ann}")
            if ann.get("boundary_class") != "partial":
                failures.append(f"case 4: boundary_class not applied: {ann}")
        added = edges4.get(("public", "datastore:db", "read"))
        if added is None:
            failures.append("case 4: resolvable new edge was not added")
        elif added.get("finding_ids") != ["SR-PENDING-9"]:
            failures.append(f"case 4: new edge missing finding_ids: {added}")
        if ("api", "public", "read") in edges4:
            failures.append("case 4: evidence-less edge annotation was merged")
        if ("api", "public", "invoke") in edges4:
            failures.append("case 4: unknown-boundary_class edge was merged")
        if ("api", "ghost", "invoke") in edges4:
            failures.append("case 4: dangling edge annotation was merged")

        # 5. An existing boundary_class is not overwritten by a later
        # annotation -- the merge refines, it does not clobber.
        s_conflict = _sidecar(
            controls=[], actors=[],
            edges=[{
                "from": "public", "to": "api", "kind": "http",
                "finding_ids": ["SR-PENDING-7"],
                "evidence": ["src/api.py:11"],
                "boundary_class": "absent",
            }],
        )
        rc5, merged5 = _run(_arch_graph(), [
            (tmp_path / "e2" / "graph-annotations.json", s_conflict),
        ], tmp_path)
        if rc5 != 0:
            failures.append(f"case 5: expected exit 0, got {rc5}")
        edge5 = next(
            (e for e in merged5.get("edges", [])
             if (e["from"], e["to"], e["kind"]) == ("public", "api", "http")),
            None)
        if edge5 is None:
            failures.append("case 5: fixture edge missing after merge")
        elif edge5.get("boundary_class") != "enforced":
            failures.append(
                f"case 5: existing boundary_class overwritten: {edge5}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_merge_threat_graph_annotations.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
