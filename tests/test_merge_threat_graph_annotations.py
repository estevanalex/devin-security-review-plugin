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
        ],
        "edges": [
            {"from": "public", "to": "api", "kind": "https", "evidence": ["src/api.py"], "crosses_boundary": True, "boundary_class": "enforced"},
        ],
    }


def _sidecar(controls: list[dict], actors: list[dict]) -> dict:
    return {"controls": controls, "actors": actors}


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
                "enforces_edges": ["public->api:https"],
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
                "enforces_edges": ["public->api:https"],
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
                "enforces_edges": ["public->api:https"],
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
                "enforces_edges": ["public->api:https"],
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
                "enforces_edges": ["public->api:https"],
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

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_merge_threat_graph_annotations.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
