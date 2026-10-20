#!/usr/bin/env python3
"""Regression tests for the schema-3.0 finding-ID basis and baseline bridge.

Asserts:

1. The v3 ID basis is `defect_class | file-anchor`: the same defect reported
   under a drifting component name ('Orders API' vs 'Orders router') must
   receive the same stable ID -- component no longer participates in the hash.
   Component drift was the dominant measured cause of ID churn (~7% stability,
   5/72, under the v2 basis).
2. Collision salting is deterministic: two findings sharing (defect_class,
   anchor) are sorted by normalised component (then title) and salted by
   index, so the same recurring set produces the same IDs regardless of the
   order findings arrive in the register.
3. migrate_baseline.py bridges v2 -> v3: a decision keyed to a v2
   (component|defect_class|anchor) id is rewritten to the recomputed v3 id
   with the old id preserved in aliases[]; an entry whose id is absent from
   the bridge findings.json is carried verbatim into unmigrated_decisions,
   marked legacy.

Usage
-----
    python tests/test_schema_3_id_basis.py
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
FINDINGS_STATE = SCRIPTS_DIR / "findings_state.py"
MIGRATE_BASELINE = SCRIPTS_DIR / "migrate_baseline.py"

sys.path.insert(0, str(SCRIPTS_DIR))

import findings_state  # noqa: E402
import migrate_baseline  # noqa: E402

ID_RE = re.compile(r"^SR-[0-9a-f]{10}$")


def _finding(component: str, title: str = "Example finding for state tracking") -> dict:
    return {
        "id": "SR-PENDING-test-1",
        "title": title,
        "component": component,
        "defect_class": "missing-tenant-predicate",
        "categories": [{"framework": "OWASP-WEB", "id": "A01:2025"}],
        "description": "An example finding used only to exercise findings_state.py's delta logic.",
        "evidence": [{"reference": "src/app.py:10"}],
        "reachable_by": ["tenant_user"],
        "likelihood": "Medium",
        "impact": "Medium",
        "risk_rating": "Medium",
        "rationale": {
            "likelihood": "An authenticated tenant user can reach this path directly.",
            "impact": "Exposes tenant-scoped data to another tenant.",
            "asset_id": None,
        },
        "mitigation": {"recommendation": "Add the missing tenant predicate to the query."},
        "effort": "S",
        "status": "New",
    }


def _run_state(findings: list, tmp_path: Path, name: str) -> dict:
    findings_path = tmp_path / f"findings-{name}.json"
    findings_path.write_text(json.dumps({"findings": findings}), encoding="utf-8")
    out_path = tmp_path / f"delta-{name}.json"
    proc = subprocess.run(
        [
            sys.executable, str(FINDINGS_STATE),
            "--findings", str(findings_path),
            "--out", str(out_path),
            "--review-date", "2026-01-01",
        ],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"findings_state exited {proc.returncode}: {proc.stderr}"
    return json.loads(out_path.read_text(encoding="utf-8"))


def test_v3_basis_ignores_component(tmp: Path) -> None:
    assert findings_state.compute_id(_finding("Orders API")) == \
        findings_state.compute_id(_finding("Orders router"))
    run_a = _run_state([_finding("Orders API")], tmp, "a")
    run_b = _run_state([_finding("Orders router")], tmp, "b")
    id_a = run_a["findings"][0]["id"]
    id_b = run_b["findings"][0]["id"]
    assert ID_RE.match(id_a) and ID_RE.match(id_b), (id_a, id_b)
    assert id_a == id_b, (
        f"same defect_class + anchor under a drifted component name must keep "
        f"its ID: {id_a} != {id_b}"
    )
    expected = "SR-" + hashlib.sha256(
        b"missing-tenant-predicate|src/app.py"
    ).hexdigest()[:10]
    assert id_a == expected, f"v3 basis is defect_class|file-anchor: {id_a} != {expected}"


def test_collision_salting_deterministic(tmp: Path) -> None:
    pair_forward = [_finding("Alpha svc", "Finding one"), _finding("Beta svc", "Finding two")]
    pair_reverse = [_finding("Beta svc", "Finding two"), _finding("Alpha svc", "Finding one")]

    out_f = _run_state([dict(f) for f in pair_forward], tmp, "fwd")
    out_r = _run_state([dict(f) for f in pair_reverse], tmp, "rev")

    id_by_component_f = {f["component"]: f["id"] for f in out_f["findings"]}
    id_by_component_r = {f["component"]: f["id"] for f in out_r["findings"]}

    assert id_by_component_f["Alpha svc"] != id_by_component_f["Beta svc"], \
        "colliding findings must receive distinct IDs"
    assert id_by_component_f == id_by_component_r, (
        "salt assignment must not depend on register order: "
        f"{id_by_component_f} != {id_by_component_r}"
    )
    base = "SR-" + hashlib.sha256(
        b"missing-tenant-predicate|src/app.py"
    ).hexdigest()[:10]
    salted = "SR-" + hashlib.sha256(
        b"missing-tenant-predicate|src/app.py|1"
    ).hexdigest()[:10]
    assert id_by_component_f["Alpha svc"] == base, \
        "lowest-sorted member keeps the unsalted hash"
    assert id_by_component_f["Beta svc"] == salted, \
        "second member gets the basis|1 salted hash"


def test_migrate_baseline_v2_to_v3(tmp: Path) -> None:
    v2_id = "SR-" + hashlib.sha256(
        b"orders api|missing-tenant-predicate|src/app.py"
    ).hexdigest()[:10]
    v3_id = "SR-" + hashlib.sha256(
        b"missing-tenant-predicate|src/app.py"
    ).hexdigest()[:10]

    bridge_finding = dict(_finding("Orders API"))
    bridge_finding["id"] = v2_id
    findings_path = tmp / "bridge-findings.json"
    findings_path.write_text(
        json.dumps({"schema_version": "2.0", "findings": [bridge_finding]}),
        encoding="utf-8",
    )

    baseline = {
        "schema_version": "1.0",
        "decisions": [
            {
                "id": v2_id,
                "decision": "accepted-risk",
                "owner": "J. Smith",
                "reason": "Residual risk accepted until Q4.",
                "date": "2026-08-10",
                "review_by": "2026-12-01",
            },
            {
                "id": "SR-deadbeef00",
                "decision": "resolved",
                "owner": "J. Smith",
                "reason": "Finding removed before the bridge snapshot.",
                "date": "2026-08-10",
                "review_by": None,
            },
        ],
    }
    baseline_path = tmp / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    out_path = tmp / "baseline-v3.json"

    proc = subprocess.run(
        [
            sys.executable, str(MIGRATE_BASELINE),
            "--baseline", str(baseline_path),
            "--findings", str(findings_path),
            "--out", str(out_path),
        ],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"migrate_baseline exited {proc.returncode}: {proc.stderr}"
    migrated = json.loads(out_path.read_text(encoding="utf-8"))

    assert len(migrated["decisions"]) == 1, migrated
    entry = migrated["decisions"][0]
    assert entry["id"] == v3_id, f"expected recomputed v3 id {v3_id}, got {entry['id']}"
    assert entry["aliases"] == [v2_id], entry
    assert entry["decision"] == "accepted-risk"
    assert entry["owner"] == "J. Smith"

    unmigrated = migrated["unmigrated_decisions"]
    assert len(unmigrated) == 1, unmigrated
    assert unmigrated[0]["id"] == "SR-deadbeef00"
    assert unmigrated[0]["legacy"] is True
    assert "migration_reason" in unmigrated[0]

    # In-module check of the same path, without the CLI hop.
    migrated2, unmigrated2 = migrate_baseline.migrate(
        baseline, {"findings": [bridge_finding]}, target="v3"
    )
    assert migrated2[0]["id"] == v3_id
    assert unmigrated2[0]["legacy"] is True


def main() -> int:
    tests = [
        test_v3_basis_ignores_component,
        test_collision_salting_deterministic,
        test_migrate_baseline_v2_to_v3,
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
