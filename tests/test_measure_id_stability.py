#!/usr/bin/env python3
"""Regression test for tools/measure_id_stability.py.

The tool recomputes finding/attack-path IDs through the plugin's sole ID
authority (plugin/scripts/findings_state.py) and compares the resulting ID
sets between two runs of the same corpus. These tests pin the comparison
semantics on synthetic fixtures:

1. Component drift ('Orders API' vs 'Orders router') must NOT move a v3 ID —
   the schema-3.0 basis is defect_class | file-anchor only.
2. defect_class or file-anchor changes MUST move the ID.
3. Line-number drift inside an evidence reference must NOT move the ID
   (file-level anchor).
4. Findings sharing a (defect_class, anchor) basis get deterministic salts;
   the ID *set* for that basis is stable regardless of register order.
5. Pair discovery follows the evaluation/results/ ``<corpus>`` +
   ``<corpus>-run2`` directory convention.

Usage
-----
    python tests/test_measure_id_stability.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOL = REPO_ROOT / "tools" / "measure_id_stability.py"
FINDINGS_STATE = REPO_ROOT / "plugin" / "scripts" / "findings_state.py"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "plugin" / "scripts"))

import measure_id_stability as mis  # noqa: E402


def _finding(
    component: str,
    defect_class: str = "missing-tenant-predicate",
    reference: str = "src/app.py:10",
    title: str = "Example finding",
    fid: str = "SR-PENDING-x",
) -> dict:
    return {
        "id": fid,
        "title": title,
        "component": component,
        "defect_class": defect_class,
        "categories": [{"framework": "OWASP-WEB", "id": "A01:2025"}],
        "description": "Fixture finding for ID-stability measurement.",
        "evidence": [{"reference": reference, "role": "affected"}],
        "reachable_by": ["tenant_user"],
        "likelihood": "Medium",
        "impact": "Medium",
        "risk_rating": "Medium",
        "rationale": {"likelihood": "l", "impact": "i", "asset_id": None},
        "mitigation": {"recommendation": "m"},
        "effort": "S",
        "status": "New",
    }


def _write_findings(path: Path, findings: list, attack_paths: list | None = None) -> Path:
    doc = {"schema_version": "2.0", "findings": findings}
    if attack_paths:
        doc["attack_paths"] = attack_paths
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _recompute(path: Path, work: Path) -> dict:
    out = work / (path.stem + "-recomputed.json")
    proc = subprocess.run(
        [
            sys.executable, str(FINDINGS_STATE),
            "--findings", str(path),
            "--out", str(out),
            "--review-date", "2026-01-01",
        ],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"findings_state failed: {proc.stderr}"
    return json.loads(out.read_text(encoding="utf-8"))


def test_component_drift_keeps_v3_id(tmp_path: Path) -> None:
    a = _write_findings(tmp_path / "a.json", [_finding("Orders API")])
    b = _write_findings(tmp_path / "b.json", [_finding("Orders router", reference="src/app.py:44")])
    doc_a = _recompute(a, tmp_path)
    doc_b = _recompute(b, tmp_path)
    cmp_result = mis.compare_runs(doc_a, doc_b)
    assert cmp_result["finding_ids"]["overlap"] == 1, cmp_result
    assert cmp_result["finding_ids"]["union"] == 1, cmp_result
    expected = "SR-" + hashlib.sha256(b"missing-tenant-predicate|src/app.py").hexdigest()[:10]
    assert doc_a["findings"][0]["id"] == expected, doc_a["findings"][0]["id"]


def test_defect_class_or_anchor_change_moves_id(tmp_path: Path) -> None:
    a = _write_findings(tmp_path / "a.json", [_finding("Svc")])
    b = _write_findings(
        tmp_path / "b.json",
        [_finding("Svc", defect_class="missing-rate-limit", reference="src/app.py:10")],
    )
    c = _write_findings(
        tmp_path / "c.json",
        [_finding("Svc", reference="src/other.py:10")],
    )
    doc_a = _recompute(a, tmp_path)
    doc_b = _recompute(b, tmp_path)
    doc_c = _recompute(c, tmp_path)
    assert mis.compare_runs(doc_a, doc_b)["finding_ids"]["overlap"] == 0
    assert mis.compare_runs(doc_a, doc_c)["finding_ids"]["overlap"] == 0


def test_shared_basis_set_is_stable_across_order(tmp_path: Path) -> None:
    """Two findings sharing one (defect_class, anchor) basis: the salted ID
    *set* must be identical however the register is ordered."""
    fwd = [
        _finding("Alpha svc", title="one", fid="SR-PENDING-1"),
        _finding("Beta svc", title="two", fid="SR-PENDING-2"),
    ]
    rev = list(reversed(fwd))
    doc_a = _recompute(_write_findings(tmp_path / "a.json", fwd), tmp_path)
    doc_b = _recompute(_write_findings(tmp_path / "b.json", rev), tmp_path)
    cmp_result = mis.compare_runs(doc_a, doc_b)
    assert cmp_result["finding_ids"]["overlap"] == 2
    assert cmp_result["bases"]["shared"] == 1
    assert cmp_result["bases"]["stable"] == 1


def test_basis_key_uses_file_anchor_not_line(tmp_path: Path) -> None:
    # ':line' suffixes are stripped (file-level anchor); '#key' refs are kept
    # whole because config keys are stable -- mirroring _first_evidence.
    f = _finding("Svc", reference="pkg/mod.py:100-140")
    assert mis.basis_key(f) == "missing-tenant-predicate|pkg/mod.py"
    f2 = _finding("Svc", reference="pkg\\mod.py:7")
    assert mis.basis_key(f2) == "missing-tenant-predicate|pkg/mod.py"
    f3 = _finding("Svc", reference="appsettings.json:#Conn.Default")
    assert mis.basis_key(f3) == "missing-tenant-predicate|appsettings.json:#conn.default"


def test_discover_pairs_finds_run2_siblings(tmp_path: Path) -> None:
    results = tmp_path / "results"
    for name in ("alpha", "alpha-run2", "beta", "gamma", "gamma-run2"):
        d = results / name
        d.mkdir(parents=True)
        _write_findings(d / "findings.json", [_finding("Svc")])
    pairs = mis.discover_pairs(results)
    names = sorted(name for name, _, _ in pairs)
    assert names == ["alpha", "gamma"], names
    by_name = {name: (a, b) for name, a, b in pairs}
    assert by_name["alpha"][0].parent.name == "alpha"
    assert by_name["alpha"][1].parent.name == "alpha-run2"


def test_stored_ids_are_recomputed_not_trusted(tmp_path: Path) -> None:
    """A findings file carrying a well-formed but WRONG id must come back with
    the recomputed v3 id -- the tool measures the current basis, not whatever
    the file claims."""
    bogus = "SR-" + "0" * 10
    f = _finding("Svc", fid=bogus)
    path = _write_findings(tmp_path / "a.json", [f])
    doc = _recompute(path, tmp_path)
    assert doc["findings"][0]["id"] != bogus
    assert doc["findings"][0]["id"] == "SR-" + hashlib.sha256(
        b"missing-tenant-predicate|src/app.py"
    ).hexdigest()[:10]


def test_attack_path_ids_compared(tmp_path: Path) -> None:
    ap = {
        "id": "AP-PENDING-1",
        "actor": "tenant_user",
        "terminal_asset_id": None,
        "terminal_data_class": "orders",
        "steps": [{"finding_id": "SR-PENDING-1", "description": "s", "evidence": []}],
        "cheapest_break": {"step_finding_id": "SR-PENDING-1", "recommendation": "r"},
    }
    a = _write_findings(tmp_path / "a.json", [_finding("Svc")], [ap])
    b = _write_findings(tmp_path / "b.json", [_finding("Svc renamed")], [dict(ap)])
    doc_a = _recompute(a, tmp_path)
    doc_b = _recompute(b, tmp_path)
    cmp_result = mis.compare_runs(doc_a, doc_b)
    assert cmp_result["attack_path_ids"]["overlap"] == 1, cmp_result
    assert doc_a["attack_paths"][0]["id"].startswith("AP-")


def main() -> int:
    tests = [
        test_component_drift_keeps_v3_id,
        test_defect_class_or_anchor_change_moves_id,
        test_shared_basis_set_is_stable_across_order,
        test_basis_key_uses_file_anchor_not_line,
        test_discover_pairs_finds_run2_siblings,
        test_stored_ids_are_recomputed_not_trusted,
        test_attack_path_ids_compared,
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
