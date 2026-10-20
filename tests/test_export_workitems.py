#!/usr/bin/env python3
r"""Regression tests for plugin/scripts/export_workitems.py (WP-D, Q8).

Asserts:

1. Each eligible finding maps to one Azure DevOps work-item create payload
   with the `fields` object shape: `[SR-<id>] <title>`,
   `security-review; <defect_class>; <risk_rating>; SR-<id>` tags, the
   `SR-<id>` dedup tag, and `sec-review.*` fields carrying the stable ID,
   defect class and evidence anchors.
2. Risk-to-priority mapping: Critical -> 1, High -> 2, Medium -> 3,
   Low -> 4.
3. `Resolved`/`Accepted` findings are excluded by default;
   `--status-filter` and `--min-risk` override/extend the filter.
4. The description HTML carries evidence anchors, rationale and mitigation.
5. Unreadable input exits 2.

Usage
-----
    python tests/test_export_workitems.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))

import export_workitems  # noqa: E402


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


def _finding(fid: str, status: str = "New", risk: str = "High") -> dict:
    return {
        "id": fid,
        "title": f"Finding title for {fid}",
        "component": "orders api",
        "defect_class": "sql-injection-sink",
        "description": "Unparameterised query reaches the sink.",
        "evidence": [{"reference": "src/app.py:10", "note": "sink"}],
        "reachable_by": ["anon_internet"],
        "likelihood": "High",
        "impact": "Medium",
        "risk_rating": risk,
        "rationale": {
            "likelihood": "Reachable from the internet anonymously.",
            "impact": "Orders table contents are customer-confidential.",
            "asset_id": "asset-orders",
        },
        "mitigation": {
            "recommendation": "Switch the query to bound parameters.",
            "existing_pattern": "src/repo.py:44",
        },
        "effort": "S",
        "status": status,
    }


def _write_findings(tmp: Path, findings: list) -> Path:
    path = tmp / "findings.json"
    path.write_text(json.dumps({
        "schema_version": "3.0",
        "review": {"repo_path": "x", "review_date": "2026-10-06",
                   "mode": "full", "plugin_version": "1.1.0"},
        "findings": findings,
    }), encoding="utf-8")
    return path


def test_payload_shape_and_priority(tmp: Path) -> None:
    src = _write_findings(tmp, [
        _finding("SR-aaaaaaaaaa", risk="Critical"),
        _finding("SR-bbbbbbbbbb", risk="High"),
        _finding("SR-cccccccccc", risk="Medium"),
        _finding("SR-dddddddddd", risk="Low"),
    ])
    out = tmp / "workitems.json"
    r = _run("export_workitems.py", ["--findings", str(src), "--out", str(out)])
    assert r.returncode == 0, r.stderr

    assert export_workitems.PRIORITY == {
        "Critical": 1, "High": 2, "Medium": 3, "Low": 4}
    payloads = json.loads(out.read_text(encoding="utf-8"))
    assert len(payloads) == 4, payloads
    expected_priority = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}
    for payload, (rating, pri) in zip(payloads, expected_priority.items()):
        fields = payload["fields"]
        assert fields["System.Title"].startswith("[SR-"), fields
        assert fields["Microsoft.VSTS.Common.Priority"] == pri, fields
        tags = [t.strip() for t in fields["System.Tags"].split(";")]
        assert tags[0] == "security-review", tags
        assert "sql-injection-sink" in tags, tags
        assert rating in tags, tags
        assert tags[-1].startswith("SR-"), tags
        assert fields["sec-review.DefectClass"] == "sql-injection-sink"
        assert "src/app.py:10" in fields["sec-review.EvidenceAnchors"]
        assert fields["sec-review.FindingId"] in fields["System.Title"]
        desc = fields["System.Description"]
        assert "src/app.py:10" in desc and "bound parameters" in desc
        assert "Reachable from the internet" in desc


def test_default_excludes_triaged_statuses(tmp: Path) -> None:
    src = _write_findings(tmp, [
        _finding("SR-aaaaaaaaaa", status="New"),
        _finding("SR-bbbbbbbbbb", status="Persisting"),
        _finding("SR-cccccccccc", status="Resolved"),
        _finding("SR-dddddddddd", status="Accepted"),
    ])
    out = tmp / "workitems.json"
    r = _run("export_workitems.py", ["--findings", str(src), "--out", str(out)])
    assert r.returncode == 0, r.stderr
    payloads = json.loads(out.read_text(encoding="utf-8"))
    titles = [p["fields"]["System.Title"] for p in payloads]
    assert len(payloads) == 2, titles
    assert any("SR-aaaaaaaaaa" in t for t in titles)
    assert any("SR-bbbbbbbbbb" in t for t in titles)


def test_status_filter_and_min_risk(tmp: Path) -> None:
    src = _write_findings(tmp, [
        _finding("SR-aaaaaaaaaa", status="Resolved", risk="Critical"),
        _finding("SR-bbbbbbbbbb", status="Accepted", risk="High"),
        _finding("SR-cccccccccc", status="New", risk="Low"),
    ])
    out = tmp / "workitems.json"
    r = _run("export_workitems.py", [
        "--findings", str(src), "--out", str(out),
        "--status-filter", "Resolved,Accepted",
    ])
    assert r.returncode == 0, r.stderr
    payloads = json.loads(out.read_text(encoding="utf-8"))
    assert len(payloads) == 2, payloads

    out2 = tmp / "workitems-high.json"
    r = _run("export_workitems.py", [
        "--findings", str(src), "--out", str(out2),
        "--status-filter", "New,Resolved,Accepted", "--min-risk", "High",
    ])
    assert r.returncode == 0, r.stderr
    payloads = json.loads(out2.read_text(encoding="utf-8"))
    ids = [p["fields"]["sec-review.FindingId"] for p in payloads]
    assert ids == ["SR-aaaaaaaaaa", "SR-bbbbbbbbbb"], ids


def test_unreadable_input_exits_2(tmp: Path) -> None:
    r = _run("export_workitems.py", [
        "--findings", str(tmp / "missing.json"),
        "--out", str(tmp / "out.json"),
    ])
    assert r.returncode == 2, r.returncode

    bad = tmp / "bad.json"
    bad.write_text(json.dumps({"nope": []}), encoding="utf-8")
    r = _run("export_workitems.py",
             ["--findings", str(bad), "--out", str(tmp / "out.json")])
    assert r.returncode == 2, r.returncode


def main() -> int:
    tests = [
        test_payload_shape_and_priority,
        test_default_excludes_triaged_statuses,
        test_status_filter_and_min_risk,
        test_unreadable_input_exits_2,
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
