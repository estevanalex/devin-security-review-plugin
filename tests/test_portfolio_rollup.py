#!/usr/bin/env python3
r"""Regression tests for plugin/scripts/portfolio_rollup.py (WP-D, Q18).

Asserts:

1. Two findings.json files roll up into per-repo sections keyed on
   `review.repo_name`/`session_id`, with counts-by-rating,
   counts-by-status and sorted `critical_high_ids`.
2. `totals` sums across repos; output ordering is stable for diffs
   (repos sorted by name regardless of argument order).
3. `--dir` discovers `*/.devin/sec-review/findings.json` under a root.
4. Unreadable input exits 2.

Usage
-----
    python tests/test_portfolio_rollup.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))

import portfolio_rollup  # noqa: E402


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


def _finding(fid: str, status: str = "New", risk: str = "High") -> dict:
    return {
        "id": fid,
        "title": f"Finding title for {fid}",
        "component": "svc",
        "defect_class": "sql-injection-sink",
        "status": status,
        "risk_rating": risk,
    }


def _write_findings(path: Path, repo: str, session: str,
                    findings: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "schema_version": "3.0",
        "review": {
            "repo_path": f"/repos/{repo}",
            "repo_name": repo,
            "session_id": session,
            "review_date": "2026-10-06",
            "mode": "full",
            "plugin_version": "1.1.0",
        },
        "findings": findings,
    }), encoding="utf-8")
    return path


def test_two_repos_sections_and_totals(tmp: Path) -> None:
    # Passed out of sorted order on the CLI: output must still sort by name.
    zeta = _write_findings(tmp / "zeta.json", "zeta", "s2", [
        _finding("SR-zzzzzzzzzz", risk="Critical"),
        _finding("SR-bbbbbbbbbb", risk="High", status="Persisting"),
        _finding("SR-cccccccccc", risk="Low", status="Resolved"),
    ])
    alpha = _write_findings(tmp / "alpha.json", "alpha", "s1", [
        _finding("SR-aaaaaaaaaa", risk="High"),
        _finding("SR-dddddddddd", risk="Medium", status="Accepted"),
    ])
    out = tmp / "portfolio.json"
    r = _run("portfolio_rollup.py", [
        "--out", str(out), str(zeta), str(alpha)])
    assert r.returncode == 0, r.stderr

    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [rp["repo_name"] for rp in doc["repos"]] == ["alpha", "zeta"]

    a, z = doc["repos"]
    assert a["session"] == "s1" and a["generated"] == "2026-10-06"
    assert a["counts_by_rating"] == {"High": 1, "Medium": 1}
    assert a["counts_by_status"] == {"New": 1, "Accepted": 1}
    assert a["critical_high_ids"] == ["SR-aaaaaaaaaa"]
    assert z["counts_by_rating"] == {"Critical": 1, "High": 1, "Low": 1}
    assert z["counts_by_status"] == {"New": 1, "Persisting": 1, "Resolved": 1}
    assert z["critical_high_ids"] == ["SR-bbbbbbbbbb", "SR-zzzzzzzzzz"]

    totals = doc["totals"]
    assert totals["repos"] == 2 and totals["findings"] == 5
    assert totals["counts_by_rating"] == {
        "Critical": 1, "High": 2, "Medium": 1, "Low": 1}
    assert totals["counts_by_status"] == {
        "New": 2, "Persisting": 1, "Resolved": 1, "Accepted": 1}
    assert totals["critical_high"] == 3
    assert doc["generated_at"]


def test_dir_discovery(tmp: Path) -> None:
    root = tmp / "repos"
    _write_findings(
        root / "repo-a" / ".devin" / "sec-review" / "findings.json",
        "repo-a", "s1", [_finding("SR-aaaaaaaaaa")])
    _write_findings(
        root / "nested" / "repo-b" / ".devin" / "sec-review" / "findings.json",
        "repo-b", "s2", [_finding("SR-bbbbbbbbbb", risk="Low")])
    out = tmp / "portfolio.json"
    r = _run("portfolio_rollup.py", ["--dir", str(root), "--out", str(out)])
    assert r.returncode == 0, r.stderr
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert [rp["repo_name"] for rp in doc["repos"]] == ["repo-a", "repo-b"]
    assert doc["totals"]["findings"] == 2


def test_unreadable_input_exits_2(tmp: Path) -> None:
    r = _run("portfolio_rollup.py", [
        "--out", str(tmp / "o.json"), str(tmp / "missing.json")])
    assert r.returncode == 2, r.returncode

    # No inputs at all is a usage failure, not an empty roll-up.
    r = _run("portfolio_rollup.py", ["--out", str(tmp / "o.json")])
    assert r.returncode == 2, r.returncode


def main() -> int:
    tests = [
        test_two_repos_sections_and_totals,
        test_dir_discovery,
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
