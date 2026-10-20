#!/usr/bin/env python3
"""Regression tests for scripts/record_decision.py (WP-C triage write path).

Asserts:

1. A decision appends to a fixture baseline's `decisions[]` and round-trips
   through findings_state.py's `index_baseline` (the same index semantics the
   pipeline applies at review time).
2. An id that already carries a recognised decision is refused (exit 2) with
   the existing decision stated; the file is left untouched.
3. An invalid `--decision` value and a malformed `--id` are refused (exit 2).
4. An absent baseline is created with the same skeleton findings_state.py's
   --update-baseline emits.
5. An untriaged stub (decision null) is completed in place rather than
   duplicated; a stub carrying an unrecognised decision value is refused.
6. `--replace` on a recorded decision succeeds and reports what it replaced.

Usage
-----
    python tests/test_record_decision.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"

sys.path.insert(0, str(SCRIPTS_DIR))

import findings_state  # noqa: E402

SCRIPT = SCRIPTS_DIR / "record_decision.py"
FID = "SR-d422dc6f45"


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True, text=True,
    )


def _write_baseline(tmp: Path, decisions: list) -> Path:
    path = tmp / "baseline.json"
    path.write_text(json.dumps({
        "schema_version": "1.0",
        "decisions": decisions,
    }), encoding="utf-8")
    return path


def _record_args(path: Path, fid: str = FID, **overrides) -> list:
    args = [
        "--baseline", str(path),
        "--id", fid,
        "--decision", "accepted-risk",
        "--reason", "Residual risk accepted pending Q4 rearchitecture.",
        "--owner", "J. Smith",
        "--date", "2026-10-20",
    ]
    for key, value in overrides.items():
        flag = f"--{key.replace('_', '-')}"
        if value is True:
            args.append(flag)
        elif value is not None:
            i = args.index(flag) if flag in args else None
            if i is None:
                args += [flag, str(value)]
            else:
                args[i + 1] = str(value)
    return args


def test_appends_and_round_trips(tmp: Path) -> None:
    baseline = _write_baseline(tmp, [
        {"id": "SR-aaaaaaaaaa", "decision": "resolved",
         "owner": "K. Jones", "reason": "Fixed in 4f2a1cd.", "date": "2026-09-01"},
    ])
    r = _run(*_record_args(baseline))
    assert r.returncode == 0, r.stderr
    summary = json.loads(r.stdout)
    assert summary["action"] == "appended", summary
    assert summary["entry"]["id"] == FID
    assert summary["entry"]["decision"] == "accepted-risk"

    reloaded = json.loads(baseline.read_text(encoding="utf-8"))
    assert len(reloaded["decisions"]) == 2
    indexed = findings_state.index_baseline(reloaded)
    assert indexed[FID]["owner"] == "J. Smith"
    assert indexed[FID]["reason"] == "Residual risk accepted pending Q4 rearchitecture."
    assert indexed[FID]["date"] == "2026-10-20"
    # The pre-existing decision is untouched.
    assert indexed["SR-aaaaaaaaaa"]["decision"] == "resolved"


def test_refuses_duplicate_decision(tmp: Path) -> None:
    baseline = _write_baseline(tmp, [
        {"id": FID, "decision": "false-positive", "owner": "K. Jones",
         "reason": "Test fixture.", "date": "2026-09-01"},
    ])
    before = baseline.read_text(encoding="utf-8")
    r = _run(*_record_args(baseline))
    assert r.returncode == 2, r.stdout
    assert "already has a recorded decision" in r.stderr
    assert "false-positive" in r.stderr
    assert baseline.read_text(encoding="utf-8") == before


def test_rejects_invalid_decision_and_id(tmp: Path) -> None:
    baseline = _write_baseline(tmp, [])
    r = _run(*_record_args(baseline, decision="wontfix"))
    assert r.returncode == 2, r.stdout
    r = _run(*_record_args(baseline, fid="FINDING-1"))
    assert r.returncode == 2, r.stdout
    assert "not a finding id" in r.stderr
    r = _run(*_record_args(baseline, reason=""))
    assert r.returncode == 2, r.stdout
    # Missing a required arg is also an exit-2 refusal.
    r = _run("--baseline", str(baseline), "--id", FID,
             "--decision", "resolved", "--reason", "done")
    assert r.returncode == 2, r.stdout
    assert json.loads(baseline.read_text(encoding="utf-8"))["decisions"] == []


def test_creates_skeleton_when_absent(tmp: Path) -> None:
    baseline = tmp / "nested" / "baseline.json"
    r = _run(*_record_args(baseline))
    assert r.returncode == 0, r.stderr
    data = json.loads(baseline.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert isinstance(data["decisions"], list) and len(data["decisions"]) == 1
    indexed = findings_state.index_baseline(data)
    assert indexed[FID]["decision"] == "accepted-risk"


def test_completes_stub_and_refuses_malformed(tmp: Path) -> None:
    baseline = _write_baseline(tmp, [
        {"id": FID, "title": "Cache ids enumerable", "risk_rating": "Medium",
         "decision": None, "owner": None, "reason": None, "date": None,
         "review_by": None, "first_seen": "2026-08-10"},
        {"id": "SR-bbbbbbbbbb", "decision": "wontfix", "owner": "K. Jones",
         "reason": "Typo'd value a human wrote", "date": "2026-09-01"},
    ])
    r = _run(*_record_args(baseline, review_by="2026-12-01"))
    assert r.returncode == 0, r.stderr
    summary = json.loads(r.stdout)
    assert summary["action"] == "completed-stub", summary
    data = json.loads(baseline.read_text(encoding="utf-8"))
    # Completed in place: still two entries, stub fields preserved.
    assert len(data["decisions"]) == 2
    entry = data["decisions"][0]
    assert entry["decision"] == "accepted-risk"
    assert entry["first_seen"] == "2026-08-10"
    assert entry["title"] == "Cache ids enumerable"
    assert entry["review_by"] == "2026-12-01"

    # An unrecognised decision value is a malformed human edit, not a stub.
    r = _run(*_record_args(baseline, fid="SR-bbbbbbbbbb"))
    assert r.returncode == 2, r.stdout
    assert "unrecognised decision value" in r.stderr


def test_replace_reports_what_it_replaced(tmp: Path) -> None:
    baseline = _write_baseline(tmp, [
        {"id": FID, "decision": "false-positive", "owner": "K. Jones",
         "reason": "Test fixture.", "date": "2026-09-01"},
    ])
    r = _run(*_record_args(baseline, replace=True))
    assert r.returncode == 0, r.stderr
    summary = json.loads(r.stdout)
    assert summary["action"] == "replaced", summary
    assert summary["replaced"]["decision"] == "false-positive"
    assert summary["replaced"]["owner"] == "K. Jones"
    indexed = findings_state.index_baseline(
        json.loads(baseline.read_text(encoding="utf-8")))
    assert indexed[FID]["decision"] == "accepted-risk"


def main() -> int:
    tests = [
        test_appends_and_round_trips,
        test_refuses_duplicate_decision,
        test_rejects_invalid_decision_and_id,
        test_creates_skeleton_when_absent,
        test_completes_stub_and_refuses_malformed,
        test_replace_reports_what_it_replaced,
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
