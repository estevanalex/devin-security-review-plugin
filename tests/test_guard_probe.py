#!/usr/bin/env python3
"""Tests for the write-guard probe (ticket: fail loudly when the guard is
not armed).

Three layers are covered:

1. ``hook_guard.py`` — receipt recording. Every *enforced* tool call whose
   payload carries a platform ``session_id`` appends one JSONL receipt to
   ``<guard_dir>/receipts/<sentinel session_id>.jsonl``. Receipts are the
   machine evidence the driver probe consumes; they must never change the
   guard's own allow/block decision, must not be written for inert calls
   (no sentinel), and must not be written for payloads without a
   ``session_id`` (which is also what keeps preflight's own hook-test
   probes from satisfying the runtime probe).

2. ``hook_guard.py`` — sentinel liveness. The ``pid`` field written by
   preflight named a one-shot process that exits immediately, so the
   liveness check disarmed the guard for every review. The check is gone;
   TTL expiry and SessionEnd cleanup bound orphaned sentinels instead.
   These tests lock that in.

3. ``sec_review.py`` — ``_guard_probe_verdict`` and the driver probe step:
   armed / inconclusive / unarmed verdicts, the one-shot arm action, and
   the abort path.

Usage
-----
    python tests/test_guard_probe.py
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest.mock as mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import hook_guard  # noqa: E402
import preflight  # noqa: E402
import sec_review  # noqa: E402


def _fresh_started(hours_ago: float = 0.0) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()


def _write_sentinel(path: Path, **overrides) -> dict:
    data = {
        "ns_dir": str(path.parent / "ns"),
        "work_dir": str(path.parent / "ns" / ".work"),
        "output_dir": str(path.parent / "ns"),
        # repo_path must contain ns_dir — hook_guard fails closed when the
        # sentinel's namespace resolves outside the reviewed repository
        # (the real layout is <repo>/.devin/sec-review, always inside).
        "repo_path": str(path.parent.parent),
        "plugin_root": str(path.parent / "plugin"),
        "started": _fresh_started(),
        "session_id": "abc12345",
        "ttl_seconds": 14400,
    }
    data.update(overrides)
    path.parent.mkdir(parents=True, exist_ok=True)
    for key in ("ns_dir", "work_dir", "output_dir"):
        Path(data[key]).mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return data


def _run_guard(payload: dict) -> tuple[int, str]:
    """Invoke hook_guard.main() with ``payload`` on stdin.

    Mirrors the ``__main__`` wrapper: any unexpected exception is the
    fail-closed path and surfaces as exit code 2."""
    stdin = io.StringIO(json.dumps(payload))
    stderr = io.StringIO()
    try:
        with mock.patch.object(sys, "stdin", stdin), \
                contextlib.redirect_stderr(stderr):
            code = hook_guard.main(["hook_guard.py"])
    except BaseException:  # noqa: BLE001 - __main__ maps these to BLOCK
        return hook_guard.BLOCK, stderr.getvalue()
    return code, stderr.getvalue()


def _receipts_path(sentinel: Path, session_id: str = "abc12345") -> Path:
    # ~/.devin/sec-review/receipts/<session_id>.jsonl — mirrors
    # hook_guard._record_receipt: SENTINEL.parent / "sec-review" / "receipts".
    return sentinel.parent / "sec-review" / "receipts" / f"{session_id}.jsonl"


def _read_receipts(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ------------------------------------------------------- hook_guard: receipts


def test_receipt_written_for_enforced_call() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        data = _write_sentinel(sentinel)
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            inside = Path(data["work_dir"]) / "ok.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(inside)},
                "session_id": "platform-session-1",
            })
            assert code == 0, code
            receipts = _read_receipts(_receipts_path(sentinel))
            assert len(receipts) == 1, receipts
            r = receipts[0]
            assert r["session_id"] == "abc12345"          # sentinel token
            assert r["platform_session_id"] == "platform-session-1"
            assert r["tool_name"] == "write"
            assert r["decision"] == "allow"
            assert r["path"] == str(inside)
            assert r["ts"]
        finally:
            hook_guard.SENTINEL = old


def test_receipt_records_block_decision() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(sentinel)
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "edit",
                "tool_input": {"file_path": str(outside)},
                "session_id": "platform-session-1",
            })
            assert code == 2, code
            receipts = _read_receipts(_receipts_path(sentinel))
            assert len(receipts) == 1
            assert receipts[0]["decision"] == "block"
            assert receipts[0]["tool_name"] == "edit"
        finally:
            hook_guard.SENTINEL = old


def test_no_receipt_when_sentinel_absent() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel  # does not exist
        try:
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(Path(td) / "x.txt")},
                "session_id": "platform-session-1",
            })
            assert code == 0
            assert not _receipts_path(sentinel).exists()
        finally:
            hook_guard.SENTINEL = old


def test_no_receipt_without_payload_session_id() -> None:
    """Payloads lacking session_id are still enforced but leave no receipt —
    this is what keeps preflight's own hook-test probes (which omit
    session_id) from satisfying the runtime guard probe."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(sentinel)
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(outside)},
                # no session_id — like preflight's hook-test payloads
            })
            assert code == 2, "enforcement must still apply without session_id"
            assert not _receipts_path(sentinel).exists()
        finally:
            hook_guard.SENTINEL = old


def test_receipt_failure_never_changes_decision() -> None:
    """If the receipts directory cannot be written (e.g. a file sits where
    the directory should be), the guard's allow/block decision is
    unchanged — receipts are telemetry, not part of containment."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        data = _write_sentinel(sentinel)
        # Occupy the receipts path with a regular file so mkdir/open fails.
        blocker = sentinel.parent / "sec-review" / "receipts"
        blocker.parent.mkdir(parents=True, exist_ok=True)
        blocker.write_text("not a directory", encoding="utf-8")
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            inside = Path(data["work_dir"]) / "ok.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(inside)},
                "session_id": "platform-session-1",
            })
            assert code == 0, code
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(outside)},
                "session_id": "platform-session-1",
            })
            assert code == 2, code
        finally:
            hook_guard.SENTINEL = old


def test_selftest_leaves_no_receipts() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            code = hook_guard.selftest()
            assert code == 0, code
            assert not (sentinel.parent / "sec-review" / "receipts").exists()
        finally:
            hook_guard.SENTINEL = old


# ------------------------------------------------- hook_guard: sentinel liveness


def test_dead_pid_does_not_disarm_guard() -> None:
    """Regression: preflight wrote its own (one-shot) PID into the sentinel,
    so the liveness check treated every armed sentinel as absent and the
    guard never enforced. A dead pid must no longer matter — TTL and
    SessionEnd cleanup own orphan reaping now."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(sentinel, pid=999999)  # certainly dead
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(outside)},
            })
            assert code == 2, "dead pid must not inert an otherwise-valid sentinel"
        finally:
            hook_guard.SENTINEL = old


def test_expired_ttl_treated_as_absent() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(sentinel, started=_fresh_started(hours_ago=5),
                        ttl_seconds=3600)
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(outside)},
            })
            assert code == 0, "expired sentinel must be inert"
        finally:
            hook_guard.SENTINEL = old


def test_stale_started_fresh_activity_stays_armed() -> None:
    """The TTL bounds inactivity, not session age: a review older than
    ttl_seconds whose hooks keep firing must stay armed — this was the
    silent mid-run disarm (#22)."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(
            sentinel,
            started=_fresh_started(hours_ago=6),   # beyond 4h ttl
            last_activity=_fresh_started(hours_ago=0.01),
            ttl_seconds=14400,
        )
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            inside = Path(json.loads(sentinel.read_text())["work_dir"]) / "ok.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(inside)},
            })
            assert code == 0, "fresh last_activity must keep a long review armed"
        finally:
            hook_guard.SENTINEL = old


def test_fresh_started_stale_activity_treated_as_absent() -> None:
    """Symmetric case: a sentinel whose last hook activity is older than
    ttl_seconds is dead even if started looks fresh — inactivity expiry."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(
            sentinel,
            started=_fresh_started(hours_ago=0.01),
            last_activity=_fresh_started(hours_ago=5),
            ttl_seconds=3600,
        )
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            outside = Path(td) / "evil.txt"
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(outside)},
            })
            assert code == 0, "stale last_activity must expire the sentinel"
        finally:
            hook_guard.SENTINEL = old


def test_activity_refresh_is_throttled() -> None:
    """_touch_activity rewrites last_activity only when it is stale —
    bounded churn, and the rewrite preserves every other sentinel field."""
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        data = _write_sentinel(
            sentinel,
            started=_fresh_started(hours_ago=1),
            last_activity=_fresh_started(hours_ago=1),
        )
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            prior_activity = data["last_activity"]  # _touch mutates the dict
            hook_guard._touch_activity(data)
            after = json.loads(sentinel.read_text())
            # 1h-stale last_activity exceeds the 60s throttle -> refreshed.
            assert after.get("last_activity") != prior_activity
            assert after["session_id"] == "abc12345"
            assert after["work_dir"] == data["work_dir"]
            # Immediate second call: fresh last_activity -> no rewrite.
            hook_guard._touch_activity(after)
            assert json.loads(sentinel.read_text())["last_activity"] == \
                after["last_activity"]
        finally:
            hook_guard.SENTINEL = old


def test_unparseable_sentinel_fails_closed() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        sentinel.parent.mkdir(parents=True, exist_ok=True)
        sentinel.write_text("{not json", encoding="utf-8")
        old = hook_guard.SENTINEL
        hook_guard.SENTINEL = sentinel
        try:
            code, _ = _run_guard({
                "tool_name": "write",
                "tool_input": {"file_path": str(Path(td) / "x.txt")},
            })
            assert code == 2, "corrupt sentinel must fail closed"
        finally:
            hook_guard.SENTINEL = old


# ------------------------------------------- preflight: matcher coverage


def _write_hooks(path: Path, matchers: list[str]) -> None:
    doc = {"PreToolUse": [
        {"matcher": m,
         "hooks": [{"type": "command",
                    "command": "python -c \"pass\""}]}
        for m in matchers
    ]}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_coverage_ok_for_shipped_hooks_json() -> None:
    """The plugin's own hooks.json must cover all four write tools —
    this is the static pre-filter the runtime probe relies on."""
    problems = preflight.check_write_tool_coverage(
        REPO_ROOT / "plugin" / "hooks.json")
    assert problems == [], problems


def test_coverage_flags_missing_write_tool() -> None:
    with tempfile.TemporaryDirectory() as td:
        hooks = Path(td) / "hooks.json"
        # covers write only — edit, apply_patch and notebook_edit would
        # bypass the guard
        _write_hooks(hooks, ["^(write)$"])
        problems = preflight.check_write_tool_coverage(hooks)
        assert len(problems) == 3, problems
        assert any("'edit'" in p for p in problems), problems
        assert any("'apply_patch'" in p for p in problems), problems
        assert any("'notebook_edit'" in p for p in problems), problems


def test_coverage_flags_no_pretooluse_entries() -> None:
    with tempfile.TemporaryDirectory() as td:
        hooks = Path(td) / "hooks.json"
        hooks.write_text(json.dumps({"SessionEnd": []}), encoding="utf-8")
        problems = preflight.check_write_tool_coverage(hooks)
        assert problems and "PreToolUse" in problems[0], problems


def test_coverage_flags_non_list_pretooluse() -> None:
    """A malformed hooks.json (PreToolUse not a list) must produce a clean
    problem, not an AttributeError crash."""
    with tempfile.TemporaryDirectory() as td:
        hooks = Path(td) / "hooks.json"
        hooks.write_text(json.dumps({"PreToolUse": {"matcher": "write"}}),
                         encoding="utf-8")
        problems = preflight.check_write_tool_coverage(hooks)
        assert problems and "PreToolUse" in problems[0], problems


def test_coverage_reports_unreadable_hooks() -> None:
    with tempfile.TemporaryDirectory() as td:
        hooks = Path(td) / "hooks.json"
        hooks.write_text("{bad", encoding="utf-8")
        problems = preflight.check_write_tool_coverage(hooks)
        assert len(problems) == 1 and "cannot read" in problems[0], problems


def test_coverage_uses_regex_search_not_substring() -> None:
    """A matcher that merely contains the substring 'write' inside a
    larger token must not count — coverage is a regex search per tool."""
    with tempfile.TemporaryDirectory() as td:
        hooks = Path(td) / "hooks.json"
        _write_hooks(hooks, ["^overwrite$"])
        problems = preflight.check_write_tool_coverage(hooks)
        assert len(problems) == len(preflight.WRITE_TOOL_NAMES), problems


# ------------------------------------------------ sec_review: probe verdict


def _probe_fixture(td: str) -> tuple[Path, Path]:
    """Return (sentinel_path, receipts_path) for a fresh armed-looking setup."""
    base = Path(td)
    sentinel = base / ".devin" / "sec-review-active.json"
    _write_sentinel(sentinel)
    receipts = _receipts_path(sentinel)
    receipts.parent.mkdir(parents=True, exist_ok=True)
    return sentinel, receipts


def test_verdict_armed() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel, receipts = _probe_fixture(td)
        receipts.write_text('{"decision": "allow"}\n', encoding="utf-8")
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "armed", v


def test_verdict_inconclusive_without_receipt() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel, receipts = _probe_fixture(td)
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "inconclusive", v


def test_verdict_inconclusive_on_empty_receipt_file() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel, receipts = _probe_fixture(td)
        receipts.write_text("", encoding="utf-8")
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "inconclusive", v


def test_verdict_unarmed_when_sentinel_missing() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        receipts = _receipts_path(sentinel)
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "unarmed", v


def test_verdict_unarmed_on_session_mismatch() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel, receipts = _probe_fixture(td)
        receipts.write_text('{"decision": "allow"}\n', encoding="utf-8")
        v = sec_review._guard_probe_verdict(sentinel, receipts, "other999")
        assert v["verdict"] == "unarmed", v


def test_verdict_unarmed_on_expired_sentinel() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        _write_sentinel(sentinel, started=_fresh_started(hours_ago=5),
                        ttl_seconds=3600)
        receipts = _receipts_path(sentinel)
        receipts.parent.mkdir(parents=True, exist_ok=True)
        receipts.write_text('{"decision": "allow"}\n', encoding="utf-8")
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "unarmed", v


def test_verdict_unarmed_on_corrupt_sentinel() -> None:
    with tempfile.TemporaryDirectory() as td:
        sentinel = Path(td) / ".devin" / "sec-review-active.json"
        sentinel.parent.mkdir(parents=True, exist_ok=True)
        sentinel.write_text("{bad", encoding="utf-8")
        receipts = _receipts_path(sentinel)
        v = sec_review._guard_probe_verdict(sentinel, receipts, "abc12345")
        assert v["verdict"] == "unarmed", v


# ------------------------------------------------- driver probe step (flow)

sys.path.insert(0, str(REPO_ROOT / "tests"))
import test_sec_review_driver as drv  # noqa: E402

_run_cli = drv._run_cli


def _walk_past_probe(work_dir: Path, simulate_guard: bool):
    """Walk run_script actions until the guard probe resolves. Returns
    (terminal_or_blocking_action, seen_ids). ``simulate_guard`` is passed to
    the harness per action: True writes the sentinel (preflight) and hook
    receipts (capture_stdout writes); False writes neither — letting a test
    produce the "sentinel armed but platform never dispatched a hook"
    inconclusive case."""
    seen: list[str] = []
    action = None
    for _ in range(40):
        if action is None:
            _, action = _run_cli(["next", "--work-dir", str(work_dir)])
        if action["action"] in ("done", "abort"):
            return action, seen
        if action["id"] == "scout":
            # probe resolved and the pipeline advanced past it
            return action, seen
        aid = action["id"]
        seen.append(aid)
        if action["action"] != "run_script":
            return action, seen  # unexpected kind — bail with what we have
        guard = simulate_guard or aid == "preflight"
        dones = drv._execute(action, work_dir, simulate_guard=guard)
        _, action = drv._finish(dones, work_dir, action)
    return action, seen


def test_driver_aborts_when_guard_unverifiable() -> None:
    """Sentinel armed but no hook receipt ever appears -> after the one-shot
    arm action the driver must abort with a clear error, not run unguarded."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0 and action["action"] == "run_script", action
        work_dir = repo / ".devin" / "sec-review" / ".work"

        # preflight leaves a sentinel; nothing ever receipts (hooks dead)
        action, seen = _walk_past_probe(work_dir, simulate_guard=False)
        assert "guard_probe_arm" in seen, seen
        assert action["action"] == "abort", (action, seen)
        assert action["id"] == "guard_probe", action
        text = " ".join(str(e) for e in action.get("errors", []))
        assert "guard" in text.lower(), action["errors"]
        probe_json = work_dir / "guard-probe.json"
        assert probe_json.is_file(), "probe verdict artifact missing"
        verdict = json.loads(probe_json.read_text(encoding="utf-8"))
        assert verdict["verdict"] == "inconclusive", verdict


def test_driver_abort_is_terminal() -> None:
    """Once the probe refuses, a later `next` must re-issue the abort —
    never silently continue past a probe that already said no."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0 and action["action"] == "run_script", action
        work_dir = repo / ".devin" / "sec-review" / ".work"

        action, _ = _walk_past_probe(work_dir, simulate_guard=False)
        assert action["action"] == "abort" and action["id"] == "guard_probe"

        # a stray `next` (agent retrying, or a confused resume) must not
        # walk past the refusal
        _, again = _run_cli(["next", "--work-dir", str(work_dir)])
        assert again["action"] == "abort", again
        assert again["id"] == "guard_probe", again


def test_driver_aborts_immediately_when_sentinel_missing() -> None:
    """No sentinel at all is a determined-negative: abort without spending
    the arm action."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0 and action["action"] == "run_script", action
        work_dir = repo / ".devin" / "sec-review" / ".work"

        # execute preflight WITHOUT the sentinel simulation, and keep
        # simulate_guard off everywhere -> unarmed verdict -> immediate abort
        seen: list[str] = []
        for _ in range(10):
            if action["action"] in ("done", "abort"):
                break
            seen.append(action["id"])
            dones = drv._execute(action, work_dir, simulate_guard=False)
            _, action = drv._finish(dones, work_dir, action)
        assert action["action"] == "abort", (action, seen)
        assert action["id"] == "guard_probe", action
        assert "guard_probe_arm" not in seen, seen
        probe_json = work_dir / "guard-probe.json"
        assert probe_json.is_file(), "probe verdict artifact missing"
        verdict = json.loads(probe_json.read_text(encoding="utf-8"))
        assert verdict["verdict"] == "unarmed", verdict


def test_driver_passes_probe_when_receipt_present() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
        code, action = _run_cli(["init", "--repo", str(repo)])
        assert code == 0 and action["action"] == "run_script", action
        work_dir = repo / ".devin" / "sec-review" / ".work"

        action, seen = _walk_past_probe(work_dir, simulate_guard=True)
        assert action["id"] == "scout", (action, seen)
        state = sec_review._load_state(work_dir)
        assert "guard_probe" in state["done"], state["done"]
        probe_json = work_dir / "guard-probe.json"
        assert probe_json.is_file(), "probe verdict artifact missing"
        verdict = json.loads(probe_json.read_text(encoding="utf-8"))
        assert verdict["verdict"] == "armed", verdict


def main() -> int:
    tests = [
        test_receipt_written_for_enforced_call,
        test_receipt_records_block_decision,
        test_no_receipt_when_sentinel_absent,
        test_no_receipt_without_payload_session_id,
        test_receipt_failure_never_changes_decision,
        test_selftest_leaves_no_receipts,
        test_dead_pid_does_not_disarm_guard,
        test_expired_ttl_treated_as_absent,
        test_stale_started_fresh_activity_stays_armed,
        test_fresh_started_stale_activity_treated_as_absent,
        test_activity_refresh_is_throttled,
        test_unparseable_sentinel_fails_closed,
        test_coverage_ok_for_shipped_hooks_json,
        test_coverage_flags_missing_write_tool,
        test_coverage_flags_no_pretooluse_entries,
        test_coverage_flags_non_list_pretooluse,
        test_coverage_reports_unreadable_hooks,
        test_coverage_uses_regex_search_not_substring,
        test_verdict_armed,
        test_verdict_inconclusive_without_receipt,
        test_verdict_inconclusive_on_empty_receipt_file,
        test_verdict_unarmed_when_sentinel_missing,
        test_verdict_unarmed_on_session_mismatch,
        test_verdict_unarmed_on_expired_sentinel,
        test_verdict_unarmed_on_corrupt_sentinel,
        test_driver_aborts_when_guard_unverifiable,
        test_driver_abort_is_terminal,
        test_driver_aborts_immediately_when_sentinel_missing,
        test_driver_passes_probe_when_receipt_present,
    ]
    failures = 0
    for t in tests:
        try:
            t()
            print(f"[PASS] {t.__name__}")
        except AssertionError as exc:
            failures += 1
            print(f"[FAIL] {t.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            import traceback
            traceback.print_exc()
            print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
