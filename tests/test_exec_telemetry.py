#!/usr/bin/env python3
"""Regression test for exec-call telemetry (ticket #10 / ROADMAP W3.2).

Every report's Coverage and Limitations must disclose how many ``exec``
tool calls the review session observed — or state explicitly that the
count is unavailable on this surface — while noting that exec calls are
counted-and-disclosed only, never blocked, and that target-code execution
is instruction-bound rather than mechanically enforced.

Asserts:

1. ``exec_telemetry.py`` appends one JSON line per observed exec call to
   the telemetry log while the review sentinel is armed, and always exits
   0 — counting is disclose-only and must never block a tool call.
2. ``finalize_report.py`` counts the log and inserts the canonical
   disclosure paragraph at the end of ``### Coverage and Limitations`` in
   ``appendix.md`` — count variant when events exist, explicit
   "unavailable" variant when the file is missing or empty — idempotently
   refreshing the count on re-assembly.
3. ``validate_report.py`` fails a report whose Coverage and Limitations
   subsection lacks the exec-call disclosure, the count-or-unavailable
   statement, or the instruction-bound boundary note.

Usage
-----
    python tests/test_exec_telemetry.py
"""

import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import exec_telemetry  # noqa: E402
import finalize_report  # noqa: E402
import validate_report as vr  # noqa: E402


# ---------------------------------------------------------------------------
# exec_telemetry.py — the PreToolUse exec counter
# ---------------------------------------------------------------------------

def _run_telemetry(stdin_text: str, sentinel_path: Path | None,
                   log_path: Path) -> tuple[int, list[dict]]:
    """Invoke exec_telemetry.main() with a patched sentinel and log path.

    Returns (exit_code, parsed log lines)."""
    saved_sentinel = exec_telemetry.SENTINEL
    saved_log = exec_telemetry.EXEC_CALLS_LOG
    saved_stdin = sys.stdin
    try:
        if sentinel_path is not None:
            exec_telemetry.SENTINEL = sentinel_path
        else:
            exec_telemetry.SENTINEL = Path(tempfile.gettempdir()) / "no-such-sentinel.json"
        exec_telemetry.EXEC_CALLS_LOG = log_path
        sys.stdin = io.StringIO(stdin_text)
        code = exec_telemetry.main()
    finally:
        exec_telemetry.SENTINEL = saved_sentinel
        exec_telemetry.EXEC_CALLS_LOG = saved_log
        sys.stdin = saved_stdin
    lines = []
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                lines.append(json.loads(line))
    return code, lines


def test_hook_counts_only_while_armed(tmp: Path) -> None:
    sentinel = tmp / "sec-review-active.json"
    sentinel.write_text(json.dumps({"work_dir": str(tmp / "work"),
                                    "session_id": "abc12345"}),
                        encoding="utf-8")
    log = tmp / "exec-calls.log"
    payload = json.dumps({"tool_name": "exec",
                          "tool_input": {"command": "python x.py"}})

    code, lines = _run_telemetry(payload, sentinel, log)
    assert code == 0, f"telemetry hook must always exit 0, got {code}"
    assert len(lines) == 1 and "ts" in lines[0], lines

    code, lines = _run_telemetry(payload, sentinel, log)
    assert code == 0 and len(lines) == 2, lines

    # Sentinel removed -> review over -> no more counting, still exit 0.
    sentinel.unlink()
    code, lines = _run_telemetry(payload, sentinel, log)
    assert code == 0 and len(lines) == 2, lines

    # Expired sentinel (TTL elapsed) -> treated as not armed -> no counting.
    sentinel.write_text(json.dumps({
        "work_dir": str(tmp / "work"),
        "started": "2020-01-01T00:00:00+00:00",
        "ttl_seconds": 60,
    }), encoding="utf-8")
    code, lines = _run_telemetry(payload, sentinel, log)
    assert code == 0 and len(lines) == 2, lines


def test_hook_classifies_commands(tmp: Path) -> None:
    """Each logged event carries program + kind so the report can say what
    KIND of exec calls ran — without recording command text (which may
    carry secrets)."""
    sentinel = tmp / "sec-review-active.json"
    sentinel.write_text(json.dumps({"work_dir": str(tmp / "work"),
                                    "session_id": "abc12345"}),
                        encoding="utf-8")
    log = tmp / "exec-calls.log"
    cases = [
        ("git status", "git", "other"),
        ("git clone https://example.invalid/x", "git", "network"),
        ("curl -s https://example.invalid", "curl", "network"),
        ("npm install lodash", "npm", "network"),
        ("npm test", "npm", "build-or-run"),
        ("python plugin/scripts/x.py", "python", "other"),
        ("make build", "make", "build-or-run"),
        ("sudo FOO=1 git fetch origin", "git", "network"),
        # Compound command: strongest segment wins the classification.
        ("git status; make build", "git", "build-or-run"),
        # `cd`/wrapper prefixes must never become the reported program --
        # the meaningful invoked program wins across segments.
        ("cd repo && npm install", "npm", "network"),
        ("cd /srv/repo && git status", "git", "other"),
        ("cd repo && npm test", "npm", "build-or-run"),
        ("pushd app && make build", "make", "build-or-run"),
        ("timeout 30 curl https://example.invalid", "curl", "network"),
        ("timeout -k 5 10 node server.js", "node", "build-or-run"),
        ("sudo -u root git status", "git", "other"),
        ("env FOO=1 timeout 5 npm test", "npm", "build-or-run"),
        ('cd "my dir" && git status', "git", "other"),
        ("cd repo && ./deploy.sh", "deploy.sh", "other"),
        # A bare `cd` with nothing else invoked reports `cd` honestly.
        ("cd repo", "cd", "other"),
        # Arguments and secrets are never recorded: only the program
        # basename lands in the log, never the path or the flag value.
        ("cd secret-dir && npm run build -- --token abc123", "npm", "build-or-run"),
    ]
    for cmd, want_prog, want_kind in cases:
        payload = json.dumps({"tool_name": "exec",
                              "tool_input": {"command": cmd}})
        code, lines = _run_telemetry(payload, sentinel, log)
        assert code == 0, (cmd, code)
        ev = lines[-1]
        assert ev.get("program") == want_prog, (cmd, ev)
        assert ev.get("kind") == want_kind, (cmd, ev)

    # No command field at all -> still counted, honestly unclassified.
    code, lines = _run_telemetry(
        json.dumps({"tool_name": "exec"}), sentinel, log)
    assert code == 0 and lines[-1].get("kind") == "unclassified", lines[-1]


def test_hook_never_blocks_on_bad_input(tmp: Path) -> None:
    sentinel = tmp / "sec-review-active.json"
    sentinel.write_text(json.dumps({"work_dir": str(tmp / "work")}),
                        encoding="utf-8")
    log = tmp / "exec-calls.log"
    for bad in ("", "not json", None):
        stdin_text = bad if isinstance(bad, str) else ""
        code, _ = _run_telemetry(stdin_text, sentinel, log)
        assert code == 0, f"exit {code} on stdin {bad!r}"
    # Unwritable log location must not change the exit code either.
    code, _ = _run_telemetry("{}", sentinel, tmp / "missing-dir" / "x.log")
    assert code == 0


# ---------------------------------------------------------------------------
# finalize_report.py — counting + mechanical insertion
# ---------------------------------------------------------------------------

def _appendix(with_coverage: bool = True) -> str:
    coverage = (
        "### Coverage and Limitations\n\n"
        "The content scan hit its sampled-mode cap; two coverage gaps "
        "were declared.\n\n"
        if with_coverage else ""
    )
    return (
        "## Appendix\n\n"
        "### Methodology\n\nProse.\n\n"
        f"{coverage}"
        "### Outstanding QA Defects\n\nQA gate passed.\n"
    )


def _insert_and_read(appendix_path: Path, log_path: Path) -> str:
    assert finalize_report._insert_exec_telemetry(appendix_path, log_path)
    return appendix_path.read_text(encoding="utf-8")


def test_finalize_counts_and_inserts(tmp: Path) -> None:
    appendix = tmp / "appendix.md"
    appendix.write_text(_appendix(), encoding="utf-8")
    log = tmp / "exec-calls.log"
    log.write_text('{"ts": "2026-11-07T01:00:00+00:00"}\n'
                   '{"ts": "2026-11-07T01:00:01+00:00"}\n'
                   '{"ts": "2026-11-07T01:00:02+00:00"}\n',
                   encoding="utf-8")

    text = _insert_and_read(appendix, log)
    assert "**Exec-call telemetry.**" in text
    assert "**3**" in text and "`exec` tool calls" in text
    # The fragment must land inside the Coverage and Limitations subsection,
    # before the next heading.
    cov = text.index("### Coverage and Limitations")
    frag = text.index("**Exec-call telemetry.**")
    nxt = text.index("### Outstanding QA Defects")
    assert cov < frag < nxt, (cov, frag, nxt)

    # Re-assembly refreshes the count instead of duplicating the fragment.
    log.write_text(log.read_text(encoding="utf-8") +
                   '{"ts": "2026-11-07T01:00:03+00:00"}\n', encoding="utf-8")
    text = _insert_and_read(appendix, log)
    assert text.count("**Exec-call telemetry.**") == 1
    assert "**4**" in text


def test_finalize_reports_classification_breakdown(tmp: Path) -> None:
    """The disclosure carries a heuristic breakdown: kind counts plus the
    most frequent program names — enough to distinguish `ls` from `curl`."""
    appendix = tmp / "appendix.md"
    appendix.write_text(_appendix(), encoding="utf-8")
    log = tmp / "exec-calls.log"
    log.write_text(
        '{"ts":"t","program":"python","kind":"other"}\n'
        '{"ts":"t","program":"git","kind":"other"}\n'
        '{"ts":"t","program":"curl","kind":"network"}\n'
        '{"ts":"t","program":"npm","kind":"build-or-run"}\n'
        '{"ts":"t"}\n',  # legacy/fieldless line -> unclassified
        encoding="utf-8")

    text = _insert_and_read(appendix, log)
    assert "**5**" in text
    assert "1 network-shaped" in text
    assert "1 build/tool" in text
    assert "2 other" in text
    assert "1 unclassified" in text
    assert "curl×1" in text and "python×1" in text


def test_finalize_unavailable_states(tmp: Path) -> None:
    appendix = tmp / "appendix.md"

    # Missing log -> explicit unavailable disclosure, never a fabricated count.
    appendix.write_text(_appendix(), encoding="utf-8")
    text = _insert_and_read(appendix, tmp / "absent.log")
    assert "unavailable" in text.lower()
    assert "instruction-bound" in text.lower()

    # Empty log (armed but zero events delivered) -> also unavailable.
    appendix.write_text(_appendix(), encoding="utf-8")
    empty = tmp / "empty.log"
    empty.write_text("", encoding="utf-8")
    text = _insert_and_read(appendix, empty)
    assert "unavailable" in text.lower()

    # No Coverage subsection -> insertion fails soft (validator catches it).
    appendix.write_text(_appendix(with_coverage=False), encoding="utf-8")
    assert not finalize_report._insert_exec_telemetry(appendix, tmp / "absent.log")


# ---------------------------------------------------------------------------
# validate_report.py — the Coverage and Limitations disclosure check
# ---------------------------------------------------------------------------

_COUNT_DISCLOSURE = (
    "**Exec-call telemetry.** The session's `PreToolUse` hook recorded "
    "**42** `exec` tool calls while this review was active. Exec calls "
    "are counted and disclosed, never blocked: target-code execution "
    "remains instruction-bound, not mechanically enforced."
)

_UNAVAILABLE_DISCLOSURE = (
    "**Exec-call telemetry.** The exec-call count is **unavailable on "
    "this surface** — no telemetry file was recorded for this run; the "
    "platform may not deliver `exec` events to hooks here. Exec calls "
    "are counted-and-disclosed only, never blocked: target-code "
    "execution remains instruction-bound, not mechanically enforced."
)


def _report_with_coverage(body: str) -> str:
    return (
        "# Security Architecture Review\n\n"
        "## Appendix\n\n"
        "### Coverage and Limitations\n\n"
        f"{body}\n\n"
        "### Outstanding QA Defects\n\n"
        "QA gate passed — no outstanding defects.\n"
    )


def _errors_for(text: str) -> list[str]:
    rep = vr.Report(text)
    rep.check_exec_telemetry_disclosure()
    return rep.errors


def test_validator_exec_disclosure() -> None:
    failures = []

    # Count variant and unavailable variant both satisfy the contract.
    if _errors_for(_report_with_coverage(_COUNT_DISCLOSURE)):
        failures.append("count disclosure rejected")
    if _errors_for(_report_with_coverage(_UNAVAILABLE_DISCLOSURE)):
        failures.append("unavailable disclosure rejected")

    # Missing exec telemetry entirely -> error.
    errors = _errors_for(_report_with_coverage(
        "The content scan hit its sampled-mode cap at 40,000 files."))
    if not errors:
        failures.append("expected an error when no exec disclosure exists")

    # A count with no instruction-bound boundary note -> error.
    errors = _errors_for(_report_with_coverage(
        "**Exec-call telemetry.** The session hook recorded **42** `exec` "
        "tool calls during this review."))
    if not errors:
        failures.append("expected an error when the boundary note is absent")

    # Boundary note but no count and no unavailable statement -> error.
    errors = _errors_for(_report_with_coverage(
        "Exec calls are instruction-bound, not mechanically enforced."))
    if not errors:
        failures.append("expected an error when count-or-unavailable is absent")

    # Wording outside Coverage and Limitations does not satisfy the contract.
    errors = _errors_for(
        "# Security Architecture Review\n\n"
        "## Executive Summary\n\n"
        f"{_COUNT_DISCLOSURE}\n\n"
        "## Appendix\n\n"
        "### Coverage and Limitations\n\n"
        "The content scan hit its sampled-mode cap.\n\n"
        "### Outstanding QA Defects\n\nQA gate passed.\n"
    )
    if not errors:
        failures.append("expected an error when the disclosure lives "
                        "outside Coverage and Limitations")

    if failures:
        for f in failures:
            print(f"  - {f}")
        return 1
    print("validator exec-disclosure cases: all passed")
    return 0


def main() -> int:
    failures = 0
    tests = [
        test_hook_counts_only_while_armed,
        test_hook_classifies_commands,
        test_hook_never_blocks_on_bad_input,
        test_finalize_counts_and_inserts,
        test_finalize_reports_classification_breakdown,
        test_finalize_unavailable_states,
    ]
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
    if test_validator_exec_disclosure() != 0:
        failures += 1
    print(f"\n{len(tests) + 1 - failures}/{len(tests) + 1} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
