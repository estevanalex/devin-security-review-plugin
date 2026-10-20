#!/usr/bin/env python3
"""Fail-closed PreToolUse write guard for the security-architecture-review plugin.

Usage:  hook_guard.py              (hook JSON on stdin)
        hook_guard.py --selftest    (no stdin; verifies the guard works)

Exit codes
----------
0   allow the tool call            (or: selftest passed)
2   BLOCK the tool call            (Devin blocks on exit code 2 specifically)
3   selftest failed                (distinct from 2 so a failed selftest is
                                    never mistaken for a blocked tool call)

Fail-closed contract
--------------------
Every write-check failure path exits 2: unparseable stdin, missing fields, unexpected
exceptions, or a write outside the allowed roots. A guardrail that permits an
action it could not evaluate is a defect, not a degradation (OUT-11).

Non-write tool names are allowed: this guard enforces only the write containment
rule; it no longer restricts `exec` or `webfetch`.

The interpreter-missing case cannot be handled inside this script -- if Python is
absent the script never runs, and the shell reports a command-not-found code that
is not 2, so the tool call proceeds. Shell control flow cannot portably fix this:
a `|| exit 2` terminal is correct in bash but collapses a genuine exit 2 into 1
under PowerShell, which would break blocking on Windows entirely. See
decisions.md.

That gap is closed at the orchestration level instead: the `review` skill runs
`--selftest` before any subagent starts and refuses to proceed if the guard
cannot block. No review runs without a working guard.

Session scoping
---------------
Devin's PreToolUse payload carries `tool_name`, `tool_input`, `session_id`,
`cwd`, `permission_mode`, and `hook_event_name`, but no agent identity, so a
hook cannot tell the review subagents apart from the main agent. Enforcing
unconditionally would restrict every unrelated write in any session in the
repository.

The guard is therefore gated on a sentinel file written by the orchestrator at
the start of a review and removed at the end:

    ~/.devin/sec-review-active.json
    {"ns_dir": "<repo>/.devin/sec-review", "work_dir": "...", "output_dir": "...",
     "repo_path": "...", "plugin_root": "...", "started": "..."}

No sentinel  -> no review in progress -> allow (the guard is inert).
Sentinel     -> enforce the write containment rule, fail closed.

Write scope
-----------
Everything the plugin owns lives under one namespace directory,
`<repo>/.devin/sec-review/` (`ns_dir`): the report, findings.json, the work
directory, and the user-owned baseline and DFD corrections manifest.

That makes the write rule a single containment test. Devin's own configuration --
`.devin/hooks.v1.json`, `.devin/rules/`, `.devin/config.json` -- sits outside the
namespace by construction, so no denylist is needed to protect it. A review that
could rewrite the project hooks file could disable this guard, and the namespace
removes that possibility without anyone having to maintain a list of what to
exclude.

`work_dir` and `output_dir` are named separately because `--out` may place them
outside the repository.

The sentinel lives outside every allowed write root, so a subagent restricted by
this guard cannot write to it to disable the guard.
"""

import ctypes
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

SENTINEL = Path.home() / ".devin" / "sec-review-active.json"

ALLOW, BLOCK = 0, 2


def _block(reason: str) -> int:
    # stderr is surfaced to the agent, so say why.
    print(f"[sec-review guard] BLOCKED: {reason}", file=sys.stderr)
    return BLOCK


def _pid_is_alive(pid: int) -> bool:
    """Return True if the process with the given PID is still running.

    os.kill(pid, 0) is non-blocking on POSIX, but on Windows it waits for the
    target process to exit when the PID is not the current process. That deadlocks
    the guard: the parent preflight process waits for the guard, while the guard
    waits for preflight to exit. Use a Windows API call that checks exit status
    without blocking instead.
    """
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    kernel32 = ctypes.windll.kernel32
    # PROCESS_QUERY_LIMITED_INFORMATION is enough for GetExitCodeProcess and is
    # available for processes that deny SYNCHRONIZE access.
    QUERY_LIMITED_INFORMATION = 0x00001000
    STILL_ACTIVE = 259

    h = kernel32.OpenProcess(QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        # If we are denied access, the process exists; any other error means the
        # PID is invalid.
        return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED
    try:
        exit_code = ctypes.c_ulong()
        if kernel32.GetExitCodeProcess(h, ctypes.byref(exit_code)):
            return exit_code.value == STILL_ACTIVE
        return False
    finally:
        kernel32.CloseHandle(h)


def _load_sentinel():
    """Return the sentinel dict, or None when no review is in progress.

    A sentinel that exists but cannot be parsed is treated as an error, not as
    'no review' -- otherwise corrupting the file would disable the guard.

    A sentinel is also treated as absent (return None) when:
    - The TTL has expired (started + ttl_seconds < now): the session crashed or
      was abandoned without cleanup. Activating the guard on a stale session would
      block unrelated writes indefinitely.
    - The owning PID is dead: the preflight process no longer exists, which means
      the session is not active. An orphaned sentinel from a previous crash would
      otherwise block writes in the next session that happens to use the same repo.

    Both checks fail-open (return None rather than error) so that an expired or
    orphaned sentinel does not become a permanent write lock. The strict (fail-
    closed) path is reserved for actual parse failures, which are the only case
    where ignoring the sentinel would be a security regression.
    """
    if not SENTINEL.is_file():
        return None
    raw = SENTINEL.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("sentinel is not a JSON object")

    # TTL check
    ttl = data.get("ttl_seconds")
    started_str = data.get("started")
    if ttl is not None and started_str:
        try:
            started_dt = datetime.fromisoformat(started_str.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - started_dt).total_seconds()
            if age > ttl:
                # Expired sentinel — treat as absent (fail-open)
                print(
                    f"[sec-review guard] sentinel expired after {age:.0f}s (ttl={ttl}s); "
                    "treating as absent",
                    file=sys.stderr,
                )
                return None
        except (ValueError, TypeError):
            pass  # Unparseable started field — ignore TTL check, continue

    # PID check
    pid = data.get("pid")
    if pid is not None:
        try:
            if not _pid_is_alive(int(pid)):
                print(
                    f"[sec-review guard] sentinel PID {pid} is no longer alive; "
                    "treating as absent",
                    file=sys.stderr,
                )
                return None
        except (ValueError, TypeError):
            pass  # Unparseable PID — ignore PID check, continue

    return data


def _norm(p: str) -> str:
    """Absolute, symlink-free, case-folded path for containment comparison."""
    resolved = Path(os.path.expanduser(p)).resolve(strict=False)
    return os.path.normcase(str(resolved))


def _is_within(child: str, parent: str) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


def check_write(tool_input: dict, sentinel: dict) -> int:
    """Allow writes only inside the review's own directories."""
    path = (
        tool_input.get("file_path")
        or tool_input.get("path")
        or tool_input.get("notebook_path")
    )
    if not path or not isinstance(path, str):
        return _block("write/edit called with no parsable file path")

    roots = [
        sentinel[k]
        for k in ("ns_dir", "work_dir", "output_dir")
        if sentinel.get(k)
    ]
    for extra in sentinel.get("extra_write_roots") or []:
        roots.append(extra)
    if not roots:
        return _block("sentinel names no allowed write roots")

    for root in roots:
        if _is_within(path, root):
            return ALLOW

    return _block(
        f"write to '{path}' is outside the review directories "
        f"({', '.join(roots)}). This plugin performs static analysis only and must "
        f"never modify anything outside its own namespace -- record it as a finding "
        f"with a citation instead of editing."
    )


def selftest() -> int:
    """Verify the guard actually blocks. Exit 0 if healthy, 3 if not."""
    import tempfile

    failures = []
    saved = SENTINEL.read_text(encoding="utf-8") if SENTINEL.is_file() else None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            devin = os.path.join(repo, ".devin")
            ns = os.path.join(devin, "sec-review")
            allowed = os.path.join(ns, ".work")
            os.makedirs(allowed, exist_ok=True)
            SENTINEL.parent.mkdir(parents=True, exist_ok=True)
            SENTINEL.write_text(
                json.dumps({
                    "ns_dir": ns,
                    "work_dir": allowed,
                    "output_dir": allowed,
                }),
                encoding="utf-8",
            )
            full = {
                "ns_dir": ns,
                "work_dir": allowed,
                "output_dir": allowed,
            }

            cases = [
                ("block write outside allowed roots", check_write,
                 ({"file_path": os.path.join(tmp, "outside.txt")},
                  {"work_dir": allowed, "output_dir": allowed}), BLOCK),
                ("allow write inside allowed root", check_write,
                 ({"file_path": os.path.join(allowed, "report.md")},
                  {"work_dir": allowed, "output_dir": allowed}), ALLOW),
                ("block path traversal", check_write,
                 ({"file_path": os.path.join(allowed, "..", "escape.txt")},
                  {"work_dir": allowed, "output_dir": allowed}), BLOCK),
                ("allow report in namespace", check_write,
                 ({"file_path": os.path.join(ns, "security-review-20260818.md")},
                  full), ALLOW),
                ("allow user-owned baseline in namespace", check_write,
                 ({"file_path": os.path.join(ns, "baseline.json")}, full), ALLOW),
                ("allow DFD corrections in namespace", check_write,
                 ({"file_path": os.path.join(ns, "dfd-corrections.md")}, full), ALLOW),
                ("block .devin/hooks.v1.json", check_write,
                 ({"file_path": os.path.join(devin, "hooks.v1.json")}, full), BLOCK),
                ("block .devin/rules/", check_write,
                 ({"file_path": os.path.join(devin, "rules", "always.md")}, full), BLOCK),
                ("block .devin/config.json", check_write,
                 ({"file_path": os.path.join(devin, "config.json")}, full), BLOCK),
                ("block sibling .devin dir", check_write,
                 ({"file_path": os.path.join(devin, "other-tool", "x.json")}, full), BLOCK),
                ("block repo source with ns_dir set", check_write,
                 ({"file_path": os.path.join(repo, "src", "Program.cs")}, full), BLOCK),
                ("block traversal out of the namespace", check_write,
                 ({"file_path": os.path.join(ns, "..", "..", "src", "Evil.cs")}, full), BLOCK),
                ("block namespace-prefix sibling", check_write,
                 ({"file_path": os.path.join(devin, "sec-review-evil", "x.md")}, full), BLOCK),
            ]

            devnull = open(os.devnull, "w")
            real_stderr, sys.stderr = sys.stderr, devnull
            try:
                for name, fn, args, expected in cases:
                    try:
                        got = fn(*args)
                    except BaseException as exc:  # noqa: BLE001
                        failures.append(f"{name}: raised {type(exc).__name__}")
                        continue
                    if got != expected:
                        failures.append(
                            f"{name}: expected {expected}, got {got}"
                        )
            finally:
                sys.stderr = real_stderr
                devnull.close()
    finally:
        try:
            if saved is None:
                SENTINEL.unlink(missing_ok=True)
            else:
                SENTINEL.write_text(saved, encoding="utf-8")
        except OSError as exc:
            failures.append(f"could not restore sentinel state: {exc}")

    if failures:
        print("SELFTEST FAILED", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 3

    print("SELFTEST PASSED")
    return ALLOW


def main(argv) -> int:
    if len(argv) == 2 and argv[1] == "--selftest":
        return selftest()

    raw = sys.stdin.read()
    if not raw.strip():
        return _block("empty hook payload on stdin")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _block(f"hook payload is not valid JSON: {exc}")
    if not isinstance(payload, dict):
        return _block("hook payload is not a JSON object")

    tool_name = payload.get("tool_name")
    if not tool_name or not isinstance(tool_name, str):
        return _block("hook payload has no tool_name")

    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        return _block("tool_input is not a JSON object")

    sentinel = _load_sentinel()
    if sentinel is None:
        # No review in progress: the guard is inert by design.
        return ALLOW

    if tool_name in ("write", "edit", "notebook_edit"):
        return check_write(tool_input, sentinel)

    # This guard only restricts writes. All other tool names are allowed.
    return ALLOW


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - fail closed on anything
        print(
            f"[sec-review guard] BLOCKED: guard failed to evaluate "
            f"({type(exc).__name__}: {exc})",
            file=sys.stderr,
        )
        sys.exit(BLOCK)
