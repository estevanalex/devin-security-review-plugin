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
action it could not evaluate is a defect, not a degradation.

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

Arming is verified, not assumed: while a review is active the guard appends a
receipt (``~/.devin/sec-review/receipts/<session_id>.jsonl``) for every
enforced tool call whose payload carries a platform ``session_id``, and the
driver aborts the run when no receipt appears after a guaranteed write — a
surface that never dispatches this hook (unsupported platform, Restricted
Mode, a matcher that misses the session's write tools) fails loudly instead
of running unguarded. Receipts are best-effort telemetry:
they never change an allow/block decision.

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

Orphan reaping is TTL- and cleanup-based: ``ttl_seconds`` bounds how long a
crashed review's sentinel can keep enforcing (default 4 h, after which it is
treated as absent), and the ``SessionEnd`` hook removes it on clean exits.
An earlier ``pid`` liveness check was removed -- it recorded the one-shot
``preflight.py`` PID, which is dead before the first review write, so it
inerted the guard for every run.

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

Two narrower rules sit inside the roots:

* **User-owned state is write-tool-protected.** `baseline.json`,
  `context.json` and `dfd-corrections.md` under `ns_dir` record human
  accountability (triage decisions, confirmed business context, DFD
  corrections). They are mutated only by their owning scripts
  (`record_decision.py`, `context_state.py`, the review driver) running
  under `exec`, never through the write tools — so this guard refuses
  `write`/`edit`/`notebook_edit` calls that target them. Without this,
  a subagent could rewrite or delete recorded triage decisions and
  silently suppress findings at the CI gate.
* **The namespace must stay inside the repository.** When the sentinel
  carries `repo_path`, `ns_dir` must resolve inside it. A committed
  symlink at `.devin/` or `.devin/sec-review` would otherwise relocate
  every permitted write outside the reviewed tree while the
  resolve-both-sides comparison still passes; this check fails closed
  on that shape. (`work_dir`/`output_dir` are exempt: `--out` legitimately
  places them outside the repo.)

The sentinel lives outside every allowed write root, so a subagent restricted by
this guard cannot write to it to disable the guard.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SENTINEL = Path.home() / ".devin" / "sec-review-active.json"

ALLOW, BLOCK = 0, 2


def _block(reason: str) -> int:
    # stderr is surfaced to the agent, so say why.
    print(f"[sec-review guard] BLOCKED: {reason}", file=sys.stderr)
    return BLOCK


def _load_sentinel():
    """Return the sentinel dict, or None when no review is in progress.

    A sentinel that exists but cannot be parsed is treated as an error, not as
    'no review' -- otherwise corrupting the file would disable the guard.

    A sentinel is also treated as absent (return None) when its TTL has
    expired — measured against ``last_activity`` (falling back to
    ``started`` for sentinels written before the field existed). The TTL
    bounds *inactivity*, not total session age: hooks stamp
    ``last_activity`` on each delivered call, so a long review stays armed
    while a crashed session still expires ``ttl_seconds`` after its last
    sign of life. Activating the guard on a stale session would block
    unrelated writes indefinitely.

    The TTL check fails open (returns None rather than error) so that an
    expired sentinel does not become a permanent write lock. The strict
    (fail-closed) path is reserved for actual parse failures, which are the
    only case where ignoring the sentinel would be a security regression.

    Orphan reaping note: an earlier revision also checked the sentinel's
    ``pid`` field, but it named the one-shot ``preflight.py`` process, which
    exits immediately -- so the check disarmed the guard for every review.
    TTL expiry plus the SessionEnd cleanup hook now own orphan reaping; a
    crashed review can confine writes for at most ``ttl_seconds`` past its
    last activity and the block message names the sentinel to remove.
    """
    if not SENTINEL.is_file():
        return None
    raw = SENTINEL.read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("sentinel is not a JSON object")

    # TTL check — inactivity-bounded (see docstring).
    ttl = data.get("ttl_seconds")
    activity_str = data.get("last_activity") or data.get("started")
    if ttl is not None and activity_str:
        try:
            activity_dt = datetime.fromisoformat(
                str(activity_str).replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - activity_dt).total_seconds()
            if age > ttl:
                # Expired sentinel — treat as absent (fail-open)
                print(
                    f"[sec-review guard] sentinel inactive for {age:.0f}s "
                    f"(ttl={ttl}s); treating as absent",
                    file=sys.stderr,
                )
                return None
        except (ValueError, TypeError):
            pass  # Unparseable timestamp — ignore TTL check, continue

    return data


# How stale ``last_activity`` may be before a delivered hook call rewrites
# it. Bounds sentinel-file churn to roughly one rewrite per minute per hook
# while keeping the inactivity window honest — any delivered call proves
# the review is alive.
_ACTIVITY_REFRESH_SECONDS = 60


def _touch_activity(sentinel: dict) -> None:
    """Refresh ``last_activity`` when stale — throttled, best-effort.

    The sentinel's TTL bounds inactivity rather than total session age, so
    every delivered hook call is proof of life. A failed refresh must
    never change the allow/block decision, so all errors are swallowed.
    """
    try:
        last_str = sentinel.get("last_activity") or sentinel.get("started")
        if not last_str:
            return
        last_dt = datetime.fromisoformat(str(last_str).replace("Z", "+00:00"))
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if (now - last_dt).total_seconds() < _ACTIVITY_REFRESH_SECONDS:
            return
        sentinel["last_activity"] = now.isoformat()
        tmp = SENTINEL.with_name(f"{SENTINEL.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(sentinel), encoding="utf-8")
        os.replace(tmp, SENTINEL)
    except Exception:  # noqa: BLE001 - activity refresh never gates
        pass


def _norm(p: str) -> str:
    """Absolute, symlink-free, case-folded path for containment comparison."""
    resolved = Path(os.path.expanduser(p)).resolve(strict=False)
    return os.path.normcase(str(resolved))


def _is_within(child: str, parent: str) -> bool:
    c, p = _norm(child), _norm(parent)
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


# User-owned review state under ns_dir: written only by their owning
# scripts (exec), never through the write tools. See the module docstring.
USER_OWNED_FILES = ("baseline.json", "context.json", "dfd-corrections.md")

# apply_patch grammar — each file a patch touches is named by one of these
# headers; a Move operation additionally carries a "*** Move to:" target.
_PATCH_PATH_RX = re.compile(
    r"^\*\*\* (?:Add File|Update File|Delete File|Move to):\s*(.+?)\s*$",
    re.MULTILINE,
)


def _write_paths(tool_input: dict) -> list[str]:
    """Return every file path a write-tool call targets.

    ``write``/``edit``/``notebook_edit`` carry a single path under
    ``file_path``/``path``/``notebook_path``. ``apply_patch`` carries the
    whole patch body instead — every touched file is named by an
    ``*** Add File:``/``Update File:``/``Delete File:``/``Move to:``
    header, and each one must pass containment independently.
    """
    if not isinstance(tool_input, dict):
        tool_input = {"input": tool_input} if isinstance(tool_input, str) else {}
    single = (
        tool_input.get("file_path")
        or tool_input.get("path")
        or tool_input.get("notebook_path")
    )
    if isinstance(single, str):
        return [single]
    for key in ("input", "patch", "content", "command"):
        body = tool_input.get(key)
        if isinstance(body, str) and "*** Begin Patch" in body:
            return _PATCH_PATH_RX.findall(body)
    return []


def _user_owned_target(path: str, sentinel: dict) -> str | None:
    """Return the protected filename when `path` resolves to a user-owned
    state file under the sentinel's ns_dir, else None."""
    ns_dir = sentinel.get("ns_dir")
    if not ns_dir:
        return None
    resolved = _norm(path)
    for name in USER_OWNED_FILES:
        if resolved == _norm(os.path.join(ns_dir, name)):
            return name
    return None


def _record_receipt(sentinel: dict, payload: dict, tool_name: str,
                    code: int, tool_input: dict) -> None:
    """Append one JSONL receipt for an *enforced* tool call.

    Receipts are the probe evidence the review driver checks to prove the
    platform actually dispatched this hook during the session.
    They are written only when the guard is enforcing — i.e. a sentinel was
    present and fresh — and only when the payload carries a ``session_id``.
    That second gate is deliberate: preflight's own hook-test probes omit
    ``session_id``, so they exercise the guard without leaving receipts that
    could satisfy the runtime probe.

    Best-effort by contract: a receipt failure must never change the guard's
    allow/block decision, so every error is swallowed. The file lives at
    ``~/.devin/sec-review/receipts/<sentinel session_id>.jsonl`` — the guard
    directory preflight installs the hook scripts into, outside every allowed
    write root like the sentinel itself.
    """
    platform_session_id = payload.get("session_id")
    if not platform_session_id:
        return
    try:
        session_token = sentinel.get("session_id") or "unknown"
        receipts_dir = SENTINEL.parent / "sec-review" / "receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        paths = _write_paths(tool_input)
        path = (
            paths[0] + f" (+{len(paths) - 1} more)" if len(paths) > 1
            else paths[0] if paths else None
        )
        line = json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "session_id": session_token,
            "platform_session_id": platform_session_id,
            "tool_name": tool_name,
            "decision": "block" if code == BLOCK else "allow",
            "path": path,
        })
        with (receipts_dir / f"{session_token}.jsonl").open(
                "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:  # noqa: BLE001 - telemetry never alters the decision
        pass


def check_write(tool_input: dict, sentinel: dict) -> int:
    """Allow writes only inside the review's own directories."""
    # Namespace integrity: when the sentinel names the reviewed repository,
    # ns_dir must resolve inside it. A symlinked .devin/ or sec-review
    # component (committable by the target repo) would otherwise move every
    # permitted write outside the reviewed tree while still satisfying the
    # roots test below. Fails closed.
    repo_path = sentinel.get("repo_path")
    ns_dir = sentinel.get("ns_dir")
    if repo_path and ns_dir and not _is_within(ns_dir, repo_path):
        return _block(
            "sentinel ns_dir resolves outside repo_path — the review "
            "namespace is not contained in the reviewed repository "
            "(symlinked .devin/ or sec-review component?). Refusing all "
            "writes; remove the symlink and re-run preflight."
        )

    paths = _write_paths(tool_input)
    if not paths:
        return _block("write/edit/apply_patch called with no parsable file path")

    roots = [
        sentinel[k]
        for k in ("ns_dir", "work_dir", "output_dir")
        if sentinel.get(k)
    ]
    for extra in sentinel.get("extra_write_roots") or []:
        roots.append(extra)
    if not roots:
        return _block("sentinel names no allowed write roots")

    for path in paths:
        for root in roots:
            if _is_within(path, root):
                owned = _user_owned_target(path, sentinel)
                if owned:
                    return _block(
                        f"write to '{path}' targets user-owned review state "
                        f"({owned}). These files are mutated only by their "
                        "owning scripts (record_decision.py, context_state.py, "
                        "the review driver) — correct them by hand outside the "
                        "review or via the owning tool, never through the write "
                        "tool."
                    )
                break
        else:
            return _block(
                f"write to '{path}' is outside the review directories "
                f"({', '.join(roots)}). This plugin performs static analysis only and must "
                f"never modify anything outside its own namespace -- record it as a finding "
                f"with a citation instead of editing."
            )
    return ALLOW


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
                # User-owned state is write-tool-protected (owned by scripts).
                ("block user-owned baseline in namespace", check_write,
                 ({"file_path": os.path.join(ns, "baseline.json")}, full), BLOCK),
                ("block DFD corrections in namespace", check_write,
                 ({"file_path": os.path.join(ns, "dfd-corrections.md")}, full), BLOCK),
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
                # User-owned state files: write-tool-protected even though
                # they sit inside ns_dir (scripts own them via exec).
                # (baseline.json / dfd-corrections.md are covered above.)
                ("block context.json write", check_write,
                 ({"file_path": os.path.join(ns, "context.json")}, full), BLOCK),
                # A baseline.json-shaped name outside ns_dir is unaffected.
                ("allow work-dir baseline.json", check_write,
                 ({"file_path": os.path.join(allowed, "baseline.json")}, full), ALLOW),
                # apply_patch: the payload carries the patch body, not a
                # file_path — every named path is enforced independently.
                ("allow apply_patch inside work root", check_write,
                 ({"input": "*** Begin Patch\n*** Add File: "
                   + os.path.join(allowed, "x.md") + "\n+hi\n*** End Patch"},
                  full), ALLOW),
                ("block apply_patch outside roots", check_write,
                 ({"input": "*** Begin Patch\n*** Add File: "
                   + os.path.join(tmp, "evil.txt") + "\n+x\n*** End Patch"},
                  full), BLOCK),
                ("block apply_patch one bad path of two", check_write,
                 ({"input": "*** Begin Patch\n*** Add File: "
                   + os.path.join(allowed, "ok.md")
                   + "\n+x\n*** Update File: "
                   + os.path.join(tmp, "evil.txt")
                   + "\n@@ ctx\n-old\n+new\n*** End Patch"},
                  full), BLOCK),
                ("block apply_patch move outside roots", check_write,
                 ({"input": "*** Begin Patch\n*** Update File: "
                   + os.path.join(allowed, "x.md")
                   + "\n*** Move to: " + os.path.join(tmp, "moved.txt")
                   + "\n*** End Patch"}, full), BLOCK),
                ("block apply_patch delete outside roots", check_write,
                 ({"input": "*** Begin Patch\n*** Delete File: "
                   + os.path.join(tmp, "victim.txt") + "\n*** End Patch"},
                  full), BLOCK),
                ("block apply_patch with no parsable path", check_write,
                 ({"input": "*** Begin Patch\n*** End Patch"}, full), BLOCK),
                ("block apply_patch on user-owned file", check_write,
                 ({"input": "*** Begin Patch\n*** Update File: "
                   + os.path.join(ns, "baseline.json")
                   + "\n@@\n*** End Patch"}, full), BLOCK),
                # Namespace integrity: ns_dir resolving outside repo_path
                # (e.g. a committed symlink) fails closed for every write.
                ("block ns_dir outside repo_path", check_write,
                 ({"file_path": os.path.join(allowed, "x.md")},
                  {"ns_dir": os.path.join(tmp, "elsewhere"),
                   "work_dir": allowed, "output_dir": allowed,
                   "repo_path": repo}), BLOCK),
                ("allow ns_dir inside repo_path", check_write,
                 ({"file_path": os.path.join(allowed, "x.md")},
                  {"ns_dir": ns, "work_dir": allowed, "output_dir": allowed,
                   "repo_path": repo}), ALLOW),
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
        # apply_patch may deliver the patch body as a bare string.
        if tool_name == "apply_patch" and isinstance(tool_input, str):
            tool_input = {"input": tool_input}
        else:
            return _block("tool_input is not a JSON object")

    sentinel = _load_sentinel()
    if sentinel is None:
        # No review in progress: the guard is inert by design.
        return ALLOW

    _touch_activity(sentinel)

    if tool_name in ("write", "edit", "apply_patch", "notebook_edit"):
        code = check_write(tool_input, sentinel)
    else:
        # This guard only restricts writes. All other tool names are allowed.
        code = ALLOW

    _record_receipt(sentinel, payload, tool_name, code, tool_input)
    return code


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
