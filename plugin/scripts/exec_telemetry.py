#!/usr/bin/env python3
"""Exec-call telemetry hook for the security-architecture-review plugin.

Usage:  exec_telemetry.py    (hook JSON on stdin; the installed copy lives in
                             ``~/.devin/sec-review/`` beside ``hook_guard.py``)

Exit codes
----------
0   always -- this hook COUNTS, it never gates.

What it does
------------
``hooks.json`` wires this script to ``PreToolUse`` with matcher ``^exec$``.
Each invocation is one ``exec`` tool call the platform delivered to hooks.
While a review is active the script appends one JSON line
(``{"ts": <iso8601>, "session": <id>, "program": <name>, "kind": <class>}``)
to ``~/.devin/sec-review/exec-calls.log``; ``finalize_report.py`` counts
those lines at assembly time and discloses the total — plus a heuristic
breakdown by command class and top programs — in the report's Coverage and
Limitations section.

``program`` is the basename of the first meaningfully invoked program —
directory changes (``cd``/``pushd``), env assignments, and command
wrappers (``sudo``, ``timeout``, ``env``, ...) are skipped so
``cd repo && npm install`` reports ``npm``, not ``cd`` — and ``kind``
is a coarse heuristic class: ``network`` (URL or network-shaped
tool), ``build-or-run`` (build/test/toolchain invocations), ``other``, or
``unclassified`` (no parseable command). The classification exists so the
disclosure can distinguish a ``git status`` from a ``curl`` — the raw
command text is deliberately NOT recorded, since it may carry arguments
or secrets. It is a disclosure aid, not enforcement: the classifier is
heuristic, errs toward under-flagging, and never gates anything.

Counting is disclose-only by design (ROADMAP W3.2): this hook never
evaluates the command, never returns a blocking verdict -- exit code 2
would block the tool call, and this script always exits 0. The plugin's
exec boundary stays instruction-bound; telemetry makes the residual gap
visible rather than closing it.

Armed window
------------
The counter is gated on the same sentinel that arms the write guard
(``~/.devin/sec-review-active.json``) with the same predicate
``hook_guard._load_sentinel`` now uses: the file must exist, parse as a
JSON object, and be within its ``ttl_seconds`` — measured against
``last_activity`` (falling back to ``started``), so the TTL bounds
*inactivity* rather than total session age. Both hooks stamp
``last_activity`` on each delivered call (throttled to one rewrite per
``_ACTIVITY_REFRESH_SECONDS``), so a long review keeps both guard and
telemetry armed while a crashed session still expires. Telemetry's
failure mode is benign either way: ``preflight.py`` truncates the log
when it arms a new run, so lines recorded against a stale sentinel are
discarded before the next report is assembled.

The log lives under ``~/.devin/sec-review/`` -- outside every write-guard
root -- so a review subagent cannot forge or truncate it with the ``write``
tool; only this hook writes it.

Every failure path exits 0: telemetry must never break a tool call, and a
missing or unwritable log surfaces in the report as an explicit
"unavailable" disclosure rather than a fabricated number.
"""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SENTINEL = Path.home() / ".devin" / "sec-review-active.json"
EXEC_CALLS_LOG = Path.home() / ".devin" / "sec-review" / "exec-calls.log"

# --- exec command classification (heuristic, disclose-only) ---------------
# The hook records only the program basename and a coarse kind — never the
# command text, which may carry secrets. Classification errs toward
# under-flagging; it is a disclosure aid, not a gate.

_NETWORK_PROGRAMS = frozenset({
    "curl", "wget", "iwr", "invoke-webrequest", "invoke-restmethod",
    "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "telnet",
    "ftp", "aria2c", "http", "https", "plink", "pscp", "bitsadmin",
    "certutil",
})
_GIT_NET_SUBCOMMANDS = frozenset({
    "clone", "fetch", "pull", "push", "ls-remote", "send-email",
    "request-pull",
})
_PKG_MANAGERS = frozenset({
    "npm", "pnpm", "yarn", "bun", "pip", "pip3", "poetry", "uv", "cargo",
    "go", "dotnet", "gem", "bundler", "composer", "nuget", "mix",
    "rebar3",
})
_PKG_NET_ARGS = frozenset({
    "install", "i", "add", "restore", "get", "update", "upgrade",
    "publish", "login", "logout", "pack", "fetch", "dlx", "x",
})
_BUILD_PROGRAMS = frozenset({
    "make", "cmake", "msbuild", "mvn", "mvnw", "gradle", "gradlew", "go",
    "cargo", "rustc", "gcc", "g++", "clang", "clang++", "cl", "javac",
    "kotlinc", "scalac", "sbt", "pytest", "py.test", "ctest", "ninja",
    "meson", "bazel", "buck", "buck2", "terraform", "tofu", "vagrant",
    "node", "deno", "ruby", "perl", "php", "java", "docker", "podman",
    "kubectl", "helm", "expo", "xcodebuild", "fastlane", "vite",
    "webpack", "esbuild", "tsc", "npx",
})
# Leading tokens that wrap the real command (env assignments handled too).
_PREFIX_TOKENS = frozenset({
    "sudo", "env", "time", "nice", "doas", "xargs", "nohup",
    "watch", "parallel", "command", "builtin", "exec",
})
# Directory-change builtins: the rest of their segment is the target dir
# (or cd-style switches like `-P`/cmd's `/d`), never an invoked program.
_DIR_PREFIXES = frozenset({"cd", "pushd", "chdir"})
# Wrappers whose leading arguments are their own (duration/policy), not
# the invoked command: `timeout -k 5 10 node` reports `node`.
_TIMED_PREFIXES = frozenset({"timeout", "gtimeout"})
_DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")
# Options that consume the following token as their value, so e.g.
# `sudo -u root git status` still reports `git`, not `root`.
_OPTION_WITH_VALUE = frozenset({
    "-u", "--user", "-g", "--group", "-h", "--host",
    "-s", "--signal", "-k", "--kill-after", "-n",
})
_CMD_SWITCH_RE = re.compile(r"^/[a-zA-Z]$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _segment_program(segment: str) -> tuple[str | None, str | None]:
    """(program, fallback) for one command segment.

    ``program`` is the basename of the first meaningful invoked token;
    ``fallback`` is the last wrapper builtin seen (``cd``, ``sudo``, ...)
    so a bare ``cd repo`` still reports ``cd`` while ``cd repo && npm``
    reports ``npm``.
    """
    toks = segment.split()
    fallback: str | None = None
    i = 0
    while i < len(toks):
        tok = toks[i].strip("'\"&")
        low = tok.lower()
        if not tok:
            i += 1
            continue
        if low in _DIR_PREFIXES:
            # Everything after a directory change in this segment is its
            # path argument (or a cd switch) -- consume it all so a quoted
            # multi-word dir cannot masquerade as a program.
            fallback = fallback or low
            break
        if low == "popd":
            fallback = fallback or low
            i += 1
            continue
        if low in _TIMED_PREFIXES:
            fallback = fallback or "timeout"
            i += 1
            while i < len(toks):
                t = toks[i].strip("'\"&").lower()
                if t in _OPTION_WITH_VALUE:
                    i += 2
                elif t.startswith("-") or _DURATION_RE.match(t):
                    i += 1
                else:
                    break
            continue
        if _ENV_ASSIGN_RE.match(tok):
            i += 1
            continue
        if low in _PREFIX_TOKENS:
            fallback = fallback or low
            i += 1
            continue
        if low in _OPTION_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-") or _CMD_SWITCH_RE.match(tok):
            # A stray option/switch before the program (e.g. `xargs -0 rm`).
            i += 1
            continue
        base = re.split(r"[\\/]", tok)[-1].lower()
        base = re.sub(r"\.(exe|bat|cmd|ps1|com)$", "", base)
        return (base[:48] or None), fallback
    return None, fallback


def _program(command: str) -> str | None:
    """Basename of the first meaningful invoked program, lowercased.

    Compound commands are scanned segment by segment; directory changes
    and other wrappers are never reported as the program unless nothing
    else in the command invokes one (a bare ``cd repo`` reports ``cd``).
    """
    fallback: str | None = None
    for segment in _SEGMENT_RE.split(command):
        prog, seg_fallback = _segment_program(segment)
        if prog:
            return prog
        fallback = fallback or seg_fallback
    return fallback


_KIND_RANK = {"other": 0, "build-or-run": 1, "network": 2}
_SEGMENT_RE = re.compile(r"&&|\|\||[;|]")


def _segment_kind(segment: str) -> str:
    """Classify one command segment (no &&/;/| separators)."""
    program = _program(segment)
    low = segment.lower()
    if "http://" in low or "https://" in low:
        return "network"
    if program in _NETWORK_PROGRAMS:
        return "network"
    toks = [t.strip("'\"&").lower() for t in segment.split()]
    if program == "git":
        return "network" if any(
            t in _GIT_NET_SUBCOMMANDS for t in toks[1:]) else "other"
    if program in _PKG_MANAGERS:
        return "network" if any(
            t in _PKG_NET_ARGS for t in toks[1:]) else "build-or-run"
    if program in _BUILD_PROGRAMS:
        return "build-or-run"
    return "other"


def _classify(command: str) -> str:
    """Coarse heuristic class for an exec command string.

    Compound commands (`a && b`, `a; b`, `a | b`) are classified per
    segment and the strongest signal wins — `cd repo && npm install`
    is network-shaped even though its first token is `cd`. `program`
    is the first meaningfully invoked program across segments (the log's
    "what ran" field is deliberately shallow).
    """
    if not command.strip():
        return "unclassified"
    best = "other"
    for segment in _SEGMENT_RE.split(command):
        kind = _segment_kind(segment)
        if _KIND_RANK.get(kind, 0) > _KIND_RANK[best]:
            best = kind
    return best


# Mirrors hook_guard._ACTIVITY_REFRESH_SECONDS — duplicated because the
# installed copies of these hooks must stay independently runnable.
_ACTIVITY_REFRESH_SECONDS = 60


def _touch_activity(sentinel: dict) -> None:
    """Refresh ``last_activity`` when stale — throttled, best-effort.

    Same contract as ``hook_guard._touch_activity``: any delivered exec
    call is proof the review is alive, so the sentinel TTL bounds
    inactivity, not total session age. Never changes telemetry behavior.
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


def _active_sentinel() -> dict | None:
    """Return the sentinel dict while a review is armed, else None.

    Presence + inactivity-TTL only — the same predicate
    ``hook_guard._load_sentinel`` applies (see the module docstring): the
    file must exist, parse as a JSON object, and be within its
    ``ttl_seconds`` measured against ``last_activity`` (falling back to
    ``started``). Any parse or I/O problem counts as "not armed":
    telemetry fails open to silence, never to a wrong number.
    """
    try:
        data = json.loads(SENTINEL.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        ttl = float(data.get("ttl_seconds"))
        activity_str = data.get("last_activity") or data.get("started")
        started = datetime.fromisoformat(
            str(activity_str).replace("Z", "+00:00")
        )
        age = (datetime.now(timezone.utc) - started).total_seconds()
        if age > ttl:
            return None
    except (TypeError, ValueError):
        # Missing or unparseable expiry metadata: presence alone arms, the
        # same fail-open-to-enforce stance hook_guard takes on bad fields.
        pass
    return data


def _payload() -> dict | None:
    """Parsed hook payload; None when stdin is unreadable or not a dict."""
    try:
        raw = sys.stdin.read()
    except Exception:  # noqa: BLE001 - stdin shape is platform-defined
        return None
    if not raw.strip():
        return None
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def main() -> int:
    try:
        # The hooks.json matcher already restricts this script to exec
        # calls; the payload check is defensive only -- an unreadable or
        # absent tool_name still represents the exec call that invoked us.
        payload = _payload()
        if payload is not None:
            tool_name = payload.get("tool_name")
            if isinstance(tool_name, str) and tool_name != "exec":
                return 0

        sentinel = _active_sentinel()
        if sentinel is None:
            return 0

        _touch_activity(sentinel)

        command = ""
        tool_input = payload.get("tool_input") if payload else None
        if isinstance(tool_input, dict):
            candidate = tool_input.get("command")
            if isinstance(candidate, str):
                command = candidate
        program = _program(command)
        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session": sentinel.get("session_id"),
            "program": program,
            "kind": _classify(command),
        }
        EXEC_CALLS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with EXEC_CALLS_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
    except Exception:  # noqa: BLE001 - telemetry must never break a tool call
        pass
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BaseException:  # noqa: BLE001 - last-resort: still exit 0
        sys.exit(0)
