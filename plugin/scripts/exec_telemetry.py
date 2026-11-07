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
(``{"ts": <iso8601>, "session": <id>}``) to
``~/.devin/sec-review/exec-calls.log``; ``finalize_report.py`` counts those
lines at assembly time and discloses the total in the report's Coverage and
Limitations section.

Counting is disclose-only by design (ROADMAP W3.2): this hook never
inspects the command, never evaluates it, and never returns a blocking
verdict -- exit code 2 would block the tool call, and this script always
exits 0. The plugin's exec boundary stays instruction-bound; telemetry
makes the residual gap visible rather than closing it.

Armed window
------------
The counter is gated on the same sentinel that arms the write guard
(``~/.devin/sec-review-active.json``): the file must exist, parse as a JSON
object, and be within its ``ttl_seconds``. It deliberately does NOT apply
``hook_guard``'s PID-liveness check: the sentinel records ``preflight.py``'s
own PID, which exits seconds after arming, so PID liveness cannot
distinguish "review still running" from "preflight exited" -- gating
telemetry on it would silently disable counting for the whole review.
Telemetry's failure mode is benign either way: ``preflight.py`` truncates
the log when it arms a new run, so lines recorded against a stale sentinel
are discarded before the next report is assembled.

The log lives under ``~/.devin/sec-review/`` -- outside every write-guard
root -- so a review subagent cannot forge or truncate it with the ``write``
tool; only this hook writes it.

Every failure path exits 0: telemetry must never break a tool call, and a
missing or unwritable log surfaces in the report as an explicit
"unavailable" disclosure rather than a fabricated number.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SENTINEL = Path.home() / ".devin" / "sec-review-active.json"
EXEC_CALLS_LOG = Path.home() / ".devin" / "sec-review" / "exec-calls.log"


def _active_sentinel() -> dict | None:
    """Return the sentinel dict while a review is armed, else None.

    Presence + TTL only -- see the module docstring for why the sentinel's
    ``pid`` field is not consulted. Any parse or I/O problem counts as
    "not armed": telemetry fails open to silence, never to a wrong number.
    """
    try:
        data = json.loads(SENTINEL.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        ttl = float(data.get("ttl_seconds"))
        started = datetime.fromisoformat(
            str(data.get("started")).replace("Z", "+00:00")
        )
        age = (datetime.now(timezone.utc) - started).total_seconds()
        if age > ttl:
            return None
    except (TypeError, ValueError):
        # Missing or unparseable expiry metadata: presence alone arms, the
        # same fail-open-to-enforce stance hook_guard takes on bad fields.
        pass
    return data


def _payload_tool_name() -> str | None:
    """Best-effort tool_name from the hook payload; None when unreadable."""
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
    if not isinstance(payload, dict):
        return None
    name = payload.get("tool_name")
    return name if isinstance(name, str) else None


def main() -> int:
    try:
        # The hooks.json matcher already restricts this script to exec
        # calls; the payload check is defensive only -- an unreadable or
        # absent tool_name still represents the exec call that invoked us.
        tool_name = _payload_tool_name()
        if tool_name is not None and tool_name != "exec":
            return 0

        sentinel = _active_sentinel()
        if sentinel is None:
            return 0

        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session": sentinel.get("session_id"),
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
