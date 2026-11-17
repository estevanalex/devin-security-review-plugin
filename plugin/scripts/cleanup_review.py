#!/usr/bin/env python3
"""cleanup_review.py — remove the active review sentinel file.

This is the safe, cross-platform way to finish a review without using shell
commands such as `rm`, `Remove-Item`, or `del`. It is a no-op if the sentinel
is already absent.

It also removes the guard's probe-receipt directory
(``~/.devin/sec-review/receipts/``) and the exec-call telemetry log
(``~/.devin/sec-review/exec-calls.log``) — per-run telemetry that is only
meaningful while a review is armed. Removal is best-effort: a failure to
clear telemetry never fails the cleanup, since the sentinel is the
load-bearing artifact.
"""

import argparse
import json
import shutil
import sys
from pathlib import Path

DEFAULT_SENTINEL = Path.home() / ".devin" / "sec-review-active.json"
DEFAULT_RECEIPTS = Path.home() / ".devin" / "sec-review" / "receipts"
DEFAULT_EXEC_CALLS_LOG = Path.home() / ".devin" / "sec-review" / "exec-calls.log"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Remove the active security-review sentinel file."
    )
    parser.add_argument(
        "--sentinel",
        type=Path,
        default=DEFAULT_SENTINEL,
        help="path to the sentinel file to remove",
    )
    parser.add_argument(
        "--receipts",
        type=Path,
        default=DEFAULT_RECEIPTS,
        help="path to the guard probe-receipt directory to remove",
    )
    parser.add_argument(
        "--exec-calls-log",
        type=Path,
        default=DEFAULT_EXEC_CALLS_LOG,
        help="path to the exec-call telemetry log to remove",
    )
    args = parser.parse_args()

    receipts_removed = False
    if args.receipts.is_dir():
        try:
            shutil.rmtree(args.receipts)
            receipts_removed = True
        except OSError:
            pass  # best-effort; receipts are telemetry, not a boundary

    exec_calls_log_removed = False
    if args.exec_calls_log.is_file():
        try:
            args.exec_calls_log.unlink()
            exec_calls_log_removed = True
        except OSError:
            pass  # best-effort; the telemetry log is not a boundary

    telemetry = {
        "receipts_removed": receipts_removed,
        "exec_calls_log_removed": exec_calls_log_removed,
    }

    if not args.sentinel.is_file():
        print(json.dumps({
            "removed": False,
            "reason": "not present",
            **telemetry,
        }))
        return 0

    try:
        args.sentinel.unlink()
    except OSError as exc:
        print(json.dumps({
            "removed": False,
            "error": str(exc),
            **telemetry,
        }))
        return 1

    print(json.dumps({
        "removed": True,
        "path": str(args.sentinel),
        **telemetry,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
