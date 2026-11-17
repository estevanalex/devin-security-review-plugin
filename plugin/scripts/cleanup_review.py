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

When ``--work-dir`` is given, stray junk files agents leave in the review
work directory are removed too — principally files named after DOS device
names (``nul``, ``con``, ...) created when a Windows-style ``> nul``
redirect runs under Git Bash, where ``nul`` is not special and becomes a
literal file. Removal is best-effort and never a boundary.
"""

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

DEFAULT_SENTINEL = Path.home() / ".devin" / "sec-review-active.json"
DEFAULT_RECEIPTS = Path.home() / ".devin" / "sec-review" / "receipts"
DEFAULT_EXEC_CALLS_LOG = Path.home() / ".devin" / "sec-review" / "exec-calls.log"

# DOS device names that are legal filenames on POSIX filesystems but resolve
# to devices under Win32 — the classic `> nul` redirect leak under Git Bash.
_DEVICE_NAMES = {"nul", "con", "prn", "aux"} | {
    f"{prefix}{i}" for prefix in ("com", "lpt") for i in range(1, 10)
}


def _is_device_name_junk(name: str) -> bool:
    """True for `nul`, `nul.txt`, `COM1.md`, ... — the base name before the
    first dot is what Windows reserves."""
    return name.lower().split(".", 1)[0] in _DEVICE_NAMES


def _remove_junk(path: Path) -> bool:
    """Delete a junk file, tolerating reserved-name weirdness.

    A file literally named `nul` is invisible to Win32 stat (is_file() is
    False — the name resolves to the NUL device) and unlink() on the plain
    path fails with Access denied. Retrying through the extended-length
    path prefix bypasses name resolution, so that is used on Windows.
    """
    try:
        path.unlink()
        return True
    except OSError:
        pass
    if os.name == "nt":
        try:
            # abspath() on the full path would normalize the reserved name
            # to the device (\\.\nul); resolve the parent instead and append
            # the junk name verbatim.
            parent = os.path.abspath(str(path.parent))
            os.remove("\\\\?\\" + parent + os.sep + path.name)
            return True
        except OSError:
            pass
    return False


def _sweep_work_dir_junk(work_dir: Path) -> list[str]:
    removed: list[str] = []
    try:
        entries = list(work_dir.iterdir())
    except OSError:
        return removed
    for entry in entries:
        if entry.is_dir() or not _is_device_name_junk(entry.name):
            continue
        if _remove_junk(entry):
            removed.append(entry.name)
    return removed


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
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="optional review work dir; deletes stray junk files agents leave behind "
             "(e.g. a literal 'nul' file created by a Windows-style redirect under Git Bash)",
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

    junk_removed = _sweep_work_dir_junk(args.work_dir) if args.work_dir else []

    telemetry = {
        "receipts_removed": receipts_removed,
        "exec_calls_log_removed": exec_calls_log_removed,
        "junk_removed": junk_removed,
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
