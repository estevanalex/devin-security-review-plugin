#!/usr/bin/env python3
"""cleanup_review.py — remove the active review sentinel file.

This is the safe, cross-platform way to finish a review without using shell
commands such as `rm`, `Remove-Item`, or `del`. It is a no-op if the sentinel
is already absent.
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_SENTINEL = Path.home() / ".devin" / "sec-review-active.json"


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
    args = parser.parse_args()

    if not args.sentinel.is_file():
        print(json.dumps({"removed": False, "reason": "not present"}))
        return 0

    try:
        args.sentinel.unlink()
    except OSError as exc:
        print(json.dumps({"removed": False, "error": str(exc)}))
        return 1

    print(json.dumps({"removed": True, "path": str(args.sentinel)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
