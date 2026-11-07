#!/usr/bin/env python3
"""
tools/run_tests.py — Run every tests/test_*.py file, one process each.

Dev-repo tooling; never ships with the plugin (see decisions.md's
directory-split entry). Each test file is a standalone script that
bootstraps sys.path back into plugin/scripts/ itself, so the runner spawns
a fresh interpreter per file — importing them into one process would break
that convention and let one file's state leak into the next.

Usage
-----
    python tools/run_tests.py                      # every tests/test_*.py
    python tools/run_tests.py --tests-dir tests    # explicit directory
    python tools/run_tests.py --pattern 'test_export*'   # subset by glob
    python tools/run_tests.py --list               # show matches, run nothing
    python tools/run_tests.py --timeout 120        # per-file seconds (0 = none)

Exit codes
----------
    0   every discovered test file passed
    1   at least one test file failed or timed out
    2   usage error — bad arguments, missing directory, no tests discovered

Stdlib only — no third-party dependencies.
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TESTS_DIR = REPO_ROOT / "tests"
DEFAULT_PATTERN = "test_*.py"
DEFAULT_TIMEOUT = 300.0
FAILURE_OUTPUT_TAIL = 80  # lines of a failing file's output to echo


def discover(tests_dir: Path, pattern: str) -> list[Path]:
    """Sorted test files under tests_dir matching the glob pattern."""
    return sorted(p for p in tests_dir.glob(pattern) if p.is_file())


def run_one(path: Path, timeout: float) -> tuple[bool, str, str]:
    """Run one test file in a fresh interpreter.

    Returns (passed, detail, output): detail is the parenthesised status
    suffix ("0.42s", "exit 3 after 0.11s", "timed out after 1s"); output is
    the file's combined stdout+stderr, kept for echo on failure.
    """
    env = os.environ.copy()
    # Deterministic child encoding: plugin scripts print non-ASCII glyphs
    # (✓, ▸) and a cp1252 pipe would turn them into UnicodeEncodeError.
    env["PYTHONIOENCODING"] = "utf-8"
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=REPO_ROOT,
            env=env,
            timeout=timeout if timeout > 0 else None,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - started
        partial = exc.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", errors="replace")
        return False, f"timed out after {timeout:g}s", partial
    elapsed = time.monotonic() - started
    output = proc.stdout or ""
    if proc.returncode == 0:
        return True, f"{elapsed:.2f}s", output
    return False, f"exit {proc.returncode} after {elapsed:.2f}s", output


def echo_output(output: str) -> None:
    """Print a failing file's captured output, tail-bounded and indented."""
    lines = output.rstrip().splitlines()
    if not lines:
        return
    if len(lines) > FAILURE_OUTPUT_TAIL:
        print(f"    ... ({len(lines) - FAILURE_OUTPUT_TAIL} earlier lines omitted)")
        lines = lines[-FAILURE_OUTPUT_TAIL:]
    for line in lines:
        print(f"    {line}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run every tests/test_*.py file, one process each, and "
                    "report per-file pass/fail.")
    p.add_argument(
        "--tests-dir", default=str(DEFAULT_TESTS_DIR),
        help="directory to discover test files in "
             f"(default: {DEFAULT_TESTS_DIR})")
    p.add_argument(
        "--pattern", default=DEFAULT_PATTERN,
        help=f"glob pattern for test files (default: {DEFAULT_PATTERN})")
    p.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help="per-file timeout in seconds; 0 disables "
             f"(default: {DEFAULT_TIMEOUT:g})")
    p.add_argument(
        "--list", action="store_true",
        help="list discovered test files without running them")
    p.add_argument(
        "--verbose", "-v", action="store_true",
        help="echo every test file's output, not just failures")
    args = p.parse_args(argv)
    if args.timeout < 0:
        p.error("--timeout must be >= 0 (0 disables the timeout)")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    tests_dir = Path(args.tests_dir).expanduser().resolve()
    if not tests_dir.is_dir():
        print(f"[run_tests] not a directory: {tests_dir}", file=sys.stderr)
        return 2
    try:
        tests = discover(tests_dir, args.pattern)
    except (OSError, ValueError) as exc:
        print(f"[run_tests] bad --pattern {args.pattern!r}: {exc}",
              file=sys.stderr)
        return 2
    if not tests:
        # A runner that passes on zero tests is a false green — refuse.
        print(f"[run_tests] no files matched {args.pattern!r} under "
              f"{tests_dir}", file=sys.stderr)
        return 2

    if args.list:
        for path in tests:
            print(path)
        return 0

    passed = failed = timed_out = 0
    for path in tests:
        ok, detail, output = run_one(path, args.timeout)
        print(f"[{'PASS' if ok else 'FAIL'}] {path.name} ({detail})")
        if not ok or args.verbose:
            echo_output(output)
        if ok:
            passed += 1
        else:
            failed += 1
            if detail.startswith("timed out"):
                timed_out += 1

    print(f"\n{len(tests)} test file(s): {passed} passed, {failed} failed"
          + (f" ({timed_out} timed out)" if timed_out else ""))
    print(f"Tests: {'PASS' if failed == 0 else 'FAIL'}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
