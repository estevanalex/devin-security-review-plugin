#!/usr/bin/env python3
"""Regression test for tools/run_tests.py — the dev-repo test aggregator.

Asserts the CLI contract against synthetic ``tests/`` directories:

1. Every ``test_*.py`` file is discovered and reported per-file; files that
   do not match the pattern are never executed (a non-test helper that
   would fail — and drop a sentinel — if run proves the glob boundary).
2. Exit code is 0 when every file passes, 1 when any file fails or times
   out, and the failing file's captured output is echoed for diagnosis.
3. ``--list`` enumerates the discovery set without running anything;
   ``--pattern`` narrows it; an empty match set or a missing directory
   exits 2 rather than reporting a vacuous pass.

Usage
-----
    python tests/test_run_tests.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUN_TESTS = REPO_ROOT / "tools" / "run_tests.py"

PASSING = 'print("fixture pass")\n'
FAILING = (
    "import sys\n"
    "print('fixture failure detail', file=sys.stderr)\n"
    "sys.exit(3)\n"
)
SLOW = "import time\ntime.sleep(60)\n"
# Would exit non-zero AND leave a sentinel if the runner ever executed it —
# the sentinel's absence is the proof that discovery honours the glob.
HELPER = (
    "import sys\n"
    "from pathlib import Path\n"
    "Path(__file__).with_name('helper_ran.txt').write_text('ran')\n"
    "sys.exit(9)\n"
)


def _fixture_dir(root: Path, name: str, files: dict) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    for filename, body in files.items():
        (directory / filename).write_text(body, encoding="utf-8")
    return directory


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(RUN_TESTS), *args],
        capture_output=True, text=True,
    )


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = ""):
        if not cond:
            failures.append(f"{name}: {detail}")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        passing = _fixture_dir(tmp, "passing", {
            "test_alpha.py": PASSING,
            "test_beta.py": PASSING,
            "helper.py": HELPER,
        })
        mixed = _fixture_dir(tmp, "mixed", {
            "test_alpha.py": PASSING,
            "test_gamma_fail.py": FAILING,
            "test_slow.py": SLOW,
            "helper.py": HELPER,
        })
        empty = _fixture_dir(tmp, "empty", {})

        # --- all-pass directory: exit 0, per-file PASS lines, helper skipped ---
        proc = _run("--tests-dir", str(passing))
        check("all-pass-rc", proc.returncode == 0,
              f"rc={proc.returncode} stderr={proc.stderr!r}")
        check("all-pass-lines",
              "[PASS] test_alpha.py" in proc.stdout
              and "[PASS] test_beta.py" in proc.stdout,
              proc.stdout)
        check("all-pass-summary", "2 passed, 0 failed" in proc.stdout,
              proc.stdout)
        check("all-pass-helper-name", "helper.py" not in proc.stdout,
              proc.stdout)
        check("all-pass-helper-sentinel",
              not (passing / "helper_ran.txt").exists())

        # --- mixed directory without the slow file: exit 1, output echoed ---
        proc = _run("--tests-dir", str(mixed), "--pattern", "test_[ag]*")
        check("mixed-rc", proc.returncode == 1,
              f"rc={proc.returncode} stderr={proc.stderr!r}")
        check("mixed-fail-line", "[FAIL] test_gamma_fail.py" in proc.stdout,
              proc.stdout)
        check("mixed-pass-line", "[PASS] test_alpha.py" in proc.stdout,
              proc.stdout)
        check("mixed-output-echo", "fixture failure detail" in proc.stdout,
              proc.stdout)
        check("mixed-summary", "1 passed, 1 failed" in proc.stdout,
              proc.stdout)
        check("mixed-slow-skipped", "test_slow.py" not in proc.stdout,
              proc.stdout)
        check("mixed-helper-sentinel",
              not (mixed / "helper_ran.txt").exists())

        # --- timeout is a failure ---
        proc = _run("--tests-dir", str(mixed), "--pattern", "test_slow.py",
                    "--timeout", "1")
        check("timeout-rc", proc.returncode == 1,
              f"rc={proc.returncode} stderr={proc.stderr!r}")
        check("timeout-line", "timed out" in proc.stdout, proc.stdout)

        # --- --list enumerates without running ---
        proc = _run("--tests-dir", str(mixed), "--list")
        check("list-rc", proc.returncode == 0,
              f"rc={proc.returncode} stderr={proc.stderr!r}")
        check("list-names",
              "test_alpha.py" in proc.stdout
              and "test_gamma_fail.py" in proc.stdout
              and "test_slow.py" in proc.stdout,
              proc.stdout)
        check("list-helper", "helper.py" not in proc.stdout, proc.stdout)
        check("list-no-run", not (mixed / "helper_ran.txt").exists())

        # --- discovery failures exit 2, never a vacuous pass ---
        proc = _run("--tests-dir", str(empty))
        check("empty-rc", proc.returncode == 2,
              f"rc={proc.returncode} stdout={proc.stdout!r}")
        proc = _run("--tests-dir", str(tmp / "no-such-dir"))
        check("missing-dir-rc", proc.returncode == 2,
              f"rc={proc.returncode}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_run_tests.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
