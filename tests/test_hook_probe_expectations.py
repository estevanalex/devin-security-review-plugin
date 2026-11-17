#!/usr/bin/env python3
"""Regression test: preflight's hook-probe expectations must match
hook_guard.py's actual allow/block decisions.

The 0.3.0 release shipped a stale expectation table — preflight expected
ALLOW for the baseline/dfd_corrections probes while the guard's
user-owned-state protection (added in the same hardening batch)
correctly returned BLOCK, failing every run at preflight on any repo.
This test replays every case from ``preflight._hook_probe_cases``
through ``hook_guard.check_write`` with a sentinel shaped like the real
one and asserts the table's expected exit code equals the guard's
decision — so the two cannot drift apart silently again.

Run: python tests/test_hook_probe_expectations.py
"""

import contextlib
import io
import sys
import tempfile
from pathlib import Path

PLUGIN_SCRIPTS = Path(__file__).resolve().parent.parent / "plugin" / "scripts"
sys.path.insert(0, str(PLUGIN_SCRIPTS))

import hook_guard  # noqa: E402
import preflight  # noqa: E402


def test_probe_expectations_match_guard() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        ns_dir = repo / ".devin" / "sec-review"
        work_dir = ns_dir / ".work"
        devin_dir = repo / ".devin"
        for d in (work_dir, devin_dir / "rules", devin_dir / "other-tool"):
            d.mkdir(parents=True, exist_ok=True)

        sentinel = {
            "ns_dir": str(ns_dir),
            "work_dir": str(work_dir),
            "output_dir": str(ns_dir),
            "repo_path": str(repo),
        }
        cases = preflight._hook_probe_cases(
            work_dir,
            str(ns_dir / "baseline.json"),
            str(ns_dir / "dfd-corrections.md"),
            ns_dir / "context.json",
            repo,
            devin_dir,
        )
        assert cases, "probe table must not be empty"

        mismatches = []
        for label, target, expected in cases:
            # check_write prints the BLOCKED reason to stderr; swallow it
            # so the test output stays readable.
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = hook_guard.check_write(
                    {"file_path": str(target)}, sentinel)
            if code != expected:
                mismatches.append(
                    f"{label}: expected {expected}, guard returned {code} "
                    f"({target})")
        assert not mismatches, "probe expectations drifted from the guard:\n" \
            + "\n".join(mismatches)

        # Spot-check the load-bearing rows explicitly: ordinary writes
        # inside the namespace allow, user-owned state blocks.
        by_label = {label: (target, expected) for label, target, expected in cases}
        for owned in ("baseline", "context", "dfd_corrections"):
            assert by_label[owned][1] == hook_guard.BLOCK, owned
        assert by_label["work_dir"][1] == hook_guard.ALLOW
        print(f"test_probe_expectations_match_guard: OK "
              f"({len(cases)} cases)")


def main() -> int:
    test_probe_expectations_match_guard()
    print("OK: hook probe expectation test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
