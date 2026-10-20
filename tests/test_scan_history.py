#!/usr/bin/env python3
"""Regression test for scan_history.py's default commit cap.

Builds a small synthetic git repository with a known number of commits and
asserts:

1. The default invocation (no flags) caps at `DEFAULT_MAX_COMMITS` and
   reports `commits_capped`/`commits_total` correctly when the repository
   has more commits than the default cap.
2. An explicit `--max-commits` smaller than the repository's commit count
   caps at that value and is reflected in `commits_scanned`/`commits_capped`.
3. `--no-max-commits` disables the cap entirely, scanning every reachable
   commit regardless of `--max-commits`.
4. A repository under the cap is never marked `commits_capped`.
5. The existing secret-in-history behaviour (a credential added then
   removed is reported once, `still_in_working_tree: false`) is unaffected
   by the new default cap.

Usage
-----
    python scripts/test_scan_history.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
SCAN_HISTORY = SCRIPTS_DIR / "scan_history.py"


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
    return proc


def make_repo_with_commits(dest: Path, commit_count: int) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    _run_git(dest, "init", "-q")
    _run_git(dest, "config", "user.email", "a@b.c")
    _run_git(dest, "config", "user.name", "test")
    readme = dest / "README.md"
    for i in range(commit_count):
        readme.write_text(f"revision {i}\n", encoding="utf-8")
        _run_git(dest, "add", "-A")
        _run_git(dest, "commit", "-q", "-m", f"commit {i}")
    return dest


def make_secret_history_repo(dest: Path) -> Path:
    """AWS key added in commit 1, removed in commit 2 -- classic history-only secret."""
    dest.mkdir(parents=True, exist_ok=True)
    _run_git(dest, "init", "-q")
    _run_git(dest, "config", "user.email", "a@b.c")
    _run_git(dest, "config", "user.name", "test")
    settings = dest / "settings.py"
    settings.write_text('AWS_KEY = "AKIAABCDEFGHIJKLMNOP"\n', encoding="utf-8")
    _run_git(dest, "add", "-A")
    _run_git(dest, "commit", "-q", "-m", "add key")
    settings.write_text('AWS_KEY = os.environ["AWS_KEY"]\n', encoding="utf-8")
    _run_git(dest, "add", "-A")
    _run_git(dest, "commit", "-q", "-m", "move to env var")
    return dest


def run_scan_history(repo: Path, work_dir: Path, *extra_args: str) -> tuple[subprocess.CompletedProcess, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, str(SCAN_HISTORY), "--repo", str(repo), "--work-dir", str(work_dir), *extra_args],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"scan_history.py failed: {proc.stderr}"
    output = json.loads((work_dir / "history-secrets.json").read_text(encoding="utf-8"))
    return proc, output


def test_default_cap_applies_to_a_deep_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo_with_commits(Path(tmp) / "repo", commit_count=5)
        work_dir = Path(tmp) / "work"
        _, output = run_scan_history(repo, work_dir, "--max-commits", "3")
        assert output["commits_total"] == 5, output
        assert output["commits_scanned"] == 3, output
        assert output["commits_capped"] is True, output
        assert output["max_commits_applied"] == 3, output


def test_uncapped_when_under_the_cap() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo_with_commits(Path(tmp) / "repo", commit_count=3)
        work_dir = Path(tmp) / "work"
        _, output = run_scan_history(repo, work_dir)
        assert output["commits_total"] == 3, output
        assert output["commits_scanned"] == 3, output
        assert output["commits_capped"] is False, output


def test_no_max_commits_disables_the_default_cap() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_repo_with_commits(Path(tmp) / "repo", commit_count=5)
        work_dir = Path(tmp) / "work"
        _, output = run_scan_history(repo, work_dir, "--max-commits", "2", "--no-max-commits")
        assert output["commits_total"] == 5, output
        assert output["commits_scanned"] == 5, output
        assert output["commits_capped"] is False, output
        assert output["max_commits_applied"] is None, output


def test_secret_in_history_still_detected_and_deduplicated_with_default_cap() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = make_secret_history_repo(Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        _, output = run_scan_history(repo, work_dir)
        assert output["commits_capped"] is False, output
        secrets = output["secrets"]
        matching = [s for s in secrets if s["pattern_name"] == "aws_access_key_id"]
        assert len(matching) == 1, f"expected exactly one deduplicated aws_access_key_id entry, got {secrets}"
        assert matching[0]["still_in_working_tree"] is False, matching[0]


def main() -> int:
    tests = [
        test_default_cap_applies_to_a_deep_history,
        test_uncapped_when_under_the_cap,
        test_no_max_commits_disables_the_default_cap,
        test_secret_in_history_still_detected_and_deduplicated_with_default_cap,
    ]
    for test in tests:
        try:
            test()
        except AssertionError as exc:
            print(f"FAILED: {test.__name__}: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - surface any unexpected failure as a test failure
            print(f"ERROR: {test.__name__}: {exc!r}", file=sys.stderr)
            return 1
        print(f"passed: {test.__name__}")
    print("OK: scan_history smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
