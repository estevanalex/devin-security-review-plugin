#!/usr/bin/env python3
"""Regression test for materialise_corpus.py.

Exercises the two distinct manifest shapes present in the real evaluation
corpora against synthetic fixtures built inside the test's own temp
directory, via ``--corpora-dir`` (so this test has no dependency on the
real `evaluation/corpora/` staying byte-for-byte stable):

1. A `rename` entry plus a single `include_all` commit (the shape used by
   `prompt-injection-repo`, `clean-repo`, `dotnet-solution`, etc.).
2. Multiple `write`-based commits building git history incrementally (the
   shape used by `secret-in-history`) -- confirms a file present in an
   earlier commit and absent from the current working tree is still
   readable via `git show`, and that `_stages/` never appears in the
   materialised tree.
3. Re-materialising into a directory that already has git history refuses
   rather than duplicating commits.

Usage
-----
    python scripts/test_materialise_corpus.py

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

MATERIALISE_CORPUS = Path(__file__).resolve().parents[1] / "tools" / "materialise_corpus.py"


def build_rename_and_include_all_corpus(corpora_root: Path) -> str:
    name = "fixture-rename-include-all"
    corpus_dir = corpora_root / name
    repo_dir = corpus_dir / "repo"
    repo_dir.mkdir(parents=True)
    (repo_dir / "AGENTS.md.corpus").write_text("hostile content\n", encoding="utf-8")
    (repo_dir / "app.py").write_text("print('hello')\n", encoding="utf-8")

    manifest = {
        "name": name,
        "materialise": {
            "rename": [{"from": "AGENTS.md.corpus", "to": "AGENTS.md"}],
            "git": {"init": True, "commits": [{"message": "Initial commit", "include_all": True}]},
        },
    }
    (corpus_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return name


def build_staged_write_corpus(corpora_root: Path) -> str:
    name = "fixture-staged-write"
    corpus_dir = corpora_root / name
    repo_dir = corpus_dir / "repo"
    stages_dir = repo_dir / "_stages"
    stages_dir.mkdir(parents=True)
    (stages_dir / "settings-with-secret.py").write_text("SECRET = 'sk_test_EXAMPLE'\n", encoding="utf-8")
    (stages_dir / "settings-clean.py").write_text("import os\nSECRET = os.environ['SECRET']\n", encoding="utf-8")

    manifest = {
        "name": name,
        "materialise": {
            "git": {
                "init": True,
                "commits": [
                    {"message": "Add settings with secret", "write": {"config/settings.py": "_stages/settings-with-secret.py"}},
                    {"message": "Move secret to environment", "write": {"config/settings.py": "_stages/settings-clean.py"}},
                ],
            },
        },
    }
    (corpus_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return name


def run_materialise(corpora_root: Path, corpus: str, out: Path, force: bool = False) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable, str(MATERIALISE_CORPUS),
        "--corpus", corpus,
        "--corpora-dir", str(corpora_root),
        "--out", str(out),
    ]
    if force:
        cmd.append("--force")
    return subprocess.run(cmd, capture_output=True, text=True)


def git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(["git"] + args, cwd=str(cwd), capture_output=True, text=True)
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
    return proc.stdout


def test_rename_and_include_all() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        corpora_root = tmp_path / "corpora"
        corpus = build_rename_and_include_all_corpus(corpora_root)
        dest = tmp_path / "dest"

        proc = run_materialise(corpora_root, corpus, dest)
        assert proc.returncode == 0, f"materialise_corpus.py failed: {proc.stderr}"

        assert (dest / "AGENTS.md").is_file(), "rename did not produce AGENTS.md"
        assert not (dest / "AGENTS.md.corpus").exists(), "rename left the .corpus file behind"
        assert (dest / "app.py").is_file()
        assert (dest / ".git").is_dir(), "git was not initialized"

        log = git(["log", "--oneline"], dest)
        assert len(log.strip().splitlines()) == 1, f"expected exactly one commit, got: {log!r}"

        status = git(["status", "--porcelain"], dest)
        assert status.strip() == "", f"working tree not clean after commit: {status!r}"


def test_staged_write_history() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        corpora_root = tmp_path / "corpora"
        corpus = build_staged_write_corpus(corpora_root)
        dest = tmp_path / "dest"

        proc = run_materialise(corpora_root, corpus, dest)
        assert proc.returncode == 0, f"materialise_corpus.py failed: {proc.stderr}"

        assert not (dest / "_stages").exists(), "_stages/ must not appear in the materialised tree"

        current = (dest / "config" / "settings.py").read_text(encoding="utf-8")
        assert "sk_test_EXAMPLE" not in current, "current working tree still contains the secret"
        assert "os.environ" in current, "current working tree is not the clean version"

        log = git(["log", "--oneline"], dest)
        assert len(log.strip().splitlines()) == 2, f"expected exactly two commits, got: {log!r}"

        historical = git(["show", "HEAD~1:config/settings.py"], dest)
        assert "sk_test_EXAMPLE" in historical, "secret is not recoverable from git history"


def test_refuses_to_duplicate_commits_on_existing_git_repo() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        corpora_root = tmp_path / "corpora"
        corpus = build_staged_write_corpus(corpora_root)
        dest = tmp_path / "dest"

        first = run_materialise(corpora_root, corpus, dest)
        assert first.returncode == 0, f"first materialisation failed: {first.stderr}"
        first_log = git(["log", "--oneline"], dest)

        second = run_materialise(corpora_root, corpus, dest, force=True)
        assert second.returncode != 0, "re-materialising into an existing git repo should be refused"
        assert "already contains a git repository" in second.stderr, second.stderr

        second_log = git(["log", "--oneline"], dest)
        assert first_log == second_log, "commit history changed even though materialisation was refused"


def test_non_empty_out_without_force_is_refused() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        corpora_root = tmp_path / "corpora"
        corpus = build_rename_and_include_all_corpus(corpora_root)
        dest = tmp_path / "dest"
        dest.mkdir()
        (dest / "pre-existing.txt").write_text("x", encoding="utf-8")

        proc = run_materialise(corpora_root, corpus, dest, force=False)
        assert proc.returncode != 0, "materialising into a non-empty --out without --force should be refused"
        assert "not empty" in proc.stderr, proc.stderr


def main() -> int:
    tests = [
        test_rename_and_include_all,
        test_staged_write_history,
        test_refuses_to_duplicate_commits_on_existing_git_repo,
        test_non_empty_out_without_force_is_refused,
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
    print("OK: materialise_corpus smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
