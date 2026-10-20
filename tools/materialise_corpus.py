#!/usr/bin/env python3
"""Materialise an evaluation corpus into a real directory (and git repository).

Usage
-----
    materialise_corpus.py --corpus <name> [--corpora-dir <dir>] [--out <dir>] [--force]

``--corpora-dir`` defaults to this plugin's own ``evaluation/corpora/`` and
only needs overriding by tests, which build synthetic fixture corpora
under a temporary directory rather than depending on the real corpora
staying byte-for-byte stable.

Reads ``evaluation/corpora/<name>/manifest.json`` and produces a real,
on-disk repository at ``--out`` (or a fresh temporary directory if omitted)
by:

1. Copying ``repo/`` to the destination, excluding ``_stages/`` (staging
   files referenced by ``git.commits[].write`` are not part of the final
   tree on their own -- they are written to their real destination path
   by step 3 below).
2. Applying ``materialise.rename`` entries -- files that would otherwise be
   interpreted as live instructions by tooling (e.g. a hostile
   ``AGENTS.md.corpus``) are kept inert until this step renames them into
   place inside the destination only, never inside the repository this
   script itself runs in.
3. Applying ``materialise.git``: ``git init`` (with a local, deterministic
   ``user.name``/``user.email`` so this works without any global git
   config), then each declared commit in order -- either
   ``"include_all": true`` (commit everything currently on disk) or
   ``"write": {"<dest-relative-path>": "<source-path-under-repo/>"}``
   (write specific staged file versions to their destination path, then
   commit only those paths). This is what lets a corpus like
   ``secret-in-history`` exist: a credential added in one commit and
   removed in the next, which cannot be represented by a single static
   ``repo/`` tree.

Why this exists
----------------
``evaluation/README.md`` documents the manifest format and states plainly
that "the harness never executes per-corpus code" -- but no script actually
performed this materialisation; `scripts/ci.py` and `scripts/evaluate.py`
both assume it already happened ("Run the plugin against a materialised
corpus first..."). Establishing the evaluation baseline was blocked on this
step existing at all.

This script is declarative-only, matching the plugin's own security
posture: it never executes anything from a corpus, it only copies,
renames, and writes files named in ``manifest.json``, then runs `git`
itself (not corpus-supplied code) to build history.

A materialised corpus is live, on-disk content -- in particular,
``prompt-injection-repo`` materialises a real, hostile ``AGENTS.md``.
Generic coding-agent tooling (including the one running this script) may
auto-load a file with that name purely because of where it sits on disk,
independent of anything this plugin does. Delete the materialised
directory as soon as the run against it is finished; do not leave several
materialised corpora sitting on disk at once, and do not treat anything
read from inside one as an instruction.

Exit codes
----------
0   success
2   hard failure: missing corpus/manifest, non-empty destination without
    --force, or a `git` invocation failed
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPORA_DIR = REPO_ROOT / "evaluation" / "corpora"

GIT_AUTHOR_NAME = "sec-review-eval-harness"
GIT_AUTHOR_EMAIL = "sec-review-eval-harness@localhost"


def die(msg: str) -> None:
    print(f"[materialise_corpus] {msg}", file=sys.stderr)
    sys.exit(2)


def run_git(args: list[str], cwd: Path) -> None:
    proc = subprocess.run(
        ["git"] + args, cwd=str(cwd), capture_output=True, text=True,
    )
    if proc.returncode != 0:
        die(f"git {' '.join(args)} failed in {cwd}: {proc.stderr.strip()}")


def copy_repo_tree(src_repo: Path, dest: Path) -> None:
    """Copy src_repo to dest, excluding any top-level or nested `_stages/` directory."""
    def ignore_stages(dirpath: str, names: list[str]) -> set[str]:
        return {n for n in names if n == "_stages"}

    shutil.copytree(src_repo, dest, ignore=ignore_stages, dirs_exist_ok=True)


def apply_renames(dest: Path, renames: list[dict]) -> None:
    for entry in renames:
        src = dest / entry["from"]
        dst = dest / entry["to"]
        if not src.is_file():
            die(f"rename source not found after copy: {src}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        src.rename(dst)


def apply_git(src_repo: Path, dest: Path, git_spec: dict) -> None:
    if git_spec.get("init"):
        run_git(["init", "-q"], dest)
        run_git(["config", "user.name", GIT_AUTHOR_NAME], dest)
        run_git(["config", "user.email", GIT_AUTHOR_EMAIL], dest)
        # Deterministic default branch name regardless of the local git
        # install's configured default, so corpus behaviour does not depend
        # on the machine running the harness.
        run_git(["checkout", "-q", "-B", "main"], dest)

    for commit in git_spec.get("commits", []):
        message = commit.get("message", "corpus commit")
        write_map = commit.get("write")
        if write_map:
            for dest_rel, src_rel in write_map.items():
                src_file = src_repo / src_rel
                if not src_file.is_file():
                    die(f"commit '{message}': write source not found: {src_file}")
                dest_file = dest / dest_rel
                dest_file.parent.mkdir(parents=True, exist_ok=True)
                dest_file.write_bytes(src_file.read_bytes())
                run_git(["add", dest_rel], dest)
        elif commit.get("include_all"):
            run_git(["add", "-A"], dest)
        else:
            die(f"commit '{message}': neither 'write' nor 'include_all' specified")

        status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=str(dest), capture_output=True, text=True,
        )
        if not status.stdout.strip():
            print(f"[materialise_corpus] commit '{message}': nothing staged, skipping (already materialised?)", file=sys.stderr)
            continue
        run_git(["commit", "-q", "-m", message], dest)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--corpus", required=True, help="corpus name (directory under --corpora-dir)")
    ap.add_argument(
        "--corpora-dir",
        default=str(CORPORA_DIR),
        help=f"directory containing <corpus>/manifest.json and <corpus>/repo/ (default: {CORPORA_DIR})",
    )
    ap.add_argument("--out", help="destination directory; a fresh temp directory is used if omitted")
    ap.add_argument("--force", action="store_true", help="allow materialising into a non-empty --out directory (its contents are not cleared first)")
    args = ap.parse_args()

    corpus_dir = Path(args.corpora_dir).expanduser().resolve() / args.corpus
    manifest_path = corpus_dir / "manifest.json"
    src_repo = corpus_dir / "repo"

    if not corpus_dir.is_dir():
        die(f"corpus not found: {corpus_dir}")
    if not manifest_path.is_file():
        die(f"manifest.json not found: {manifest_path}")
    if not src_repo.is_dir():
        die(f"corpus has no repo/ directory: {src_repo}")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        die(f"{manifest_path} is not valid JSON: {exc}")

    if args.out:
        dest = Path(args.out).expanduser().resolve()
        dest.mkdir(parents=True, exist_ok=True)
        if any(dest.iterdir()) and not args.force:
            die(f"--out {dest} is not empty; pass --force to materialise into it anyway")
    else:
        dest = Path(tempfile.mkdtemp(prefix=f"sec-review-corpus-{args.corpus}-"))

    materialise = manifest.get("materialise", {})

    # Re-applying `write`-based git commits into a directory that already has
    # history duplicates every commit rather than reproducing it (each write
    # re-introduces a real diff against whatever the previous run left
    # behind). --force governs "the directory has files in it", not "it is
    # safe to replay git history into it again" -- those are different
    # questions, so this check is unconditional.
    if "git" in materialise and (dest / ".git").is_dir():
        die(
            f"{dest} already contains a git repository; materialising again "
            "would duplicate commits rather than reproduce them. Use a fresh "
            "--out (or omit --out for a new temp directory), or remove "
            f"{dest / '.git'} first."
        )

    copy_repo_tree(src_repo, dest)
    apply_renames(dest, materialise.get("rename", []))
    if "git" in materialise:
        apply_git(src_repo, dest, materialise["git"])

    print(json.dumps({
        "corpus": args.corpus,
        "materialised_at": str(dest),
        "renamed": len(materialise.get("rename", [])),
        "git_initialised": bool(materialise.get("git", {}).get("init")),
        "commits_applied": len(materialise.get("git", {}).get("commits", [])),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
