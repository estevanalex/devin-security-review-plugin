"""Prepare a synthetic diff basis for a materialised evaluation corpus.

A `--since` (diff-mode) corpus run needs a git history where HEAD differs
from an earlier basis commit by a known, small set of files. Materialised
corpora ship a single commit (or, for secret-in-history, a fixed defect
history), so this tool appends one whitespace-only commit on top and tags
the pre-change HEAD as the diff basis.

The changed-file set is chosen deterministically:

  * ``--files`` — explicit comma-separated repo-relative paths (wins).
  * ``--corpus <name>`` — the first half (rounded up) of the corpus's
    ``expected.json`` ``must_find`` anchors, sorted by id, mapped to tracked
    files. This guarantees at least one must_find lands inside the diff
    (in-scope recall stays exercised) while the rest sit outside it
    (carry-forward and exclusion stay exercised).
  * Neither — the first five tracked files in ``git ls-files`` order
    (covers corpora like clean-repo that assert no must_find).

Each chosen file gains one trailing newline — a content change that
``git diff --name-only`` reports but that cannot alter any finding: evidence
anchors are file-level and line numbers never participate in matching.

Usage
-----
    python tools/prepare_diff_basis.py --repo /tmp/mono-node-ts --corpus mono-node-ts
    python tools/prepare_diff_basis.py --repo /tmp/clean-repo --files app/orders.py,Dockerfile
    python tools/prepare_diff_basis.py --repo /tmp/x --corpus y --dry-run

Prints a JSON document on stdout::

    {"basis_ref": "eval-diff-basis", "basis_sha": "...", "head_sha": "...",
     "changed_files": [...]}

``--since <basis_ref>`` (the tag) then scopes a review run to exactly the
files listed. The tag name defaults to ``eval-diff-basis``; the tool refuses
to overwrite an existing tag.

Exit codes
----------
  0   success (or --dry-run plan printed)
  2   hard failure: not a git repo, dirty tree, unknown corpus, no usable
      files, existing tag, or a git invocation failed

Stdlib only — no third-party dependencies.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPORA_DIR = REPO_ROOT / "evaluation" / "corpora"
DEFAULT_TAG = "eval-diff-basis"
FALLBACK_FILE_COUNT = 5

# Anchor/path normalisation delegates to findings_state.py — the sole
# authority (same convention as measure_id_stability.py). This also fixes a
# real bug: the previous local copy used ``lstrip("./")``, which ate the
# leading dot of dot-directories ('.github/workflows/x.yml' -> 'github/...')
# and could never resolve such anchors to tracked files.
sys.path.insert(0, str(REPO_ROOT / "plugin" / "scripts"))
import findings_state  # noqa: E402


def die(msg: str) -> None:
    print(f"[prepare_diff_basis] {msg}", file=sys.stderr)
    sys.exit(2)


def run_git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if check and proc.returncode != 0:
        die(f"git {' '.join(args)} failed: {proc.stderr.strip()[:300]}")
    return proc


def tracked_files(repo: Path) -> list[str]:
    proc = run_git(repo, "ls-files")
    return sorted(
        findings_state.normalise_repo_path(line)
        for line in proc.stdout.splitlines()
        if line.strip()
    )


def normalise_anchor(anchor: str) -> str:
    """Map a citation-style anchor ('path:10', 'path#key', './path') to its
    repo-relative file path via the shared normaliser."""
    return findings_state.normalise_ref_path(anchor)


def select_files(args: argparse.Namespace, repo: Path) -> tuple[list[str], str]:
    """Return (files, how) — the deterministic changed-file selection."""
    tracked = set(tracked_files(repo))

    if args.files:
        seen = []
        for f in args.files.split(","):
            path = normalise_anchor(f)
            if path and path not in seen:
                seen.append(path)
        chosen = seen
        how = "--files"
    elif args.corpus:
        expected_path = Path(args.corpora_dir) / args.corpus / "expected.json"
        if not expected_path.is_file():
            die(f"expected.json not found for corpus '{args.corpus}': "
                f"{expected_path}")
        try:
            expected = json.loads(expected_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            die(f"expected.json for '{args.corpus}' is not valid JSON: {exc}")
        must_find = expected.get("must_find") or []
        anchors = []
        for mf in sorted(must_find, key=lambda m: str(m.get("id", ""))):
            path = normalise_anchor(str(mf.get("anchor", "")))
            if path and path not in anchors:
                anchors.append(path)
        if not anchors:
            # No must_find (e.g. the clean-repo FP control): fall back to a
            # small deterministic slice of the tree so the diff still
            # exercises exclusion and carry-forward.
            fallback = sorted(tracked)[:FALLBACK_FILE_COUNT]
            return fallback, "fallback (no must_find anchors)"
        half = (len(anchors) + 1) // 2
        chosen = anchors[:half]
        how = f"first {half}/{len(anchors)} must_find anchors"
    else:
        die("nothing to base the diff on — pass --files or --corpus")

    missing = [f for f in chosen if f not in tracked]
    if missing:
        die(f"chosen file(s) are not tracked in the repo: {missing}")
    if not chosen:
        die("file selection produced an empty set")
    return chosen, how


def main() -> int:
    p = argparse.ArgumentParser(
        description="Append a whitespace-only commit to a materialised "
                    "corpus and tag the pre-change HEAD as its --since basis.",
    )
    p.add_argument("--repo", required=True,
                   help="materialised corpus directory (a git work tree)")
    p.add_argument("--corpus",
                   help="corpus name — derives the changed-file set from "
                        "expected.json must_find anchors")
    p.add_argument("--corpora-dir", default=str(DEFAULT_CORPORA_DIR),
                   help="corpora root (default: evaluation/corpora)")
    p.add_argument("--files",
                   help="comma-separated repo-relative paths to change "
                        "(overrides --corpus derivation)")
    p.add_argument("--tag", default=DEFAULT_TAG,
                   help=f"basis tag name (default: {DEFAULT_TAG})")
    p.add_argument("--dry-run", action="store_true",
                   help="print the plan without committing")
    args = p.parse_args()

    repo = Path(args.repo).expanduser().resolve()
    if not repo.is_dir():
        die(f"repo path does not exist: {repo}")
    inside = run_git(repo, "rev-parse", "--is-inside-work-tree", check=False)
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        die(f"{repo} is not a git work tree — materialise the corpus first")

    status = run_git(repo, "status", "--porcelain")
    if status.stdout.strip():
        die("working tree is not clean — the synthetic commit must contain "
            "only the chosen files:\n" + status.stdout.strip()[:800])

    if run_git(repo, "rev-parse", "--verify", "--quiet",
               f"refs/tags/{args.tag}", check=False).returncode == 0:
        die(f"tag '{args.tag}' already exists — delete it or pass another "
            "--tag")

    files, how = select_files(args, repo)
    basis_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()

    plan = {
        "repo": str(repo),
        "basis_tag": args.tag,
        "basis_sha": basis_sha,
        "changed_files": files,
        "selection": how,
        "mutation": "append one trailing newline per file",
    }
    if args.dry_run:
        print(json.dumps(plan, indent=2))
        return 0

    for rel in files:
        target = repo / rel
        try:
            data = target.read_bytes()
        except OSError as exc:
            die(f"cannot read {rel}: {exc}")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            die(f"{rel} is not UTF-8 text — refusing to append a newline "
                "blindly; choose a different --files set")
        try:
            with target.open("ab") as fh:
                fh.write(b"\n")
        except OSError as exc:
            die(f"cannot append to {rel}: {exc}")

    run_git(repo, "add", "--", *files)
    run_git(repo, "commit", "-q", "-m",
            "eval: synthetic diff basis (whitespace-only scope marker)")
    run_git(repo, "tag", args.tag, basis_sha)

    head_sha = run_git(repo, "rev-parse", "HEAD").stdout.strip()
    out = {
        "basis_ref": args.tag,
        "basis_sha": basis_sha,
        "head_sha": head_sha,
        "changed_files": files,
        "selection": how,
    }
    print(json.dumps(out, indent=2))
    print(f"[prepare_diff_basis] basis '{args.tag}' -> {basis_sha[:12]}; "
          f"HEAD {head_sha[:12]}; {len(files)} file(s) changed "
          f"({how})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
