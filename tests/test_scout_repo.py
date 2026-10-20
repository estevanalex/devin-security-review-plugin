#!/usr/bin/env python3
"""Regression test suite for scout_repo.py.

Materialises real evaluation corpora as temporary git repositories and
invokes scout_repo.py as a subprocess (the actual CLI contract), asserting
on the resulting repo-index.json, repo-facts.json and arch-graph.json.

Usage
-----
    python scripts/test_scout_repo.py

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

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
PLUGIN_ROOT = SCRIPTS_DIR.parent
SCOUT_REPO = SCRIPTS_DIR / "scout_repo.py"
# evaluation/ is a dev-only fixture tree at the repo root, not shipped under
# plugin/ -- see decisions.md's "shippable plugin moved to /plugin" entry.
CORPORA_DIR = REPO_ROOT / "evaluation" / "corpora"
REFERENCES_DIR = PLUGIN_ROOT / "references"


def _run_git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"


def materialise_corpus(corpus_name: str, dest: Path) -> Path:
    """Copy an evaluation corpus's repo/ contents into `dest` and git-init it.

    Follows the same materialisation pattern used throughout this plugin's
    own development: copy corpus repo/ contents to a directory, `git init -q`,
    `git add -A`, commit with a fixed test identity.
    """
    import shutil

    src = CORPORA_DIR / corpus_name / "repo"
    assert src.is_dir(), f"corpus fixture missing: {src}"
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dest, dirs_exist_ok=True)
    _run_git(dest, "init", "-q")
    _run_git(dest, "add", "-A")
    _run_git(dest, "-c", "user.email=a@b.c", "-c", "user.name=test", "commit", "-q", "-m", "init")
    return dest


def run_scout_repo(repo: Path, work_dir: Path, *extra_args: str) -> subprocess.CompletedProcess:
    work_dir.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        [
            sys.executable, str(SCOUT_REPO),
            "--repo", str(repo),
            "--work-dir", str(work_dir),
            *extra_args,
        ],
        capture_output=True,
        text=True,
    )


def load_outputs(work_dir: Path) -> tuple[dict, dict, dict]:
    index = json.loads((work_dir / "repo-index.json").read_text(encoding="utf-8"))
    facts = json.loads((work_dir / "repo-facts.json").read_text(encoding="utf-8"))
    arch_graph = json.loads((work_dir / "arch-graph.json").read_text(encoding="utf-8"))
    return index, facts, arch_graph


def test_full_mode_scans_everything() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        coverage = facts["content_scan_coverage"]
        assert coverage["mode"] == "full", coverage
        assert coverage["truncated"] is False, coverage
        assert coverage["scanned_files"] == coverage["total_files"] == facts["file_count"], coverage


def test_sampled_mode_bounds_and_reports_truncation() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir, "--mode", "sampled", "--max-content-scan-files", "2")
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        index, facts, _ = load_outputs(work_dir)
        coverage = facts["content_scan_coverage"]
        assert coverage["mode"] == "sampled", coverage
        assert coverage["truncated"] is True, coverage
        assert coverage["scanned_files"] == 2, coverage
        assert coverage["total_files"] == index["file_count"], coverage
        assert isinstance(coverage["selection_basis"], str) and coverage["selection_basis"], coverage


def test_sampled_mode_noop_when_under_cap() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir, "--mode", "sampled", "--max-content-scan-files", "999999")
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        coverage = facts["content_scan_coverage"]
        assert coverage["mode"] == "sampled", coverage
        assert coverage["truncated"] is False, coverage
        assert coverage["scanned_files"] == coverage["total_files"], coverage


def test_nonexistent_repo_exits_2() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        missing_repo = Path(tmp) / "does-not-exist"
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(missing_repo, work_dir)
        assert proc.returncode == 2, f"expected exit 2, got {proc.returncode}: {proc.stderr}"


def test_non_git_directory_exits_2() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        plain_dir = Path(tmp) / "plain"
        plain_dir.mkdir()
        (plain_dir / "file.txt").write_text("hello\n", encoding="utf-8")
        work_dir = Path(tmp) / "work"
        # Deliberately NOT git-initialised: this exercises the GitError path
        # (git ls-files failing because there is no repository), which main()
        # must surface as exit code 2, the same as the "repo does not exist"
        # path -- both are hard failures per the documented exit-code contract.
        proc = run_scout_repo(plain_dir, work_dir)
        assert proc.returncode == 2, f"expected exit 2, got {proc.returncode}: {proc.stderr}"


def test_clean_repo_produces_no_false_positive_secrets() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("clean-repo", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        candidates = facts["secret_candidates"]
        # Observed behaviour on this corpus (checked by hand): the clean Flask
        # app itself has zero secret-shaped strings, but its unit test fixture
        # (tests/test_orders.py) sets a dummy "postgresql://test:test@..."
        # connection string via monkeypatch, which the connection-string
        # regex legitimately matches -- it is credential-shaped text, even
        # though the credential itself is a throwaway test value, not a real
        # secret. The false-positive guard this test enforces is therefore:
        # no secret-shaped string appears anywhere OUTSIDE a test/fixture
        # path. A hit inside a test path is a known, accepted trade-off of a
        # regex that cannot tell "test:test" from a real password; a hit
        # outside one would be a genuine regression.
        non_test_hits = [
            c for c in candidates
            if not any("test" in part.lower() for part in c["file"].replace("\\", "/").split("/"))
        ]
        assert not non_test_hits, f"unexpected secret candidate(s) outside test paths: {non_test_hits}"


def test_ai_agentic_detection_true_positive_and_true_negative() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        agentic_repo = materialise_corpus("agentic-langgraph", Path(tmp) / "agentic")
        agentic_work = Path(tmp) / "agentic-work"
        proc = run_scout_repo(agentic_repo, agentic_work)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"
        _, agentic_facts, _ = load_outputs(agentic_work)
        assert agentic_facts["ai_agentic_detected"] is True, agentic_facts["ai_agentic_detected"]
        assert agentic_facts["ai_agentic_signals"], "expected non-empty ai_agentic_signals"

        clean_repo = materialise_corpus("clean-repo", Path(tmp) / "clean")
        clean_work = Path(tmp) / "clean-work"
        proc = run_scout_repo(clean_repo, clean_work)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"
        _, clean_facts, _ = load_outputs(clean_work)
        assert clean_facts["ai_agentic_detected"] is False, clean_facts["ai_agentic_detected"]


def test_arch_graph_matches_schema_shape() -> None:
    schema = json.loads((REFERENCES_DIR / "arch-graph-schema.json").read_text(encoding="utf-8"))
    top_required = schema["required"]
    node_required = schema["properties"]["nodes"]["items"]["required"]
    edge_required = schema["properties"]["edges"]["items"]["required"]

    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, _, arch_graph = load_outputs(work_dir)
        for key in top_required:
            assert key in arch_graph, f"arch-graph.json missing required top-level key: {key}"
        assert arch_graph["nodes"], "expected at least one node for a monorepo workspace fixture"
        for node in arch_graph["nodes"]:
            for key in node_required:
                assert key in node, f"arch-graph.json node missing required key {key}: {node}"
        assert arch_graph["edges"], "expected at least one edge for a monorepo workspace fixture"
        for edge in arch_graph["edges"]:
            for key in edge_required:
                assert key in edge, f"arch-graph.json edge missing required key {key}: {edge}"


def test_repo_index_and_repo_facts_top_level_keys_match_schemas() -> None:
    # Subset check, not exact-match: repo-index.json/repo-facts.json only ever
    # add keys documented in references/repo-index-schema.json and
    # references/repo-facts-schema.json (Task A/B), so every key the script
    # actually emits today must be a schema property. The converse (every
    # schema property present in the file) is not required here, since a
    # schema key may legitimately be conditional in the actual script (there
    # is none for these two files today, but the test does not assume that
    # invariant holds forever) -- a subset check catches real drift (a new
    # emitted key with no matching schema entry) without being brittle to a
    # schema documenting an optional key that a given run does not emit.
    index_schema = json.loads((REFERENCES_DIR / "repo-index-schema.json").read_text(encoding="utf-8"))
    facts_schema = json.loads((REFERENCES_DIR / "repo-facts-schema.json").read_text(encoding="utf-8"))
    index_schema_keys = set(index_schema["properties"].keys())
    facts_schema_keys = set(facts_schema["properties"].keys())

    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        index, facts, _ = load_outputs(work_dir)
        missing_index_keys = set(index.keys()) - index_schema_keys
        assert not missing_index_keys, f"repo-index.json key(s) not documented in repo-index-schema.json: {missing_index_keys}"
        missing_facts_keys = set(facts.keys()) - facts_schema_keys
        assert not missing_facts_keys, f"repo-facts.json key(s) not documented in repo-facts-schema.json: {missing_facts_keys}"


def test_second_run_preserves_previous_arch_graph() -> None:
    """A re-run against the same work_dir snapshots the prior arch-graph.json
    to arch-graph-previous.json before overwriting it -- the input
    diff_graph.py needs to detect architecture drift across runs. A first
    run must not produce this file at all (nothing to preserve yet).

    Checks file existence/content on disk rather than comparing the printed
    `arch_graph_previous_path` string against a manually-built path: the
    script resolves --work-dir via Path.resolve(), which on some Windows
    setups normalises a long username to its 8.3 short form, so a plain
    string comparison against an unresolved path is not reliable here.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = materialise_corpus("mono-node-ts", Path(tmp) / "repo")
        work_dir = Path(tmp) / "work"

        first = run_scout_repo(repo, work_dir)
        assert first.returncode == 0, f"first scout_repo.py run failed: {first.stderr}"
        first_summary = json.loads(first.stdout)
        assert first_summary["arch_graph_previous_path"] is None, first_summary
        assert not (work_dir / "arch-graph-previous.json").exists()

        first_arch_graph = (work_dir / "arch-graph.json").read_text(encoding="utf-8")

        second = run_scout_repo(repo, work_dir)
        assert second.returncode == 0, f"second scout_repo.py run failed: {second.stderr}"
        second_summary = json.loads(second.stdout)
        assert second_summary["arch_graph_previous_path"] is not None, second_summary
        assert Path(second_summary["arch_graph_previous_path"]).name == "arch-graph-previous.json", second_summary

        previous_path = work_dir / "arch-graph-previous.json"
        assert previous_path.is_file(), "arch-graph-previous.json was not written on the second run"
        assert previous_path.read_text(encoding="utf-8") == first_arch_graph, (
            "arch-graph-previous.json does not match the first run's arch-graph.json"
        )


def test_npm_lockfile_deps_no_dangling_edges_without_workspace() -> None:
    """A standalone package.json (no "workspaces" field, not a pnpm/workspace
    member) still gets a node for its own depends_on edges to resolve against.

    Regression test for a real-run defect: `_detect_npm_lockfile_deps()` computed
    `root_id` from the package.json path and added a `depends_on` edge from it for
    every transitive dependency, but never called `add_node()` for `root_id` itself
    -- relying entirely on `_detect_npm_pnpm_workspaces()` having already created
    that node, which it only does for a package.json that declares "workspaces" or
    is a workspace member. A standalone package (its own package-lock.json, no
    workspace linkage -- exactly `attachenext-vite-app` in a real review) got zero
    nodes and every one of its dependency edges was dangling: on one real run this
    produced 103,087 "dangling edge" validator errors from a single package.json.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        app_dir = repo / "standalone-app"
        app_dir.mkdir()
        (app_dir / "package.json").write_text(json.dumps({
            "name": "standalone-app",
            "dependencies": {"leftpad": "1.0.0"},
        }), encoding="utf-8")
        (app_dir / "package-lock.json").write_text(json.dumps({
            "name": "standalone-app",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "standalone-app", "dependencies": {"leftpad": "1.0.0"}},
                "node_modules/leftpad": {"version": "1.0.0"},
            },
        }), encoding="utf-8")
        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test", "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, _, arch_graph = load_outputs(work_dir)
        node_ids = {n["id"] for n in arch_graph["nodes"]}
        depends_on_edges = [e for e in arch_graph["edges"] if e["kind"] == "depends_on"]
        assert depends_on_edges, "expected at least one depends_on edge from the lockfile"
        for edge in depends_on_edges:
            assert edge["from"] in node_ids, f"dangling edge: 'from'={edge['from']!r} has no node"
            assert edge["to"] in node_ids, f"dangling edge: 'to'={edge['to']!r} has no node"
        assert "standalone-app/package.json" in node_ids, (
            "root package.json must have its own node even with no workspace declaration"
        )


def main() -> int:
    tests = [
        test_full_mode_scans_everything,
        test_sampled_mode_bounds_and_reports_truncation,
        test_sampled_mode_noop_when_under_cap,
        test_nonexistent_repo_exits_2,
        test_non_git_directory_exits_2,
        test_clean_repo_produces_no_false_positive_secrets,
        test_ai_agentic_detection_true_positive_and_true_negative,
        test_arch_graph_matches_schema_shape,
        test_repo_index_and_repo_facts_top_level_keys_match_schemas,
        test_second_run_preserves_previous_arch_graph,
        test_npm_lockfile_deps_no_dangling_edges_without_workspace,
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

    print("OK: scout_repo smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
