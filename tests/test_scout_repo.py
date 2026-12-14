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

import base64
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
        # Deliberately NOT git-initialized: this exercises the GitError path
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
        # Observed behavior on this corpus (checked by hand): the clean Flask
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
    setups normalizes a long username to its 8.3 short form, so a plain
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
    workspace linkage -- exactly `orders-vite-app` in a real review) got zero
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


def _sri(b64: str) -> str:
    return f"sha512-{b64}"


def _sri_hex(b64: str) -> str:
    return base64.b64decode(b64).hex()


EXPRESS_B64 = "c2hhNTEyLWV4cHJlc3MtcGFja2FnZQ=="
FASTIFY_B64 = "c2hhNTEyLWZhc3RpZnktcGFja2FnZQ=="
MOCHA_B64 = "c2hhNTEyLW1vY2hhLXBhY2thZ2U="


def test_lockfile_dep_kind_direct_and_hashes() -> None:
    """dep_kind/direct/hashes correctness across the three parsed lockfile
    families, in one synthetic repo:

    * package-lock.json: prod/dev/optional declarations, a nested
      ``node_modules/<parent>/node_modules/`` install that must stay
      transitive even though the bare name is declared at root, a
      workspace-member manifest's direct dep, and SRI integrity -> hashes.
    * pnpm-lock.yaml (v6): importers direct deps (dev stays direct now),
      packages:-only entries transitive, resolution.integrity -> hashes,
      and importer nodes winning the merge over the flat packages: emit.
    * Cargo.toml/Cargo.lock: prod/optional/dev/build-dependencies kinds
      and an undeclared lockfile entry staying transitive.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        (repo / "packages" / "tool").mkdir(parents=True)

        (repo / "package.json").write_text(json.dumps({
            "name": "mixed-fixture",
            "workspaces": ["packages/*"],
            "dependencies": {"express": "^4.18.2"},
            "devDependencies": {"jest": "^29.7.0", "body-parser": "^1.0.0"},
            "optionalDependencies": {"fsevents": "^2.3.3"},
        }), encoding="utf-8")
        (repo / "packages" / "tool" / "package.json").write_text(json.dumps({
            "name": "tool",
            "dependencies": {"lodash": "^4.17.21"},
        }), encoding="utf-8")
        (repo / "package-lock.json").write_text(json.dumps({
            "name": "mixed-fixture",
            "lockfileVersion": 3,
            "packages": {
                "": {
                    "name": "mixed-fixture",
                    "dependencies": {"express": "^4.18.2"},
                    "devDependencies": {"jest": "^29.7.0",
                                        "body-parser": "^1.0.0"},
                    "optionalDependencies": {"fsevents": "^2.3.3"},
                },
                "packages/tool": {
                    "name": "tool",
                    "dependencies": {"lodash": "^4.17.21"},
                },
                "node_modules/express": {
                    "version": "4.18.2",
                    "integrity": _sri(EXPRESS_B64),
                },
                "node_modules/jest": {"version": "29.7.0"},
                "node_modules/fsevents": {"version": "2.3.3"},
                "node_modules/body-parser": {"version": "1.0.0"},
                "node_modules/lodash": {"version": "4.17.21"},
                # express needs body-parser@^2 while root declares ^1:
                # npm nests the conflicting version -- the nested copy is
                # transitive even though 'body-parser' is a declared name.
                "node_modules/express/node_modules/body-parser": {
                    "version": "2.0.0"},
            },
        }), encoding="utf-8")

        (repo / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '6.0'\n"
            "\n"
            "importers:\n"
            "\n"
            "  .:\n"
            "    dependencies:\n"
            "      fastify:\n"
            "        specifier: ^4.0.0\n"
            "        version: 4.0.0\n"
            "    devDependencies:\n"
            "      mocha:\n"
            "        specifier: ^10.0.0\n"
            "        version: 10.0.0\n"
            "\n"
            "packages:\n"
            "\n"
            f"  /fastify@4.0.0:\n"
            f"    resolution: {{integrity: {_sri(FASTIFY_B64)}}}\n"
            "    dev: false\n"
            "\n"
            f"  /mocha@10.0.0:\n"
            f"    resolution: {{integrity: {_sri(MOCHA_B64)}}}\n"
            "    dev: true\n"
            "\n"
            "  /chalk@5.0.0:\n"
            "    dev: false\n",
            encoding="utf-8")

        (repo / "Cargo.toml").write_text(
            "[package]\n"
            "name = \"rust-part\"\n"
            "version = \"0.1.0\"\n"
            "\n"
            "[dependencies]\n"
            "serde = { version = \"1.0\", optional = true }\n"
            "tokio = \"1\"\n"
            "\n"
            "[dev-dependencies]\n"
            "criterion = \"0.5\"\n"
            "\n"
            "[build-dependencies]\n"
            "cc = \"1.0\"\n",
            encoding="utf-8")
        (repo / "Cargo.lock").write_text(
            "[[package]]\n"
            "name = \"rust-part\"\n"
            "version = \"0.1.0\"\n"
            "dependencies = [\"serde 1.0.0\", \"tokio 1.0.0\", "
            "\"criterion 0.5.0\", \"cc 1.0.0\"]\n"
            "\n"
            "[[package]]\n"
            "name = \"serde\"\n"
            "version = \"1.0.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"tokio\"\n"
            "version = \"1.0.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"criterion\"\n"
            "version = \"0.5.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"cc\"\n"
            "version = \"1.0.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"rand\"\n"
            "version = \"0.8.0\"\n",
            encoding="utf-8")

        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test",
                 "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, _, arch_graph = load_outputs(work_dir)
        coords = {
            n["id"]: n.get("package_coordinates")
            for n in arch_graph["nodes"]
            if n.get("kind") == "package" and n.get("package_coordinates")
        }

        expected = {
            # npm: declared in dependencies -> prod+direct
            "pkg:npm:express@4.18.2": (True, "prod"),
            # npm: devDependencies -> dev but STILL direct
            "pkg:npm:jest@29.7.0": (True, "dev"),
            "pkg:npm:fsevents@2.3.3": (True, "optional"),
            "pkg:npm:body-parser@1.0.0": (True, "dev"),
            # npm: nested conflicting version -> transitive despite the
            # bare name being declared at root
            "pkg:npm:body-parser@2.0.0": (False, "transitive"),
            # npm: workspace-member manifest declaration -> prod+direct
            "pkg:npm:lodash@4.17.21": (True, "prod"),
            # pnpm: importer dependencies/devDependencies -> direct
            "pkg:npm:fastify@4.0.0": (True, "prod"),
            "pkg:npm:mocha@10.0.0": (True, "dev"),
            # pnpm: packages:-only entry -> transitive
            "pkg:npm:chalk@5.0.0": (False, "transitive"),
            # cargo: optional = true -> optional; dev/build -> dev
            "pkg:crates.io:serde@1.0.0": (True, "optional"),
            "pkg:crates.io:tokio@1.0.0": (True, "prod"),
            "pkg:crates.io:criterion@0.5.0": (True, "dev"),
            "pkg:crates.io:cc@1.0.0": (True, "dev"),
            # cargo: lockfile entry with no manifest declaration
            "pkg:crates.io:rand@0.8.0": (False, "transitive"),
        }
        missing = set(expected) - set(coords)
        assert not missing, f"package nodes missing from arch-graph: {missing}"
        for pkg_id, (direct, kind) in expected.items():
            c = coords[pkg_id]
            assert c.get("direct") is direct, (
                f"{pkg_id}: direct={c.get('direct')}, expected {direct}")
            assert c.get("dep_kind") == kind, (
                f"{pkg_id}: dep_kind={c.get('dep_kind')}, expected {kind}")

        # Integrity hashes: npm + pnpm SRI -> CycloneDX {alg, content}.
        express_hashes = coords["pkg:npm:express@4.18.2"].get("hashes")
        assert express_hashes == [
            {"alg": "SHA-512", "content": _sri_hex(EXPRESS_B64)}
        ], f"express hashes: {express_hashes}"
        fastify_hashes = coords["pkg:npm:fastify@4.0.0"].get("hashes")
        assert fastify_hashes == [
            {"alg": "SHA-512", "content": _sri_hex(FASTIFY_B64)}
        ], f"fastify hashes: {fastify_hashes}"
        mocha_hashes = coords["pkg:npm:mocha@10.0.0"].get("hashes")
        assert mocha_hashes == [
            {"alg": "SHA-512", "content": _sri_hex(MOCHA_B64)}
        ], f"mocha hashes: {mocha_hashes}"
        # Transitive-only and hash-less entries emit no hashes key.
        assert "hashes" not in coords["pkg:npm:chalk@5.0.0"], (
            "chalk has no usable integrity yet emitted hashes")
        assert "hashes" not in coords["pkg:crates.io:rand@0.8.0"]

        # Nested npm install keeps its resolved_via ancestor chain.
        nested = coords["pkg:npm:body-parser@2.0.0"]
        assert nested.get("resolved_via") == ["express@4.18.2"], (
            f"nested resolved_via: {nested.get('resolved_via')}")


def test_package_usage_scan_marks_import_sites() -> None:
    """scout_repo.py's usage pass records two evidence tiers on
    package_coordinates.usage, each split prod/test by path:

    * ``imports``: static ``import ... from``, bare ``import``,
      ``require()`` and dynamic ``import()`` specifiers -- comments do
      NOT produce citations, relative/@-alias specifiers name no
      package, and every installed version of an imported name is
      credited (name-level evidence);
    * ``refs``: post-import binding references -- JS default/namespace/
      named imports and ``require()`` bindings followed by ``.``,
      ``(`` or JSX ``<Name``; Rust ``crate_name::`` qualified paths
      (``use`` lines themselves are imports, not refs);
    * packages with no observed site keep ``usage`` absent -- absence
      is 'not observed', never proven-unused;
    * Rust ``use``/``extern crate`` idents match Cargo package names
      with hyphen/underscore normalization.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)

        (repo / "package.json").write_text(json.dumps({
            "name": "usage-fixture",
            "dependencies": {"express": "^4.18.2", "left-pad": "^1.3.0",
                             "unused-lib": "^2.0.0"},
        }), encoding="utf-8")
        (repo / "package-lock.json").write_text(json.dumps({
            "name": "usage-fixture",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "usage-fixture", "dependencies": {
                    "express": "^4.18.2", "left-pad": "^1.3.0",
                    "unused-lib": "^2.0.0"}},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/lodash": {"version": "4.17.21"},
                "node_modules/left-pad": {"version": "1.3.0"},
                "node_modules/unused-lib": {"version": "2.0.0"},
            },
        }), encoding="utf-8")
        # lodash is transitive-only (not declared) but still imported --
        # usage evidence is independent of dep_kind.
        (repo / "src" / "app.ts").write_text(
            "import express from 'express';\n"          # 1 import + binding
            "import { Router } from 'express';\n"       # 2 import + binding
            "const _ = require('lodash');\n"            # 3 import + binding
            "const m = await import('left-pad');\n"     # 4 import, no binding
            "// import ignored from 'left-pad';\n"      # 5 comment: nothing
            "import '@/components/widget';\n"           # 6 alias: nothing
            "import './local-helper';\n"                # 7 relative: nothing
            "express.listen(3000);\n"                   # 8 express ref
            "const r = new Router();\n"                 # 9 express ref (named)
            "_.map((x) => x);\n",                       # 10 lodash ref
            encoding="utf-8")
        (repo / "tests" / "app.test.ts").write_text(
            "import express from 'express';\n"          # 1 test import
            "express();\n",                             # 2 test ref
            encoding="utf-8")

        (repo / "Cargo.toml").write_text(
            "[package]\n"
            "name = \"rust-usage\"\n"
            "version = \"0.1.0\"\n"
            "\n"
            "[dependencies]\n"
            "serde = \"1\"\n"
            "rand = \"0.8\"\n"
            "serde_json = \"1\"\n",
            encoding="utf-8")
        (repo / "Cargo.lock").write_text(
            "[[package]]\n"
            "name = \"rust-usage\"\n"
            "version = \"0.1.0\"\n"
            "dependencies = [\"serde 1.0.0\", \"rand 0.8.0\", "
            "\"serde_json 1.0.0\"]\n"
            "\n"
            "[[package]]\n"
            "name = \"serde\"\n"
            "version = \"1.0.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"rand\"\n"
            "version = \"0.8.0\"\n"
            "\n"
            "[[package]]\n"
            "name = \"serde_json\"\n"
            "version = \"1.0.0\"\n",
            encoding="utf-8")
        (repo / "src" / "main.rs").write_text(
            "use serde::Serialize;\n"                   # 1 import (prod)
            "// use rand::Rng;\n"                        # 2 comment: nothing
            "fn main() {\n"
            "    let _v = serde_json::json!(1);\n"       # 4 serde_json ref
            "}\n",
            encoding="utf-8")
        (repo / "tests" / "integration.rs").write_text(
            "use serde::Serialize;\n",                   # 1 test import
            encoding="utf-8")

        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test",
                 "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, _, arch_graph = load_outputs(work_dir)
        coords = {
            n["id"]: n.get("package_coordinates")
            for n in arch_graph["nodes"]
            if n.get("kind") == "package" and n.get("package_coordinates")
        }

        # --- express: imports in prod+test, refs in prod -------------
        express = coords["pkg:npm:express@4.18.2"]["usage"]
        assert express["imports"]["prod"] == {
            "sites": ["src/app.ts:1", "src/app.ts:2"], "total": 2}, express
        assert express["imports"]["test"] == {
            "sites": ["tests/app.test.ts:1"], "total": 1}, express
        assert express["imports"]["total"] == 3, express
        # Default import + named import bindings both referenced beyond
        # their declarations (member access, constructor call, and a
        # call inside the test file's own test bucket).
        assert express["refs"]["prod"] == {
            "sites": ["src/app.ts:8", "src/app.ts:9"], "total": 2}, express
        assert express["refs"]["test"] == {
            "sites": ["tests/app.test.ts:2"], "total": 1}, express
        assert express["refs"]["total"] == 3, express

        # --- lodash: transitive dep, require() binding, member ref ---
        lodash = coords["pkg:npm:lodash@4.17.21"]
        assert lodash.get("dep_kind") == "transitive", (
            "lodash is undeclared yet imported -- usage must not imply "
            "directness")
        lodash_usage = lodash["usage"]
        assert lodash_usage["imports"]["prod"]["sites"] == ["src/app.ts:3"]
        assert lodash_usage["refs"]["prod"]["sites"] == ["src/app.ts:10"]

        # --- left-pad: dynamic import() counts, no binding -> no refs
        left_pad = coords["pkg:npm:left-pad@1.3.0"]["usage"]
        assert left_pad["imports"]["prod"] == {
            "sites": ["src/app.ts:4"], "total": 1}, left_pad
        assert "refs" not in left_pad, left_pad

        # --- unused-lib: declared but never imported -> no usage key
        assert "usage" not in coords["pkg:npm:unused-lib@2.0.0"]

        # --- serde: use-imports in prod AND test source --------------
        serde = coords["pkg:crates.io:serde@1.0.0"]["usage"]
        assert serde["imports"]["prod"] == {
            "sites": ["src/main.rs:1"], "total": 1}, serde
        assert serde["imports"]["test"] == {
            "sites": ["tests/integration.rs:1"], "total": 1}, serde
        # `use serde::Serialize` lines are imports, not refs; no
        # qualified `serde::` path appears in non-import code.
        assert "refs" not in serde, serde

        # --- rand: only a commented-out use -> no usage --------------
        assert "usage" not in coords["pkg:crates.io:rand@0.8.0"]

        # --- serde_json: qualified path ref with NO use statement ----
        # (Rust 2018 extern prelude resolves `serde_json::` without an
        # import -- refs can exist without imports.)
        serde_json = coords["pkg:crates.io:serde_json@1.0.0"]["usage"]
        assert "imports" not in serde_json, serde_json
        assert serde_json["refs"]["prod"] == {
            "sites": ["src/main.rs:4"], "total": 1}, serde_json


def test_workspace_root_lockfile_covers_pnpm_members() -> None:
    """pnpm-workspace member manifests are pinned by the root lockfile.

    Regression test for a real-run defect: every `packages/*/package.json`
    in a pnpm monorepo was reported in `unpinned_dependency_manifests`
    because the check required a *sibling* lockfile and pnpm keeps a single
    `pnpm-lock.yaml` at the workspace root. A package.json that no workspace
    declaration covers must still be reported.
    """
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        (repo / "packages" / "api").mkdir(parents=True)
        (repo / "packages" / "web").mkdir(parents=True)
        (repo / "tools" / "stray").mkdir(parents=True)

        (repo / "package.json").write_text(json.dumps({
            "name": "mono-root", "private": True}), encoding="utf-8")
        (repo / "pnpm-workspace.yaml").write_text(
            "packages:\n  - 'packages/*'\n", encoding="utf-8")
        (repo / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '9.0'\n", encoding="utf-8")
        (repo / "packages" / "api" / "package.json").write_text(json.dumps({
            "name": "api", "dependencies": {"fastify": "^4.0.0"}}), encoding="utf-8")
        (repo / "packages" / "web" / "package.json").write_text(json.dumps({
            "name": "web", "dependencies": {"react": "^18.0.0"}}), encoding="utf-8")
        # Not declared by the workspace globs and no lockfile of its own:
        # still genuinely unpinned.
        (repo / "tools" / "stray" / "package.json").write_text(json.dumps({
            "name": "stray", "dependencies": {"leftpad": "1.0.0"}}), encoding="utf-8")

        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test", "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        unpinned = {u["file"] for u in facts["unpinned_dependency_manifests"]}
        assert "packages/api/package.json" not in unpinned, unpinned
        assert "packages/web/package.json" not in unpinned, unpinned
        assert "package.json" not in unpinned, unpinned
        assert "tools/stray/package.json" in unpinned, unpinned


def test_workspace_root_lockfile_other_ecosystems() -> None:
    """npm `workspaces`, uv, Cargo and go.workspace member manifests are
    likewise covered by the workspace root's lockfile."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        for d in ("apps/web", "libs/core", "crates/one", "svc"):
            (repo / d).mkdir(parents=True)

        # npm workspaces + root package-lock.json
        (repo / "package.json").write_text(json.dumps({
            "name": "mono-root", "private": True,
            "workspaces": ["apps/*"]}), encoding="utf-8")
        (repo / "package-lock.json").write_text(json.dumps({
            "name": "mono-root", "lockfileVersion": 3,
            "packages": {"": {"name": "mono-root"}}}), encoding="utf-8")
        (repo / "apps" / "web" / "package.json").write_text(json.dumps({
            "name": "web", "dependencies": {"react": "^18.0.0"}}), encoding="utf-8")

        # uv workspace + root uv.lock
        (repo / "pyproject.toml").write_text(
            "[project]\nname = \"pyroot\"\nversion = \"0.1.0\"\n\n"
            "[tool.uv.workspace]\nmembers = [\"libs/*\"]\n",
            encoding="utf-8")
        (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (repo / "libs" / "core" / "pyproject.toml").write_text(
            "[project]\nname = \"core\"\nversion = \"0.1.0\"\n",
            encoding="utf-8")

        # Cargo workspace + root Cargo.lock
        (repo / "Cargo.toml").write_text(
            "[workspace]\nmembers = [\"crates/*\"]\n", encoding="utf-8")
        (repo / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
        (repo / "crates" / "one" / "Cargo.toml").write_text(
            "[package]\nname = \"one\"\nversion = \"0.1.0\"\n",
            encoding="utf-8")

        # go.work workspace + root go.work.sum
        (repo / "go.work").write_text("go 1.22\n\nuse (\n\t./svc\n)\n",
                                      encoding="utf-8")
        (repo / "go.work.sum").write_text("", encoding="utf-8")
        (repo / "svc" / "go.mod").write_text(
            "module example.com/svc\n\ngo 1.22\n", encoding="utf-8")

        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test", "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        unpinned = {u["file"] for u in facts["unpinned_dependency_manifests"]}
        assert "apps/web/package.json" not in unpinned, unpinned
        assert "libs/core/pyproject.toml" not in unpinned, unpinned
        assert "crates/one/Cargo.toml" not in unpinned, unpinned
        assert "svc/go.mod" not in unpinned, unpinned


def test_unpinned_single_package_without_lockfile_still_flagged() -> None:
    """Single-package behavior is preserved: a manifest with no sibling
    lockfile and no covering workspace root is still reported unpinned."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        app = repo / "app"
        app.mkdir(parents=True)
        (app / "package.json").write_text(json.dumps({
            "name": "app", "dependencies": {"leftpad": "1.0.0"}}), encoding="utf-8")

        _run_git(repo, "init", "-q")
        _run_git(repo, "add", "-A")
        _run_git(repo, "-c", "user.email=a@b.c", "-c", "user.name=test", "commit", "-q", "-m", "init")

        work_dir = Path(tmp) / "work"
        proc = run_scout_repo(repo, work_dir)
        assert proc.returncode == 0, f"scout_repo.py failed: {proc.stderr}"

        _, facts, _ = load_outputs(work_dir)
        unpinned = {u["file"] for u in facts["unpinned_dependency_manifests"]}
        assert "app/package.json" in unpinned, unpinned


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
        test_lockfile_dep_kind_direct_and_hashes,
        test_package_usage_scan_marks_import_sites,
        test_workspace_root_lockfile_covers_pnpm_members,
        test_workspace_root_lockfile_other_ecosystems,
        test_unpinned_single_package_without_lockfile_still_flagged,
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
