#!/usr/bin/env python3
"""Regression test for render_dfd.py's default node-kind filtering.

Builds a small synthetic `arch-graph.json` with a handful of structural
nodes plus a pile of `kind: "package"` nodes (standing in for a lockfile's
transitive dependency list), then asserts:

1. The default invocation omits `package` nodes and their edges from the
   rendered Mermaid diagram, per OUT-10/OUT-10 (see render_dfd.py's
   module docstring), while stating the omission in the caption.
2. `--include-all` renders every node, unfiltered.
3. `arch-graph.json` on disk is never modified by either invocation.
4. Test-marker component nodes are excluded by default and restored by
   `--no-exclude-test-components`.
5. Component nodes carrying `deployable_unit` collapse into their root node
   by default, with the root's label stating the collapsed count, and
   `--no-collapse-deployables` renders every project individually.
6. The test-marker check is camelCase/PascalCase-aware (`_has_test_marker`),
   so a compound identifier with no `-`/`_`/`.` separator (e.g.
   `TestBankManager`) is still caught, while words that merely contain
   "test"/"mock"/etc. as a substring without a real word boundary
   (`Attestation`, `Manifest`, `Latest`) are not false positives.

Usage
-----
    python scripts/test_render_dfd.py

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
RENDER_DFD = SCRIPTS_DIR / "render_dfd.py"

sys.path.insert(0, str(SCRIPTS_DIR))
from render_dfd import _has_test_marker  # noqa: E402

PACKAGE_NODE_COUNT = 25


def build_graph() -> dict:
    nodes = [
        {
            "id": "app", "kind": "component", "name": "API",
            "evidence": ["src/app.ts"], "confidence": "confirmed",
            "trust_zone": "internal",
        },
        {
            "id": "db", "kind": "data_store", "name": "Postgres",
            "evidence": ["src/db.ts"], "confidence": "confirmed",
            "trust_zone": "internal",
        },
    ]
    edges = [{"from": "app", "to": "db", "kind": "rpc", "evidence": ["src/app.ts:10"]}]
    for i in range(PACKAGE_NODE_COUNT):
        pkg_id = f"pkg:npm:dep{i}@1.0.0"
        nodes.append({
            "id": pkg_id, "kind": "package", "name": f"dep{i}",
            "evidence": ["package-lock.json"], "confidence": "confirmed",
            "package_coordinates": {
                "ecosystem": "npm", "name": f"dep{i}", "version": "1.0.0",
                "direct": False, "resolved_via": [],
            },
        })
        edges.append({"from": "app", "to": pkg_id, "kind": "depends_on", "evidence": ["package-lock.json"]})
    return {
        "schema_version": "1.0",
        "repo_path": "/tmp/example",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "nodes": nodes,
        "edges": edges,
        "assets": [], "actors": [], "controls": [],
    }


def run_render_dfd(graph_path: Path, out_path: Path, *extra_args: str) -> dict:
    proc = subprocess.run(
        [sys.executable, str(RENDER_DFD), "--graph", str(graph_path), "--out", str(out_path), *extra_args],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"render_dfd.py failed: {proc.stderr}"
    return json.loads(proc.stdout)


CAMEL_CASE_MARKER_CASES = {
    # True positives -- including the case that motivated this heuristic:
    # a real repository's `TestBankManager` .csproj had no `-`/`_`/`.`
    # separator before "Test", so it survived the pre-camelCase marker
    # check on a real review run.
    "TestBankManager": True,
    "BankManagerTests": True,
    "HTTPTestClient": True,
    "AccessAnz.Online.Services.AttacheNext.Tests": True,
    "FixtureLoader": True,
    # False positives the camelCase pass must not introduce: a word that
    # merely contains "test"/"mock"/etc. as a substring, not a real
    # `\b`-bounded word, either before or after camelCase splitting.
    "AccessAnz.Online.Services.AttacheNext": False,
    "Attestation": False,
    "AttestationService": False,
    "Contest": False,
    "ContestWinner": False,
    "Testament": False,
    "TestamentRepository": False,
    "Manifest": False,
    "ManifestBuilder": False,
    "Latest": False,
    "LatestVersionChecker": False,
    "BestPractices": False,
}


def main() -> int:
    failures = []

    # --- camelCase/PascalCase-aware test-marker detection (unit-level) ---
    for name, expected in CAMEL_CASE_MARKER_CASES.items():
        got = _has_test_marker(name)
        if got != expected:
            failures.append(f"_has_test_marker({name!r}): expected {expected}, got {got}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        graph_path = tmp_path / "arch-graph.json"
        out_default = tmp_path / "default.md"
        out_all = tmp_path / "all.md"

        original_graph = build_graph()
        graph_path.write_text(json.dumps(original_graph, indent=2), encoding="utf-8")
        graph_bytes_before = graph_path.read_bytes()

        # --- default: package nodes excluded ---
        summary = run_render_dfd(graph_path, out_default)
        if summary["total_nodes_in_graph"] != PACKAGE_NODE_COUNT + 2:
            failures.append(f"total_nodes_in_graph: expected {PACKAGE_NODE_COUNT + 2}, got {summary['total_nodes_in_graph']}")
        if summary["node_count"] != 2:
            failures.append(f"default node_count: expected 2, got {summary['node_count']}")
        if summary["edge_count"] != 1:
            failures.append(f"default edge_count: expected 1 (dependency edges dropped with their nodes), got {summary['edge_count']}")
        if summary["excluded_by_kind"] != {"package": PACKAGE_NODE_COUNT}:
            failures.append(f"excluded_by_kind: expected package={PACKAGE_NODE_COUNT}, got {summary['excluded_by_kind']}")

        default_text = out_default.read_text(encoding="utf-8")
        if "pkg_npm_dep" in default_text:
            failures.append("default rendering still contains a package node -- filtering did not apply")
        if f"{PACKAGE_NODE_COUNT} package" not in default_text:
            failures.append("default rendering caption does not state how many package nodes were omitted")
        if "app" not in default_text or "db" not in default_text:
            failures.append("default rendering dropped a structural node it should have kept")

        # --- --include-all: nothing filtered ---
        summary_all = run_render_dfd(graph_path, out_all, "--include-all")
        if summary_all["node_count"] != PACKAGE_NODE_COUNT + 2:
            failures.append(f"--include-all node_count: expected {PACKAGE_NODE_COUNT + 2}, got {summary_all['node_count']}")
        if summary_all["excluded_by_kind"]:
            failures.append(f"--include-all excluded_by_kind: expected empty, got {summary_all['excluded_by_kind']}")
        all_text = out_all.read_text(encoding="utf-8")
        if "pkg_npm_dep0" not in all_text:
            failures.append("--include-all rendering is missing package nodes it should include")

        # --- arch-graph.json on disk must be untouched by either call ---
        if graph_path.read_bytes() != graph_bytes_before:
            failures.append("arch-graph.json was modified on disk -- render_dfd.py must only filter its own rendering")

    # --- test-component filtering and deployable collapsing ---
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        graph_path = tmp_path / "arch-graph.json"
        out_default = tmp_path / "default.md"
        out_no_filter = tmp_path / "no-test-filter.md"
        out_no_collapse = tmp_path / "no-collapse.md"

        graph = {
            "schema_version": "1.0",
            "repo_path": "/tmp/example",
            "generated_at": "2026-01-01T00:00:00+00:00",
            "nodes": [
                {"id": "solution.sln", "kind": "component", "name": "solution",
                 "evidence": ["solution.sln"], "confidence": "confirmed", "trust_zone": "application"},
                {"id": "svc/api.csproj", "kind": "component", "name": "Api",
                 "evidence": ["svc/api.csproj"], "confidence": "confirmed",
                 "trust_zone": "application", "deployable_unit": "solution.sln"},
                {"id": "svc/api.domain.csproj", "kind": "component", "name": "Api.Domain",
                 "evidence": ["svc/api.domain.csproj"], "confidence": "confirmed",
                 "trust_zone": "application", "deployable_unit": "solution.sln"},
                {"id": "svc/api.tests.csproj", "kind": "component", "name": "Api.Tests",
                 "evidence": ["svc/api.tests.csproj"], "confidence": "confirmed",
                 "trust_zone": "application", "deployable_unit": "solution.sln"},
                {"id": "svc/testbankmanager.csproj", "kind": "component", "name": "TestBankManager",
                 "evidence": ["svc/testbankmanager.csproj"], "confidence": "confirmed",
                 "trust_zone": "application", "deployable_unit": "solution.sln"},
                {"id": "db", "kind": "data_store", "name": "Postgres",
                 "evidence": ["docker-compose.yml"], "confidence": "inferred", "trust_zone": "data"},
            ],
            "edges": [
                {"from": "solution.sln", "to": "svc/api.csproj", "kind": "project_ref", "evidence": ["solution.sln"]},
                {"from": "solution.sln", "to": "svc/api.domain.csproj", "kind": "project_ref", "evidence": ["solution.sln"]},
                {"from": "solution.sln", "to": "svc/api.tests.csproj", "kind": "project_ref", "evidence": ["solution.sln"]},
                {"from": "svc/api.csproj", "to": "svc/api.domain.csproj", "kind": "import", "evidence": ["svc/api.csproj"]},
                {"from": "svc/api.csproj", "to": "db", "kind": "rpc", "evidence": ["svc/api.csproj"]},
            ],
            "assets": [], "actors": [], "controls": [],
        }
        graph_path.write_text(json.dumps(graph, indent=2), encoding="utf-8")

        # --- default: test projects excluded (including the camelCase-only
        # "TestBankManager", with no -/_/. separator before "Test"), and
        # the remaining projects collapsed into the solution root ---
        summary = run_render_dfd(graph_path, out_default)
        if summary["excluded_by_kind"].get("test-component") != 2:
            failures.append(f"expected 2 test-components excluded by default (Api.Tests, TestBankManager), got {summary['excluded_by_kind']}")
        if summary["collapsed_deployable_units"] != 1:
            failures.append(f"expected 1 deployable unit collapsed, got {summary['collapsed_deployable_units']}")
        if summary["collapsed_project_nodes"] != 2:
            failures.append(f"expected 2 project nodes collapsed (Api, Api.Domain -- Tests/TestBankManager excluded first), got {summary['collapsed_project_nodes']}")
        if summary["node_count"] != 2:
            failures.append(f"default node_count: expected 2 (solution root + db), got {summary['node_count']}")
        default_text = out_default.read_text(encoding="utf-8")
        if "Api.Tests" in default_text:
            failures.append("default rendering still contains the test-only project")
        if "TestBankManager" in default_text:
            failures.append("default rendering still contains the camelCase-only test project TestBankManager")
        if "+ 2 project" not in default_text:
            failures.append("collapsed solution root label does not state the collapsed project count")

        # --- --no-exclude-test-components: test projects rendered, but still collapsed ---
        summary_no_filter = run_render_dfd(graph_path, out_no_filter, "--no-exclude-test-components")
        if summary_no_filter["excluded_by_kind"].get("test-component"):
            failures.append("--no-exclude-test-components still excluded a test-component")
        if summary_no_filter["collapsed_project_nodes"] != 4:
            failures.append(f"expected all 4 projects collapsed with test filtering off, got {summary_no_filter['collapsed_project_nodes']}")

        # --- --no-collapse-deployables: every non-test project rendered individually ---
        summary_no_collapse = run_render_dfd(graph_path, out_no_collapse, "--no-collapse-deployables")
        if summary_no_collapse["collapsed_deployable_units"]:
            failures.append("--no-collapse-deployables still collapsed a deployable unit")
        if summary_no_collapse["node_count"] != 4:
            failures.append(f"--no-collapse-deployables node_count: expected 4 (solution root + Api + Api.Domain + db), got {summary_no_collapse['node_count']}")
        no_collapse_text = out_no_collapse.read_text(encoding="utf-8")
        if "Api.Domain" not in no_collapse_text:
            failures.append("--no-collapse-deployables dropped a non-test project it should have kept individually")
        if "TestBankManager" in no_collapse_text:
            failures.append("--no-collapse-deployables still rendered the camelCase-only test project TestBankManager")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_render_dfd.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
