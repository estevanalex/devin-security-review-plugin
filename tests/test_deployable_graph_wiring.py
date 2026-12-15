#!/usr/bin/env python3
"""Regression tests for the deployable-units -> arch-graph wiring (spec #88 item 1).

`scout_repo.py` consumes `deployable-units.json` (produced by
`derive_units.py`) when it exists in the work directory: each unit becomes a
`kind: "deployable"` node in `arch-graph.json`, runtime edges declared in
docker-compose services (depends_on/links, connection-string env URIs,
external egress) are projected onto the deployable nodes, and `component`
nodes under a unit's source root get `deployable_unit` pointed at the
deployable node so renderers can collapse projects into their unit. With no
deployable-units.json the graph is exactly what the earlier detectors
produced -- behavior unchanged.

Usage
-----
    python tests/test_deployable_graph_wiring.py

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
DERIVE_UNITS = SCRIPTS_DIR / "derive_units.py"
SCOUT_REPO = SCRIPTS_DIR / "scout_repo.py"


def _run_git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"


def _init_repo(path: Path, files: dict[str, str]) -> Path:
    for rel, content in files.items():
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _run_git(path, "init", "-q")
    _run_git(path, "add", "-A")
    _run_git(path, "-c", "user.email=a@b.c", "-c", "user.name=test",
             "commit", "-q", "-m", "init")
    return path


def _compose_repo(root: Path) -> Path:
    return _init_repo(root, {
        "docker-compose.yml": """\
version: "3.9"

services:
  gateway:
    build: ./services/gateway
    ports:
      - "8080:8080"
    depends_on:
      - catalog
      - storefront
    environment:
      - CATALOG_URL=http://catalog:8081
      - STOREFRONT_URL=http://storefront:3000
      - GITHUB_API_URL=https://api.github.com

  catalog:
    build: ./services/catalog
    environment:
      - SERVER_PORT=8081

  storefront:
    build: ./services/storefront
    depends_on:
      - db
    environment:
      - DB_URL=postgres://acme:acme@db:5432/storefront

  agent:
    build: ./services/agent
    profiles: [import]
    deploy:
      replicas: 0
    depends_on:
      - storefront

  db:
    image: postgres:16-alpine
    environment:
      - POSTGRES_DB=storefront
""",
        "services/gateway/Dockerfile": "FROM scratch\n",
        "services/gateway/package.json": json.dumps({
            "name": "gateway", "scripts": {"start": "node index.js"}}),
        "services/gateway/package-lock.json": json.dumps({
            "name": "gateway", "lockfileVersion": 3,
            "packages": {"": {"name": "gateway"}}}),
        "services/catalog/Dockerfile": "FROM scratch\n",
        "services/storefront/Dockerfile": "FROM scratch\n",
        "services/agent/Dockerfile": "FROM scratch\n",
    })


def _run(repo: Path, work_dir: Path, script: Path) -> subprocess.CompletedProcess:
    work_dir.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        [sys.executable, str(script), "--repo", str(repo),
         "--work-dir", str(work_dir)],
        capture_output=True, text=True,
    )


def _edges(graph: dict) -> set[tuple[str, str, str]]:
    return {(e["from"], e["to"], e["kind"]) for e in graph["edges"]}


def _nodes(graph: dict) -> dict[str, dict]:
    return {n["id"]: n for n in graph["nodes"]}


def test_compose_repo_projects_deployables_and_runtime_edges() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _compose_repo(Path(tmp) / "repo")
        work = Path(tmp) / "work"

        proc = _run(repo, work, DERIVE_UNITS)
        assert proc.returncode == 0, f"derive_units failed: {proc.stderr}"
        assert (work / "deployable-units.json").is_file()

        proc = _run(repo, work, SCOUT_REPO)
        assert proc.returncode == 0, f"scout_repo failed: {proc.stderr}"
        graph = json.loads((work / "arch-graph.json").read_text(encoding="utf-8"))

        nodes = _nodes(graph)
        edges = _edges(graph)

        # Every compose service with a build context becomes a deployable node.
        for uid in ("services/gateway", "services/catalog",
                    "services/storefront", "services/agent"):
            assert uid in nodes, f"missing deployable node {uid}: {sorted(nodes)}"
            assert nodes[uid]["kind"] == "deployable", nodes[uid]

        # The internet-facing hint (published well-known port) lands on the
        # deployable node; the off-by-default signals ride along too.
        assert nodes["services/gateway"]["internet_facing"] is True, nodes["services/gateway"]
        assert nodes["services/gateway"]["trust_zone"] == "public", nodes["services/gateway"]
        assert nodes["services/agent"]["default_deployed"] is False, nodes["services/agent"]
        assert nodes["services/gateway"]["default_deployed"] is True, nodes["services/gateway"]

        # The image-only db service stays a data_store node (existing detector).
        db_id = "datastore:compose:docker-compose.yml:db"
        assert db_id in nodes, f"missing datastore node: {sorted(nodes)}"

        # Declared service dependencies project as depends_on edges.
        assert ("services/gateway", "services/catalog", "depends_on") in edges, sorted(edges)
        assert ("services/storefront", db_id, "depends_on") in edges, sorted(edges)
        assert ("services/agent", "services/storefront", "depends_on") in edges, sorted(edges)

        # Connection-string/URI env values project as runtime edges: http for
        # http(s) schemes, read+write for a datastore URI.
        assert ("services/gateway", "services/catalog", "http") in edges, sorted(edges)
        assert ("services/gateway", "services/storefront", "http") in edges, sorted(edges)
        assert ("services/storefront", db_id, "write") in edges, sorted(edges)
        assert ("services/storefront", db_id, "read") in edges, sorted(edges)

        # Egress: an external URI in env becomes an external_service node plus
        # a boundary-crossing http edge.
        ext_id = "external:api.github.com"
        assert ext_id in nodes, f"missing egress node: {sorted(nodes)}"
        assert nodes[ext_id]["kind"] == "external_service", nodes[ext_id]
        egress = [e for e in graph["edges"]
                  if e["from"] == "services/gateway" and e["to"] == ext_id
                  and e["kind"] == "http"]
        assert egress, sorted(edges)
        assert egress[0].get("crosses_boundary") is True, egress[0]

        # Component nodes under a unit's source root collapse onto the
        # deployable (the lockfile package.json under services/gateway).
        member = nodes.get("services/gateway/package.json")
        assert member is not None, sorted(nodes)
        assert member.get("deployable_unit") == "services/gateway", member


def test_no_units_file_leaves_graph_unchanged() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _compose_repo(Path(tmp) / "repo")
        work = Path(tmp) / "work"

        proc = _run(repo, work, SCOUT_REPO)
        assert proc.returncode == 0, f"scout_repo failed: {proc.stderr}"
        graph = json.loads((work / "arch-graph.json").read_text(encoding="utf-8"))

        nodes = _nodes(graph)
        edges = _edges(graph)

        assert not any(n.get("kind") == "deployable" for n in nodes.values()), \
            [n for n in nodes.values() if n.get("kind") == "deployable"]
        assert not any(e[2] in ("http", "read", "write") for e in edges), sorted(edges)
        # The datastore detector is pre-existing behavior and stays.
        assert "datastore:compose:docker-compose.yml:db" in nodes, sorted(nodes)


def test_explicit_deployable_units_arg() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _compose_repo(Path(tmp) / "repo")
        units_work = Path(tmp) / "units-work"
        proc = _run(repo, units_work, DERIVE_UNITS)
        assert proc.returncode == 0, f"derive_units failed: {proc.stderr}"

        work = Path(tmp) / "work"
        proc = subprocess.run(
            [sys.executable, str(SCOUT_REPO), "--repo", str(repo),
             "--work-dir", str(work),
             "--deployable-units", str(units_work / "deployable-units.json")],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, f"scout_repo failed: {proc.stderr}"
        graph = json.loads((work / "arch-graph.json").read_text(encoding="utf-8"))
        deployables = [n for n in graph["nodes"] if n.get("kind") == "deployable"]
        assert len(deployables) == 4, deployables


def test_stale_or_missing_units_is_fail_soft() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _compose_repo(Path(tmp) / "repo")
        work = Path(tmp) / "work"
        work.mkdir(parents=True)
        # Malformed deployable-units.json must not abort the graph build.
        (work / "deployable-units.json").write_text("not json", encoding="utf-8")
        proc = _run(repo, work, SCOUT_REPO)
        assert proc.returncode == 0, f"scout_repo failed: {proc.stderr}"
        graph = json.loads((work / "arch-graph.json").read_text(encoding="utf-8"))
        assert not any(n.get("kind") == "deployable" for n in graph["nodes"])


def main() -> int:
    tests = [
        test_compose_repo_projects_deployables_and_runtime_edges,
        test_no_units_file_leaves_graph_unchanged,
        test_explicit_deployable_units_arg,
        test_stale_or_missing_units_is_fail_soft,
    ]
    failures = []
    for t in tests:
        try:
            t()
        except AssertionError as exc:
            failures.append(f"{t.__name__}: {exc}")
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_deployable_graph_wiring.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
