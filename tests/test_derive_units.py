#!/usr/bin/env python3
"""Regression tests for derive_units.py deployable-unit derivation.

Covers the compose default-deployment signals added by spec #88 item 2:
`deploy.replicas:`/`scale:` and `profiles:` are captured as explicit unit
fields, and `default_deployed` marks units that would not run on a plain
`docker compose up` (replicas: 0 or a non-empty profiles list).

Usage
-----
    python tests/test_derive_units.py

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
sys.path.insert(0, str(SCRIPTS_DIR))

import derive_units as du  # noqa: E402

DERIVE = SCRIPTS_DIR / "derive_units.py"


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


COMPOSE = """\
version: "3.9"

services:
  web:
    build: ./web
    ports:
      - "8080:8080"
  worker:
    build: ./worker
    deploy:
      replicas: 0
  debug-shell:
    build: ./debug
    profiles:
      - debug
      - tools
  tools:
    build:
      context: ./tools
    profiles: [ci, lint]
  db:
    image: postgres:16-alpine
"""


def test_compose_deployment_signals() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _init_repo(Path(tmp) / "repo", {
            "docker-compose.yml": COMPOSE,
            "web/Dockerfile": "FROM scratch\n",
            "worker/Dockerfile": "FROM scratch\n",
            "debug/Dockerfile": "FROM scratch\n",
            "tools/Dockerfile": "FROM scratch\n",
        })
        result = du.derive_units(repo, du.git_ls_files(repo))
        units = {u["id"]: u for u in result["units"]}

        # The image-only `db` service has no build context: not a unit.
        assert len(units) == 4, units

        web = units["web"]
        assert web["kind"] == "compose-service", web
        assert web["replicas"] is None, web
        assert web["profiles"] == [], web
        assert web["default_deployed"] is True, web

        worker = units["worker"]
        assert worker["replicas"] == 0, worker
        assert worker["profiles"] == [], worker
        assert worker["default_deployed"] is False, worker

        debug = units["debug"]
        assert debug["replicas"] is None, debug
        assert debug["profiles"] == ["debug", "tools"], debug
        assert debug["default_deployed"] is False, debug

        tools = units["tools"]
        assert tools["profiles"] == ["ci", "lint"], tools
        assert tools["default_deployed"] is False, tools


def test_scale_shorthand_counts_as_replicas() -> None:
    compose = """\
services:
  cli:
    build: ./cli
    scale: 2
  off:
    build: ./off
    scale: 0
"""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _init_repo(Path(tmp) / "repo", {
            "docker-compose.yml": compose,
            "cli/Dockerfile": "FROM scratch\n",
            "off/Dockerfile": "FROM scratch\n",
        })
        result = du.derive_units(repo, du.git_ls_files(repo))
        units = {u["name"]: u for u in result["units"]}
        assert units["cli"]["replicas"] == 2, units["cli"]
        assert units["cli"]["default_deployed"] is True, units["cli"]
        assert units["off"]["replicas"] == 0, units["off"]
        assert units["off"]["default_deployed"] is False, units["off"]


def test_non_compose_units_carry_explicit_defaults() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = _init_repo(Path(tmp) / "repo", {
            "app/Dockerfile": "FROM scratch\n",
            "app/main.py": "print('x')\n",
        })
        result = du.derive_units(repo, du.git_ls_files(repo))
        units = {u["id"]: u for u in result["units"]}
        assert "app" in units, units
        unit = units["app"]
        assert unit["kind"] == "dockerfile", unit
        assert unit["replicas"] is None, unit
        assert unit["profiles"] == [], unit
        assert unit["default_deployed"] is True, unit


def test_output_shape_fields_present() -> None:
    """Every unit record carries replicas/profiles/default_deployed
    explicitly -- renderers must not have to distinguish 'absent' from
    'not observed'."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = _init_repo(Path(tmp) / "repo", {
            "docker-compose.yml": COMPOSE,
            "web/Dockerfile": "FROM scratch\n",
            "worker/Dockerfile": "FROM scratch\n",
            "debug/Dockerfile": "FROM scratch\n",
            "tools/Dockerfile": "FROM scratch\n",
        })
        work = Path(tmp) / "work"
        proc = subprocess.run(
            [sys.executable, str(DERIVE), "--repo", str(repo),
             "--work-dir", str(work)],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, f"derive_units.py failed: {proc.stderr}"
        out = json.loads((work / "deployable-units.json").read_text(encoding="utf-8"))
        assert out["unit_count"] == 4, out
        for unit in out["units"]:
            for key in ("replicas", "profiles", "default_deployed"):
                assert key in unit, f"unit missing explicit field {key}: {unit}"


def main() -> int:
    tests = [
        test_compose_deployment_signals,
        test_scale_shorthand_counts_as_replicas,
        test_non_compose_units_carry_explicit_defaults,
        test_output_shape_fields_present,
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
    print("test_derive_units.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
