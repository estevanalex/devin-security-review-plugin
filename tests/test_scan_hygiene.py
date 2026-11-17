#!/usr/bin/env python3
"""Smoke test for plugin/scripts/scan_hygiene.py.

Builds a synthetic repo exercising every detector family and asserts
the emitted hygiene-facts.json carries the expected signals with the
right polarity/confidence. Run: python tests/test_scan_hygiene.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

PLUGIN_SCRIPTS = Path(__file__).resolve().parent.parent / "plugin" / "scripts"
sys.path.insert(0, str(PLUGIN_SCRIPTS))

import scan_hygiene  # noqa: E402


def _write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(repo: Path, work: Path):
    proc = subprocess.run(
        [sys.executable, str(PLUGIN_SCRIPTS / "scan_hygiene.py"),
         "--repo", str(repo), "--work-dir", str(work)],
        capture_output=True, text=True)
    assert proc.returncode == 0, f"scan_hygiene failed: {proc.stderr}"
    return json.loads((work / "hygiene-facts.json").read_text("utf-8"))


def _facts_by_signal(out, signal):
    return [f for f in out["facts"] if f["signal"] == signal]


def test_scan_hygiene_detectors() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        repo.mkdir()

        # --- CI/CD ---
        _write(repo, ".github/workflows/ci.yml", """\
name: ci
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - run: pnpm install
      - run: pnpm audit --prod
""")
        _write(repo, ".github/workflows/release.yml", """\
name: release
on:
  pull_request_target:
permissions: {}
jobs:
  rel:
    steps:
      - uses: actions/checkout@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
      - run: npm ci
""")

        # --- Dockerfile / compose ---
        _write(repo, "Dockerfile", """\
FROM node:20-alpine
ENV BOOTSTRAP_ADMIN_PASSWORD=ChangeMe123!
COPY .env.production /app/.env
USER root
""")
        _write(repo, "docker-compose.yml", """\
services:
  app:
    env_file: .env
    environment:
      - DATABASE_PASSWORD=hunter2
      - API_KEY=your-key-here
""")

        # --- manifests ---
        _write(repo, "package.json", json.dumps({
            "name": "x", "dependencies": {"express": "^4"}}))
        _write(repo, "pnpm-workspace.yaml", "onlyBuiltDependencies:\n  - esbuild\n")
        _write(repo, ".env.example", """\
DATABASE_PASSWORD=ChangeMe123!
API_KEY=your-api-key-here
DATABASE_SSL_MODE=disable
NODE_ENV=production
PORT=3000
""")
        # A real .env must never be read.
        _write(repo, ".env", "REAL_SECRET=supersecretvalue123\n")

        # --- source: server file + tls-disable + bounded state ---
        _write(repo, "src/app.ts", """\
import Fastify from 'fastify';
import websocket from '@fastify/websocket';
const app = Fastify();
app.register(websocket);
app.post('/login', async () => ({}));
const sessions = new Map();
app.listen({ port: 3000 });
""")
        _write(repo, "src/db.ts", """\
import tls from 'tls';
const sock = tls.connect({ rejectUnauthorized: false });
""")
        _write(repo, "src/oidc-state.ts", """\
const pending = new Map();
export function begin() { pending.set('k', {}); }
""")

        work = Path(tmp) / "work"
        out = _run(repo, work)
        facts = out["facts"]
        assert facts, "expected facts"

        def has(signal, path_part=None, polarity=None, confidence=None):
            for f in _facts_by_signal(out, signal):
                if path_part and path_part not in f["path"]:
                    continue
                if polarity and f["polarity"] != polarity:
                    continue
                if confidence and f["confidence"] != confidence:
                    continue
                return f
            return None

        # CI
        assert has("mutable-action-ref", ".github/workflows/ci.yml"), "mutable uses"
        # release.yml pins to a real 40-hex SHA -> NOT mutable, and the
        # all-pinned workflow earns the control fact instead.
        assert not has("mutable-action-ref", ".github/workflows/release.yml")
        assert has("actions-sha-pinned", ".github/workflows/release.yml")
        f = has("missing-workflow-permissions", "ci.yml")
        assert f and f["polarity"] == "risk"
        assert has("workflow-permissions-block", "release.yml"), "permissions:{} counts"
        assert has("audit-command-in-ci", "ci.yml"), "pnpm audit control"
        assert has("unpinned-install-command", "ci.yml"), "pnpm install unpinned"
        assert not has("unpinned-install-command", "release.yml"), "npm ci is safe"
        assert has("privileged-trigger", "release.yml"), "pull_request_target"

        # Docker / compose
        assert has("mutable-base-image", "Dockerfile")
        assert has("container-user-root", "Dockerfile")
        assert has("secret-in-image-env", "Dockerfile")
        assert has("secret-file-copied-into-image", "Dockerfile")
        assert has("compose-env-file", "docker-compose.yml")
        f = has("compose-secret-env-value", "docker-compose.yml")
        assert f and "hunter2" not in json.dumps(f), "value must be masked"

        # package manager
        assert has("manifest-without-lockfile", "package.json")
        assert has("only-built-dependencies", "pnpm-workspace.yaml")

        # env hygiene
        f = has("weak-default-secret", ".env.example")
        assert f, "DATABASE_PASSWORD literal default"
        assert "ChangeMe123!" not in json.dumps(f), "default must be masked"
        f2 = has("insecure-mode-default", ".env.example")
        assert f2, "DATABASE_SSL_MODE=disable"
        dead = [f for f in _facts_by_signal(out, "dead-env-var")
                if "DATABASE_PASSWORD" in f["detail"] or f["path"].endswith(".env.example")]
        # DATABASE_PASSWORD is not referenced anywhere -> dead-env-var
        # candidate as well (declared but unused).
        assert any(f["path"].endswith(".env.example") for f in dead), dead

        # source detectors
        assert has("tls-verification-disabled", "src/db.ts")
        assert has("websocket-without-maxpayload", "src/app.ts"), \
            "no maxPayload -> candidate"
        assert has("auth-route-without-rate-limit", "src/app.ts")
        f = has("unbounded-state-store", "src/oidc-state.ts")
        assert f and f["confidence"] == "candidate", "state map no TTL"
        # src/app.ts also has a Map but lacks state-ish keywords -> no fact
        assert not has("unbounded-state-store", "src/app.ts")

        # real .env must not leak: no fact may cite it, and its value
        # must not appear anywhere in the output.
        assert '"path": ".env"' not in json.dumps(out)
        assert "supersecretvalue123" not in json.dumps(out)

        # schema_version + coverage shape
        assert out["schema_version"] == "1.0"
        cov = out["coverage"]
        assert cov["files_scanned"] > 0
        assert cov["facts_total"] == len(facts)
        print("test_scan_hygiene_detectors: OK "
              f"({len(facts)} facts, {cov['files_scanned']} files)")


def test_scan_hygiene_missing_repo() -> None:
    proc = subprocess.run(
        [sys.executable, str(PLUGIN_SCRIPTS / "scan_hygiene.py"),
         "--repo", "/nonexistent-xyz", "--work-dir", "/tmp/x"],
        capture_output=True, text=True)
    assert proc.returncode == 2
    print("test_scan_hygiene_missing_repo: OK")


def main() -> int:
    test_scan_hygiene_detectors()
    test_scan_hygiene_missing_repo()
    print("OK: scan_hygiene smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
