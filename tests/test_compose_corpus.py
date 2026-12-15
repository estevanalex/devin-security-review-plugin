#!/usr/bin/env python3
"""End-to-end exercise of the compose-services eval corpus (spec #88 wrap-up).

The "181 edges -> 5 nodes, 0 drawn" failure class lived between the pipeline
stages -- unit tests over individual scripts cannot catch it. This test
materialises ``evaluation/corpora/compose-services`` and drives the real
chain over it:

    materialise_corpus -> derive_units -> scout_repo -> render_dfd

asserting that every compose service with a build context becomes a
deployable node carrying its edges, and that the rendered Mermaid figure
draws every one of them. It also proves the two pieces that make the
corpus's ``expected_units`` section scoreable by ``tools/evaluate.py``:

- ``findings_state.py`` populates the register's ``derived_units[]``
  mechanically from ``deployable-units.json`` (the producer the harness
  needs), and
- ``evaluate.py`` scores ``expected_units``/``expected_unit_count`` against
  that field rather than reporting UNSCORED.

Usage
-----
    python tests/test_compose_corpus.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
TOOLS_DIR = REPO_ROOT / "tools"
CORPUS = "compose-services"
CORPUS_DIR = REPO_ROOT / "evaluation" / "corpora" / CORPUS

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(TOOLS_DIR))

import evaluate  # noqa: E402


def _run(argv: list[str], label: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [sys.executable, *argv], capture_output=True, text=True)
    assert proc.returncode == 0, (
        f"{label} failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return proc


def _expected() -> dict:
    return json.loads(
        (CORPUS_DIR / "expected.json").read_text(encoding="utf-8"))


def _materialise(tmp: Path) -> Path:
    repo = tmp / "repo"
    _run([str(TOOLS_DIR / "materialise_corpus.py"),
          "--corpus", CORPUS, "--out", str(repo)], "materialise_corpus")
    assert (repo / ".git").is_dir(), "materialised corpus has no git history"
    assert (repo / "docker-compose.yml").is_file()
    return repo


def _sanitise(node_id: str) -> str:
    """render_dfd.sanitise_id, duplicated here so the assertion is against
    the emitted diagram text rather than the renderer's own helper."""
    s = re.sub(r"[^0-9A-Za-z]+", "_", node_id or "")
    if not s or s[0].isdigit():
        s = f"n_{s}"
    return s


def test_derive_units_matches_expected() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        repo = _materialise(tmp)
        work = tmp / "work"
        work.mkdir()
        _run([str(SCRIPTS_DIR / "derive_units.py"),
              "--repo", str(repo), "--work-dir", str(work)], "derive_units")
        units_doc = json.loads(
            (work / "deployable-units.json").read_text(encoding="utf-8"))
        unit_ids = sorted(u["id"] for u in units_doc["units"])

        expected = _expected()
        assert unit_ids == sorted(expected["expected_units"]), (
            f"derived units {unit_ids} != expected_units "
            f"{sorted(expected['expected_units'])}")
        assert len(unit_ids) == expected["expected_unit_count"], (
            f"unit count {len(unit_ids)} != expected_unit_count "
            f"{expected['expected_unit_count']}")

        # The image-only db is a datastore, never a unit; worker carries the
        # off-by-default signals (P2/P5 data items).
        assert all(u["id"] != "db" for u in units_doc["units"])
        by_id = {u["id"]: u for u in units_doc["units"]}
        assert by_id["services/worker"].get("default_deployed") is False, (
            by_id["services/worker"])


def test_graph_and_render_draw_every_service() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        repo = _materialise(tmp)
        work = tmp / "work"
        work.mkdir()
        _run([str(SCRIPTS_DIR / "derive_units.py"),
              "--repo", str(repo), "--work-dir", str(work)], "derive_units")
        _run([str(SCRIPTS_DIR / "scout_repo.py"),
              "--repo", str(repo), "--work-dir", str(work)], "scout_repo")
        graph = json.loads(
            (work / "arch-graph.json").read_text(encoding="utf-8"))

        nodes = {n["id"]: n for n in graph["nodes"]}
        edges = {(e["from"], e["to"], e["kind"]) for e in graph["edges"]}
        expected = _expected()

        # Every build-context service is a deployable node; db is a
        # datastore node (not a unit).
        for uid in expected["expected_units"]:
            assert uid in nodes, f"missing deployable node {uid}"
            assert nodes[uid]["kind"] == "deployable", nodes[uid]
        db_id = "datastore:compose:docker-compose.yml:db"
        assert db_id in nodes and nodes[db_id]["kind"] == "data_store", (
            nodes.get(db_id))

        # Service topology: depends_on plus the env-URI projections.
        assert ("services/gateway", "services/api", "depends_on") in edges
        assert ("services/gateway", "services/api", "http") in edges
        assert ("services/api", db_id, "depends_on") in edges
        assert ("services/api", db_id, "read") in edges
        assert ("services/api", db_id, "write") in edges
        assert ("services/worker", "services/api", "depends_on") in edges

        # The off-by-default worker carries default_deployed=False onto the
        # graph node so the renderer can flag it.
        assert nodes["services/worker"].get("default_deployed") is False

        # Render the deterministic DFD -- every service must appear as a
        # declared node and participate in at least one drawn edge.
        dfd = tmp / "dfd.md"
        proc = _run([str(SCRIPTS_DIR / "render_dfd.py"),
                     "--graph", str(work / "arch-graph.json"),
                     "--out", str(dfd),
                     "--title", "Component and Dependency Structure"],
                    "render_dfd")
        summary = json.loads(proc.stdout)
        assert summary["edge_count"] > 0, (
            f"rendered figure drew no edges: {summary}")

        text = dfd.read_text(encoding="utf-8")
        edge_re = re.compile(
            r"^\s*([0-9A-Za-z_]+)\s*(?:-->|==>)\|", re.MULTILINE)
        edge_to_re = re.compile(
            r"^\s*[0-9A-Za-z_]+\s*(?:-->|==>)\|[^|]*\|\s*([0-9A-Za-z_]+)",
            re.MULTILINE)
        endpoints = set(edge_re.findall(text)) | set(edge_to_re.findall(text))
        drawn = expected["expected_units"] + [db_id]
        for node_id in drawn:
            sid = _sanitise(node_id)
            assert re.search(rf"^\s*{re.escape(sid)}\[", text, re.MULTILINE), (
                f"node {node_id} ({sid}) not declared in rendered figure")
            assert sid in endpoints, (
                f"node {node_id} ({sid}) takes part in no drawn edge")


def test_findings_state_populates_derived_units() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        repo = _materialise(tmp)
        work = tmp / "work"
        work.mkdir()
        _run([str(SCRIPTS_DIR / "derive_units.py"),
              "--repo", str(repo), "--work-dir", str(work)], "derive_units")

        # An authored derived_units never survives the mechanical signal --
        # the register is rewritten from deployable-units.json.
        register = work / "findings.json"
        register.write_text(json.dumps({
            "schema_version": "3.0",
            "findings": [],
            "derived_units": ["bogus/authored-unit"],
        }), encoding="utf-8")
        delta = work / "findings-delta.json"
        _run([str(SCRIPTS_DIR / "findings_state.py"),
              "--findings", str(register), "--out", str(delta),
              "--review-date", "2026-01-01"], "findings_state")
        out = json.loads(delta.read_text(encoding="utf-8"))
        expected = _expected()
        assert out["derived_units"] == sorted(expected["expected_units"]), (
            out.get("derived_units"))

        # No units file -> the field stays absent (derivation did not run).
        bare = tmp / "bare"
        bare.mkdir()
        register2 = bare / "findings.json"
        register2.write_text(json.dumps({"findings": []}), encoding="utf-8")
        delta2 = bare / "findings-delta.json"
        _run([str(SCRIPTS_DIR / "findings_state.py"),
              "--findings", str(register2), "--out", str(delta2),
              "--review-date", "2026-01-01"], "findings_state (no units)")
        out2 = json.loads(delta2.read_text(encoding="utf-8"))
        assert "derived_units" not in out2, out2.get("derived_units")


def test_evaluate_scores_expected_units() -> None:
    expected = _expected()

    # A register carrying the mechanical field is scored, not UNSCORED.
    good = evaluate.score(CORPUS, {
        "schema_version": "3.0",
        "findings": [],
        "derived_units": sorted(expected["expected_units"]),
    })
    assert good.unit_checks, "expected_units produced no unit checks"
    for c in good.unit_checks:
        assert c["ok"], f"unit check failed: {c}"
    assert not any("expected_units" in s for s in good.unscored_sections), (
        good.unscored_sections)

    # Without the field the section stays UNSCORED (never failed).
    bare = evaluate.score(CORPUS, {"schema_version": "3.0", "findings": []})
    assert not bare.unit_checks
    assert any("expected_units" in s for s in bare.unscored_sections), (
        bare.unscored_sections)

    # A wrong set is a real failure, not a pass.
    bad = evaluate.score(CORPUS, {
        "schema_version": "3.0",
        "findings": [],
        "derived_units": ["services/api", "services/gateway"],
    })
    assert any(not c["ok"] for c in bad.unit_checks), bad.unit_checks
    assert not bad.hard_gate_passed()


def main() -> int:
    tests = [
        test_derive_units_matches_expected,
        test_graph_and_render_draw_every_service,
        test_findings_state_populates_derived_units,
        test_evaluate_scores_expected_units,
    ]
    failures = []
    for t in tests:
        try:
            t()
        except AssertionError as exc:
            failures.append(f"{t.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001 - surface unexpected failure
            failures.append(f"{t.__name__}: raised {exc!r}")
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_compose_corpus.py: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
