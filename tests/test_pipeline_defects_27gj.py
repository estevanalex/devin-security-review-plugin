#!/usr/bin/env python3
r"""Regression tests for the Phase-2.7g..j pipeline defect fixes.

Asserts:

1. repair_citations.py leaves markdown emphasis alone in prose — tokens like
   `*http.server*`, `*(e.g*.`, `*Handler.do*_GET`, `*(AGENTS.md*:8-9)` are
   not treated as citation candidates (no mangling, no bogus
   "could not resolve citation path" qa_notes).
2. validate_report.py counts table columns honouring escaped pipe and
   backtick code spans — a cell carrying `SELECT\|FROM\|query` inside
   backticks does not inflate the column count.
3. seed_controls_actors.py accepts dict-shaped `control` values in DFD
   boundaries and ignores `control: null` (absent boundary) silently.
4. sort_findings.py normalises a delimiter row to the header's column
   count instead of carrying a malformed separator through.

Usage
-----
    python tests/test_pipeline_defects_27gj.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / script), *args],
        capture_output=True, text=True,
    )


def test_repair_citations_italics(tmp: Path) -> None:
    repo = tmp / "repo"
    repo.mkdir()
    (repo / "app").mkdir()
    (repo / "app" / "main.py").write_text("x = 1\n" * 40)
    findings = {
        "findings": [{
            "id": "SR-PENDING-x",
            "title": "t",
            "component": "svc",
            "description": (
                "Uses *http.server*.HTTPServer sequentially; a client that "
                "opens a connection *(e.g*. one that never completes) stalls "
                "all callers; `*Handler.do*_GET` never validates. Real cite: "
                "app/main.py:10."
            ),
            "evidence": [{"reference": "app/main.py:10"}],
            "mitigation": {"recommendation": "Swap to `*http.server*.ThreadingHTTPServer`."},
        }]
    }
    fp = tmp / "findings.json"
    fp.write_text(json.dumps(findings))
    idx = tmp / "repo-index.json"
    idx.write_text(json.dumps({"files": ["app/main.py"]}))
    out = tmp / "out.json"
    r = _run("repair_citations.py", ["--findings", str(fp), "--repo", str(repo),
                                     "--repo-index", str(idx), "--out", str(out)])
    assert r.returncode == 0, r.stderr
    f = json.loads(out.read_text())["findings"][0]
    assert "could not resolve" not in json.dumps(f.get("qa_notes") or []), f.get("qa_notes")
    assert "*http.server*" in f["description"], f["description"]
    assert "*(e.g*." in f["description"], f["description"]
    assert "*Handler.do*_GET" in f["description"], f["description"]
    assert "app/main.py:10" in f["description"]


def test_validate_report_escaped_pipes(tmp: Path) -> None:
    report = tmp / "report.md"
    report.write_text(
        "# R\n\n"
        "| Col A | Col B | Col C |\n"
        "|---|---|---|\n"
        "| one | `SELECT\\|FROM\\|query` | three |\n"
        "| one | two | three |\n"
    )
    r = _run("validate_report.py", ["--report", str(report)])
    # The table must not produce a column-count error. Other checks may
    # fire (missing sections etc.) — we only care about this one.
    assert "inconsistent column counts" not in r.stdout, r.stdout


def test_seed_controls_dict_and_null(tmp: Path) -> None:
    graph = tmp / "arch-graph.json"
    graph.write_text(json.dumps({
        "nodes": [{"id": "deployable:a", "type": "deployable"},
                  {"id": "deployable:b", "type": "deployable"}],
        "edges": [{"from": "deployable:a", "to": "deployable:b"}],
        "controls": [], "actors": [],
    }))
    dfd = tmp / "discovery-manifest.json"
    dfd.write_text(json.dumps({
        "flows": [{
            "source": "deployable:a", "destination": "deployable:b",
            "category": "api-consumption-crud",
            "boundaries": [
                {"class": "unpinned",
                 "control": {"name": "mutual TLS at the mesh", "evidence": []},
                 "evidence": ["x.yaml:1"]},
                {"class": "absent", "control": None, "evidence": ["y.yaml:2"]},
            ],
        }]
    }))
    r = _run("seed_controls_actors.py",
             ["--arch-graph", str(graph), "--discovery-manifest", str(dfd),
              "--out", str(graph)])
    assert r.returncode == 0, r.stderr
    assert "skipped non-string" not in r.stderr, r.stderr
    seeded = json.loads(graph.read_text())["controls"]
    names = [c["name"] for c in seeded]
    assert "mutual TLS at the mesh" in names, names
    # control: null absent boundary must not seed anything
    assert len(seeded) == 1, seeded


def test_sort_findings_normalises_delimiter(tmp: Path) -> None:
    section = tmp / "summary.md"
    section.write_text(
        "## Findings Register\n\n"
        "### Active Findings\n\n"
        "| ID | Risk |\n"
        "|---|---|---|\n"                      # 3-cell delimiter under 2-col header
        "| SR-b | Low |\n"
        "| SR-a | High |\n"
    )
    findings = tmp / "f.json"
    findings.write_text(json.dumps({"findings": [
        {"id": "SR-b", "risk_rating": "Low"},
        {"id": "SR-a", "risk_rating": "High"},
    ]}))
    r = _run("sort_findings.py", ["--findings", str(findings), "--section", str(section)])
    assert r.returncode == 0, r.stderr
    out = section.read_text()
    assert "|---|---|" in out and "|---|---|---|" not in out, out
    # High sorts before Low
    assert out.index("SR-a") < out.index("SR-b"), out


def main() -> int:
    tests = [
        test_repair_citations_italics,
        test_validate_report_escaped_pipes,
        test_seed_controls_dict_and_null,
        test_sort_findings_normalises_delimiter,
    ]
    failures = 0
    for t in tests:
        with tempfile.TemporaryDirectory() as td:
            try:
                t(Path(td))
                print(f"[PASS] {t.__name__}")
            except AssertionError as exc:
                failures += 1
                print(f"[FAIL] {t.__name__}: {exc}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"[ERROR] {t.__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
