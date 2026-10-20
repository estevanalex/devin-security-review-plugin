#!/usr/bin/env python3
"""Regression test for ci_gate.py (WP-D, roadmap Q16).

Builds synthetic `findings.json` documents and report-QA artefacts, then
asserts the gate's exit-code contract:

1. A `New` finding rated Critical or High fails the gate (exit 1) and the
   blocking ids are named in the JSON summary.
2. `Persisting`, `Resolved` and `Accepted` findings at any rating warn on
   stderr but never fail; a `New` finding below High does not fail either.
3. A `delta_summary.previous_missing` flag warns, never fails.
4. A report QA `FAIL` verdict -- parsed from either the raw
   report-qa-response.txt manifest or the report's Outstanding QA Defects
   block -- fails the gate; `PASS_WITH_DEFECTS` warns and passes; `PASS`
   passes cleanly.
5. Missing, malformed or unreadable inputs exit 2.

Usage
-----
    python tests/test_ci_gate.py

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
SCRIPT = SCRIPTS_DIR / "ci_gate.py"


def _finding(fid: str, rating: str, status: str) -> dict:
    return {
        "id": fid,
        "title": f"Finding {fid}",
        "defect_class": "missing-rate-limit",
        "risk_rating": rating,
        "status": status,
        "evidence": [{"reference": "src/app.py:10"}],
    }


def _doc(findings: list, resolved: list | None = None,
         previous_missing: bool = False) -> dict:
    return {
        "schema_version": "3.0",
        "review": {"repo_path": "C:/repos/target", "review_date": "2026-10-06",
                   "mode": "full", "plugin_version": "1.1.0"},
        "findings": findings,
        "resolved_findings": resolved or [],
        "delta_summary": {"is_rerun": True,
                          "previous_missing": previous_missing},
    }


def _run(tmp: Path, doc: dict, report_status: str | None = None) -> tuple:
    findings = tmp / "findings.json"
    findings.write_text(json.dumps(doc), encoding="utf-8")
    cmd = [sys.executable, str(SCRIPT), "--findings", str(findings)]
    if report_status is not None:
        cmd += ["--report-status", report_status]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    summary = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc, summary


def main() -> int:
    failures = []

    def check(name: str, cond: bool, detail: str = ""):
        if not cond:
            failures.append(f"{name}: {detail}")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        # --- 1. New + High/Critical fails ---
        proc, summary = _run(tmp, _doc([
            _finding("SR-aaaa000001", "High", "New"),
            _finding("SR-bbbb000002", "Low", "New"),
        ]))
        check("new-high", proc.returncode == 1, f"rc={proc.returncode}")
        check("new-high-summary", summary.get("gate") == "FAIL"
              and summary.get("blocking_findings") == ["SR-aaaa000001"],
              str(summary.get("blocking_findings")))

        proc, summary = _run(tmp, _doc([
            _finding("SR-aaaa000001", "Critical", "New"),
        ]))
        check("new-critical", proc.returncode == 1, f"rc={proc.returncode}")

        # --- 2. warn-only statuses pass ---
        proc, summary = _run(tmp, _doc([
            _finding("SR-aaaa000001", "High", "Persisting"),
            _finding("SR-cccc000003", "Critical", "Accepted"),
            _finding("SR-dddd000004", "Medium", "New"),
        ], resolved=[_finding("SR-eeee000005", "High", "Resolved")]))
        check("warn-statuses", proc.returncode == 0, f"rc={proc.returncode}")
        check("warn-statuses-stderr",
              "Persisting" in proc.stderr and "Accepted" in proc.stderr
              and "Resolved" in proc.stderr,
              proc.stderr)
        check("warn-statuses-gate", summary.get("gate") == "PASS",
              str(summary))

        # --- 3. previous_missing warns, never fails ---
        proc, summary = _run(tmp, _doc(
            [_finding("SR-dddd000004", "Low", "New")],
            previous_missing=True))
        check("previous-missing-rc", proc.returncode == 0,
              f"rc={proc.returncode}")
        check("previous-missing-warn", "previous_missing" in proc.stderr,
              proc.stderr)

        # --- 4. QA verdict sources ---
        manifest = tmp / "report-qa-response.txt"
        manifest.write_text(
            "QA AUDIT MANIFEST\n- verdict: FAIL\n- defects_critical: 1\n",
            encoding="utf-8")
        proc, summary = _run(tmp, _doc([_finding("SR-x", "Low", "New")]),
                             str(manifest))
        check("verdict-fail", proc.returncode == 1, f"rc={proc.returncode}")
        check("verdict-fail-source", summary.get("qa_verdict") == "FAIL",
              str(summary.get("qa_verdict")))

        manifest.write_text(
            "QA AUDIT MANIFEST\n- verdict: PASS_WITH_DEFECTS\n"
            "- defects_major: 2\n", encoding="utf-8")
        proc, summary = _run(tmp, _doc([_finding("SR-x", "Low", "New")]),
                             str(manifest))
        check("verdict-pwd-rc", proc.returncode == 0, f"rc={proc.returncode}")
        check("verdict-pwd-warn", "PASS_WITH_DEFECTS" in proc.stderr,
              proc.stderr)

        report = tmp / "report.md"
        report.write_text(
            "### Outstanding QA Defects\n\nResidual items from the Step 6 "
            "report QA audit (verdict PASS):\n\n- none\n", encoding="utf-8")
        proc, summary = _run(tmp, _doc([_finding("SR-x", "Low", "New")]),
                             str(report))
        check("verdict-pass-report", proc.returncode == 0
              and summary.get("qa_verdict") == "PASS",
              f"rc={proc.returncode} {summary.get('qa_verdict')}")

        report.write_text(
            "### Outstanding QA Defects\n\nReport QA verdict: **FAIL** -- "
            "unsupported citation on a High finding.\n", encoding="utf-8")
        proc, summary = _run(tmp, _doc([_finding("SR-x", "Low", "New")]),
                             str(report))
        check("verdict-fail-bold", proc.returncode == 1, f"rc={proc.returncode}")

        # no verdict anywhere -> warn + pass on findings alone
        proc, summary = _run(tmp, _doc([_finding("SR-x", "Low", "New")]))
        check("no-verdict-rc", proc.returncode == 0, f"rc={proc.returncode}")
        check("no-verdict-warn", "quality-gate check skipped" in proc.stderr,
              proc.stderr)

        # --- 5. unreadable inputs -> 2 ---
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--findings", str(tmp / "nope.json")],
            capture_output=True, text=True)
        check("missing-findings", proc.returncode == 2, f"rc={proc.returncode}")

        bad = tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--findings", str(bad)],
            capture_output=True, text=True)
        check("malformed-findings", proc.returncode == 2, f"rc={proc.returncode}")

        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--findings", str(tmp / "findings.json"),
             "--report-status", str(tmp / "no-such-file.txt")],
            capture_output=True, text=True)
        check("missing-report-status", proc.returncode == 2,
              f"rc={proc.returncode}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_ci_gate.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
