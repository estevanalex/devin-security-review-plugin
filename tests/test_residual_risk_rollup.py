#!/usr/bin/env python3
"""Regression test for residual_risk_rollup.py.

Builds a synthetic `findings.json` and asserts:

1. Findings are counted by current `risk_rating` in the "Current" column and
   by `risk_after_mitigation` in the "Expected post-mitigation" column.
2. A missing or empty `risk_after_mitigation` lands in the visible
   "Not assessed" column keyed by the finding's current rating -- it never
   folds into an expected post-mitigation rating, so an unassessed finding
   can never count as residual High -- and the count is reported.
3. `Resolved` and `Accepted` findings are excluded from the roll-up: they live
   in their own register subsections and counting them would break
   reconciliation with the active register.
4. With zero active findings, the Markdown states that plainly instead of
   emitting an empty table.

Usage
-----
    python tests/test_residual_risk_rollup.py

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
SCRIPT = SCRIPTS_DIR / "residual_risk_rollup.py"


def run(findings: list[dict], tmp_path: Path) -> tuple[dict, str]:
    f_path = tmp_path / "findings.json"
    out_path = tmp_path / "risk-rollup.md"
    f_path.write_text(json.dumps({"findings": findings}, indent=2), encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--findings", str(f_path), "--out", str(out_path)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"residual_risk_rollup.py failed: {proc.stderr}"
    return json.loads(proc.stdout), out_path.read_text(encoding="utf-8")


def main() -> int:
    failures = []

    findings = [
        {"id": "SR-1", "risk_rating": "Critical", "risk_after_mitigation": "Medium",
         "status": "New"},
        {"id": "SR-2", "risk_rating": "High", "status": "New"},
        {"id": "SR-3", "risk_rating": "High", "risk_after_mitigation": "Low",
         "status": "Persisting"},
        {"id": "SR-4", "risk_rating": "Medium", "risk_after_mitigation": "",
         "status": "New"},
        {"id": "SR-5", "risk_rating": "High", "status": "Resolved"},
        {"id": "SR-6", "risk_rating": "Low", "status": "Accepted"},
    ]

    with tempfile.TemporaryDirectory() as tmp:
        summary, text = run(findings, Path(tmp))

        if summary["active_total"] != 4:
            failures.append(f"expected 4 active findings, got {summary['active_total']}")
        if summary["current"] != {"Critical": 1, "High": 2, "Medium": 1}:
            failures.append(f"unexpected current counts: {summary['current']}")
        if summary["expected"] != {"Medium": 1, "Low": 1}:
            failures.append(f"unexpected expected counts: {summary['expected']}")
        # SR-2 (absent) and SR-4 (empty string) are not assessed: keyed by
        # current rating and never folded into an expected rating.
        if summary["not_assessed"] != {"High": 1, "Medium": 1}:
            failures.append(f"unexpected not_assessed counts: {summary['not_assessed']}")
        if "High" in summary["expected"]:
            failures.append("an unassessed High finding counted as residual High")
        if summary["fallback_count"] != 2:
            failures.append(f"expected fallback_count 2, got {summary['fallback_count']}")
        if "Residual risk roll-up" not in text:
            failures.append("Markdown output does not carry the roll-up heading")
        if "| Rating | Current | Expected post-mitigation | Not assessed |" not in text:
            failures.append("Markdown table is missing the Not assessed column")
        if "| High | 2 | 0 | 1 |" not in text:
            failures.append("Markdown table is missing the High row (2 current, 0 expected, 1 not assessed)")
        if "| Critical | 1 | 0 | 0 |" not in text:
            failures.append("Markdown table is missing the Critical row")
        if "| Medium | 1 | 1 | 1 |" not in text:
            failures.append("Markdown table is missing the Medium row")
        if "| Low | 0 | 1 | 0 |" not in text:
            failures.append("Markdown table is missing the Low row")

    # --- zero active findings: plain statement, no table ---
    with tempfile.TemporaryDirectory() as tmp:
        summary, text = run([{"id": "SR-7", "risk_rating": "High", "status": "Resolved"}], Path(tmp))
        if summary["active_total"] != 0:
            failures.append(f"expected 0 active findings, got {summary['active_total']}")
        if "No active findings" not in text:
            failures.append("Markdown does not state plainly that there are no active findings")
        if "| Rating |" in text:
            failures.append("Markdown emitted a roll-up table with zero active findings")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_residual_risk_rollup.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
