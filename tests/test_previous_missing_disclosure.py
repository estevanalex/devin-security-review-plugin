#!/usr/bin/env python3
"""Regression test for validate_report.py's previous-missing disclosure check.

Asserts:

1. `delta_summary.previous_missing` absent/false -> no error, regardless of
   report text.
2. `previous_missing: true` with no disclosure anywhere in the report text ->
   error. This is the real-run failure mode: a report presenting "13 new, 0
   resolved" with no indication the comparison never happened.
3. `previous_missing: true` with a disclosure sentence present -> no error.

Usage
-----
    python scripts/test_previous_missing_disclosure.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


def _errors_for(text: str, delta_summary: dict) -> list[str]:
    rep = vr.Report(text)
    rep.check_previous_missing_disclosure(delta_summary)
    return rep.errors


def main() -> int:
    failures = []

    plain_text = "# Security Architecture Review\n\nSome report body with no mention of previous runs.\n"
    disclosing_text = (
        "# Security Architecture Review\n\n"
        "- **Findings delta:** 13 new (previous run's findings.json was not found at "
        "`.devin/sec-review/findings.json` -- this delta cannot be trusted as a genuine first run).\n"
    )

    # --- 1. previous_missing absent/false: never an error ---
    if _errors_for(plain_text, {}):
        failures.append("case 1a: expected no error when delta_summary has no previous_missing key")
    if _errors_for(plain_text, {"previous_missing": False}):
        failures.append("case 1b: expected no error when previous_missing is False")

    # --- 2. previous_missing true, no disclosure in report text: error ---
    errors = _errors_for(plain_text, {"previous_missing": True})
    if not errors:
        failures.append("case 2: expected an error when previous_missing=True and the report says nothing about it")

    # --- 3. previous_missing true, disclosure present: no error ---
    errors = _errors_for(disclosing_text, {"previous_missing": True})
    if errors:
        failures.append(f"case 3: expected no error when the report discloses previous_missing, got {errors}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_previous_missing_disclosure.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
