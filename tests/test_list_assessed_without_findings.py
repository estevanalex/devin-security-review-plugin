#!/usr/bin/env python3
"""Regression test for list_assessed_without_findings.py.

Builds a synthetic `component-groups.json` and `findings.json`, then asserts:

1. A component named in a finding's `components[]` is excluded from the
   "no findings" list.
2. A component with no matching finding at all appears in the "no findings"
   list, with its group name and a coverage-basis note.
3. A finding with no `components[]` falls back to an *exact* match against
   `component` -- never a substring/heuristic parse of a composite display
   string like "X and 3 peers" -- and the fallback count is reported.
4. When every assessed component has a finding, the Markdown states that
   plainly instead of an empty table.

Usage
-----
    python scripts/test_list_assessed_without_findings.py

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
SCRIPT = SCRIPTS_DIR / "list_assessed_without_findings.py"


def run(component_groups: dict, findings: list[dict], tmp_path: Path, out_name: str = "out.md") -> tuple[dict, str]:
    cg_path = tmp_path / "component-groups.json"
    f_path = tmp_path / "findings.json"
    out_path = tmp_path / out_name

    cg_path.write_text(json.dumps(component_groups, indent=2), encoding="utf-8")
    f_path.write_text(json.dumps({"findings": findings}, indent=2), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable, str(SCRIPT),
            "--component-groups", str(cg_path),
            "--findings", str(f_path),
            "--out", str(out_path),
        ],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"list_assessed_without_findings.py failed: {proc.stderr}"
    summary = json.loads(proc.stdout)
    return summary, out_path.read_text(encoding="utf-8")


def main() -> int:
    failures = []

    component_groups = {
        "svc__web-api": ["Api", "Api.Domain"],
        "svc__data-store": ["Postgres"],
    }

    # --- structured components[] match, exact fallback match, and a clean component ---
    findings = [
        {
            "id": "SR-1",
            "title": "GL account detail lookup lacks tenant scoping",
            "component": "Api",
            "components": ["Api"],
        },
        {
            "id": "SR-2",
            "title": "Wildcard broker password",
            "component": "Postgres",
            # no components[] -- exercises the exact-match fallback
        },
    ]

    with tempfile.TemporaryDirectory() as tmp:
        summary, text = run(component_groups, findings, Path(tmp))

        if summary["assessed_total"] != 3:
            failures.append(f"expected assessed_total 3, got {summary['assessed_total']}")
        if summary["without_findings_total"] != 1:
            failures.append(f"expected 1 component with no findings, got {summary['without_findings_total']}")
        without = [row["component"] for row in summary["without_findings"]]
        if without != ["Api.Domain"]:
            failures.append(f"expected only 'Api.Domain' in the no-findings list, got {without}")
        if summary["fallback_findings_count"] != 1:
            failures.append(f"expected 1 fallback finding (SR-2), got {summary['fallback_findings_count']}")
        if "Api.Domain" not in text:
            failures.append("Markdown output does not name the clean component")
        if "svc__web-api" not in text:
            failures.append("Markdown output does not name the clean component's group")
        if "fallback" not in text.lower():
            failures.append("Markdown output does not disclose the fallback-match count")

    # --- composite display string must NEVER be parsed as covering a specific peer ---
    findings_composite = [
        {
            "id": "SR-3",
            "title": "Shared root cause across two components",
            "component": "Api and 1 peers",
            # no components[] -- "Api and 1 peers" must not be treated as
            # covering "Api" (or, worse, guessed to cover "Api.Domain" too).
        },
    ]
    with tempfile.TemporaryDirectory() as tmp:
        summary, text = run(component_groups, findings_composite, Path(tmp))
        without = [row["component"] for row in summary["without_findings"]]
        if "Api" not in without:
            failures.append(
                "a composite 'component' display string was incorrectly treated as covering "
                "'Api' via the fallback -- fallback must be exact-match only"
            )
        if summary["fallback_findings_count"] != 1:
            failures.append(f"expected 1 fallback finding, got {summary['fallback_findings_count']}")

    # --- every assessed component has a finding: no empty-table wording ---
    findings_full = [
        {"id": "SR-4", "title": "x", "component": "Api", "components": ["Api"]},
        {"id": "SR-5", "title": "y", "component": "Api.Domain", "components": ["Api.Domain"]},
        {"id": "SR-6", "title": "z", "component": "Postgres", "components": ["Postgres"]},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        summary, text = run(component_groups, findings_full, Path(tmp))
        if summary["without_findings_total"] != 0:
            failures.append(f"expected 0 components with no findings, got {summary['without_findings_total']}")
        if "Every one of the 3 assessed component" not in text:
            failures.append("Markdown does not state plainly that every component has a finding")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_list_assessed_without_findings.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
