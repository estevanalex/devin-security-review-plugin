#!/usr/bin/env python3
"""Regression test for the Finding/Narrative column split in the Findings Register.

Asserts:

1. `EXPECTED_COLUMNS` carries `Narrative` immediately after `Finding` and
   before `Evidence`.
2. A well-formed row -- `Finding` a bare bolded title, `Narrative` a separate
   non-empty description -- produces no warnings about either cell.
3. A `Finding` cell that still contains `<br/>` (the old title+description
   convention) is flagged.
4. An empty `Narrative` cell is flagged -- it is the only place a finding's
   architectural context is rendered now that '### Threat Narrative by
   Component' is retired.
5. A `Narrative` cell that just restates `Finding` in different formatting is
   flagged, rather than silently accepted as "non-empty".

Usage
-----
    python scripts/test_findings_table_columns.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr

HEADER = "| " + " | ".join(vr.EXPECTED_COLUMNS) + " |"
SEPARATOR = "|" + "---|" * len(vr.EXPECTED_COLUMNS)


def _row(
    finding_cell: str = "**Order lookup accepts caller-supplied ID with no tenant predicate.**",
    narrative_cell: str = (
        "The order detail route selects by id alone with no tenant or ownership check, "
        "so an authenticated caller can read another tenant's order."
    ),
) -> str:
    return (
        "| SR-a3f81b2c04 | New | Order API | API1:2023 | missing-tenant-predicate | "
        f"other_tenant | {finding_cell} | {narrative_cell} | `src/api/orders.ts:118` | "
        "High | High | **Critical** | Add the tenant predicate | S |"
    )


def _report_for(row: str) -> vr.Report:
    text = "\n".join([HEADER, SEPARATOR, row])
    return vr.Report(text)


def main() -> int:
    failures = []

    # --- 1. column list and position ---
    if "Narrative" not in vr.EXPECTED_COLUMNS:
        failures.append("case 1: 'Narrative' is missing from EXPECTED_COLUMNS")
    else:
        finding_idx = vr.EXPECTED_COLUMNS.index("Finding")
        narrative_idx = vr.EXPECTED_COLUMNS.index("Narrative")
        evidence_idx = vr.EXPECTED_COLUMNS.index("Evidence")
        if not (finding_idx < narrative_idx < evidence_idx):
            failures.append(
                f"case 1: expected Finding < Narrative < Evidence in column order, "
                f"got indices {finding_idx}, {narrative_idx}, {evidence_idx}"
            )

    # --- 2. well-formed row: no warnings about Finding or Narrative ---
    rep = _report_for(_row())
    rep.check_findings_table()
    relevant = [w for w in rep.warnings if "Finding" in w or "Narrative" in w]
    if relevant:
        failures.append(f"case 2: expected no Finding/Narrative warnings for a well-formed row, got {relevant}")

    # --- 3. Finding cell still has <br/> (old convention) ---
    rep = _report_for(_row(finding_cell="**Title.**<br/>Old-style description appended to Finding."))
    rep.check_findings_table()
    if not any("still contains" in w and "Finding" in w for w in rep.warnings):
        failures.append(f"case 3: expected a warning about '<br/>' remaining in 'Finding', got {rep.warnings}")

    # --- 4. empty Narrative cell ---
    rep = _report_for(_row(narrative_cell=""))
    rep.check_findings_table()
    if not any("empty 'Narrative'" in w for w in rep.warnings):
        failures.append(f"case 4: expected a warning about an empty 'Narrative' cell, got {rep.warnings}")

    # --- 5. Narrative just restates Finding ---
    rep = _report_for(_row(
        finding_cell="**Order lookup accepts caller-supplied ID with no tenant predicate.**",
        narrative_cell="Order lookup accepts caller-supplied ID with no tenant predicate.",
    ))
    rep.check_findings_table()
    if not any("just restates" in w for w in rep.warnings):
        failures.append(f"case 5: expected a warning that 'Narrative' restates 'Finding', got {rep.warnings}")

    # --- 6. column count validator accepts a well-formed table ---
    rep = _report_for(_row())
    rep.check_table_column_counts()
    if rep.errors:
        failures.append(f"case 6: expected no column-count errors for a well-formed table, got {rep.errors}")

    # --- 7. column count validator rejects an extra delimiter cell ---
    bad_sep = "|" + "---|" * (len(vr.EXPECTED_COLUMNS) + 1)
    text = "\n".join([HEADER, bad_sep, _row()])
    rep = vr.Report(text)
    rep.check_table_column_counts()
    if not any("inconsistent column counts" in e for e in rep.errors):
        failures.append(f"case 7: expected a column-count error for a mismatched delimiter, got {rep.errors}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_findings_table_columns.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
