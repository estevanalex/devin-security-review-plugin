#!/usr/bin/env python3
"""Regression test for ``finalize_report._reconcile_register_cells`` (ticket #77).

Asserts:

1. ``finalize_report._reconcile_register_cells`` is resolvable and callable --
   the spec-67 row-splitter convergence deleted the private ``_split_row``
   helper its call site used, and the orphaned reference shipped green
   because nothing exercised the function.
2. End-to-end: a fixture 14-cell register row reconciled against a minimal
   findings.json returns a rewrite count without raising.
3. A mechanical cell that disagrees with findings.json (register says
   ``Medium``, JSON says ``High``) is rewritten, and a Critical/High risk
   cell comes out re-bolded as ``**High**``.
4. Rows whose ID is not in findings.json, and rows with fewer than 14
   cells, are left byte-identical.

Usage
-----
    python tests/test_finalize_register_reconcile.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import finalize_report


# ------------------------------------------------------------------ fixtures

# _MECH_CELLS column order: ID, Status, Component, Category, Defect Class,
# Actor, Finding, Narrative, Evidence, L, I, Risk, Mitigation, Effort.
HEADER = (
    "| ID | Status | Component | Category | Defect Class | Actor | "
    "Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |\n"
    "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n"
)

ROW_MATCH = (
    "| SR-t77-0001 | Triaged | comp-a | S | missing-tenant-predicate | "
    "anon_internet | **T.** | narrative. | `a.py:1` | High | High | "
    "**High** | fix it | S |\n"
)

ROW_MISMATCH = (
    "| SR-t77-0002 | New | comp-b | T | missing-tenant-predicate | "
    "anon_internet | **T.** | narrative. | `b.py:2` | Medium | Medium | "
    "Medium | fix it | M |\n"
)

ROW_UNKNOWN_ID = (
    "| SR-t77-9999 | New | comp-z | T | missing-tenant-predicate | "
    "anon_internet | **T.** | narrative. | `z.py:9` | Low | Low | "
    "Low | fix it | M |\n"
)

ROW_SHORT = "| SR-t77-0001 | Triaged | comp-a |\n"


def _finding(**over) -> dict:
    f = {
        "id": "SR-t77-0001",
        "title": "T",
        "status": "Triaged",
        "component": "comp-a",
        "defect_class": "missing-tenant-predicate",
        "reachable_by": ["anon_internet"],
        "likelihood": "High",
        "impact": "High",
        "risk_rating": "High",
        "description": "narrative.",
        "mitigation": "fix it",
        "effort": "S",
    }
    f.update(over)
    return f


def _write(tmp: Path, section_md: str, findings: list) -> tuple[Path, Path]:
    section = tmp / "threat-model-summary.md"
    section.write_text(section_md, encoding="utf-8")
    findings_path = tmp / "findings.json"
    findings_path.write_text(
        json.dumps({"findings": findings}), encoding="utf-8")
    return section, findings_path


# --------------------------------------------------------------------- tests

def test_helper_is_callable():
    # Guards the exact shipped defect: the module imported fine while the
    # function's body still referenced the deleted _split_row helper.
    assert callable(finalize_report._reconcile_register_cells)


def test_end_to_end_no_raise():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        section, findings = _write(tmp, HEADER + ROW_MATCH, [_finding()])
        rewrites = finalize_report._reconcile_register_cells(
            section, findings)
        assert isinstance(rewrites, int), rewrites
        # Row already agrees with findings.json -- nothing to rewrite.
        assert rewrites == 0, rewrites
        assert section.read_text(encoding="utf-8") == HEADER + ROW_MATCH


def test_mismatched_cell_rewritten_and_rebolded():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        section, findings = _write(
            tmp,
            HEADER + ROW_MISMATCH,
            [_finding(id="SR-t77-0002", status="Triaged",
                      component="comp-b", likelihood="High",
                      impact="High", risk_rating="High",
                      effort="M")],
        )
        rewrites = finalize_report._reconcile_register_cells(
            section, findings)
        assert rewrites >= 1, rewrites
        lines = section.read_text(encoding="utf-8").splitlines()
        row = next(l for l in lines if "SR-t77-0002" in l)
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        # Status, L, I and Risk were all drifted from findings.json; the
        # Critical/High risk value must land bolded.
        assert cells[1] == "Triaged", cells
        assert cells[9] == "High", cells
        assert cells[10] == "High", cells
        assert cells[11] == "**High**", cells
        # Authored cells are left exactly as written.
        assert cells[6] == "**T.**", cells
        assert cells[12] == "fix it", cells


def test_unknown_ids_and_short_rows_untouched():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        body = HEADER + ROW_UNKNOWN_ID + ROW_SHORT
        section, findings = _write(tmp, body, [_finding()])
        rewrites = finalize_report._reconcile_register_cells(
            section, findings)
        assert rewrites == 0, rewrites
        # No rewrite happened, so the file must be byte-identical --
        # including the short row that shares a known ID.
        assert section.read_text(encoding="utf-8") == body


def test_untouched_rows_preserved_alongside_rewrites():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        body = HEADER + ROW_UNKNOWN_ID + ROW_SHORT + ROW_MISMATCH
        section, findings = _write(
            tmp,
            body,
            [_finding(id="SR-t77-0002", status="Triaged",
                      component="comp-b", likelihood="High",
                      impact="High", risk_rating="High",
                      effort="M")],
        )
        rewrites = finalize_report._reconcile_register_cells(
            section, findings)
        assert rewrites >= 1, rewrites
        text = section.read_text(encoding="utf-8")
        assert ROW_UNKNOWN_ID.strip() in text, text
        assert ROW_SHORT.strip() in text, text


def main() -> int:
    tests = [
        test_helper_is_callable,
        test_end_to_end_no_raise,
        test_mismatched_cell_rewritten_and_rebolded,
        test_unknown_ids_and_short_rows_untouched,
        test_untouched_rows_preserved_alongside_rewrites,
    ]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"ok - {t.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL - {t.__name__}: {exc}")
    if failed:
        print(f"{failed}/{len(tests)} tests failed")
        return 1
    print(f"all {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
