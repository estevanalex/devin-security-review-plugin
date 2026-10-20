r"""Regression test for the WP-B crosswalk references (WP-B CWE + ISO 27001).

Guards two completeness invariants that schema 3.0 will depend on:

1. Every non-deprecated defect class in
   plugin/references/defect-classes.md carries a populated ``CWE`` cell
   (``CWE-<n>`` or the explicit em-dash ``—`` "no sensible mapping" marker) --
   ``cwe[]`` is required-when-mapped from schema 3.0, so a missing or blank
   cell would silently drop the mapping.
2. Every non-deprecated defect class appears exactly once in
   plugin/references/frameworks/iso-27001-annex-a.md with a real Annex A
   control id (``A.<n>.<n>``) -- the crosswalk is defect-class-level, so a
   class absent from it can never be cited for governance reporting.

Run directly:
    python tests/test_crosswalks.py
"""

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFECT_CLASSES = REPO_ROOT / "plugin" / "references" / "defect-classes.md"
ISO_CROSSWALK = (
    REPO_ROOT / "plugin" / "references" / "frameworks" / "iso-27001-annex-a.md"
)

ID_ROW_RE = re.compile(r"^\|\s*`([a-z0-9-]+)`\s*\|(.*)$")
CWE_CELL_RE = re.compile(r"^CWE-\d+$")
ISO_ID_RE = re.compile(r"^A\.\d+\.\d+$")


def _split_row(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def _defect_classes():
    """(id, cwe_cell) for every class row before the Deprecated section."""
    text = DEFECT_CLASSES.read_text(encoding="utf-8")
    head = text.split("## Deprecated", 1)[0]
    rows = []
    for line in head.splitlines():
        m = ID_ROW_RE.match(line)
        if not m:
            continue
        cells = _split_row(line)
        rows.append((m.group(1), cells[-1] if cells else ""))
    return rows


def _iso_map():
    text = ISO_CROSSWALK.read_text(encoding="utf-8")
    mapping = {}
    for line in text.splitlines():
        m = ID_ROW_RE.match(line)
        if not m:
            continue
        cells = _split_row(line)
        mapping.setdefault(m.group(1), []).append(cells)
    return mapping


def test_cwe_column_populated():
    rows = _defect_classes()
    assert rows, "no defect-class rows parsed"
    for class_id, cwe_cell in rows:
        assert cwe_cell, f"{class_id}: empty CWE cell"
        assert CWE_CELL_RE.match(cwe_cell) or cwe_cell == "—", (
            f"{class_id}: CWE cell {cwe_cell!r} is neither CWE-<n> nor '—'"
        )


def test_iso_crosswalk_covers_every_class():
    rows = _defect_classes()
    mapping = _iso_map()
    class_ids = {cid for cid, _ in rows}
    mapped_ids = set(mapping)
    missing = class_ids - mapped_ids
    extra = mapped_ids - class_ids
    assert not missing, f"classes missing from ISO crosswalk: {sorted(missing)}"
    assert not extra, f"crosswalk rows not in vocabulary: {sorted(extra)}"
    for class_id, cells_list in mapping.items():
        assert len(cells_list) == 1, f"{class_id}: {len(cells_list)} crosswalk rows"
        control = cells_list[0][1]
        assert ISO_ID_RE.match(control), (
            f"{class_id}: control id {control!r} is not an Annex A A.<n>.<n> id"
        )


def main():
    test_cwe_column_populated()
    test_iso_crosswalk_covers_every_class()
    print("[test_crosswalks] OK")


if __name__ == "__main__":
    sys.exit(main())
