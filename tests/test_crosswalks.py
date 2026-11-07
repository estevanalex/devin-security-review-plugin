r"""Regression test for the CWE column and the framework crosswalk references.

Guards completeness invariants that schema 3.0 depends on:

1. Every non-deprecated defect class in
   plugin/references/defect-classes.md carries a populated ``CWE`` cell
   (``CWE-<n>`` or the explicit em-dash ``—`` "no sensible mapping" marker) --
   ``cwe[]`` is required-when-mapped from schema 3.0, so a missing or blank
   cell would silently drop the mapping.
2. Every non-deprecated defect class appears exactly once in each defect-class
   crosswalk under plugin/references/frameworks/ with a real framework
   identifier -- the crosswalks are defect-class-level, so a class absent from
   one can never be cited for that framework's governance reporting:
   - iso-27001-annex-a.md: Annex A control ids (``A.<n>.<n>``)
   - nist-csf-2.0.md: CSF 2.0 subcategory ids (``<FN>.<CAT>-<nn>``, e.g.
     ``PR.AA-05``)
   - soc2-cc.md: SOC 2 Trust Services Criteria ids (``<series>.<n>``, e.g.
     ``CC6.1``, ``A1.2``)
   - owasp-asvs.md: ASVS 5.0.0 requirement ids (``<chapter>.<section>.<req>``,
     e.g. ``8.2.2``) -- the verification-reference crosswalk: the mapped
     requirement is what a finding's ``verification`` field cites, not a
     ``categories[].framework`` value
3. Every crosswalk file carries the pinned-reference header contract --
   ``Pinned version``, ``Retrieved`` and ``Review by`` dates -- so the
   currency validator's review-by check has something to enforce.

Run directly:
    python tests/test_crosswalks.py
"""

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FRAMEWORKS_DIR = REPO_ROOT / "plugin" / "references" / "frameworks"
DEFECT_CLASSES = REPO_ROOT / "plugin" / "references" / "defect-classes.md"

ID_ROW_RE = re.compile(r"^\|\s*`([a-z0-9-]+)`\s*\|(.*)$")
CWE_CELL_RE = re.compile(r"^CWE-\d+$")
ISO_ID_RE = re.compile(r"^A\.\d+\.\d+$")
# NIST CSF 2.0 subcategory ids: two-letter function + two-letter category +
# two-digit number, e.g. GV.OC-01, ID.RA-09, PR.AA-05, DE.CM-09.
NIST_ID_RE = re.compile(r"^(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")
# SOC 2 Trust Services Criteria ids: a series prefix (CC, A, C, PI or P) and
# number, a dot, and the criterion number, e.g. CC6.1, A1.2, PI1.4.
SOC2_ID_RE = re.compile(r"^(?:CC\d{1,2}|PI\d{1,2}|[ACP]\d{1,2})\.\d{1,2}$")
# ASVS 5.0.0 requirement ids: chapter, section and requirement number, e.g.
# 1.2.4, 8.2.2, 16.3.3. The superseded 4.x 'V'-prefixed form (V8.2.2) is not
# valid in this corpus.
ASVS_ID_RE = re.compile(r"^\d{1,2}\.\d{1,2}\.\d{1,2}$")

# filename -> (framework label, id-shape description, id regex)
CROSSWALKS = {
    "iso-27001-annex-a.md": (
        "ISO/IEC 27001:2022 Annex A",
        "Annex A A.<n>.<n> control id",
        ISO_ID_RE,
    ),
    "nist-csf-2.0.md": (
        "NIST CSF 2.0",
        "CSF 2.0 <FN>.<CAT>-<nn> subcategory id",
        NIST_ID_RE,
    ),
    "soc2-cc.md": (
        "SOC 2 Trust Services Criteria",
        "TSC <series>.<n> criterion id",
        SOC2_ID_RE,
    ),
    "owasp-asvs.md": (
        "OWASP ASVS 5.0.0",
        "ASVS 5.0.0 <chapter>.<section>.<req> requirement id",
        ASVS_ID_RE,
    ),
}

DATE_RE = re.compile(
    r"^\*\*(Retrieved|Review by):\*\*\s*(\d{4}-\d{2}-\d{2})", re.MULTILINE
)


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


def _crosswalk_map(path):
    """{defect_class: [cells]} for every `` | `class-id` | ... `` row."""
    text = path.read_text(encoding="utf-8")
    mapping = {}
    for line in text.splitlines():
        m = ID_ROW_RE.match(line)
        if not m:
            continue
        cells = _split_row(line)
        mapping.setdefault(m.group(1), []).append(cells)
    return mapping


def _assert_crosswalk_complete(filename, id_desc, id_re):
    path = FRAMEWORKS_DIR / filename
    label, _, _ = CROSSWALKS[filename]
    rows = _defect_classes()
    mapping = _crosswalk_map(path)
    class_ids = {cid for cid, _ in rows}
    mapped_ids = set(mapping)
    missing = class_ids - mapped_ids
    extra = mapped_ids - class_ids
    assert not missing, f"classes missing from {label} crosswalk: {sorted(missing)}"
    assert not extra, f"{label} crosswalk rows not in vocabulary: {sorted(extra)}"
    for class_id, cells_list in mapping.items():
        assert len(cells_list) == 1, (
            f"{class_id}: {len(cells_list)} {label} crosswalk rows"
        )
        control = cells_list[0][1]
        assert id_re.match(control), (
            f"{class_id}: control id {control!r} is not a {id_desc}"
        )


def test_cwe_column_populated():
    rows = _defect_classes()
    assert rows, "no defect-class rows parsed"
    for class_id, cwe_cell in rows:
        assert cwe_cell, f"{class_id}: empty CWE cell"
        assert CWE_CELL_RE.match(cwe_cell) or cwe_cell == "—", (
            f"{class_id}: CWE cell {cwe_cell!r} is neither CWE-<n> nor '—'"
        )


def test_iso_crosswalk_covers_every_class():
    _assert_crosswalk_complete(
        "iso-27001-annex-a.md", "Annex A A.<n>.<n> control id", ISO_ID_RE
    )


def test_nist_csf_crosswalk_covers_every_class():
    _assert_crosswalk_complete(
        "nist-csf-2.0.md", "CSF 2.0 <FN>.<CAT>-<nn> subcategory id", NIST_ID_RE
    )


def test_soc2_crosswalk_covers_every_class():
    _assert_crosswalk_complete(
        "soc2-cc.md", "TSC <series>.<n> criterion id", SOC2_ID_RE
    )


def test_asvs_crosswalk_covers_every_class():
    _assert_crosswalk_complete(
        "owasp-asvs.md",
        "ASVS 5.0.0 <chapter>.<section>.<req> requirement id",
        ASVS_ID_RE,
    )


def test_crosswalks_carry_pinned_metadata():
    """Each crosswalk must carry the pinned-reference header contract.

    The currency validator (tools/validate-sec-review-plugin.py) reads
    ``**Review by:**`` headers and the frameworks/README.md Currency table;
    a file without the header dates cannot be kept honest. An overdue
    review-by is maintenance debt the validator warns on -- not a test
    failure here.
    """
    for filename in CROSSWALKS:
        path = FRAMEWORKS_DIR / filename
        text = path.read_text(encoding="utf-8")
        assert "**Pinned version:**" in text, f"{filename}: no Pinned version header"
        dates = dict(
            (m.group(1), m.group(2)) for m in DATE_RE.finditer(text)
        )
        assert "Retrieved" in dates, f"{filename}: no **Retrieved:** date"
        assert "Review by" in dates, f"{filename}: no **Review by:** date"
        assert dates["Review by"] > dates["Retrieved"], (
            f"{filename}: review-by {dates['Review by']} is not after "
            f"retrieved {dates['Retrieved']}"
        )


def main():
    test_cwe_column_populated()
    test_iso_crosswalk_covers_every_class()
    test_nist_csf_crosswalk_covers_every_class()
    test_soc2_crosswalk_covers_every_class()
    test_asvs_crosswalk_covers_every_class()
    test_crosswalks_carry_pinned_metadata()
    print("[test_crosswalks] OK")


if __name__ == "__main__":
    sys.exit(main())
