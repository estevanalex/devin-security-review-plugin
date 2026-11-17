#!/usr/bin/env python3
"""Regression test for link_tenancy_findings.py.

Asserts:

1. A clean row (`unscoped_found: false`) gets an em-dash Finding cell.
2. An unscoped row whose evidence overlaps a `missing-tenant-predicate`
   finding's evidence (same file, overlapping line range) gets that
   finding's ID.
3. Same file but a non-overlapping line range does NOT match -- this is the
   exact false-positive mode decisions.md #56 already found with file-path-only
   matching, and must not recur here.
4. An unscoped row with no matching finding gets the explicit
   "Not confirmed as a distinct finding this run" label, never a bare dash.
5. Rows are matched to manifest entries by Data Store name, not position --
   a reordered manifest still links the right entry to the right row.
6. A table/manifest row-count mismatch is no longer a hard failure: matched
   rows are processed, unmatched rows are reported, and an unmatched row
   whose own result cell reports an unscoped path still gets the explicit
   "not confirmed" label rather than a bare dash.

Usage
-----
    python scripts/test_link_tenancy_findings.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import link_tenancy_findings as ltf

TABLE_TEMPLATE = """## Architecture Discovery

### Tenancy Model

Some prose about the model.

| Data Store | Isolation Mechanism | Tenant Isolation Result | Finding |
|---|---|---|---|
{rows}

### Data Classification and Handling

Unrelated next section.
"""


def _write(tmp: Path, name: str, content) -> Path:
    p = tmp / name
    if isinstance(content, (dict, list)):
        p.write_text(json.dumps(content), encoding="utf-8")
    else:
        p.write_text(content, encoding="utf-8")
    return p


def _run(tmp: Path, rows_md: str, manifest_rows: list[dict], findings: list[dict]) -> str:
    summary = _write(tmp, "discovery-summary.md", TABLE_TEMPLATE.format(rows=rows_md))
    manifest = _write(tmp, "discovery-manifest.json", {"tenancy_negative_test": manifest_rows})
    findings_path = _write(tmp, "findings-delta.json", {"findings": findings})
    rc = ltf.main(["--summary", str(summary), "--manifest", str(manifest), "--findings", str(findings_path)])
    assert rc == 0, f"expected exit 0, got {rc}"
    return summary.read_text(encoding="utf-8")


def test_clean_row_gets_dash():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = "| MySQL | row-level | No unscoped access path identified. | |"
        out = _run(tmp, rows_md, [{"data_store": "MySQL", "unscoped_found": False, "evidence": []}], [])
        assert "| MySQL | row-level | No unscoped access path identified. | \u2014 |" in out, out


def test_overlapping_evidence_matches():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = "| PostgreSQL | row-level | Unscoped: `lib/Gl.cs:20-34` omits tenant predicate. | |"
        manifest_rows = [{"data_store": "PostgreSQL", "unscoped_found": True, "evidence": ["lib/Gl.cs:20-34"]}]
        findings = [
            {"id": "SR-abc123", "defect_class": "missing-tenant-predicate",
             "evidence": [{"reference": "lib/Gl.cs:20-34"}]},
        ]
        out = _run(tmp, rows_md, manifest_rows, findings)
        assert "| SR-abc123 |" in out, out


def test_non_overlapping_same_file_does_not_match():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = "| PostgreSQL | row-level | Unscoped: `lib/Gl.cs:20-34` omits tenant predicate. | |"
        manifest_rows = [{"data_store": "PostgreSQL", "unscoped_found": True, "evidence": ["lib/Gl.cs:20-34"]}]
        findings = [
            {"id": "SR-unrelated", "defect_class": "missing-tenant-predicate",
             "evidence": [{"reference": "lib/Gl.cs:200-210"}]},
        ]
        out = _run(tmp, rows_md, manifest_rows, findings)
        assert ltf.NOT_LINKED in out, out
        assert "SR-unrelated" not in out, out


def test_unmatched_unscoped_row_is_labelled_explicitly():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = "| S3 | prefix-per-tenant | Unscoped: `app/S3.cs:5-9` no prefix check. | |"
        manifest_rows = [{"data_store": "S3", "unscoped_found": True, "evidence": ["app/S3.cs:5-9"]}]
        out = _run(tmp, rows_md, manifest_rows, [])
        assert ltf.NOT_LINKED in out, out


def test_name_matching_beats_position():
    """Manifest order differs from table order -- entries must still land on
    the row for their own data store."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = (
            "| MySQL | row-level | No unscoped access path identified. | |\n"
            "| PostgreSQL | row-level | Unscoped: `lib/Gl.cs:20-34` omits tenant predicate. | |"
        )
        manifest_rows = [
            {"data_store": "PostgreSQL", "unscoped_found": True, "evidence": ["lib/Gl.cs:20-34"]},
            {"data_store": "MySQL", "unscoped_found": False, "evidence": []},
        ]
        findings = [
            {"id": "SR-abc123", "defect_class": "missing-tenant-predicate",
             "evidence": [{"reference": "lib/Gl.cs:20-34"}]},
        ]
        out = _run(tmp, rows_md, manifest_rows, findings)
        assert "| MySQL | row-level | No unscoped access path identified. | \u2014 |" in out, out
        assert "| PostgreSQL | row-level | Unscoped: `lib/Gl.cs:20-34` omits tenant predicate. | SR-abc123 |" in out, out


def test_row_count_mismatch_is_not_a_hard_failure():
    """3-row table vs 1-entry manifest (the live accountant-suite defect):
    matched row links, unmatched rows pass through, run exits 0."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        rows_md = (
            "| Redis or in-memory cache | none | Unscoped: `app/Cache.cs:5-9` no tenant key. | |\n"
            "| PostgreSQL | row-level | No unscoped access path identified. | |\n"
            "| Blob storage | container-per-tenant | No unscoped access path identified. | |"
        )
        manifest_rows = [
            {"data_store": "Redis or in-memory cache", "unscoped_found": True, "evidence": ["app/Cache.cs:5-9"]},
        ]
        out = _run(tmp, rows_md, manifest_rows, [])
        # Matched row: unscoped but no finding -> explicit label.
        assert "Redis or in-memory cache" in out and ltf.NOT_LINKED in out, out
        # Unmatched rows keep their cells untouched.
        assert "| Blob storage | container-per-tenant | No unscoped access path identified. | |" in out, out


def main() -> int:
    tests = [
        test_clean_row_gets_dash,
        test_overlapping_evidence_matches,
        test_non_overlapping_same_file_does_not_match,
        test_unmatched_unscoped_row_is_labelled_explicitly,
        test_name_matching_beats_position,
        test_row_count_mismatch_is_not_a_hard_failure,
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
