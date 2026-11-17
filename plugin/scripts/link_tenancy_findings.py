#!/usr/bin/env python3
"""Cross-reference the Tenancy Model negative-test table with the finalized
findings register, filling in its ``Finding`` column.

Usage
-----
    link_tenancy_findings.py --summary <discovery-summary.md> \
        --manifest <discovery-manifest.json> --findings <findings-delta.json>

Why this exists
----------------
The contract's negative test is written by the Discovery subagent at Step 1, long
before the Threat Model step (Step 3) creates findings and `findings_state.py`
(Step 3f) assigns them stable `SR-` IDs. Discovery cannot know a finding's ID
at authoring time, so a real run shipped a Tenancy Model paragraph reporting
"Unscoped access was found" with no pointer to the finding that says the same
thing with a severity score -- a reader has to notice the citations match and
infer they are the same issue.

This script runs once, after Step 3f, and mechanically fills the gap: it reads
the structured `tenancy_negative_test[]` array Discovery wrote to
`discovery-manifest.json` (one entry per data store, `unscoped_found` plus the
row's own evidence citations) and matches each `unscoped_found: true` row
against findings in `findings-delta.json` whose `defect_class` is
`missing-tenant-predicate` and whose own evidence cites the *same file with an
overlapping line range* -- not merely the same file. File-path-only matching
was tried once already for a different cross-reference problem
(`scripts/compute_flow_chains.py`, retired -- see decisions.md)
and produced implausible matches whenever two unrelated findings happened to
cite the same shared infrastructure file; requiring line-range overlap on top
of the file path is what that fix was missing.

No new IDs are minted here, and no keyword/similarity matching is used --
only structured, already-evidenced data on both sides.

Table rows are matched to manifest entries by Data Store name, never by
position: summary and manifest row counts drift in practice (the subagent
writes one of each, not one from the other), and positional mapping silently
mis-assigns evidence when they do. Rows with no manifest entry pass through
unchanged unless their own Tenant Isolation Result cell reports an unscoped
path -- those get the explicit "not confirmed" label so the Finding cell is
never left a bare dash.

Exit codes
----------
0   ran to completion (with or without matches -- an unscoped row that
    matched nothing is labeled explicitly, never left as a bare dash)
1   required input missing, malformed, or no Tenancy Model table found
"""

import argparse
import json
import re
import sys
from pathlib import Path

CITATION_RE = re.compile(r"`([^`\s]+\.[A-Za-z0-9]+):(\d+)(?:-(\d+))?(?:,(\d+)(?:-(\d+))?)*`")
REF_RE = re.compile(r"^([^:]+):(\d+)(?:-(\d+))?$")

TABLE_HEADER = "| Data Store | Isolation Mechanism | Tenant Isolation Result | Finding |"
NOT_LINKED = "Not confirmed as a distinct finding this run"


def _ranges_from_citation_cell(cell: str) -> list[tuple[str, int, int]]:
    """Extract (path, start, end) triples from every backtick-quoted citation
    in a table cell, splitting comma-separated ranges within one citation."""
    out: list[tuple[str, int, int]] = []
    for m in re.finditer(r"`([^`]+)`", cell):
        inner = m.group(1)
        # inner may be "path:20-34" or "path:192-206,262-289" etc.
        if ":" not in inner:
            continue
        path, _, ranges = inner.partition(":")
        for part in ranges.split(","):
            part = part.strip()
            rm = re.match(r"^(\d+)(?:-(\d+))?$", part)
            if not rm:
                continue
            start = int(rm.group(1))
            end = int(rm.group(2)) if rm.group(2) else start
            out.append((path.strip(), start, end))
    return out


def _ranges_from_reference(reference: str) -> tuple[str, int, int] | None:
    m = REF_RE.match(reference.strip())
    if not m:
        return None
    path, start_s, end_s = m.group(1), m.group(2), m.group(3)
    start = int(start_s)
    end = int(end_s) if end_s else start
    return path.strip(), start, end


def _overlaps(a: tuple[str, int, int], b: tuple[str, int, int]) -> bool:
    return a[0] == b[0] and a[1] <= b[2] and b[1] <= a[2]


def _match_finding_ids(row_evidence: list[str], findings: list[dict]) -> list[str]:
    row_ranges: list[tuple[str, int, int]] = []
    for citation in row_evidence:
        r = _ranges_from_reference(citation)
        if r:
            row_ranges.append(r)
        else:
            row_ranges.extend(_ranges_from_citation_cell(f"`{citation}`"))

    matched: list[str] = []
    for f in findings:
        if f.get("defect_class") != "missing-tenant-predicate":
            continue
        fid = f.get("id")
        if not fid or fid in matched:
            continue
        for ev in f.get("evidence", []) or []:
            ref = ev.get("reference") if isinstance(ev, dict) else None
            if not ref:
                continue
            fr = _ranges_from_reference(ref)
            if fr and any(_overlaps(fr, rr) for rr in row_ranges):
                matched.append(fid)
                break
    return matched


def _split_table_rows(table_text: str) -> list[str]:
    lines = [l for l in table_text.splitlines() if l.strip().startswith("|")]
    # First line is the header, second the delimiter; the rest are data rows.
    return lines[2:] if len(lines) > 2 else []


def _rewrite_finding_cell(row_line: str, value: str) -> str:
    cells = row_line.strip().strip("|").split("|")
    if len(cells) < 4:
        return row_line
    cells[-1] = f" {value} "
    return "|" + "|".join(cells) + "|"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--summary", required=True, help="discovery-summary.md")
    ap.add_argument("--manifest", required=True, help="discovery-manifest.json")
    ap.add_argument("--findings", required=True, help="findings-delta.json (post Step 3f)")
    args = ap.parse_args(argv)

    summary_path = Path(args.summary)
    manifest_path = Path(args.manifest)
    findings_path = Path(args.findings)

    for p in (summary_path, manifest_path, findings_path):
        if not p.is_file():
            print(f"[link_tenancy_findings] missing input: {p}", file=sys.stderr)
            return 1

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        findings_doc = json.loads(findings_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"[link_tenancy_findings] cannot parse JSON input: {exc}", file=sys.stderr)
        return 1

    rows = manifest.get("tenancy_negative_test")
    if not rows:
        # Nothing to link this run (e.g. single-tenant repository) -- not an error.
        print("[link_tenancy_findings] no tenancy_negative_test entries; nothing to link")
        return 0

    findings = findings_doc.get("findings", findings_doc if isinstance(findings_doc, list) else [])

    text = summary_path.read_text(encoding="utf-8")
    m = re.search(r"(?ms)^### Tenancy Model\s*\n(.*?)(?=^### |^## |\Z)", text)
    if not m:
        print("[link_tenancy_findings] no '### Tenancy Model' section found", file=sys.stderr)
        return 1
    section = m.group(1)

    tm = re.search(re.escape(TABLE_HEADER) + r"\s*\n(\|[-:| ]+\|)\s*\n((?:\|.*\n?)*)", section)
    if not tm:
        print("[link_tenancy_findings] no Tenancy Model table found -- nothing to link", file=sys.stderr)
        return 1

    data_rows = _split_table_rows(TABLE_HEADER + "\n" + tm.group(1) + "\n" + tm.group(2))

    # Match table rows to manifest entries by Data Store name, not position:
    # the subagent occasionally writes a different number of summary rows than
    # manifest entries (summary and manifest drift), and positional mapping
    # silently mis-assigns evidence when it does. Rows with no manifest entry
    # cannot be evaluated (unscoped_found/evidence live in the manifest) so
    # they pass through unchanged; entries with no row are reported.
    def _norm_store(value) -> str:
        return re.sub(r"\s+", " ", str(value or "")
                      .replace("`", "").strip().lower())

    entry_by_store = {}
    for entry in rows:
        if isinstance(entry, dict):
            entry_by_store[_norm_store(entry.get("data_store"))] = entry

    new_rows = []
    linked, unresolved = 0, 0
    unmatched_rows: list[str] = []
    for row_line in data_rows:
        cells = row_line.strip().strip("|").split("|")
        store = _norm_store(cells[0] if cells else "")
        entry = entry_by_store.pop(store, None)
        if entry is None:
            unmatched_rows.append(store or row_line.strip()[:60])
            # No manifest entry to evaluate against, but the row's own
            # Tenant Isolation Result cell is still informative: if it reports an
            # unscoped path the Finding cell must say the match failed
            # explicitly -- a bare dash fails validate_report's tenancy check.
            result_cell = cells[2].strip() if len(cells) > 2 else ""
            if re.match(r"^unscoped\b", result_cell, re.IGNORECASE):
                new_rows.append(_rewrite_finding_cell(row_line, NOT_LINKED))
                unresolved += 1
            else:
                new_rows.append(row_line)
            continue
        if not entry.get("unscoped_found"):
            new_rows.append(_rewrite_finding_cell(row_line, "—"))
            continue
        matches = _match_finding_ids(entry.get("evidence", []), findings)
        if matches:
            new_rows.append(_rewrite_finding_cell(row_line, ", ".join(sorted(matches))))
            linked += 1
        else:
            new_rows.append(_rewrite_finding_cell(row_line, NOT_LINKED))
            unresolved += 1

    unmatched_entries = [str(e.get("data_store")) for e in entry_by_store.values()]
    if unmatched_rows:
        print(f"[link_tenancy_findings] {len(unmatched_rows)} table row(s) have no "
              f"manifest tenancy_negative_test entry (left unchanged): "
              f"{unmatched_rows}", file=sys.stderr)
    if unmatched_entries:
        print(f"[link_tenancy_findings] {len(unmatched_entries)} manifest "
              f"tenancy_negative_test entr{'y has' if len(unmatched_entries) == 1 else 'ies have'} "
              f"no table row: {unmatched_entries}", file=sys.stderr)

    new_table = TABLE_HEADER + "\n" + tm.group(1) + "\n" + "\n".join(new_rows) + "\n"
    new_section = section[: tm.start()] + new_table + section[tm.end():]
    new_text = text[: m.start(1)] + new_section + text[m.end(1):]
    summary_path.write_text(new_text, encoding="utf-8")

    print(json.dumps({"rows": len(data_rows), "entries": len(rows),
                      "linked": linked, "unresolved": unresolved,
                      "unmatched_rows": unmatched_rows,
                      "unmatched_entries": unmatched_entries}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
