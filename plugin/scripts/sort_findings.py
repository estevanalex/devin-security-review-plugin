#!/usr/bin/env python3
"""Sort the threat model findings register by risk rating, highest first.

Usage
-----
    sort_findings.py [--findings <findings.json>] [--section <markdown.md>]

At least one of --findings or --section must be supplied. Every Markdown table
whose header contains both an `ID` and a `Risk` column is sorted so that
`Critical` findings appear first, then `High`, `Medium`, `Low`, and `Unrated`.
The `findings` array in a supplied JSON file is sorted the same way.

Within the same risk rating rows are ordered by `Component` (if present) and
 then by `ID` so the output is deterministic across runs.

The sort is stable, so rows that compare equal keep their original relative
order. Table cells are preserved; only data rows are reordered.

Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

RISK_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Unrated": 4,
}


SEPARATOR_RE = re.compile(r"^:?---+:?$")


def _normalise_risk(value: str) -> str:
    """Strip formatting characters from a Risk cell/value."""
    if not isinstance(value, str):
        return ""
    return re.sub(r"\*+", "", value).strip()


def _risk_rank(value: str) -> int:
    return RISK_ORDER.get(_normalise_risk(value), 99)


def _split_row(line: str) -> list[str]:
    """Split a Markdown table row into stripped cells."""
    parts = [p.strip() for p in line.split("|")]
    if parts and not parts[0]:
        parts = parts[1:]
    if parts and not parts[-1]:
        parts = parts[:-1]
    return parts


def _is_separator_line(line: str) -> bool:
    """Return True if *line* is a Markdown table separator line."""
    stripped = line.strip()
    if not stripped.startswith("|"):
        return False
    cells = _split_row(stripped)
    if not cells:
        return False
    return all(SEPARATOR_RE.match(c) for c in cells)


def _find_table_starts(lines: list[str]) -> list[int]:
    """Find every Markdown table whose header contains `ID` and `Risk` columns."""
    starts = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = _split_row(stripped)
        if "ID" not in cells or "Risk" not in cells:
            continue
        if i + 1 < len(lines) and _is_separator_line(lines[i + 1]):
            starts.append(i)
    return starts


def _format_row(cells: list[str]) -> str:
    """Reassemble a Markdown table row."""
    return "| " + " | ".join(cells) + " |"


def _row_sort_key(cells: list[str], header: list[str]) -> tuple:
    """Sort key: risk rank, then component, then id (all as strings)."""
    try:
        risk_idx = header.index("Risk")
    except ValueError:
        risk_idx = -1
    try:
        comp_idx = header.index("Component")
    except ValueError:
        comp_idx = -1
    try:
        id_idx = header.index("ID")
    except ValueError:
        id_idx = -1

    risk = _risk_rank(cells[risk_idx]) if 0 <= risk_idx < len(cells) else 99
    comp = cells[comp_idx].lower() if 0 <= comp_idx < len(cells) else ""
    fid = re.sub(r"[`\*]", "", cells[id_idx]).lower() if 0 <= id_idx < len(cells) else ""
    return (risk, comp, fid)


def sort_markdown(text: str) -> str:
    """Sort every register table in *text* by the Risk column."""
    lines = text.splitlines()
    starts = _find_table_starts(lines)
    if not starts:
        return text

    # Process tables from the end so line indices remain valid.
    for start in reversed(starts):
        header_cells = _split_row(lines[start].strip())

        end = start + 2  # header + separator
        while end < len(lines) and lines[end].strip().startswith("|"):
            end += 1

        rows = []
        for line in lines[start + 2 : end]:
            cells = _split_row(line.strip())
            if all(SEPARATOR_RE.match(c) for c in cells):
                continue
            if len(cells) < len(header_cells):
                cells.extend([""] * (len(header_cells) - len(cells)))
            elif len(cells) > len(header_cells):
                # Malformed row with more columns than the header; trim to keep the
                # table valid and let the validator flag the original data issue.
                cells = cells[: len(header_cells)]
            rows.append((cells, _row_sort_key(cells, header_cells)))

        rows.sort(key=lambda x: x[1])

        # Normalize the separator row to the header's column count: subagents
        # occasionally emit a delimiter with one cell too many or few, which
        # most renderers turn into a shifted/extra-column table.
        separator = "|" + "|".join("---" for _ in header_cells) + "|"

        new_lines = lines[: start + 1]
        new_lines.append(separator)
        new_lines.extend(_format_row(cells) for cells, _ in rows)
        new_lines.extend(lines[end:])
        lines = new_lines

    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _finding_sort_key(f: dict) -> tuple:
    """Sort key for a findings.json entry."""
    comp = str(f.get("component") or "").lower()
    fid = str(f.get("id") or "").lower()
    return (_risk_rank(f.get("risk_rating", "")), comp, fid)


def sort_findings(data: dict) -> dict:
    """Sort the `findings` array in *data* by risk_rating, then component, then id."""
    findings = data.get("findings", [])
    if not isinstance(findings, list):
        return data
    data["findings"] = sorted(findings, key=_finding_sort_key)
    return data


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", help="findings.json to sort in place")
    ap.add_argument("--section", help="Markdown section file to sort in place")
    args = ap.parse_args(argv)

    if not args.findings and not args.section:
        ap.error("At least one of --findings or --section is required")

    if args.findings:
        path = Path(args.findings)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[sort_findings] cannot read {path}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(data, dict):
            print(f"[sort_findings] {path} is not a JSON object", file=sys.stderr)
            return 1
        data = sort_findings(data)
        try:
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[sort_findings] cannot write {path}: {exc}", file=sys.stderr)
            return 1
        print(f"[sort_findings] sorted {len(data.get('findings', []))} findings in {path}")

    if args.section:
        path = Path(args.section)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"[sort_findings] cannot read {path}: {exc}", file=sys.stderr)
            return 1
        new_text = sort_markdown(text)
        try:
            path.write_text(new_text, encoding="utf-8")
        except OSError as exc:
            print(f"[sort_findings] cannot write {path}: {exc}", file=sys.stderr)
            return 1
        print(f"[sort_findings] sorted register table(s) in {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
