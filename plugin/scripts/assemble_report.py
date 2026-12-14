#!/usr/bin/env python3
"""Concatenate review section files into the final report (Step 5).

Usage
-----
    assemble_report.py --out <report.md> <section.md> [<section.md> ...]
    assemble_report.py --out <report.md> --manifest <sections.json>

Exit codes
----------
0   report written (missing optional sections are reported, not fatal)
1   nothing could be written
2   bad arguments

Why this exists
---------------
Step 5 previously told the orchestrator to run:

    Get-Content <a>, <b>, <c> | Set-Content <report>

On Windows PowerShell 5.1 `Set-Content` defaults to the ANSI code page and
rewrites line endings. The report is UTF-8 and full of em dashes, box-drawing and
Mermaid fences, so that pipeline silently corrupts it -- and a mangled fence turns
a diagram into raw text, which the QA validator then reports as a structural
defect with no obvious cause.

This writes UTF-8 with LF endings and no BOM on every platform, and never loads a
section into the agent's context: sections are streamed file-to-file. That keeps
the context-economy guarantee that the orchestrator never reads full
section text.

Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_integrity  # noqa: E402

READ_CHUNK = 1 << 16

# C0 control characters that should never appear in a Markdown report. Keep
# tab (0x09), LF (0x0a) and CR (0x0d); strip the rest of U+0000–U+001F and
# U+007F, specifically including the model-generation artifacts 0x07, 0x0b
# and 0x0c.
_C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalise(text: str) -> str:
    """LF endings, exactly one trailing newline, no BOM, no C0 controls, and
    no recoverable mojibake (``â€``-family utf-8-misread-as-cp1252) --
    assembly is the last mechanical boundary where a corrupted section file
    can still be repaired before the report ships."""
    text = text.replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _C0_CONTROL_RE.sub("", text)
    text, _ = report_integrity.repair_text(text)
    return text.rstrip("\n") + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest", help="JSON array of section paths, in order")
    ap.add_argument("sections", nargs="*")
    args = ap.parse_args(argv[1:])

    if args.manifest:
        try:
            listed = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[assemble_report] cannot read manifest: {exc}", file=sys.stderr)
            return 2
        if not isinstance(listed, list):
            print("[assemble_report] manifest must be a JSON array of paths", file=sys.stderr)
            return 2
        sections = [str(p) for p in listed]
    else:
        sections = list(args.sections)

    if not sections:
        print("[assemble_report] no section files given", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[assemble_report] cannot create output directory: {exc}", file=sys.stderr)
        return 1

    written, missing, empty = [], [], []
    try:
        with out_path.open("w", encoding="utf-8", newline="\n") as out:
            for i, raw in enumerate(sections):
                path = Path(raw)
                if not path.is_file():
                    missing.append(str(path))
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    missing.append(f"{path} ({exc})")
                    continue
                if not text.strip():
                    empty.append(str(path))
                    continue
                if written:
                    out.write("\n")
                out.write(normalise(text))
                written.append(str(path))
    except OSError as exc:
        print(f"[assemble_report] cannot write {out_path}: {exc}", file=sys.stderr)
        return 1

    result = {
        "report": str(out_path),
        "sections_written": written,
        "sections_missing": missing,
        "sections_empty": empty,
        "bytes": out_path.stat().st_size if out_path.is_file() else 0,
        "encoding": "utf-8",
        "newline": "LF",
    }
    print(json.dumps(result, indent=2))

    if not written:
        print("[assemble_report] no sections could be written", file=sys.stderr)
        return 1
    # Missing sections are recorded, not fatal: a partial report whose Appendix
    # states what is absent is more useful than no report, provided the gap is
    # declared rather than hidden.
    if missing or empty:
        print(
            "[assemble_report] NOTE: record these gaps in the Appendix -- "
            f"missing={missing} empty={empty}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
