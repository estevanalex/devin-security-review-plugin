#!/usr/bin/env python3
"""Build the section manifest used by assemble_report.py.

Usage
-----
    plan_sections.py --work-dir <work_dir> --out <sections.json> [--appendix]

The output is a JSON array of Markdown section paths in report order:

    executive-summary.md
    scope-and-context.md
    discovery-summary.md
    dfd-summary.md
    threat-model-summary.md
    appendix.md (if present or --appendix is passed)

If a canonical section file does not exist in work_dir, it is omitted so a
partial report can still be assembled for debugging. The orchestrator should
not write ad-hoc `sections.json` files.

Standard library only.
"""

import argparse
import json
import sys
from pathlib import Path


SECTION_ORDER = [
    "00-title-and-summary.md",
    "executive-summary.md",
    "scope-and-context.md",
    "discovery-summary.md",
    "dfd-summary.md",
    "threat-model-summary.md",
    "register-extra.md",
    "recommendations.md",
    "appendix.md",
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True, help="review work directory")
    ap.add_argument("--out", required=True, help="path to write sections.json")
    ap.add_argument("--appendix", action="store_true", help="always include appendix.md if it exists")
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    out_path = Path(args.out).expanduser().resolve()

    sections = []
    for name in SECTION_ORDER:
        if name == "appendix.md" and not args.appendix:
            continue
        candidate = work_dir / name
        if candidate.is_file():
            sections.append(str(candidate))

    if not sections:
        print("[plan_sections] no section files found in work dir", file=sys.stderr)
        return 1

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sections, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[plan_sections] cannot write {out_path}: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"sections": len(sections), "out": str(out_path)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
