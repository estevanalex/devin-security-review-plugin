#!/usr/bin/env python3
"""Extract the verbatim cited lines for every finding evidence reference.

Usage
-----
    extract_citation_quotes.py \
      --findings <findings.json> \
      --repo <target-repo-path> \
      --out <citation-quotes.json>

Why this exists
----------------
`validate_report.py`/`validate_citations.py` prove every citation *resolves*;
they cannot prove the cited lines *support the claim* -- that needs a reading
pass, and today report-qa-subagent samples: 100% of Critical/High, every
5th Medium, 0% of Low. The expensive part of verification is not the judgment,
it is the `read` call that fetches the cited range. This script removes that
cost mechanically: it copies the exact cited lines into one JSON artifact the
audit reads once, so quote-and-verify applies to every citation instead of a
sample. Unresolvable references are recorded with `resolved: false` rather
than skipped -- a missing file is itself a defect signal.

Quotes are capped at `--max-lines` per reference (default 40) so a
`file:1-4000` citation cannot blow the artifact up; truncation is recorded.

Standard library only.
"""

import argparse
import json
import sys
from pathlib import Path

_REF_TAIL = __import__("re").compile(r"^(?P<path>.+?)(?::(?P<a>\d+)(?:-(?P<b>\d+))?)?$")


def _split_ref(ref: str) -> tuple[str, int | None, int | None]:
    """'a/b.py:10-20' -> ('a/b.py', 10, 20)."""
    if not isinstance(ref, str):
        return "", None, None
    ref = ref.split("#", 1)[0].strip().replace("\\", "/")
    m = _REF_TAIL.match(ref)
    if not m:
        return ref, None, None
    a = int(m.group("a")) if m.group("a") else None
    b = int(m.group("b")) if m.group("b") else a
    return m.group("path"), a, b


def extract(findings_doc: dict, repo: Path, max_lines: int) -> list:
    quotes = []
    seen = set()
    for f in findings_doc.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = f.get("id")
        for ev in f.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            ref = ev.get("reference")
            if not ref or ref in seen:
                continue
            seen.add(ref)
            path, a, b = _split_ref(ref)
            entry = {
                "finding_id": fid,
                "reference": ref,
                "resolved": False,
                "truncated": False,
                "quote": None,
            }
            if not path:
                quotes.append(entry)
                continue
            target = (repo / path).resolve()
            try:
                if repo.resolve() not in target.parents and target != repo.resolve():
                    entry["quote"] = "<path escapes repository root>"
                    quotes.append(entry)
                    continue
            except OSError:
                pass
            if not target.is_file():
                quotes.append(entry)
                continue
            try:
                lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                quotes.append(entry)
                continue
            if a is None:
                # File-level citation: quote the head of the file so the audit
                # sees something concrete.
                a, b = 1, min(len(lines), max_lines)
            b = min(b, len(lines))
            if a > len(lines):
                quotes.append(entry)
                continue
            if b - a + 1 > max_lines:
                b = a + max_lines - 1
                entry["truncated"] = True
            entry["resolved"] = True
            entry["quote"] = "\n".join(
                f"{n}: {lines[n - 1]}" for n in range(a, b + 1)
            )
            quotes.append(entry)
    return quotes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="findings.json")
    ap.add_argument("--repo", required=True, help="target repository root")
    ap.add_argument("--out", required=True, help="citation-quotes.json output path")
    ap.add_argument("--max-lines", type=int, default=40,
                    help="cap per cited range (default 40)")
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    repo = Path(args.repo).expanduser().resolve()
    if not findings_path.is_file():
        print(f"[extract_citation_quotes] ERROR: findings not found: {findings_path}",
              file=sys.stderr)
        return 2
    if not repo.is_dir():
        print(f"[extract_citation_quotes] ERROR: repo not found: {repo}",
              file=sys.stderr)
        return 2
    try:
        findings_doc = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[extract_citation_quotes] ERROR: cannot parse findings: {exc}",
              file=sys.stderr)
        return 2

    quotes = extract(findings_doc, repo, args.max_lines)
    result = {
        "quotes": quotes,
        "total": len(quotes),
        "resolved": sum(1 for q in quotes if q["resolved"]),
        "unresolved": sum(1 for q in quotes if not q["resolved"]),
        "truncated": sum(1 for q in quotes if q["truncated"]),
    }
    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("total", "resolved", "unresolved", "truncated")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
