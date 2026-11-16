#!/usr/bin/env python3
"""Validate that citations in findings.json point to real repository locations.

Usage
-----
    validate_citations.py --findings <findings.json> --repo <repo-path>

Checks every `evidence[].reference` and any `path:line` token in the `description`,
`mitigation.recommendation`, and `title` fields. References that are repository-
relative, include a line number, and point to a non-existent file or a line past EOF
are reported as errors. References containing wildcards (`...`, `*`, `>`) are
skipped because they are illustrative, not verifiable.

Exit codes
----------
0   all checked citations resolved
1   one or more citations failed validation
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path


# path:line or path:line-line or path#config.key
# The extension group requires a leading letter -- a real file extension is never
# purely numeric -- so an IP:port literal like "127.0.0.1:11211" cannot match
# (".1" would otherwise satisfy "\.[A-Za-z0-9]{1,10}" followed by ":11211").
CITATION_RE = re.compile(r'`?([^`\s]+?\.[A-Za-z][A-Za-z0-9]{0,9})(?::(\d+)(?:-(\d+))?|#([\w.\-\[\]]+))`?')
# Reference entries in evidence use "reference" key.
SKIP_RE = re.compile(r'[…*_?<>|]')
# Punctuation that can wrap a citation in prose (e.g. "(see path/to/file.cs:10)")
# without being part of the path itself. Stripped from extracted tokens the same
# way backticks already are -- the lazy CITATION_RE match is otherwise free to
# start at an opening bracket/quote and sweep it into the "path".
WRAPPING_PUNCTUATION = '`([{\'",'


def _load_findings(path: Path):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, json.JSONDecodeError) as exc:
        print(f'[validate_citations] cannot read findings: {exc}', file=sys.stderr)
        sys.exit(1)
    return data


def _repo_line_count(file_path: Path) -> int | None:
    """Return the number of lines in a file, or None if unreadable."""
    try:
        with file_path.open('r', encoding='utf-8', errors='replace') as fh:
            return sum(1 for _ in fh)
    except OSError:
        return None


def _validate_ref(repo: Path, ref: str) -> list[str]:
    errors = []
    if SKIP_RE.search(ref):
        return errors  # illustrative/wildcard reference, not verifiable

    m = CITATION_RE.fullmatch(ref)
    if not m:
        return errors  # not a path:line citation; skip

    rel_path = m.group(1)
    # Strip a leading './' prefix if present. NOT `.lstrip('./')`: lstrip takes a
    # set of characters, not a prefix string, and strips every leading '.' or '/'
    # in turn -- for a path starting with a literal dot-directory (`.github/...`,
    # `.devcontainer/...`), that silently ate the leading '.' and resolved a
    # citation into ".github/x" as "github/x", a directory that does not exist.
    if rel_path.startswith('./'):
        rel_path = rel_path[2:]

    # Citations are repository-relative by contract (evidence-rules.md).
    # Resolve and require containment: '../x', absolute paths and symlink
    # escapes must not validate — a citation only means something if it
    # points inside the reviewed tree.
    repo_root = os.path.normcase(str(repo.resolve()))
    target = (repo / rel_path).resolve()
    target_norm = os.path.normcase(str(target))
    if not (target_norm == repo_root or
            target_norm.startswith(repo_root.rstrip(os.sep) + os.sep)):
        errors.append(
            f'citation escapes repository root: {ref} (resolved {target})')
        return errors

    if not target.is_file():
        errors.append(f'reference not found on disk: {ref} (resolved {target})')
        return errors

    # Only check line numbers when a line is supplied.
    if m.group(2):
        start = int(m.group(2))
        end = int(m.group(3)) if m.group(3) else start
        line_count = _repo_line_count(target)
        if line_count is None:
            errors.append(f'cannot read referenced file for: {ref}')
        elif end > line_count:
            errors.append(
                f'line reference out of range in {ref}: file has {line_count} line(s), '
                f'cited {start}-{end}'
            )
    return errors


def _gather_strings(obj):
    """Yield every string nested inside a dict/list, deduplicated."""
    seen = set()
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if cur not in seen:
                seen.add(cur)
                yield cur
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def _extract_path_tokens(text: str) -> set[str]:
    """Return repository-relative `path:line` or `path#key` tokens from a string."""
    out = set()
    for m in CITATION_RE.finditer(text):
        # CITATION_RE's leading group is lazy and excludes only backtick/whitespace,
        # so a citation written as "(see path/to/file.cs:10)" in prose lets the
        # match start at the opening '(' and sweep it into the "path" -- strip the
        # same wrapping punctuation a citation can legitimately be surrounded by
        # in prose, never a real part of a repository-relative path.
        out.add(m.group(0).strip(WRAPPING_PUNCTUATION))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--findings', required=True, help='findings.json path')
    ap.add_argument('--repo', required=True, help='target repository root')
    args = ap.parse_args(argv)

    findings_path = Path(args.findings)
    repo = Path(args.repo).resolve()
    data = _load_findings(findings_path)

    errors: list[str] = []
    findings = data.get('findings', []) if isinstance(data, dict) else []
    for i, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        fid = finding.get('id', f'<finding {i}>')

        # Evidence references are the primary anchor.
        for ev in finding.get('evidence', []):
            if isinstance(ev, dict):
                ref = ev.get('reference', '')
                if ref:
                    for err in _validate_ref(repo, ref):
                        errors.append(f'{fid} evidence: {err}')

        # Also scan prose fields for any path:line tokens.
        prose_parts = []
        for key in ('title', 'description'):
            prose_parts.append(finding.get(key, '') or '')
        mitigation = finding.get('mitigation') or {}
        if isinstance(mitigation, dict):
            prose_parts.append(mitigation.get('recommendation', '') or '')
        for text in prose_parts:
            for token in _extract_path_tokens(text):
                for err in _validate_ref(repo, token):
                    errors.append(f'{fid} prose: {err}')

    if errors:
        print(json.dumps({'ok': False, 'errors': errors}, indent=2))
        return 1
    print(json.dumps({'ok': True, 'errors': []}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
