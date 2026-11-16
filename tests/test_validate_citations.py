#!/usr/bin/env python3
"""Regression test suite for validate_citations.py.

Covers three real-run defects found in a citation-validator-output.txt from
an actual review, traced to exact lines in validate_citations.py:

1. `_validate_ref()` used `rel_path.lstrip('./')` to strip a leading './'
   prefix -- but `str.lstrip()` takes a set of characters, not a prefix
   string, so it also ate the leading '.' of a real dot-directory path like
   `.github/workflows/x.yml`, resolving it to the non-existent `github/...`.
2. `CITATION_RE`'s extension group accepted an all-digit "extension", so an
   IP:port literal like `127.0.0.1:11211` in a finding's prose satisfied the
   whole pattern and was reported as a broken file citation.
3. `_extract_path_tokens()` only stripped backticks from an extracted match,
   so a citation written in prose as "(see path/to/file.cs:10)" let the lazy
   regex match start at the opening '(' and swept it into the "path".

Usage
-----
    python scripts/test_validate_citations.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_citations as vc


def main() -> int:
    failures = []

    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        (repo / '.github' / 'workflows').mkdir(parents=True)
        (repo / '.github' / 'workflows' / 'sq-scan.yml').write_text('\n'.join(f'line {i}' for i in range(30)), encoding='utf-8')
        (repo / 'src').mkdir()
        (repo / 'src' / 'file.cs').write_text('\n'.join(f'line {i}' for i in range(20)), encoding='utf-8')

        # --- 1: a literal dot-directory path must resolve, not be mistaken for './' ---
        errors = vc._validate_ref(repo, '.github/workflows/sq-scan.yml:5-23')
        if errors:
            failures.append(f"dot-directory citation should have resolved, got: {errors}")

        # A genuine './' prefix must still be stripped correctly.
        errors = vc._validate_ref(repo, './src/file.cs:1-5')
        if errors:
            failures.append(f"'./'-prefixed citation should have resolved, got: {errors}")

        # --- 2: an IP:port literal must not be treated as a file citation at all ---
        tokens = vc._extract_path_tokens('Memcached is reachable at 127.0.0.1:11211 in local dev.')
        if tokens:
            failures.append(f"IP:port literal must not be extracted as a citation, got: {tokens}")

        # A real numeric-free extension must still match.
        tokens = vc._extract_path_tokens('See src/file.cs:1-5 for the handler.')
        if tokens != {'src/file.cs:1-5'}:
            failures.append(f"expected {{'src/file.cs:1-5'}}, got {tokens}")

        # --- 3: a parenthesised prose citation must not include the '(' ---
        tokens = vc._extract_path_tokens('The effective value (src/file.cs:1-5) is read at startup.')
        if tokens != {'src/file.cs:1-5'}:
            failures.append(f"expected the wrapping '(' stripped, got {tokens}")

        # Two independently-parenthesised citations in the same sentence, the
        # real shape seen in a citation-validator-output.txt dump.
        tokens = vc._extract_path_tokens(
            'Uses (src/file.cs:1-5) and also (.github/workflows/sq-scan.yml:5-23).'
        )
        if tokens != {'src/file.cs:1-5', '.github/workflows/sq-scan.yml:5-23'}:
            failures.append(f"expected both citations with no leading '(', got {tokens}")
        for token in tokens:
            if vc._validate_ref(repo, token):
                failures.append(f"citation {token!r} extracted with wrapping punctuation should still resolve")

        # --- sanity: a genuinely missing file is still reported ---
        errors = vc._validate_ref(repo, 'src/does-not-exist.cs:1-5')
        if not errors:
            failures.append("a citation to a real gap should still be reported")

        # --- sanity: an out-of-range line is still reported ---
        errors = vc._validate_ref(repo, 'src/file.cs:1-500')
        if not errors or 'out of range' not in errors[0]:
            failures.append(f"expected an out-of-range error, got: {errors}")

        # --- sanity: a wildcard/illustrative reference is still skipped ---
        errors = vc._validate_ref(repo, 'src/*.cs:1-5')
        if errors:
            failures.append(f"a wildcard reference must be skipped, got: {errors}")

        # --- 4: citations must resolve inside the repository ---
        # '../' traversal and absolute paths are not repository-relative and
        # must be rejected even when the target exists on disk. NOTE: the
        # name must avoid SKIP_RE chars ('_', '*', '?', '<', '>', '|', '…') —
        # underscore-bearing names are skipped as illustrative references.
        outside = Path(tmp).parent / 'zz-citation-escape-target.txt'
        outside.write_text('outside\n' * 5, encoding='utf-8')
        try:
            errors = vc._validate_ref(repo, '../zz-citation-escape-target.txt:1-2')
            if not errors or 'escapes repository root' not in errors[0]:
                failures.append(f"parent-traversal citation must be rejected, got: {errors}")
            errors = vc._validate_ref(repo, 'src/../../zz-citation-escape-target.txt:1-2')
            if not errors or 'escapes repository root' not in errors[0]:
                failures.append(f"nested traversal citation must be rejected, got: {errors}")
            errors = vc._validate_ref(repo, str(outside) + ':1-2')
            if not errors:
                failures.append("absolute-path citation must be rejected")
        finally:
            outside.unlink(missing_ok=True)

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_validate_citations.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
