#!/usr/bin/env python3
"""Persist subagent output that was returned inline because `write` was unavailable.

Usage
-----
    persist_subagent_output.py --work-dir <path> [--source <path>] [--manifest-out <path>]

Reads raw subagent output (stdin or --source) and writes any `<file path="...">` blocks
to the work directory. Each target path is constrained to be inside `--work-dir`; any file
outside that prefix is skipped. If a `## <phase> MANIFEST` list follows the last `</file>`
tag and `--manifest-out` is provided, the list is parsed into JSON and written there.

This is a recovery tool: subagents normally write their own section/manifest files.
When the Devin session does not expose `write` to the subagent, the section and manifest
are emitted as inline `<file>` blocks plus a final manifest list. The orchestrator can
write the raw response to a file and run this script to recover the handoff.

Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_integrity  # noqa: E402
import secret_mask  # noqa: E402


# C0 control characters that are not valid in recovered subagent output.
# Keep tab (0x09), LF (0x0a) and CR (0x0d); strip 0x07, 0x0b, 0x0c and the rest.
_C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize(text: str) -> str:
    """Strip C0 controls, then repair recoverable mojibake (the ``â€``-family
    of utf-8-read-as-cp1252) so a section file recovered through this seam
    never seeds the report with corrupted prose. Unrecoverable sequences pass
    through -- validate_report.py flags what survived."""
    cleaned = _C0_CONTROL_RE.sub('', text)
    repaired, _ = report_integrity.repair_text(cleaned)
    return repaired


FILE_TAG_RE = re.compile(
    r'<file\s+path="([^"]+)">\r?\n(.*?)\r?\n</file>',
    re.DOTALL,
)
MANIFEST_HEADING_RE = re.compile(r'^##\s+.*MANIFEST\s*$', re.IGNORECASE | re.MULTILINE)


def _is_under(work_dir: Path, target: Path) -> bool:
    """Return True if target resolves to a path inside work_dir."""
    try:
        target.resolve().relative_to(work_dir.resolve())
        return True
    except ValueError:
        return False


def _parse_manifest_list(tail: str) -> dict:
    """Best-effort parse of a manifest markdown list into a dict.

    Top-level `- key: value` lines become keys. If the value is empty, indented
    `  - item` lines that follow become a list value.
    """
    manifest: dict = {}
    lines = tail.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line.startswith('- '):
            i += 1
            continue
        content = line[2:].strip()
        if ':' not in content:
            i += 1
            continue
        key, _, raw_value = content.partition(':')
        key = key.strip()
        raw_value = raw_value.strip()
        if raw_value:
            manifest[key] = raw_value
            i += 1
            continue
        # Empty value means a nested list may follow
        items = []
        i += 1
        while i < len(lines):
            inner = lines[i]
            if not inner.strip():
                i += 1
                continue
            if inner.startswith('  - ') or inner.startswith('   - '):
                items.append(inner.lstrip().lstrip('-').strip().strip('"'))
                i += 1
            else:
                break
        manifest[key] = items
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--work-dir', required=True, help='allowed write directory')
    ap.add_argument('--source', help='file to read; default stdin')
    ap.add_argument('--manifest-out', help='optional path to write parsed manifest JSON')
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    if not work_dir.is_dir():
        print(f'[persist_subagent_output] work-dir does not exist: {work_dir}', file=sys.stderr)
        return 1

    if args.source:
        src_path = Path(args.source)
        if not src_path.is_file():
            print(f'[persist_subagent_output] source not found: {src_path}', file=sys.stderr)
            return 1
        text = src_path.read_text(encoding='utf-8')
    else:
        text = sys.stdin.read()

    if not text.strip():
        print('{"written": [], "skipped": [], "manifest": null}', file=sys.stdout)
        return 0

    written, skipped = [], []
    last_end = -1
    for m in FILE_TAG_RE.finditer(text):
        path_str = m.group(1)
        content = m.group(2)
        last_end = m.end()
        target = Path(path_str)
        if not _is_under(work_dir, target):
            skipped.append(str(target))
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            clean_content = _sanitize(content)
            # Prose section files are not citation-verified, so secret-shaped
            # spans are masked at this write boundary too (D18) — a
            # reproduced `Password=…` value can then never reach `.work` or
            # break a table downstream (D1). JSON artifacts stay verbatim:
            # their evidence strings must match source text byte-for-byte.
            if target.suffix.lower() == '.md':
                clean_content = secret_mask.mask_text(clean_content)
            target.write_text(clean_content, encoding='utf-8')
            written.append(str(target))
        except OSError as exc:
            skipped.append(f'{target} ({exc})')

    manifest = None
    if args.manifest_out and last_end >= 0:
        tail = _sanitize(text[last_end:])
        m_heading = MANIFEST_HEADING_RE.search(tail)
        if m_heading:
            manifest_text = tail[m_heading.end():].strip()
            manifest = _parse_manifest_list(manifest_text)
            manifest_out = Path(args.manifest_out)
            if not _is_under(work_dir, manifest_out):
                print(f'[persist_subagent_output] manifest-out outside work-dir: {manifest_out}', file=sys.stderr)
                return 1
            try:
                manifest_out.parent.mkdir(parents=True, exist_ok=True)
                manifest_out.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
            except OSError as exc:
                print(f'[persist_subagent_output] cannot write manifest: {exc}', file=sys.stderr)
                return 1

    result = {'written': written, 'skipped': skipped, 'manifest': manifest}
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
