#!/usr/bin/env python3
"""Replace SR-PENDING-* / AP-PENDING-* placeholders with stable IDs before and
during report assembly.

Runs once at Step 3f over the summary/recommendations/delta/manifest, and is
re-invoked by ``finalize_report.py`` over the consolidated manifest and the
assembled report itself — records merged into the manifest after the Step-3f
pass (``flow_checks[]``/``sweep_disposition[]`` rows) and section-authored
references must not ship placeholders either.

Usage
-----
    remap_pending_ids.py --map <pending-to-stable-id.json> <file> [<file> ...]

The map JSON is typically emitted by `findings_state.py` and looks like:

    {
      "SR-PENDING-authsvc-4k9m2p1q": "SR-c16b46fbd9",
      "attack_path_id_map": {"AP-PENDING-9f2k1q": "AP-3a7c02f19b"}
    }

The finding-ID map is flat at the top level (for backward compatibility); the
attack-path map, if present, is nested under the `attack_path_id_map` key
rather than a second file -- this script merges both into one
lookup before rewriting. The CLI is unchanged: the same `--map <path>` handles
both, transparently, by checking which keys are present in the loaded JSON.

Replacements are made longest-match-first so a shorter PENDING ID never
partially replaces a longer one -- this applies across both ID families at
once, so an `SR-PENDING-*` entry can never partially overwrite an
`AP-PENDING-*` one or vice versa. Files ending in `.json` are parsed and string
values are replaced; all other files are treated as text.

Exit codes
----------
0   all files updated (or no replacements needed)
1   a map file was missing or malformed
"""

import argparse
import json
import re
import sys
from pathlib import Path


PENDING_RE = re.compile(r'\b(?:SR|AP)-PENDING-[A-Za-z0-9_-]+(?![A-Za-z0-9_-])', re.IGNORECASE)


def _build_replacer(mapping: dict[str, str]):
    """Return a replacement function that substitutes longest IDs first."""
    # Sort by descending length so a shorter ID never partially overwrites a longer one.
    ordered = sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True)

    def repl(m: re.Match) -> str:
        key = m.group(0)
        return mapping.get(key.upper(), key)

    return repl, ordered


def _replace_text(text: str, mapping: dict[str, str]) -> str:
    repl, _ = _build_replacer(mapping)
    return PENDING_RE.sub(repl, text)


def _replace_json(value, mapping: dict[str, str]):
    if isinstance(value, str):
        return _replace_text(value, mapping)
    if isinstance(value, list):
        return [_replace_json(v, mapping) for v in value]
    if isinstance(value, dict):
        return {k: _replace_json(v, mapping) for k, v in value.items()}
    return value


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--map', required=True, help='pending-to-stable-id JSON file')
    ap.add_argument('files', nargs='+', help='files to rewrite in place')
    args = ap.parse_args(argv)

    map_path = Path(args.map)
    if not map_path.is_file():
        print(f'[remap_pending_ids] map not found: {map_path}', file=sys.stderr)
        return 1
    try:
        mapping = json.loads(map_path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as exc:
        print(f'[remap_pending_ids] cannot parse map: {exc}', file=sys.stderr)
        return 1

    if not isinstance(mapping, dict):
        print('[remap_pending_ids] map must be a JSON object', file=sys.stderr)
        return 1

    # The attack-path map (if present) is nested under 'attack_path_id_map'
    # rather than living in a second file. Fold it into the same
    # flat lookup as the finding-ID map, which is not itself a plain
    # string-to-string entry so it must be pulled out before the blanket
    # str(k)/str(v) normalization below.
    attack_path_map = mapping.pop('attack_path_id_map', None)
    if isinstance(attack_path_map, dict):
        mapping.update(attack_path_map)
    elif attack_path_map is not None:
        print(
            "[remap_pending_ids] 'attack_path_id_map' is present but not a JSON "
            "object -- ignoring it",
            file=sys.stderr,
        )

    # Normalize keys to upper case for case-insensitive matching, but keep value case.
    mapping = {str(k).upper(): str(v) for k, v in mapping.items()}

    for fpath in args.files:
        p = Path(fpath)
        if not p.is_file():
            print(f'[remap_pending_ids] skipping missing file: {p}', file=sys.stderr)
            continue
        try:
            text = p.read_text(encoding='utf-8')
            if p.suffix.lower() == '.json':
                data = json.loads(text)
                new_data = _replace_json(data, mapping)
                p.write_text(json.dumps(new_data, indent=2) + '\n', encoding='utf-8')
            else:
                new_text = _replace_text(text, mapping)
                p.write_text(new_text, encoding='utf-8')
        except (OSError, json.JSONDecodeError) as exc:
            print(f'[remap_pending_ids] failed to rewrite {p}: {exc}', file=sys.stderr)
            return 1

    return 0


if __name__ == '__main__':
    sys.exit(main())
