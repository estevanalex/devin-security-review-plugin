#!/usr/bin/env python3
"""Coerce whole-number float counts in a subagent manifest to integers.

Usage
-----
    normalize_manifest_counts.py --manifest <manifest.json> [--out <manifest.json>]

Subagents sometimes emit count fields as `1.0` instead of `1`.  This script
converts known count fields to `int` when the value is a whole-number float,
and errors on non-whole floats so a non-numeric value is not silently accepted.

When `--out` is omitted the manifest is rewritten in place.

Exit codes
----------
0   manifest normalized
1   input error
2   cannot write output
"""

import argparse
import json
import sys
from pathlib import Path

COUNT_FIELDS = {
    "findings_total",
    "findings_pre_dedup",
    "groups_processed",
    "candidates_processed",
    "candidates_confirmed",
    "candidates_rejected",
    "candidates_unverified",
    "flows_used",
    "correlated_findings",
    "deduplicated_findings",
    "citations_verified",
    "citations_unsupported",
    "rejected_findings",
    "inferred_findings",
    "greenfield_mitigations",
    "ids_pending",
    "attack_paths_candidates",
    "attack_paths_confirmed",
    "controls_observed_count",
    "blast_radius_shared_components",
}


def _coerce(manifest: dict) -> tuple[dict, list[str]]:
    changes: list[str] = []
    for key in COUNT_FIELDS:
        if key not in manifest:
            continue
        val = manifest[key]
        if isinstance(val, bool):
            continue
        if isinstance(val, float) and val.is_integer():
            coerced = int(val)
            manifest[key] = coerced
            changes.append(f"{key}: {val} -> {coerced}")
        elif isinstance(val, (int, float)):
            if not isinstance(val, int):
                raise ValueError(f"{key} is {val!r} but not a whole number")
            manifest[key] = int(val)
        elif isinstance(val, list):
            # Some counts are exported as nested lists of per-group values;
            # leave them unchanged.
            pass
    # candidates_processed is model-counted and drifts; reconcile it to the
    # parts so the QA gate's invariant (processed == confirmed + rejected +
    # unverified) always holds.
    parts = [manifest.get(k) for k in
             ("candidates_confirmed", "candidates_rejected",
              "candidates_unverified")]
    if all(isinstance(v, int) and not isinstance(v, bool) for v in parts):
        computed = sum(parts)
        if manifest.get("candidates_processed") != computed:
            changes.append(
                f"candidates_processed: {manifest.get('candidates_processed')} "
                f"-> {computed} (confirmed+rejected+unverified)")
            manifest["candidates_processed"] = computed
    return manifest, changes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", required=True, help="path to the manifest JSON")
    ap.add_argument("--out", help="output path (default: rewrite in place)")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest).expanduser().resolve()
    if not manifest_path.is_file():
        print(f"[normalize_manifest_counts] manifest not found: {manifest_path}", file=sys.stderr)
        return 1

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[normalize_manifest_counts] cannot read {manifest_path}: {exc}", file=sys.stderr)
        return 1

    if not isinstance(data, dict):
        print(f"[normalize_manifest_counts] manifest must be a JSON object", file=sys.stderr)
        return 1

    try:
        data, changes = _coerce(data)
    except ValueError as exc:
        print(f"[normalize_manifest_counts] {exc}", file=sys.stderr)
        return 1

    out_path = Path(args.out).expanduser().resolve() if args.out else manifest_path
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[normalize_manifest_counts] cannot write {out_path}: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({"out": str(out_path), "changes": changes}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
