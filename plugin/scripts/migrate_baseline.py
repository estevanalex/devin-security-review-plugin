#!/usr/bin/env python3
"""Migrate a baseline.json onto a newer finding-ID basis.

The finding ID basis has changed twice: from
`component|primary_category|first_evidence|title` (v1) to
`component|defect_class|first_evidence` (v2), then to
`defect_class|file-anchor` (v3, which drops `component` because component naming
drifts run to run while the defect class and file-level anchor stay stable).
Every existing baseline entry's `id` was computed under an older basis, so once
a repository is upgraded to a plugin build that computes newer IDs, none of
those baseline entries will match any finding any more -- every
previously-triaged finding would reappear as "New". This script bridges the gap
using a findings.json captured under the OLD basis that still carries the OLD
`id` values (matching what the baseline references) together with the fields
(`component`, `defect_class`, `evidence`) needed to recompute the NEW id for the
same underlying finding.

Usage
-----
    migrate_baseline.py --baseline <old-baseline.json> --findings <findings.json>
                         --out <new-baseline.json> [--to v3] [--dry-run]

    --baseline   existing baseline file to migrate (shape: {"decisions": [...]})
    --findings   a findings.json captured at the same time as --baseline, whose
                 findings still carry the OLD id in their 'id' field, plus
                 'component', 'defect_class' and 'evidence' to recompute the new id
    --out        output path for the migrated baseline (required unless --dry-run)
    --to         target basis: 'v3' (default; the current schema-3.0 basis) or
                 'v2'. The source basis needs no flag -- each old id is simply
                 the lookup key into --findings.
    --dry-run    print the migration plan to stdout instead of writing --out

Exit codes
----------
0   ran successfully. Partial migration (some decisions unmigrated) is an
    expected, reported outcome, not a failure.
2   hard failure: missing/unreadable --baseline or --findings, invalid JSON,
    or --out not supplied when not --dry-run.

Design notes
------------
Not every baseline entry is migratable. A baseline entry's `id` is already
a hash; the original component/defect_class/evidence values that produced it are
not recoverable from the hash alone. Migration is only possible via the bridge
findings.json supplied by the caller. Two failure modes are distinguished and
never silently dropped or guessed:

  - the old id does not appear in the findings file at all (wrong bridge file,
    or the finding has since been removed from the register)
  - the matching finding has no `defect_class` (a genuinely v1-only finding that
    was never re-classified) -- the most common real-world case, and the most
    actionable: it says exactly what is needed before this decision can migrate.

Unmigrated entries are carried forward under a separate `unmigrated_decisions`
key in the output, preserved verbatim, marked `"legacy": true` and given a
`migration_reason`, never merged into `decisions[]`, so a human can inspect and
hand-resolve them rather than have them vanish.

Standard library only. No third-party dependencies. Does not import
findings_state.py (this plugin's scripts do not import each other); the minimal
ID-basis normalisation is duplicated here deliberately.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def die(msg: str) -> "None":
    print(f"[migrate_baseline] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def warn(msg: str) -> None:
    print(f"[migrate_baseline] WARNING: {msg}", file=sys.stderr)


def load_json(path: Path, what: str):
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _first_evidence(finding: dict) -> str:
    """Duplicated from findings_state.py's _first_evidence -- see that file's
    docstring for why line numbers are stripped."""
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or not evidence:
        return ""
    first = evidence[0]
    ref = first.get("reference", "") if isinstance(first, dict) else str(first)
    ref = ref.strip().replace("\\", "/")
    if "#" not in ref:
        ref = re.sub(r":\d+(-\d+)?$", "", ref)
    return ref


def compute_v2_id(finding: dict) -> str:
    """Recompute the v2 (component|defect_class|first_evidence) finding id."""
    basis = "|".join(
        (
            _normalise(finding.get("component", "")),
            _normalise(finding.get("defect_class", "")),
            _normalise(_first_evidence(finding)),
        )
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:10]
    return f"SR-{digest}"


def compute_v3_id(finding: dict) -> str:
    """Recompute the v3 (defect_class|file-anchor) finding id."""
    basis = "|".join(
        (
            _normalise(finding.get("defect_class", "")),
            _normalise(_first_evidence(finding)),
        )
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:10]
    return f"SR-{digest}"


def migrate(baseline: dict, findings_data: dict, target: str = "v3"):
    """Returns (migrated_decisions, unmigrated_decisions)."""
    decisions = baseline.get("decisions")
    if not isinstance(decisions, list):
        die("--baseline has no 'decisions' array -- not a recognised baseline file")

    findings = findings_data.get("findings")
    if not isinstance(findings, list):
        die("--findings has no 'findings' array -- not a recognised findings file")

    by_old_id = {}
    for f in findings:
        if isinstance(f, dict) and f.get("id"):
            by_old_id[f["id"]] = f

    migrated = []
    unmigrated = []
    for entry in decisions:
        if not isinstance(entry, dict):
            continue
        old_id = entry.get("id")
        if not old_id:
            entry_out = dict(entry)
            entry_out["legacy"] = True
            entry_out["migration_reason"] = "decision entry has no 'id'"
            unmigrated.append(entry_out)
            warn("baseline decision with no 'id' -- cannot migrate")
            continue

        finding = by_old_id.get(old_id)
        if finding is None:
            entry_out = dict(entry)
            entry_out["legacy"] = True
            entry_out["migration_reason"] = (
                f"id '{old_id}' not found in --findings; the supplied findings "
                "file does not correspond to when this baseline was created, or "
                "the finding it referred to is no longer present"
            )
            unmigrated.append(entry_out)
            warn(f"baseline decision {old_id}: not found in --findings -- cannot migrate")
            continue

        defect_class = finding.get("defect_class")
        if not defect_class:
            entry_out = dict(entry)
            entry_out["legacy"] = True
            entry_out["migration_reason"] = (
                f"finding {old_id} has no 'defect_class' -- this finding needs a "
                "defect_class assigned before its baseline can migrate"
            )
            unmigrated.append(entry_out)
            warn(
                f"baseline decision {old_id}: matching finding has no defect_class "
                "-- cannot migrate"
            )
            continue

        compute = compute_v2_id if target == "v2" else compute_v3_id
        new_id = compute(finding)
        aliases = [a for a in (entry.get("aliases") or []) if isinstance(a, str)]
        aliases.append(old_id)
        new_entry = {
            "id": new_id,
            "decision": entry.get("decision"),
            "owner": entry.get("owner"),
            "reason": entry.get("reason"),
            "date": entry.get("date"),
            "review_by": entry.get("review_by"),
            "aliases": aliases,
        }
        migrated.append(new_entry)

    return migrated, unmigrated


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--baseline",
        required=True,
        help="existing baseline.json written under an older ID basis",
    )
    ap.add_argument(
        "--findings",
        required=True,
        help="findings.json captured under the same basis as --baseline, "
             "bridging OLD ids to component/defect_class/evidence",
    )
    ap.add_argument("--out", help="output path for the migrated baseline")
    ap.add_argument(
        "--to",
        choices=["v2", "v3"],
        default="v3",
        help="target ID basis: v3 (default -- defect_class|file-anchor, the "
             "current schema-3.0 basis) or v2 (component|defect_class|"
             "first_evidence)",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="print the migration plan without writing --out",
    )
    args = ap.parse_args()

    if not args.dry_run and not args.out:
        die("--out is required unless --dry-run is given")

    baseline_path = Path(args.baseline)
    findings_path = Path(args.findings)
    baseline = load_json(baseline_path, "--baseline")
    findings_data = load_json(findings_path, "--findings")

    if not isinstance(baseline, dict):
        die("--baseline must be a JSON object")
    if not isinstance(findings_data, dict):
        die("--findings must be a JSON object")

    migrated, unmigrated = migrate(baseline, findings_data, target=args.to)

    out_data = {
        "schema_version": baseline.get("schema_version", "1.0"),
        "note": baseline.get(
            "note",
            "User-owned triage decisions for security review findings. "
            "Set 'decision' to accepted-risk, false-positive, or resolved, "
            "and fill in owner and reason. The plugin never overwrites or "
            "deletes entries here.",
        ),
        "decisions": migrated,
        "unmigrated_decisions": unmigrated,
    }

    out_path = None
    if args.dry_run:
        print(json.dumps(out_data, indent=2))
    else:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out_data, indent=2) + "\n", encoding="utf-8")

    summary = {
        "total_decisions": len(migrated) + len(unmigrated),
        "migrated": len(migrated),
        "unmigrated": len(unmigrated),
        "target_basis": args.to,
        "out_path": str(out_path) if out_path else None,
    }
    print(json.dumps(summary, indent=2))

    if unmigrated:
        warn(
            f"{len(unmigrated)} of {len(migrated) + len(unmigrated)} baseline "
            "decisions could not be migrated -- see 'unmigrated_decisions' in the "
            "output for reasons. These are carried forward untouched, not dropped."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
