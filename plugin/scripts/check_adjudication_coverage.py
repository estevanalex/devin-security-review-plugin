#!/usr/bin/env python3
"""Verify every per-group threat-model run actually adjudicated its scoped candidates.

Usage
-----
    check_adjudication_coverage.py --work-dir <path> [--component-groups <path>]

Why this exists
----------------
`scripts/validate_report.py` only checks that a per-group
`threat-model-manifest.json`'s `candidates_processed` is internally consistent
(`candidates_processed == candidates_confirmed + candidates_rejected +
candidates_unverified`). `0 == 0 + 0 + 0` passes that check trivially -- so a
group that read nothing is structurally indistinguishable from a group that
read everything and confirmed nothing. On a real run this let ~95% of
component groups through with `candidates_processed: 0` and an empty
`findings.json`, each with a `coverage_gaps` entry that *names its own scoped
candidate count* ("18 scoped secret_candidates not independently adjudicated")
while having adjudicated none of them -- a direct, self-admitted violation of
the Adjudication budget rule in `agents/threat-model-subagent.md` (a candidate
set at or under the exhaustive threshold must be read in full; a larger set
still takes the top-N by `rank_score`, never zero).

This script closes that gap mechanically: for every component group, it
compares `candidates_processed` in the group's `threat-model-manifest.json`
against the real candidate count sitting in that group's own
`repo-facts-scoped.json` (`secret_candidates` + `high_risk_code_patterns`
+ `defect_patterns` -- the default partitioned categories; the driver also
partitions the other signal-bearing categories via `--categories`, but the
three defaults are the reliable per-group floor). A group with a nonzero scoped candidate count and
zero `candidates_processed` means the group did no work -- exit code 1, one entry per such group
group with everything needed to re-invoke it.

This is a floor, not a judgment call: it cannot tell you a group's analysis
was thorough, only that a group which had candidates did not ignore all of
them. Both are useful; only the second is mechanically checkable today.

The same starvation signal now covers `sweep_disposition[]`: a group that
had scoped candidates and produced no sweep-disposition records at all did
not run the per-family sweep the threat-model contract requires
(`references/discovery/targeted-sast-checklists.md` §8). `flow_checks[]` is
deliberately *not* a per-group starvation input: flows are global in the
discovery manifest, not partitioned per group, so "scoped flows" cannot be
counted mechanically here -- the consolidated-manifest completeness check in
`validate_report.py` is the flow-checklist gate.

Exit codes
----------
0   every group with scoped candidates processed at least one
1   one or more groups processed zero candidates or produced no sweep
    disposition, or component-groups.json is unreadable
"""

import argparse
import json
import sys
from pathlib import Path


def _load_json(path: Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _candidate_count(group_dir: Path, work_dir: Path) -> tuple[int, str]:
    """Return (count, source) -- the scoped secret/high-risk-pattern candidate
    count for this group, and where it came from. Falls back to the full,
    unscoped repo-facts.json only if the group never got a scoped file at all
    (e.g. scope_group_facts.py did not run this review) -- that fallback is
    reported separately since it is not truly group-specific evidence.
    """
    scoped = _load_json(group_dir / "repo-facts-scoped.json")
    if isinstance(scoped, dict):
        count = sum(
            len(items) if isinstance(items, list) else 0
            for items in (
                scoped.get("secret_candidates"),
                scoped.get("high_risk_code_patterns"),
                scoped.get("defect_patterns"),
            )
        )
        return count, "repo-facts-scoped.json"

    full = _load_json(work_dir / "repo-facts.json")
    if isinstance(full, dict):
        count = sum(
            len(items) if isinstance(items, list) else 0
            for items in (
                full.get("secret_candidates"),
                full.get("high_risk_code_patterns"),
                full.get("defect_patterns"),
            )
        )
        return count, "repo-facts.json (unscoped fallback -- not group-specific)"

    return 0, "unavailable"


def check(work_dir: Path, component_groups_path: Path) -> dict:
    groups = _load_json(component_groups_path)
    result = {
        "ok": True,
        "groups_checked": 0,
        "groups_skipped_no_manifest": [],
        "groups_with_unscoped_fallback": [],
        "starved_groups": [],
    }
    if not isinstance(groups, dict):
        result["ok"] = False
        result["error"] = f"cannot read component groups as a JSON object: {component_groups_path}"
        return result

    threat_groups_dir = work_dir / "threat-groups"
    for group_name in groups:
        group_dir = threat_groups_dir / group_name
        manifest = _load_json(group_dir / "threat-model-manifest.json")
        if not isinstance(manifest, dict):
            # scripts/verify_threat_groups.py is the authority on missing/empty
            # per-group files; do not duplicate that check here.
            result["groups_skipped_no_manifest"].append(group_name)
            continue
        result["groups_checked"] += 1

        processed = manifest.get("candidates_processed")
        if not isinstance(processed, int):
            # Type/presence of this field is validate_report.py's job.
            continue

        candidate_count, source = _candidate_count(group_dir, work_dir)
        if source.startswith("repo-facts.json"):
            result["groups_with_unscoped_fallback"].append(group_name)
            # The unscoped fallback is the same for every group -- it is not
            # evidence that *this* group had candidates, so it must never be
            # the basis for flagging starvation (every group would trip it
            # identically whenever scope_group_facts.py has not run, which is
            # noise, not a finding).
            continue

        sweep = manifest.get("sweep_disposition")
        sweep_missing = not (isinstance(sweep, list) and sweep)

        if candidate_count > 0 and (processed == 0 or sweep_missing):
            result["ok"] = False
            reasons = []
            if processed == 0:
                reasons.append("candidates_processed == 0")
            if sweep_missing:
                reasons.append("sweep_disposition[] absent or empty")
            result["starved_groups"].append({
                "group": group_name,
                "candidate_count": candidate_count,
                "candidate_source": source,
                "candidates_processed": processed,
                "starvation_reason": "; ".join(reasons),
                "coverage_gaps": manifest.get("coverage_gaps") or [],
                "task_file": str(group_dir / "threat-model-task.json"),
            })

    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True, help="review work directory")
    ap.add_argument(
        "--component-groups",
        help="component-groups.json path (default: <work_dir>/component-groups.json)",
    )
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    component_groups_path = (
        Path(args.component_groups).expanduser().resolve()
        if args.component_groups
        else work_dir / "component-groups.json"
    )

    result = check(work_dir, component_groups_path)
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
