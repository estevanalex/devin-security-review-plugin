#!/usr/bin/env python3
"""Regression test for check_adjudication_coverage.py.

Builds a synthetic work_dir with three component groups and asserts:

1. A group with scoped candidates but `candidates_processed: 0` is flagged
   as starved -- this is the exact shape of the real-run defect that
   motivated this script (see its module docstring).
2. A group with scoped candidates and `candidates_processed > 0` is not
   flagged, regardless of how many candidates it left unconfirmed.
3. A group with zero scoped candidates and `candidates_processed: 0` is not
   flagged -- there was nothing to adjudicate, so zero is correct.
4. A group with no `repo-facts-scoped.json` at all falls back to the
   unscoped `repo-facts.json` and is reported as such, not silently treated
   as "no candidates".

Usage
-----
    python scripts/test_check_adjudication_coverage.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import check_adjudication_coverage as cac


def _write_group(
    work_dir: Path,
    name: str,
    candidates_processed: int,
    secret_candidates: int,
    high_risk_code_patterns: int,
    write_scoped_facts: bool = True,
    sweep_disposition: list | None = None,
) -> None:
    group_dir = work_dir / "threat-groups" / name
    group_dir.mkdir(parents=True)

    manifest = {
        "section_file": str(group_dir / "threat-model-summary.md"),
        "manifest_file": str(group_dir / "threat-model-manifest.json"),
        "findings_file": str(group_dir / "findings.json"),
        "findings_total": 0,
        "candidates_processed": candidates_processed,
        "candidates_confirmed": 0,
        "candidates_rejected": candidates_processed,
        "candidates_unverified": 0,
        "flows_used": 0,
        "coverage_gaps": [
            f"{secret_candidates} scoped secret_candidates not independently adjudicated.",
        ],
    }
    if sweep_disposition is not None:
        manifest["sweep_disposition"] = sweep_disposition
    (group_dir / "threat-model-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    if write_scoped_facts:
        scoped = {
            "secret_candidates": [{"file": f"f{i}.cs"} for i in range(secret_candidates)],
            "high_risk_code_patterns": [{"file": f"g{i}.cs"} for i in range(high_risk_code_patterns)],
        }
        (group_dir / "repo-facts-scoped.json").write_text(json.dumps(scoped), encoding="utf-8")


def main() -> int:
    failures = []

    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(tmp)
        groups = {
            "starved-group": ["Starved.Library"],
            "healthy-group": ["Healthy.Library"],
            "genuinely-clean-group": ["Clean.Library"],
            "no-scoped-facts-group": ["NoScopedFacts.Library"],
        }
        (work_dir / "component-groups.json").write_text(json.dumps(groups), encoding="utf-8")

        # Real-run defect shape: 18 scoped candidates, zero processed.
        _write_group(work_dir, "starved-group", candidates_processed=0, secret_candidates=18, high_risk_code_patterns=12)

        # Candidates exist and at least one was processed plus the sweep
        # disposition was recorded -- not starved, even though most were
        # rejected.
        _write_group(work_dir, "healthy-group", candidates_processed=3,
                     secret_candidates=18, high_risk_code_patterns=12,
                     sweep_disposition=[{"family": "canonicalization",
                                         "disposition": "none"}])

        # No candidates existed for this group at all -- zero processed is correct.
        _write_group(work_dir, "genuinely-clean-group", candidates_processed=0, secret_candidates=0, high_risk_code_patterns=0)

        # No repo-facts-scoped.json written for this group -- falls back to
        # the unscoped repo-facts.json.
        _write_group(work_dir, "no-scoped-facts-group", candidates_processed=0, secret_candidates=0, high_risk_code_patterns=0, write_scoped_facts=False)
        (work_dir / "repo-facts.json").write_text(
            json.dumps({"secret_candidates": [{"file": "x.cs"}], "high_risk_code_patterns": []}),
            encoding="utf-8",
        )

        result = cac.check(work_dir, work_dir / "component-groups.json")

        if result["ok"]:
            failures.append("expected result['ok'] to be False (a starved group exists)")

        starved_names = [g["group"] for g in result["starved_groups"]]
        if starved_names != ["starved-group"]:
            failures.append(f"expected only 'starved-group' flagged, got {starved_names}")

        starved_entry = result["starved_groups"][0]
        if starved_entry["candidate_count"] != 30:
            failures.append(f"expected starved-group candidate_count 30, got {starved_entry['candidate_count']}")
        if not starved_entry["coverage_gaps"]:
            failures.append("starved-group entry does not carry its coverage_gaps for the retry/report")
        if "sweep_disposition" not in starved_entry["starvation_reason"]:
            failures.append("starved-group should name missing sweep_disposition in its reason")

        if result["groups_checked"] != 4:
            failures.append(f"expected groups_checked 4, got {result['groups_checked']}")

        if "no-scoped-facts-group" not in result["groups_with_unscoped_fallback"]:
            failures.append("no-scoped-facts-group should be reported as using the unscoped fallback")
        # The fallback group's real (unscoped) candidate count is 1, but it is
        # not group-specific evidence, so it must not be flagged as starved
        # purely on that basis -- it correctly processed 0 because it had 0
        # *scoped* candidates and only the unscoped file happens to have one.
        if "no-scoped-facts-group" in starved_names:
            failures.append("no-scoped-facts-group must not be flagged starved from the unscoped fallback alone")

        # A group that processed candidates but skipped the per-family sweep
        # is starved on the sweep axis alone.
        _write_group(work_dir, "sweep-skipped-group", candidates_processed=5,
                     secret_candidates=4, high_risk_code_patterns=0)
        groups["sweep-skipped-group"] = ["Swept.Library"]
        (work_dir / "component-groups.json").write_text(json.dumps(groups), encoding="utf-8")
        result2 = cac.check(work_dir, work_dir / "component-groups.json")
        names2 = {g["group"] for g in result2["starved_groups"]}
        if "sweep-skipped-group" not in names2:
            failures.append("sweep-skipped-group: processed candidates but no sweep_disposition must be flagged")

    # --- unreadable component-groups.json is a hard failure, not a false pass ---
    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(tmp)
        result = cac.check(work_dir, work_dir / "component-groups.json")
        if result["ok"]:
            failures.append("expected ok=False when component-groups.json is missing entirely")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_check_adjudication_coverage.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
