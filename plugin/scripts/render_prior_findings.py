#!/usr/bin/env python3
"""Render the `### Resolved Since Last Review` subsection of the report.

Usage
-----
    render_prior_findings.py --findings <findings-delta.json> --out <prior-findings.md>

Why this exists
---------------
`findings_state.py` already dispositions every prior finding absent from
the current register with a `resolution_kind` — `superseded` (the defect
re-derived under a new stable ID), `retired` (a human `resolved` baseline
decision — the fix claim), `accepted-risk` or `false-positive` (the other
human baseline dispositions, kept under their own names so an accepted
risk never reads as fixed), or `not-observed` (no resolution evidence —
an explicit uncertainty state, never a fix claim). Before this script
existed, the report's prior-finding subsection was hand-authored from
`findings-delta.json`, which is how "not re-derived" findings ended up
presented as resolved.

This script makes the subsection mechanical: it renders the lifecycle
buckets as separate tables with their kind-specific metadata
(`superseded_by` + `supersession_basis`, the baseline decision,
`not_observed_since` + `unobserved_runs`) and an accounting line that
decomposes `Resolved` into every dispositioned kind so a not-observed
finding — or an accepted risk — can never inflate the fix claim.
`finalize_report.py` inserts the fragment into the Findings Register and
owns the whole subsection — authored copies are replaced, never merged.

Reconciliation
--------------
When `delta_summary` carries the bucket keys (`retired`, `superseded`,
`accepted_risk`, `false_positive`, `not_observed`) the rendered counts
are checked against them before the fragment is written: an internally
inconsistent delta document fails rather than producing a report that
does not reconcile with `findings.json`. A delta document without the
keys (pre-lifecycle file) still renders — the check only applies where
the keys exist. A resolved entry with no `resolution_kind` is bucketed
`not-observed`: uncertainty is the honest default, never "resolved".

Exit codes
----------
0   fragment written
2   unreadable/malformed input, inconsistent delta document, or
    unwritable output

Standard library only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

SECTION_HEADING = "Resolved Since Last Review"

RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unrated": 4}
KIND_RETIRED = "retired"
KIND_SUPERSEDED = "superseded"
KIND_ACCEPTED_RISK = "accepted-risk"
KIND_FALSE_POSITIVE = "false-positive"
KIND_NOT_OBSERVED = "not-observed"
# Rendering order: human dispositions first (fix claim, then the other
# triage outcomes), then the re-derivation link, then uncertainty last.
KIND_ORDER = (
    KIND_RETIRED,
    KIND_ACCEPTED_RISK,
    KIND_FALSE_POSITIVE,
    KIND_SUPERSEDED,
    KIND_NOT_OBSERVED,
)
KNOWN_KINDS = set(KIND_ORDER)


def die(msg: str) -> "None":
    print(f"[render_prior_findings] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def warn(msg: str) -> None:
    print(f"[render_prior_findings] WARNING: {msg}", file=sys.stderr)


def _cell(value) -> str:
    """One Markdown table cell: pipes escaped as &#124; (the convention
    references/report-template.md sets for register tables), newlines
    collapsed so a value can never break the row."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    return text.replace("|", "&#124;") or "—"


def _risk_rank(f: dict) -> int:
    r = re.sub(r"\*+", "", str(f.get("risk_rating", "") or "")).strip()
    return RISK_ORDER.get(r, 99)


def _sort_rows(entries: list) -> list:
    """Register ordering: risk first, then component, then id — the same
    order sort_findings.py applies to ID+Risk tables, so a later sort is a
    no-op on this fragment."""
    return sorted(
        entries,
        key=lambda f: (
            _risk_rank(f),
            str(f.get("component") or "").lower(),
            str(f.get("id") or "").lower(),
        ),
    )


def compute(doc: dict) -> dict:
    """Split `resolved_findings[]` into the lifecycle buckets.

    Returns a dict with `buckets` (kind -> entries list), `counts`,
    `is_rerun`, `previous_missing`, and `total`. Entries missing
    `resolution_kind` — or carrying an unrecognised one — are bucketed
    `not-observed` and reported in `unknown_kinds` for warning.
    """
    resolved = doc.get("resolved_findings")
    if not isinstance(resolved, list):
        resolved = []
    delta = doc.get("delta_summary") if isinstance(doc.get("delta_summary"), dict) else {}

    buckets = {kind: [] for kind in KIND_ORDER}
    unknown_kinds = set()
    for entry in resolved:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("resolution_kind")
        if kind not in KNOWN_KINDS:
            if kind is not None:
                unknown_kinds.add(str(kind))
            kind = KIND_NOT_OBSERVED
        buckets[kind].append(entry)

    counts = {k: len(v) for k, v in buckets.items()}
    return {
        "buckets": buckets,
        "counts": counts,
        "total": sum(counts.values()),
        "is_rerun": bool(delta.get("is_rerun")),
        "previous_missing": bool(delta.get("previous_missing")),
        "delta_summary": delta,
        "unknown_kinds": sorted(unknown_kinds),
    }


def check_consistency(result: dict) -> None:
    """Fail when the delta document contradicts itself.

    `delta_summary`'s bucket keys (`retired`, `superseded`,
    `accepted_risk`, `false_positive`, `not_observed`) are the
    machine-readable accounting the Executive Summary quotes; the
    rendered tables must show exactly those counts. A disagreement means
    `findings-delta.json` is internally inconsistent — rendering it would
    ship a report whose prose and register disagree, which is the defect
    this whole mechanism exists to prevent. Keys absent (an older delta
    file) skip the check entirely.
    """
    delta = result["delta_summary"]
    for kind in KIND_ORDER:
        key = kind.replace("-", "_")
        if key not in delta:
            continue
        try:
            declared = int(delta[key])
        except (TypeError, ValueError):
            die(f"delta_summary.{key} is not an integer: {delta[key]!r}")
        if declared != result["counts"][kind]:
            die(
                f"delta_summary.{key}={declared} but {result['counts'][kind]} "
                f"resolved_findings entries carry resolution_kind '{kind}' — "
                "the delta document is internally "
                "inconsistent; refusing to render a report that would not "
                "reconcile with findings.json"
            )


def _baseline_row(f: dict, *, review_by: bool = False) -> str:
    """One `ID | Component | Finding | Risk | <baseline cells>` table row."""
    baseline = f.get("baseline") if isinstance(f.get("baseline"), dict) else {}
    row = (
        f"| `{_cell(f.get('id'))}` | {_cell(f.get('component'))} "
        f"| {_cell(f.get('title'))} | {_cell(f.get('risk_rating'))} "
        f"| {_cell(baseline.get('decision'))} | {_cell(baseline.get('owner'))} "
        f"| {_cell(baseline.get('date'))} | {_cell(baseline.get('reason'))}"
    )
    if review_by:
        row += f" | {_cell(baseline.get('review_by'))}"
    return row + " |"


def _render_retired(entries: list) -> list[str]:
    lines = [
        f"#### Retired by triage decision ({len(entries)})",
        "",
        "A human triage decision of `resolved` dispositioned these findings "
        "— retirement by decision, not by absence.",
        "",
        "| ID | Component | Finding | Risk | Decision | Owner | Date | Reason |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in _sort_rows(entries):
        lines.append(_baseline_row(f))
    return lines


def _render_accepted_risk(entries: list) -> list[str]:
    lines = [
        f"#### Accepted as residual risk ({len(entries)})",
        "",
        "A human triage decision accepted these risks — the defects are "
        "still present; the risk is borne knowingly, not fixed.",
        "",
        "| ID | Component | Finding | Risk | Decision | Owner | Date | Reason | Review by |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for f in _sort_rows(entries):
        lines.append(_baseline_row(f, review_by=True))
    return lines


def _render_false_positive(entries: list) -> list[str]:
    lines = [
        f"#### Dispositioned as false positive ({len(entries)})",
        "",
        "A human triage decision found these were never real defects — "
        "their absence is adjudication, not remediation.",
        "",
        "| ID | Component | Finding | Risk | Decision | Owner | Date | Reason |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in _sort_rows(entries):
        lines.append(_baseline_row(f))
    return lines


def _render_superseded(entries: list) -> list[str]:
    lines = [
        f"#### Superseded by a successor finding ({len(entries)})",
        "",
        "The same defect was re-derived under a new stable ID — the link "
        "basis says whether threat-model QA declared the supersession "
        "(`qa-declared`) or the conservative deterministic match inferred "
        "it (`deterministic`: a shared evidence anchor or component AND a "
        "shared STRIDE letter or defect family).",
        "",
        "| ID | Component | Finding | Risk | Superseded by | Link basis |",
        "|---|---|---|---|---|---|",
    ]
    for f in _sort_rows(entries):
        lines.append(
            f"| `{_cell(f.get('id'))}` | {_cell(f.get('component'))} "
            f"| {_cell(f.get('title'))} | {_cell(f.get('risk_rating'))} "
            f"| `{_cell(f.get('superseded_by'))}` "
            f"| {_cell(f.get('supersession_basis'))} |"
        )
    return lines


def _render_not_observed(entries: list) -> list[str]:
    lines = [
        f"#### Not observed this run ({len(entries)})",
        "",
        "These prior findings were not derived again. Absence is not "
        "evidence of a fix — each stays tracked until it is superseded or "
        "a triage decision retires it.",
        "",
        "| ID | Component | Finding | Risk | Not observed since | Unobserved runs |",
        "|---|---|---|---|---|---|",
    ]
    for f in _sort_rows(entries):
        lines.append(
            f"| `{_cell(f.get('id'))}` | {_cell(f.get('component'))} "
            f"| {_cell(f.get('title'))} | {_cell(f.get('risk_rating'))} "
            f"| {_cell(f.get('not_observed_since'))} "
            f"| {_cell(f.get('unobserved_runs'))} |"
        )
    return lines


def render_markdown(result: dict) -> str:
    lines = [f"### {SECTION_HEADING}", ""]

    if result["previous_missing"]:
        lines.append(
            "The previous run's `findings.json` was named but not found, "
            "so no prior-finding dispositions can be stated — treat this "
            "run's delta as a first run, not as evidence that nothing was "
            "resolved."
        )
        return "\n".join(lines).rstrip() + "\n"

    if result["total"] == 0:
        if result["is_rerun"]:
            lines.append(
                "None — every prior finding remains in the active "
                "register this run."
            )
        else:
            lines.append(
                "None — first run; there is no previous findings "
                "register to compare against."
            )
        return "\n".join(lines).rstrip() + "\n"

    c = result["counts"]
    n = result["total"]
    lines.append(
        f"**{n}** prior finding{'s' if n != 1 else ''} left the active "
        f"register since the previous run — retired by triage decision: "
        f"**{c[KIND_RETIRED]}** · accepted as residual risk: "
        f"**{c[KIND_ACCEPTED_RISK]}** · dispositioned as false positive: "
        f"**{c[KIND_FALSE_POSITIVE]}** · superseded by a successor finding: "
        f"**{c[KIND_SUPERSEDED]}** · not observed this run: "
        f"**{c[KIND_NOT_OBSERVED]}**. The `Resolved` count in the delta "
        "covers every dispositioned exit — retired, accepted-risk, "
        "false-positive and superseded each carry a recorded reason; a "
        "not-observed finding is the explicit uncertainty state — the "
        "pipeline has no evidence it was fixed, and an accepted risk is "
        "borne knowingly, not remediated."
    )
    lines.append("")

    renderers = {
        KIND_RETIRED: _render_retired,
        KIND_ACCEPTED_RISK: _render_accepted_risk,
        KIND_FALSE_POSITIVE: _render_false_positive,
        KIND_SUPERSEDED: _render_superseded,
        KIND_NOT_OBSERVED: _render_not_observed,
    }
    blocks = [
        renderers[kind](result["buckets"][kind])
        for kind in KIND_ORDER
        if c[kind]
    ]
    lines.append("\n\n".join("\n".join(b) for b in blocks))
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--findings", required=True,
        help="findings-delta.json (the findings_state.py output carrying "
             "resolved_findings[] and delta_summary)")
    ap.add_argument("--out", required=True,
                    help="path to write the Markdown subsection")
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    out_path = Path(args.out).expanduser()

    if not findings_path.is_file():
        die(f"findings-delta file not found: {findings_path}")
    try:
        doc = json.loads(findings_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"findings-delta could not be parsed ({findings_path}): {exc}")
    if not isinstance(doc, dict):
        die(f"{findings_path} must be a JSON object")

    result = compute(doc)
    check_consistency(result)
    for kind in result["unknown_kinds"]:
        warn(
            f"a resolved_findings entry carries unrecognised "
            f"resolution_kind {kind!r} — rendering it under not-observed "
            "(the uncertainty bucket); unknown dispositions are never "
            "presented as resolved"
        )

    rendered = render_markdown(result)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        die(f"cannot write {out_path}: {exc}")

    print(json.dumps({
        "output_path": str(out_path),
        "total": result["total"],
        "retired": result["counts"][KIND_RETIRED],
        "superseded": result["counts"][KIND_SUPERSEDED],
        "accepted_risk": result["counts"][KIND_ACCEPTED_RISK],
        "false_positive": result["counts"][KIND_FALSE_POSITIVE],
        "not_observed": result["counts"][KIND_NOT_OBSERVED],
        "is_rerun": result["is_rerun"],
        "previous_missing": result["previous_missing"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
