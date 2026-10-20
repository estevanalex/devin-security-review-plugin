#!/usr/bin/env python3
"""Compute which assessed components carry no surviving finding.

Usage
-----
    list_assessed_without_findings.py \
      --component-groups <component-groups.json> \
      --findings <findings.json> \
      --out <components-without-findings.md> \
      [--title "Components Assessed — No Findings"]

Why this exists
----------------
A component that was modelled and found clean is a legitimate, valuable
outcome, distinct from a component that was never looked at -- but stating it
used to mean a subagent writing a `#### <Component name>` heading and a
boilerplate sentence for every clean component in a `### Threat Narrative by
Component` section. On a repository with many modelled components that
section degenerated into a wall of "the component was considered, no finding
retained" paragraphs that carried no information a reader could act on -- and
on a real, large repository it collapsed further, during consolidation, into
sentence padding that did not even follow the narrative-writing instructions
it was supposed to (see the decision in `decisions.md`).

This script replaces both failure modes with a mechanical set-difference:
`component-groups.json` (the full assessed set -- `group_components.py`
already excluded test-only components) minus every component named in a
surviving finding's `components[]` (preferred) or `component` (fallback).
The result cannot pad, drift, or omit a component silently, because it is a
set operation over two files already on disk, not free text a model writes.

Matching discipline
--------------------
- Primary: a finding's `components[]` array (`references/findings-schema.json`),
  each entry expected to be an *exact* name from `component-groups.json`.
- Fallback: a finding's `component` string, but ONLY as an exact match --
  never a substring/heuristic parse of a composite display string like
  "X and 3 peers". A composite string contributes nothing to the "has
  findings" set under the fallback; this is a deliberately conservative
  failure mode. The alternative -- guessing which "peer" a composite string
  refers to -- risks the one outcome this script exists to prevent: silently
  clearing a component that still has an open finding. Undercounting "has
  findings" (and therefore listing a covered component as "no findings" too)
  is safe to catch on review; overcounting it is not.
- Every finding that had to use the fallback (no `components[]` present) is
  counted and reported in the summary JSON and the Markdown output, so the
  gap is visible rather than silently assumed away.

Standard library only.
"""

import argparse
import json
import sys
from pathlib import Path


def die(msg: str) -> "None":
    print(f"[list_assessed_without_findings] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def _group_type(group_name: str) -> str:
    """Return the human-readable type suffix from a `<slug>__<type>` group name."""
    if "__" in group_name:
        return group_name.rsplit("__", 1)[1]
    return group_name


def compute(component_groups: dict, findings: list[dict]) -> dict:
    assessed: dict[str, str] = {}  # component name -> owning group name
    for group_name, components in component_groups.items():
        if not isinstance(components, list):
            continue
        for name in components:
            if isinstance(name, str):
                assessed.setdefault(name, group_name)

    with_findings: set[str] = set()
    fallback_findings_count = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        structured = finding.get("components")
        if isinstance(structured, list) and structured:
            for name in structured:
                if isinstance(name, str):
                    with_findings.add(name)
        else:
            fallback_findings_count += 1
            component = finding.get("component")
            if isinstance(component, str) and component in assessed:
                with_findings.add(component)

    without_findings = sorted(name for name in assessed if name not in with_findings)

    return {
        "assessed_total": len(assessed),
        "with_findings_total": len(assessed) - len(without_findings),
        "without_findings_total": len(without_findings),
        "without_findings": [
            {"component": name, "group": assessed[name], "coverage_basis": _group_type(assessed[name])}
            for name in without_findings
        ],
        "fallback_findings_count": fallback_findings_count,
    }


def render_markdown(result: dict, title: str) -> str:
    lines = [f"### {title}", ""]
    if result["without_findings_total"] == 0:
        lines.append(
            f"Every one of the {result['assessed_total']} assessed component(s) has at least one "
            "surviving finding in the register above."
        )
    else:
        lines.append(
            f"{result['without_findings_total']} of {result['assessed_total']} assessed component(s) "
            "carry no surviving finding. Each was walked against the subject-family checklist using "
            "its group's static-analysis evidence; the absence of a row above means no finding met "
            "the actor/scoring bar, not that the component was skipped."
        )
        lines.append("")
        # No "Coverage basis" column: an earlier version rendered a third
        # column repeating "Subject-family checklist walked against grouped
        # static-analysis evidence (<type>); no finding met the actor/scoring
        # bar" on every row -- identical prose for all of them except the
        # <type> word, which the Group column's own `<slug>__<type>` suffix
        # already carries. The prose sentence above the table already states
        # the method once; repeating it per row added width with no new
        # information, the same "boilerplate per row" pattern this script was
        # written to eliminate at heading granularity (see module docstring).
        lines.append("| Component | Group |")
        lines.append("|---|---|")
        for row in result["without_findings"]:
            lines.append(f"| {row['component']} | {row['group']} |")
    if result["fallback_findings_count"]:
        lines.append("")
        lines.append(
            f"{result['fallback_findings_count']} finding(s) had no `components[]` array and were "
            "matched by their `component` field's exact value only (never a composite/summarised "
            "string) -- this run predates or omitted that field on those findings. The list above "
            "may therefore be a conservative upper bound for those findings' components: a genuinely "
            "covered component could appear here if `components[]` was not populated for it, but a "
            "component with an open finding cannot be wrongly cleared, because the fallback never "
            "guesses which component a composite display string refers to."
        )
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--component-groups", required=True, help="component-groups.json")
    ap.add_argument("--findings", required=True, help="final findings.json for this run")
    ap.add_argument("--out", required=True, help="path to write the Markdown subsection")
    ap.add_argument("--title", default="Components Assessed — No Findings", help="Markdown heading title (no '###')")
    args = ap.parse_args(argv)

    component_groups_path = Path(args.component_groups).expanduser()
    findings_path = Path(args.findings).expanduser()
    out_path = Path(args.out).expanduser()

    component_groups = load_json(component_groups_path, "component-groups.json")
    if not isinstance(component_groups, dict):
        die(f"{component_groups_path} must be a JSON object")

    findings_doc = load_json(findings_path, "findings.json")
    if not isinstance(findings_doc, dict) or not isinstance(findings_doc.get("findings"), list):
        die(f"{findings_path} must be a JSON object with a 'findings' array")

    result = compute(component_groups, findings_doc["findings"])
    rendered = render_markdown(result, args.title)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")

    print(json.dumps({"output_path": str(out_path), **result}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
