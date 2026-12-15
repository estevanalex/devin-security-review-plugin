#!/usr/bin/env python3
"""Compute the Executive Summary's residual-risk roll-up.

Usage
-----
    residual_risk_rollup.py --findings <findings.json> --out <risk-rollup.md>

Why this exists
---------------
The Executive Summary must state residual risk deterministically: how many
active findings sit at each risk rating now, and how many would remain if
every mitigation landed. A hand-written count drifts from the register it
summarizes -- this computes both columns mechanically from findings.json,
the same file the Findings Register is built from, so the roll-up reconciles
by construction.

`risk_after_mitigation` is the schema 3.0 field carrying the expected rating
once a finding's mitigation lands. A finding whose field is missing or empty
is reported in a visible "Not assessed" column keyed by its current
`risk_rating` -- it never folds into an expected post-mitigation rating, so
an unassessed finding can never inflate the residual-risk count (a missing
value is never residual High).

Findings whose delta status is `Resolved` or `Accepted` are excluded: they
are listed in their own register subsections, and counting them would break
the Executive Summary's reconciliation with the active register.

Standard library only.
"""

import argparse
import json
import sys
from pathlib import Path

RATING_ORDER = ["Critical", "High", "Medium", "Low"]


def die(msg: str) -> "None":
    print(f"[residual_risk_rollup] ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def load_json(path: Path, what: str) -> dict:
    if not path.is_file():
        die(f"{what} not found: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        die(f"{what} could not be parsed ({path}): {exc}")


def compute(findings: list) -> dict:
    current: dict[str, int] = {}
    expected: dict[str, int] = {}
    not_assessed: dict[str, int] = {}
    active = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("status") in ("Resolved", "Accepted"):
            continue
        active += 1
        rating = str(finding.get("risk_rating") or "Unrated")
        after = finding.get("risk_after_mitigation")
        current[rating] = current.get(rating, 0) + 1
        if not after:
            # Missing/empty risk_after_mitigation must never fold into an
            # expected rating -- an unassessed finding is not residual High.
            not_assessed[rating] = not_assessed.get(rating, 0) + 1
        else:
            expected[str(after)] = expected.get(str(after), 0) + 1
    return {
        "active_total": active,
        "current": current,
        "expected": expected,
        "not_assessed": not_assessed,
        "fallback_count": sum(not_assessed.values()),
    }


def _ratings(current: dict, expected: dict, not_assessed: dict) -> list[str]:
    seen = list(RATING_ORDER)
    extras = sorted(
        {
            r
            for r in list(current) + list(expected) + list(not_assessed)
            if r not in RATING_ORDER
        }
    )
    return seen + extras


def render_markdown(result: dict) -> str:
    lines = [
        "**Residual risk roll-up** — active findings counted by current "
        "`risk_rating` vs the rating expected if every mitigation lands "
        "(`risk_after_mitigation`). Computed from `findings.json`; a finding "
        "with no `risk_after_mitigation` is reported in the `Not assessed` "
        "column and never counts toward a post-mitigation rating.",
        "",
    ]
    if result["active_total"] == 0:
        lines.append(
            "No active findings this run — there is no residual risk to roll "
            "up; Resolved and Accepted findings are listed in their own "
            "register subsections."
        )
        return "\n".join(lines).rstrip() + "\n"
    lines.append("| Rating | Current | Expected post-mitigation | Not assessed |")
    lines.append("|---|---|---|---|")
    for rating in _ratings(result["current"], result["expected"], result["not_assessed"]):
        cur = result["current"].get(rating)
        exp = result["expected"].get(rating)
        na = result["not_assessed"].get(rating)
        if not cur and not exp and not na:
            continue
        lines.append(f"| {rating} | {cur or 0} | {exp or 0} | {na or 0} |")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="final findings.json for this run")
    ap.add_argument("--out", required=True, help="path to write the Markdown fragment")
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    out_path = Path(args.out).expanduser()

    findings_doc = load_json(findings_path, "findings.json")
    if not isinstance(findings_doc, dict) or not isinstance(findings_doc.get("findings"), list):
        die(f"{findings_path} must be a JSON object with a 'findings' array")

    result = compute(findings_doc["findings"])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_markdown(result), encoding="utf-8")

    print(json.dumps({"output_path": str(out_path), **result}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
