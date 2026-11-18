#!/usr/bin/env python3
"""Regression test: the So What? — Recommendations synthesis contract.

The section is the report's plan over evidence, not a fourth findings
section. validate_report.py's check_recommendations gates it: every `SR-*`
ID cited in the section must resolve against findings.json (a recommendation
may only retire real findings); every active (`New`/`Persisting`, or unset
`status`) Critical/High finding must be named by at least one recommendation
(error -- a register with no plan for its top findings is the defect the
section exists to prevent); uncited Mediums warn. The manifest's
recommendations[] entries get the same ID-resolution check and
`recommendations_total` reconciles like `flows_total`.

Asserts:

1. A section whose cited IDs all resolve and whose Critical/High findings
   are all named is clean.
2. A cited ID absent from findings.json errors (invented plan).
3. An uncovered active Critical/High errors; `Accepted`/`Resolved` statuses
   and unset-`status` handling are respected.
4. An uncovered active Medium warns, not errors.
5. A manifest recommendations[] entry citing a dangling finding_id errors;
   an unknown `kind` warns.
6. `recommendations_total` must reconcile with len(recommendations); a
   missing field warns like every other missing count field.
7. A missing `## So What? — Recommendations` section is silent here --
   check_sections already errors on required-section absence.
8. With no findings.json (--findings is optional), citation/coverage checks
   skip while manifest kind/total reconciliation still runs.

Usage
-----
    python tests/test_recommendations.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


def _report(section_body: str | None) -> str:
    parts = [
        "## Executive Summary\n\nx\n",
        "## Scope and Context\n\nx\n",
        "## Architecture Discovery\n\nx\n",
        "## Data Flow Diagrams\n\nx\n",
        "## Threat Model\n\nx\n",
        "## Findings Register\n\nx\n",
    ]
    if section_body is not None:
        parts.append(f"## So What? — Recommendations\n\n{section_body}\n")
    parts.append("## Appendix\n\nx\n")
    return "\n".join(parts)


def _finding(fid, rating="High", status="New"):
    return {"id": fid, "risk_rating": rating, "status": status}


def _run(report_text, findings, threat=None):
    rep = vr.Report(report_text)
    vr.check_recommendations(
        report_text, threat or {}, {"findings": findings}, rep
    )
    return rep.errors, rep.warnings


def main() -> int:
    failures = []

    # --- 1. all cited IDs resolve; all Critical/High covered -> clean ---
    body = (
        "### Priority Actions\n\n"
        "1. **Centralize authz** — retires `SR-aaa111`, `SR-bbb222` "
        "(3 High → 0 High) — cheapest break on the confirmed chain.\n\n"
        "### Acceptance Candidates\n\nNone.\n"
    )
    errors, warnings = _run(
        _report(body),
        [_finding("SR-aaa111"), _finding("SR-bbb222"), _finding("SR-ccc333", "Low")],
        threat={
            "recommendations": [
                {"kind": "priority", "summary": "x",
                 "finding_ids": ["SR-aaa111", "SR-bbb222"]}
            ],
            "recommendations_total": 1,
        },
    )
    if errors or warnings:
        failures.append(f"case 1: clean section flagged: {errors} {warnings}")

    # --- 2. cited ID absent from findings.json -> error ---
    errors, _ = _run(
        _report("### Priority Actions\n\n1. **Fix** — retires `SR-zzz999`.\n"),
        [_finding("SR-aaa111")],
        threat={"recommendations": [], "recommendations_total": 0},
    )
    if not any("SR-zzz999" in e for e in errors):
        failures.append(f"case 2: dangling citation not flagged: {errors}")

    # --- 3. coverage: active Critical/High must be named ---
    body = "### Priority Actions\n\n1. **Fix** — retires `SR-aaa111`.\n"
    errors, _ = _run(
        _report(body),
        [_finding("SR-aaa111"), _finding("SR-bbb222", "Critical"),
         _finding("SR-ddd444", "High", status="Accepted"),
         _finding("SR-eee555", "High", status="Resolved")],
    )
    if not any("SR-bbb222" in e for e in errors):
        failures.append(f"case 3: uncovered Critical not flagged: {errors}")
    if any("SR-ddd444" in e or "SR-eee555" in e for e in errors):
        failures.append(f"case 3: Accepted/Resolved wrongly required: {errors}")

    # --- 3b. unset status counts as active ---
    errors, _ = _run(
        _report(body),
        [{"id": "SR-aaa111", "risk_rating": "High"},
         {"id": "SR-fff666", "risk_rating": "Critical"}],  # no status field
    )
    if not any("SR-fff666" in e for e in errors):
        failures.append(f"case 3b: unset-status finding not treated as active: {errors}")

    # --- 4. uncovered active Medium -> warn ---
    errors, warnings = _run(
        _report(body),
        [_finding("SR-aaa111"), _finding("SR-mmm777", "Medium")],
    )
    if errors:
        failures.append(f"case 4: Medium gap should warn, not error: {errors}")
    if not any("SR-mmm777" in w for w in warnings):
        failures.append(f"case 4: uncovered Medium did not warn: {warnings}")

    # --- 5. manifest entries: dangling finding_id errors; unknown kind warns ---
    errors, warnings = _run(
        _report(body),
        [_finding("SR-aaa111")],
        threat={
            "recommendations": [
                {"kind": "priority", "summary": "x", "finding_ids": ["SR-zzz999"]},
                {"kind": "nice-to-have", "summary": "y", "finding_ids": ["SR-aaa111"]},
            ],
            "recommendations_total": 2,
        },
    )
    if not any("SR-zzz999" in e and "recommendations[0]" in e for e in errors):
        failures.append(f"case 5: manifest dangling id not flagged: {errors}")
    if not any("nice-to-have" in w for w in warnings):
        failures.append(f"case 5: unknown kind did not warn: {warnings}")

    # --- 6. recommendations_total must reconcile; missing field warns ---
    errors, _ = _run(
        _report(body), [_finding("SR-aaa111")],
        threat={"recommendations": [{"kind": "priority", "summary": "x",
                                     "finding_ids": ["SR-aaa111"]}],
                "recommendations_total": 4},
    )
    if not any("recommendations_total=4" in e for e in errors):
        failures.append(f"case 6: total mismatch not flagged: {errors}")
    _, warnings = _run(
        _report(body), [_finding("SR-aaa111")],
        threat={"recommendations": [{"kind": "priority", "summary": "x",
                                     "finding_ids": ["SR-aaa111"]}]},
    )
    if not any("'recommendations_total'" in w for w in warnings):
        failures.append(f"case 6: missing total did not warn: {warnings}")

    # --- 7. missing section -> silent (check_sections owns that error) ---
    errors, warnings = _run(
        _report(None), [_finding("SR-aaa111")],
        threat={"recommendations": [], "recommendations_total": 0},
    )
    if errors or warnings:
        failures.append(f"case 7: missing section produced noise: {errors} {warnings}")

    # --- 8. no findings.json -> citation/coverage skipped, totals still gated ---
    rep = vr.Report(_report(body))
    vr.check_recommendations(
        _report(body), {"recommendations": [{"kind": "bogus",
                                             "finding_ids": ["SR-zzz999"]}],
                        "recommendations_total": 3},
        None, rep)
    if any("SR-zzz999" in e for e in rep.errors):
        failures.append(f"case 8: dangling id checked with no register: {rep.errors}")
    if not any("recommendations_total=3" in e for e in rep.errors):
        failures.append(f"case 8: total mismatch skipped without register: {rep.errors}")
    if not any("bogus" in w for w in rep.warnings):
        failures.append(f"case 8: unknown kind skipped without register: {rep.warnings}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_recommendations.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
