#!/usr/bin/env python3
"""Regression test: every documented DFD flow category must be drawn.

Ticket: shipped reports showed most `### * Flows` subsections carrying the
annotation block (boundaries, classes, citations) with no Mermaid diagram --
the drawing requirement lived only in references/dfd/mermaid-conventions.md
and nothing gated on it. validate_report.py's check_dfd_diagrams is the
deterministic backstop: for every category the manifest documents
(`flow_categories_documented` + every `flows[].category`), the matching
`### ` subsection must contain at least one `mermaid` block (error); every
manifest `flow_id` must be named by a `*Covers: F<n>*` caption inside that
subsection (error on an uncovered flow, warning on a caption naming an
unknown flow_id); and the manifest `diagrams` count must equal the actual
fence count.

Asserts:

1. A documented category whose subsection embeds no Mermaid diagram is an
   error naming that category.
2. A drawn category whose flows are all named by Covers captions is clean.
3. Heading aliases (`Authorisation`, `MFE /`, `CI/CD`) still match their
   canonical category.
4. A category documented only via `flows[].category` (not in
   `flow_categories_documented`) is still checked.
5. An absent category stated as "none found" with no diagram is not flagged.
6. A diagram with no `Covers:` caption while the manifest documents flows
   is an error.
7. Captions naming a subset of the category's flows error on the omitted
   `flow_id`s; a caption in a *different* category's subsection does not
   satisfy coverage.
8. A caption naming a `flow_id` absent from the manifest is a warning.
9. `diagrams` must reconcile with the actual mermaid-block count.
10. A missing `diagrams` field warns like every other missing count field.

Usage
-----
    python tests/test_dfd_diagrams.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


SECTION_HEAD = "## Data Flow Diagrams\n"
NEXT_SECTION = "\n## Threat Model\n\nbody\n"

MERMAID = (
    "```mermaid\n"
    "flowchart LR\n"
    '    subgraph app["Application"]\n'
    "        A[svc]\n"
    "    end\n"
    "    U -->|\"HTTPS\"| A\n"
    "```\n"
)


def _dfd_section(subsections: dict[str, str]) -> str:
    body = "".join(f"### {h}\n\n{b}\n" for h, b in subsections.items())
    return SECTION_HEAD + "\n" + body + NEXT_SECTION


def _discovery(documented=None, flows=None, diagrams="absent"):
    m = {}
    if documented is not None:
        m["flow_categories_documented"] = documented
    if flows is not None:
        m["flows"] = flows
    if diagrams != "absent":
        m["diagrams"] = diagrams
    return m


def _run(report_text, discovery):
    rep = vr.Report(report_text)
    vr.check_dfd_diagrams(report_text, discovery, rep)
    return rep.errors, rep.warnings


ANNOTATION = (
    "**F1 — Login flow**\n\n"
    "| # | Boundary | Class | Enforcing control | Evidence |\n"
    "|---|---|---|---|---|\n"
    "| 1 | Internet -> app | Enforced | JWT validation | `a.ts:1` |\n"
)


def _flow(fid, category):
    return {"flow_id": fid, "category": category}


def main() -> int:
    failures = []

    # --- 1. documented category, no diagram -> error naming the category ---
    text = _dfd_section({
        "Authentication Flows": ANNOTATION,
        "Trust-boundary Assessment": "counts",
    })
    errors, _ = _run(text, _discovery(documented=["Authentication"], diagrams=0))
    if not any("'Authentication'" in e for e in errors):
        failures.append(f"case 1: expected an error for undrawn category, got {errors}")

    # --- 2. diagram + Covers captions for every manifest flow -> clean ---
    text = _dfd_section({
        "API Consumption / CRUD Flows": (
            ANNOTATION + "\n" + MERMAID + "\n*Covers: F1, F2*"
        ),
    })
    errors, warnings = _run(
        text,
        _discovery(
            documented=["API consumption / CRUD"],
            flows=[_flow("F1", "API consumption / CRUD"),
                   _flow("F2", "API consumption / CRUD")],
            diagrams=1,
        ),
    )
    if errors:
        failures.append(f"case 2: unexpected errors with full coverage: {errors}")
    if warnings:
        failures.append(f"case 2: unexpected warnings with full coverage: {warnings}")

    # --- 3. heading aliases match canonical categories ---
    text = _dfd_section({
        "Authorisation Flows": ANNOTATION,
        "MFE / Shared Runtime Flows": ANNOTATION,
        "Operational and Pipeline Flows": ANNOTATION,
        "Trust-boundary Assessment": "counts",
    })
    errors, _ = _run(
        text,
        _discovery(
            documented=["Authorization", "MFE / shared runtime", "Operational / pipeline"],
            diagrams=0,
        ),
    )
    for cat in ("'Authorization'", "'MFE / shared runtime'", "'Operational / pipeline'"):
        if not any(cat in e for e in errors):
            failures.append(f"case 3: alias heading did not map to {cat}; errors={errors}")

    # --- 4. flows[].category documents a category absent from the declared list ---
    text = _dfd_section({"Webhook Flows": ANNOTATION})
    errors, _ = _run(
        text,
        _discovery(
            documented=[],
            flows=[{"flow_id": "F1", "category": "Webhooks (inbound)"}],
            diagrams=0,
        ),
    )
    if not any("'Webhooks (inbound)'" in e for e in errors):
        failures.append(f"case 4: flows[]-derived category unchecked; errors={errors}")

    # --- 5. absent category, no diagram, not documented -> clean ---
    text = _dfd_section({
        "Webhook Flows": "None — searched `webhook`, `callback`; no endpoint exists.",
        "Trust-boundary Assessment": "counts",
    })
    errors, warnings = _run(text, _discovery(documented=[], flows=[], diagrams=0))
    if errors or warnings:
        failures.append(f"case 5: absent category flagged: errors={errors} warnings={warnings}")

    # --- 6. diagram present but no Covers caption -> error ---
    text = _dfd_section({
        "API Consumption / CRUD Flows": ANNOTATION + "\n" + MERMAID,
    })
    errors, _ = _run(
        text,
        _discovery(
            documented=["API consumption / CRUD"],
            flows=[_flow("F1", "API consumption / CRUD")],
            diagrams=1,
        ),
    )
    if not any("Covers" in e and "F1" in e for e in errors):
        failures.append(f"case 6: missing caption did not error: {errors}")

    # --- 7a. captions naming a subset -> error naming the omitted ids ---
    text = _dfd_section({
        "API Consumption / CRUD Flows": (
            ANNOTATION + "\n" + MERMAID + "\n*Covers: F1*"
        ),
    })
    errors, _ = _run(
        text,
        _discovery(
            documented=["API consumption / CRUD"],
            flows=[_flow("F1", "API consumption / CRUD"),
                   _flow("F2", "API consumption / CRUD")],
            diagrams=1,
        ),
    )
    if not any("F2" in e and "omit" in e for e in errors):
        failures.append(f"case 7a: uncovered flow not flagged: {errors}")
    if any("F1" in e and "omit" in e for e in errors):
        failures.append(f"case 7a: covered flow flagged: {errors}")

    # --- 7b. a caption in another category's subsection does not satisfy coverage ---
    text = _dfd_section({
        "Authentication Flows": ANNOTATION + "\n" + MERMAID + "\n*Covers: F1*",
        "Webhook Flows": ANNOTATION + "\n" + MERMAID,  # no caption
    })
    errors, _ = _run(
        text,
        _discovery(
            documented=["Authentication", "Webhooks (inbound)"],
            flows=[_flow("F1", "Authentication"), _flow("F2", "Webhooks (inbound)")],
            diagrams=2,
        ),
    )
    if not any("F2" in e for e in errors):
        failures.append(f"case 7b: cross-category caption wrongly satisfied coverage: {errors}")

    # --- 8. caption naming a flow_id absent from the manifest -> warning ---
    text = _dfd_section({
        "Authentication Flows": ANNOTATION + "\n" + MERMAID + "\n*Covers: F1, F9*",
    })
    errors, warnings = _run(
        text,
        _discovery(
            documented=["Authentication"],
            flows=[_flow("F1", "Authentication")],
            diagrams=1,
        ),
    )
    if errors:
        failures.append(f"case 8: unexpected errors: {errors}")
    if not any("F9" in w for w in warnings):
        failures.append(f"case 8: stray caption id did not warn: {warnings}")

    # --- 9. diagrams count must reconcile with the actual fences ---
    text = _dfd_section({"Authentication Flows": ANNOTATION + "\n" + MERMAID})
    errors, _ = _run(text, _discovery(documented=["Authentication"], diagrams=3))
    if not any("diagrams=3" in e for e in errors):
        failures.append(f"case 9: diagrams count mismatch not flagged: {errors}")

    # --- 10. missing `diagrams` field warns like other missing counts ---
    text = _dfd_section({"Authentication Flows": ANNOTATION + "\n" + MERMAID})
    _, warnings = _run(text, _discovery(documented=["Authentication"]))
    if not any("'diagrams'" in w for w in warnings):
        failures.append(f"case 10: missing 'diagrams' field did not warn: {warnings}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_dfd_diagrams.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
