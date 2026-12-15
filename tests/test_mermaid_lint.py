#!/usr/bin/env python3
"""Regression tests for the ticket-#106 Mermaid structural lint.

Spec #88 item 13: ``validate_report.py``'s ``check_mermaid`` is the
stdlib-only structural lint for every ```mermaid block in the report.
New coverage on top of the pre-existing fence/end-balance/semicolon/shape
checks:

- A block with no recognisable diagram-type declaration -> error (the
  block cannot render as a diagram).
- An empty block (comments only) -> error.
- Non-ASCII label text -> counted and reported per block; inside a
  deterministic marked figure (arch-graph-diagram / attack-path-diagram /
  attack-graph-diagram) it is an *error* -- those labels are sanitizer
  output and non-ASCII means the sanitizer regressed -- and a warning on
  hand-drawn blocks. A clean figure reports zero non-ASCII labels.
- ``linkStyle <i>`` with no i-th drawn edge -> error.
- ``sequenceDiagram`` with 3+ messages and no ``autonumber`` -> warn
  (the conventions doc mandates it for multi-message flows).

Usage
-----
    python tests/test_mermaid_lint.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


def _check(body: str):
    rep = vr.Report(body)
    rep.check_mermaid()
    return rep


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_missing_diagram_type_errors() -> list[str]:
    rep = _check("```mermaid\nA --> B\n```\n")
    return ([] if any("diagram type" in e or "diagram-type" in e
                      for e in rep.errors)
            else [f"untyped block not flagged: {rep.errors}"])


def test_empty_block_errors() -> list[str]:
    rep = _check("```mermaid\n%% nothing drawn here\n```\n")
    return ([] if any("empty" in e or "no statements" in e for e in rep.errors)
            else [f"empty block not flagged: {rep.errors}"])


def test_good_flowchart_is_clean() -> list[str]:
    rep = _check(
        "```mermaid\nflowchart TD\n"
        '    a["x"] -->|"ok [OK]"| b["y"]\n'
        "    linkStyle 0 stroke:#1a7f37,stroke-width:2px\n```\n")
    return ([f"clean block flagged: {rep.errors} {rep.warnings}"]
            if rep.errors or rep.warnings else [])


def test_nonascii_label_in_generated_block_errors() -> list[str]:
    body = (
        "<!-- arch-graph-diagram -->\n"
        "```mermaid\nflowchart TD\n"
        '    a["café"] -->|"x"| b\n'
        "```\n"
        "<!-- /arch-graph-diagram -->\n"
    )
    rep = _check(body)
    return ([] if any("non-ASCII" in e for e in rep.errors)
            else [f"generated non-ASCII label not an error: {rep.errors}"])


def test_nonascii_label_in_authored_block_warns() -> list[str]:
    body = (
        "```mermaid\nflowchart TD\n"
        '    a["café"] -->|"x"| b\n'
        "```\n"
    )
    rep = _check(body)
    failures = []
    if rep.errors:
        failures.append(f"authored non-ASCII must warn, not error: {rep.errors}")
    if not any("non-ASCII" in w for w in rep.warnings):
        failures.append(f"authored non-ASCII label not warned: {rep.warnings}")
    return failures


def test_linkstyle_index_out_of_range_errors() -> list[str]:
    rep = _check(
        "```mermaid\nflowchart TD\n"
        '    a["x"] -->|"ok"| b["y"]\n'
        "    linkStyle 3 stroke:#1a7f37\n```\n")
    return ([] if any("linkStyle" in e for e in rep.errors)
            else [f"out-of-range linkStyle not flagged: {rep.errors}"])


def test_linkstyle_in_range_passes() -> list[str]:
    rep = _check(
        "```mermaid\nflowchart TD\n"
        '    a --> b\n'
        '    b --> c\n'
        "    linkStyle 1 stroke:#b45309\n```\n")
    return ([f"in-range linkStyle flagged: {rep.errors}"] if rep.errors else [])


def test_sequence_without_autonumber_warns() -> list[str]:
    rep = _check(
        "```mermaid\nsequenceDiagram\n"
        "    a->>b: one\n"
        "    b->>c: two\n"
        "    c->>a: three\n"
        "```\n")
    return ([] if any("autonumber" in w for w in rep.warnings)
            else [f"missing autonumber not warned: {rep.warnings}"])


def test_sequence_with_autonumber_passes() -> list[str]:
    rep = _check(
        "```mermaid\nsequenceDiagram\n"
        "    autonumber\n"
        "    a->>b: one\n"
        "    b->>c: two\n"
        "    c->>a: three\n"
        "```\n")
    return ([f"autonumbered sequence flagged: {rep.errors} {rep.warnings}"]
            if rep.errors or rep.warnings else [])


def test_sequence_two_messages_no_autonumber_ok() -> list[str]:
    rep = _check(
        "```mermaid\nsequenceDiagram\n"
        "    a->>b: one\n"
        "    b->>a: two\n"
        "```\n")
    return ([f"short sequence flagged for autonumber: {rep.warnings}"]
            if any("autonumber" in w for w in rep.warnings) else [])


def test_existing_checks_still_fire() -> list[str]:
    # unbalanced subgraph + semicolon outside quotes must still error.
    rep = _check(
        "```mermaid\nflowchart TD\n"
        '    subgraph z["zone"\n'
        '    a --> b; c --> d\n'
        "```\n")
    return ([] if rep.errors else ["existing malformed checks went quiet"])


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    failures = []
    for test in (
            test_missing_diagram_type_errors,
            test_empty_block_errors,
            test_good_flowchart_is_clean,
            test_nonascii_label_in_generated_block_errors,
            test_nonascii_label_in_authored_block_warns,
            test_linkstyle_index_out_of_range_errors,
            test_linkstyle_in_range_passes,
            test_sequence_without_autonumber_warns,
            test_sequence_with_autonumber_passes,
            test_sequence_two_messages_no_autonumber_ok,
            test_existing_checks_still_fire,
    ):
        for failure in test():
            failures.append(f"{test.__name__}: {failure}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_mermaid_lint.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
