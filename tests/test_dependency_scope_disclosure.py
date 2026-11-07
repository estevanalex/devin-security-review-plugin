#!/usr/bin/env python3
"""Regression test for validate_report.py's dependency-scope disclosure check.

Every report's Coverage and Limitations subsection must disclose that
dependency-vulnerability assessment is out of scope (the deprecated
`reachable-vulnerable-dependency` / `known-exploited-dependency` classes —
no advisory feed, OUT-14), that the third-party package inventory is
captured in `arch-graph.json`, and that the SBOM export plus a downstream
scanner is the intended path — so "no dependency findings" never reads as
"no vulnerable dependencies".

Asserts:

1. A Coverage and Limitations subsection carrying the full disclosure ->
   no error.
2. A missing '### Coverage and Limitations' subsection -> error.
3. A subsection silent on dependency-vulnerability scope -> error.
4. A partial disclosure (scope stated but no SBOM/scanner path, or no
   package-inventory mention) -> error naming the missing element.
5. Disclosure wording present only outside Coverage and Limitations ->
   error: the contract fixes the subsection, not just the sentiment.

Usage
-----
    python tests/test_dependency_scope_disclosure.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


_DISCLOSURE = (
    "Dependency-vulnerability assessment is out of scope: the "
    "`reachable-vulnerable-dependency` and `known-exploited-dependency` "
    "defect classes are deprecated because the plugin performs no advisory "
    "lookups (OUT-14). The third-party package inventory is captured in "
    "`arch-graph.json` (`package` nodes with `package_coordinates`), and "
    "the intended path is the SBOM export (`export_sbom.py`, CycloneDX "
    "JSON) consumed by a downstream vulnerability scanner — the absence of "
    "dependency findings must not be read as the absence of vulnerable "
    "dependencies."
)


def _report_with_coverage(body: str) -> str:
    return (
        "# Security Architecture Review\n\n"
        "## Appendix\n\n"
        "### Coverage and Limitations\n\n"
        f"{body}\n\n"
        "### Outstanding QA Defects\n\n"
        "QA gate passed — no outstanding defects.\n"
    )


def _errors_for(text: str) -> list[str]:
    rep = vr.Report(text)
    rep.check_dependency_scope_disclosure()
    return rep.errors


def main() -> int:
    failures = []

    # --- 1. full disclosure in the right subsection: no error ---
    errors = _errors_for(_report_with_coverage(_DISCLOSURE))
    if errors:
        failures.append(f"case 1: expected no error for a full disclosure, got {errors}")

    # --- 2. missing '### Coverage and Limitations' subsection: error ---
    errors = _errors_for(
        "# Security Architecture Review\n\n"
        "## Appendix\n\n"
        "### Methodology\n\nProse.\n\n"
        "### Outstanding QA Defects\n\nQA gate passed.\n"
    )
    if not errors:
        failures.append("case 2: expected an error when '### Coverage and Limitations' is absent")

    # --- 3. subsection present but silent on dependency-vulnerability scope ---
    errors = _errors_for(
        _report_with_coverage(
            "The content scan hit its sampled-mode cap at 40,000 files; "
            "two subagents declared coverage gaps."
        )
    )
    if not errors:
        failures.append("case 3: expected an error when the subsection never mentions dependency-vulnerability scope")

    # --- 4a. scope stated but no SBOM/scanner path ---
    errors = _errors_for(
        _report_with_coverage(
            "Dependency-vulnerability assessment is out of scope — the "
            "plugin performs no advisory lookups (OUT-14), and the "
            "third-party package inventory is captured in arch-graph.json."
        )
    )
    if not any("SBOM" in e or "scanner" in e or "path" in e for e in errors):
        failures.append(f"case 4a: expected an error naming the missing SBOM/scanner path, got {errors}")

    # --- 4b. scope + path stated but package inventory never mentioned ---
    errors = _errors_for(
        _report_with_coverage(
            "Dependency-vulnerability assessment is out of scope — no "
            "advisory feed (OUT-14); use the SBOM export with a downstream "
            "scanner for that coverage."
        )
    )
    if not any("package" in e or "inventory" in e or "arch-graph" in e for e in errors):
        failures.append(f"case 4b: expected an error naming the missing package-inventory element, got {errors}")

    # --- 5. disclosure wording only outside Coverage and Limitations ---
    errors = _errors_for(
        "# Security Architecture Review\n\n"
        "## Executive Summary\n\n"
        f"{_DISCLOSURE}\n\n"
        "## Appendix\n\n"
        "### Coverage and Limitations\n\n"
        "The content scan hit its sampled-mode cap.\n\n"
        "### Outstanding QA Defects\n\nQA gate passed.\n"
    )
    if not errors:
        failures.append("case 5: expected an error when the disclosure lives outside Coverage and Limitations")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_dependency_scope_disclosure.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
