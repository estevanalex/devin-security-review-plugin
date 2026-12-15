#!/usr/bin/env python3
"""Regression tests for report-assembly integrity (ticket #70 / spec #67).

Asserts:

1. ``finalize_report._insert_coverage_facts`` emits exactly one canonical
   detection-coverage disclosure per assembly — for every variant
   (``(heuristic)``, ``(schema-verified)``, ``(mixed)``). Re-assembly after
   the detection state changes refreshes the paragraph instead of appending
   a second variant beside the stale one.
2. ``finalize_report._remap_pending_ids`` covers records merged into the
   consolidated ``threat-model-manifest.json`` after the step-3f remap —
   ``flow_checks[]``/``sweep_disposition[]`` rows still carrying
   ``SR-PENDING-*``/``AP-PENDING-*`` references resolve to stable IDs, so
   neither the shipped manifest nor the rendered coverage fragments leak
   placeholders.
3. The same closure runs over the assembled report file itself, so a
   placeholder surviving anywhere in the report is rewritten when the map
   knows it.
4. ``validate_report`` fails the report on any leftover ``SR-PENDING-*`` /
   ``AP-PENDING-*`` reference — the whole-report check, not just the
   register's ID column.
5. ``finalize_report._assurance_fragments`` counts canonicalized flow ids
   (``F1-password-login`` -> ``F1``) so the N-flows statement agrees with
   the validator's normalized set, and renders the inferred-findings count
   (from the register, falling back to the manifest's
   ``inferred_findings``) and ``citations_verified``/
   ``citations_unsupported`` as mechanical fragments that re-assembly
   refreshes rather than duplicates (defects D3/D15).

Usage
-----
    python tests/test_report_assembly_integrity.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import finalize_report as fr  # noqa: E402
import validate_report as vr  # noqa: E402


APPENDIX_HEAD = (
    "## Appendix\n\n"
    "### Methodology\n\nProse.\n\n"
    "### Coverage and Limitations\n\n"
    "The content scan hit its sampled-mode cap; two coverage gaps "
    "were declared.\n\n"
    "### Outstanding QA Defects\n\nQA gate passed.\n"
)


def _finding(detection=None, mitigation_text="Add the tenant predicate"):
    f = {"id": "SR-x", "mitigation": {"recommendation": mitigation_text}}
    if detection is not None:
        f["detection"] = detection
    return f


SCHEMA_FINDINGS = {"findings": [
    _finding({"status": "names-signal", "signal": "audit.ts:88"},
             mitigation_text="Add the predicate"),
    _finding({"status": "declares-none-applicable",
              "justification": "build-time pin"},
             mitigation_text="Add the predicate"),
]}

MIXED_FINDINGS = {"findings": [
    _finding({"status": "names-signal", "signal": "audit.ts:88"}),
    _finding(mitigation_text="The audit log alerts on cross-tenant reads"),
]}

HEURISTIC_FINDINGS = {"findings": [
    _finding(mitigation_text="The audit log alerts on cross-tenant reads"),
    _finding(mitigation_text="Add the tenant predicate to the query"),
]}


def _seed_appendix(tmp: Path, seeded_line: str | None) -> Path:
    appendix = tmp / "appendix.md"
    body = APPENDIX_HEAD
    if seeded_line is not None:
        body = body.replace(
            "were declared.\n\n",
            f"were declared.\n\n{seeded_line}\n\n")
    appendix.write_text(body, encoding="utf-8")
    return appendix


def _write_findings(tmp: Path, doc: dict) -> Path:
    p = tmp / "findings.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def _detection_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines()
            if ln.lstrip().startswith("**Detection coverage")]


def test_detection_disclosure_idempotent(tmp: Path) -> list[str]:
    failures = []

    variants = [
        ("(heuristic)", HEURISTIC_FINDINGS),
        ("(schema-verified)", SCHEMA_FINDINGS),
        ("(mixed)", MIXED_FINDINGS),
    ]
    for variant, doc in variants:
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            appendix = _seed_appendix(t, None)
            findings = _write_findings(t, doc)
            # Assemble three times — the canonical paragraph must stay single.
            for _ in range(3):
                fr._insert_coverage_facts(appendix, t, findings)
            text = appendix.read_text(encoding="utf-8")
            lines = _detection_lines(text)
            if len(lines) != 1:
                failures.append(
                    f"{variant}: expected exactly one detection-coverage "
                    f"line after 3 assemblies, got {len(lines)}")
                continue
            if not lines[0].startswith(f"**Detection coverage {variant}.**"):
                failures.append(
                    f"{variant}: expected that variant, got {lines[0][:60]!r}")
            # Unrelated subsection prose is preserved.
            if "sampled-mode cap" not in text:
                failures.append(
                    f"{variant}: unrelated Coverage and Limitations prose "
                    "was dropped")

    # Variant churn: a stale (heuristic) paragraph plus new all-schema
    # findings must collapse to a single (schema-verified) paragraph —
    # this is the real-run duplication the ticket closes.
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stale = ("**Detection coverage (heuristic).** Of **2** findings in "
                 "the register, **1** name a concrete detection signal.")
        appendix = _seed_appendix(t, stale)
        findings = _write_findings(t, SCHEMA_FINDINGS)
        fr._insert_coverage_facts(appendix, t, findings)
        text = appendix.read_text(encoding="utf-8")
        lines = _detection_lines(text)
        if len(lines) != 1:
            failures.append(
                "variant churn: expected one detection-coverage line after "
                f"re-assembly, got {len(lines)}: {lines}")
        elif not lines[0].startswith("**Detection coverage (schema-verified).**"):
            failures.append(
                f"variant churn: stale heuristic paragraph survived beside "
                f"the refreshed one: {lines}")

    # Same for a stale (mixed) paragraph becoming heuristic-only.
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stale = ("**Detection coverage (mixed).** **1** of **2** findings "
                 "carry the schema `detection` field.")
        appendix = _seed_appendix(t, stale)
        findings = _write_findings(t, HEURISTIC_FINDINGS)
        fr._insert_coverage_facts(appendix, t, findings)
        lines = _detection_lines(appendix.read_text(encoding="utf-8"))
        if len(lines) != 1:
            failures.append(
                "mixed->heuristic churn: expected one detection-coverage "
                f"line, got {len(lines)}: {lines}")

    return failures


def test_late_merged_pending_ids(tmp: Path) -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        manifest_path = work / "threat-model-manifest.json"
        # Records merged into the consolidated manifest after the step-3f
        # remap (a QA merge of per-group flow_checks[]/sweep_disposition[]).
        manifest = {
            "findings_total": 2,
            "flow_checks": [
                {"flow_id": "F1", "property": "server-side-expiry",
                 "disposition": "violated",
                 "finding_id": "SR-PENDING-qa0001"},
                {"flow_id": "F1", "property": "secret-in-url",
                 "disposition": "not-checked", "reason": "no route found"},
            ],
            "sweep_disposition": [
                {"family": "toctou", "disposition": "hits",
                 "finding_ids": ["SR-PENDING-qa0002"]},
                {"family": "prefix-matching", "disposition": "none"},
            ],
            "attack_paths_rejected": [
                {"summary": "chain rejected",
                 "constituent_defects": [
                     {"disposition": "finding",
                      "finding_id": "AP-PENDING-x1"}]},
            ],
        }
        manifest_path.write_text(json.dumps(manifest, indent=2),
                                 encoding="utf-8")
        (work / "pending-to-stable-id.json").write_text(json.dumps({
            "SR-PENDING-qa0001": "SR-aaaa111111",
            "SR-PENDING-qa0002": "SR-bbbb222222",
            "attack_path_id_map": {"AP-PENDING-x1": "AP-cccc333333"},
        }), encoding="utf-8")

        fr._remap_pending_ids(work, [manifest_path])
        merged = json.loads(manifest_path.read_text(encoding="utf-8"))
        dumped = json.dumps(merged)
        if "PENDING" in dumped:
            failures.append(
                f"manifest still carries pending placeholders: {dumped[:200]}")
        if merged["flow_checks"][0]["finding_id"] != "SR-aaaa111111":
            failures.append(
                "flow_checks finding_id not remapped: "
                f"{merged['flow_checks'][0]['finding_id']!r}")
        if merged["sweep_disposition"][0]["finding_ids"] != ["SR-bbbb222222"]:
            failures.append(
                "sweep_disposition finding_ids not remapped: "
                f"{merged['sweep_disposition'][0]['finding_ids']!r}")
        if merged["attack_paths_rejected"][0]["constituent_defects"][0][
                "finding_id"] != "AP-cccc333333":
            failures.append(
                "attack_paths_rejected AP placeholder not remapped")

        # The rendered coverage accounting must carry the stable IDs too —
        # a leaked placeholder here is what shipped in the real run.
        fragments = fr._assurance_fragments(work)
        rendered = "\n".join(fragments)
        if "PENDING" in rendered:
            failures.append(
                f"assurance fragments still render pending IDs: {rendered}")
        if "SR-aaaa111111" not in rendered:
            failures.append(
                f"assurance fragments missing remapped ID: {rendered}")

    # No map file at all: the helper is a no-op, not a failure.
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        manifest_path = work / "threat-model-manifest.json"
        manifest_path.write_text('{"flow_checks": []}\n', encoding="utf-8")
        fr._remap_pending_ids(work, [manifest_path])
        if "PENDING" in manifest_path.read_text(encoding="utf-8"):
            failures.append("no-map run modified the manifest")

    return failures


def test_report_pending_closure(tmp: Path) -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        report = work / "report.md"
        report.write_text(
            "## Appendix\n\n"
            "**Flow property checklist.** Violated properties: `F1` "
            "`server-side-expiry` → `SR-PENDING-qa0001`.\n\n"
            "#### AP-PENDING-x1 — chain\n",
            encoding="utf-8")
        (work / "pending-to-stable-id.json").write_text(json.dumps({
            "SR-PENDING-qa0001": "SR-aaaa111111",
            "attack_path_id_map": {"AP-PENDING-x1": "AP-cccc333333"},
        }), encoding="utf-8")

        fr._remap_pending_ids(work, [report])
        text = report.read_text(encoding="utf-8")
        if "PENDING" in text:
            failures.append(f"report still carries placeholders: {text!r}")
        if "SR-aaaa111111" not in text or "AP-cccc333333" not in text:
            failures.append(f"stable IDs not written into report: {text!r}")

    # An unmapped placeholder stays — the whole-report validator gate owns
    # flagging it; remap must not silently delete an unresolvable reference.
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        report = work / "report.md"
        report.write_text("references `SR-PENDING-orphan9`.\n",
                          encoding="utf-8")
        (work / "pending-to-stable-id.json").write_text(
            '{"SR-PENDING-other": "SR-aaaa111111"}', encoding="utf-8")
        fr._remap_pending_ids(work, [report])
        if "SR-PENDING-orphan9" not in report.read_text(encoding="utf-8"):
            failures.append("unmapped placeholder was silently deleted")
    return failures


def test_assurance_fragments_mechanical_counts(tmp: Path) -> list[str]:
    """D3/D15: the flow-checklist fragment counts canonicalized flow ids
    (matching the validator's normalized set), and the inferred-findings /
    citations-unsupported counts render as mechanical fragments rather than
    authored prose."""
    failures = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "threat-model-manifest.json").write_text(json.dumps({
            "flow_checks": [
                {"flow_id": "F1-password-login", "property": "secret-in-url",
                 "disposition": "violated", "finding_id": "SR-aaaa111111"},
                {"flow_id": "F1", "property": "server-side-expiry",
                 "disposition": "verified"},
                {"flow_id": "F-10", "property": "cors-preflight",
                 "disposition": "not-checked", "reason": "no route"},
            ],
            "citations_verified": 9,
            "citations_unsupported": 2,
            # An authored count that drifted from the register -- the
            # register's inferred flags win.
            "inferred_findings": 5,
        }), encoding="utf-8")
        findings = work / "findings.json"
        findings.write_text(json.dumps({"findings": [
            {"id": "SR-aaaa111111", "inferred": True},
            {"id": "SR-bbbb222222", "inferred": True},
            {"id": "SR-cccc333333"},
        ]}), encoding="utf-8")

        fragments = fr._assurance_fragments(work, findings_path=findings)
        rendered = "\n".join(fragments)

        # Canonicalized distinct flow count: F1 + F10 -> 2, not 3 raw ids.
        if "2 security-category flow(s) dispositioned (3 property rows)" \
                not in rendered:
            failures.append(
                f"flow checklist did not count canonicalized ids: {rendered}")
        # The violated row displays the canonicalized id too.
        if "`F1` `secret-in-url`" not in rendered:
            failures.append(
                f"violated row did not render canonical flow id: {rendered}")

        # Inferred count comes from the register (2), not the authored
        # manifest count (5).
        if "**Inferred findings.** 2 finding" not in rendered:
            failures.append(
                f"inferred count missing or wrong: {rendered}")
        if "`SR-aaaa111111`" not in rendered or \
                "`SR-bbbb222222`" not in rendered:
            failures.append(f"inferred ids not listed: {rendered}")
        if "5 finding" in rendered:
            failures.append(
                f"drifted authored inferred count leaked: {rendered}")

        if "**Citation verification.**" not in rendered \
                or "9" not in rendered or "2" not in rendered:
            failures.append(
                f"citation verification fragment missing: {rendered}")

        # Re-assembly refreshes the new fragments rather than duplicating.
        appendix = _seed_appendix(work, None)
        for _ in range(2):
            fr._insert_assurance_accounting(appendix, work, findings)
        text = appendix.read_text(encoding="utf-8")
        for anchor in ("**Inferred findings.**", "**Citation verification.**",
                       "**Flow property checklist.**"):
            n = sum(1 for ln in text.splitlines()
                    if ln.lstrip().startswith(anchor))
            if n != 1:
                failures.append(
                    f"{anchor} rendered {n} times after re-assembly")

    # Register unreadable: the manifest's own inferred_findings list is the
    # fallback source.
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        (work / "threat-model-manifest.json").write_text(json.dumps({
            "inferred_findings": ["SR-aaaa111111", "SR-bbbb222222"],
        }), encoding="utf-8")
        rendered = "\n".join(fr._assurance_fragments(
            work, findings_path=work / "missing.json"))
        if "**Inferred findings.** 2 finding" not in rendered:
            failures.append(
                f"manifest-list fallback failed: {rendered}")

    return failures


def test_validator_whole_report_pending_check(tmp: Path) -> list[str]:
    failures = []
    if not hasattr(vr.Report, "check_pending_ids"):
        return ["validate_report.Report has no check_pending_ids()"]

    dirty = (
        "# Report\n\n"
        "## Findings Register\n\nSee `SR-PENDING-qa0001` for the defect.\n\n"
        "## Appendix\n\n"
        "**Flow property checklist.** `F1` `expiry` → `SR-PENDING-qa0001`; "
        "chain `AP-PENDING-x1` noted.\n"
    )
    rep = vr.Report(dirty)
    rep.check_pending_ids()
    if not rep.errors:
        failures.append("pending IDs in report produced no validation error")
    else:
        joined = "\n".join(rep.errors)
        for token in ("SR-PENDING-qa0001", "AP-PENDING-x1"):
            if token not in joined:
                failures.append(f"pending check did not name {token}: {joined}")

    clean = (
        "# Report\n\n## Findings Register\n\nSee `SR-aaaa111111`.\n\n"
        "## Appendix\n\nChain `AP-cccc333333` noted.\n"
    )
    rep = vr.Report(clean)
    rep.check_pending_ids()
    if rep.errors:
        failures.append(f"clean report flagged: {rep.errors}")
    return failures


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        failures += test_detection_disclosure_idempotent(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_late_merged_pending_ids(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_report_pending_closure(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_assurance_fragments_mechanical_counts(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_whole_report_pending_check(Path(td))

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_report_assembly_integrity.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
