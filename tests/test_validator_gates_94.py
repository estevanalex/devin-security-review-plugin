#!/usr/bin/env python3
"""Regression tests for the ticket-#94 validator + group-verify gates.

Covers the spec-87 defect remediations owned by this ticket:

- D7  -- validate_report's contract-table checks enforce the canonical
  columns (inventory `Surface`; tenancy `Negative Test Result`) AND quote
  the same contract in their error strings (no stale 3-column /
  `Tenant Isolation Result` text).
- D6  -- `attack_paths[].terminal_asset_id: null` is legal when
  `terminal_data_class` carries the destination; error only when null AND
  `terminal_data_class` is absent.
- D5  -- warn when `rationale.asset_id` is non-null while the impact prose
  declares no modeled asset.
- D11 -- verify_threat_groups: a `violated` flow_checks row with no
  `finding_id`/`evidence` is a manifest_error (fail closed), not a warning.
- D12 -- recommendation coverage by key: every active Critical/High/Medium
  named by a recommendation (section citation or manifest
  `recommendations[].finding_ids`) or declared in `recommendation_gaps[]`.
- D13 -- signal coverage by key: every repo-facts signal in the four
  dispositioned classes has a `signal_disposition[]` row.
- D15 -- authored "N finding(s) left Inferred" / "N citations unsupported"
  claims cross-checked against the manifest/register, except lines the
  mechanical fragments own.
- D17 -- `acknowledged-warnings.json` (warning class + fingerprint)
  downgrades acknowledged warnings to notes.

Usage
-----
    python tests/test_validator_gates_94.py
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr
import verify_threat_groups as vg


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _report_with_subsection(heading: str, body: str) -> str:
    return (
        "## Executive Summary\n\nx\n\n"
        "## Scope and Context\n\nx\n\n"
        "## Architecture Discovery\n\n"
        f"### {heading}\n\n{body}\n\n"
        "## Data Flow Diagrams\n\nx\n\n"
        "## Threat Model\n\nx\n\n"
        "## Findings Register\n\nx\n\n"
        "## So What? — Recommendations\n\nx\n\n"
        "## Appendix\n\nx\n"
    )


def _finding(fid, rating="High", status="New", **extra):
    f = {"id": fid, "risk_rating": rating, "status": status}
    f.update(extra)
    return f


def _write_group(work_dir: Path, name: str, manifest: dict,
                 scoped_facts: dict | None = None) -> None:
    group_dir = work_dir / "threat-groups" / name
    group_dir.mkdir(parents=True)
    (group_dir / "threat-model-summary.md").write_text(
        "## Threat Model\n\nx\n\n## Findings Register\n\n"
        "### Active Findings\n\n"
        "| ID | Status | Component | Category | Defect Class | Actor | "
        "Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |\n"
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
        encoding="utf-8")
    (group_dir / "threat-model-manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    (group_dir / "findings.json").write_text(
        json.dumps({"findings": []}, indent=2), encoding="utf-8")
    if scoped_facts is not None:
        (group_dir / "repo-facts-scoped.json").write_text(
            json.dumps(scoped_facts, indent=2), encoding="utf-8")


def _work_dir(tmp: Path, groups: dict) -> Path:
    work = tmp / "work"
    work.mkdir(parents=True)
    (work / "component-groups.json").write_text(
        json.dumps(groups), encoding="utf-8")
    return work


# ---------------------------------------------------------------------------
# D7 -- canonical contract columns + error strings quote what is enforced
# ---------------------------------------------------------------------------

def test_d7_inventory_error_quotes_canonical_contract() -> list[str]:
    failures = []
    body = (
        "| Component | Type and Technology | Evidence |\n"
        "|---|---|---|\n"
        "| web | Flask | `app.py:1` |\n"
    )
    rep = vr.Report(
        _report_with_subsection("Component and Technology Inventory", body))
    rep.check_component_inventory_table()
    if not rep.errors:
        failures.append("missing Surface column produced no error")
    else:
        joined = " ".join(rep.errors)
        if "| Component | Surface | Type and Technology | Evidence |" \
                not in joined:
            failures.append(
                "inventory error does not quote the canonical 4-column "
                f"contract: {rep.errors}")
        if "Tenant Isolation" in joined or "| Component | Type and " in joined:
            failures.append(
                f"inventory error quotes the stale contract: {rep.errors}")
    # No table at all -> the no-table error quotes the canonical contract too.
    rep = vr.Report(
        _report_with_subsection("Component and Technology Inventory", "prose only"))
    rep.check_component_inventory_table()
    if not any("| Component | Surface | Type and Technology | Evidence |"
               in e for e in rep.errors):
        failures.append(
            f"no-table inventory error misses canonical contract: {rep.errors}")
    return failures


def test_d7_tenancy_error_quotes_canonical_contract() -> list[str]:
    failures = []
    body = (
        "| Data Store | Isolation Mechanism | Finding |\n"
        "|---|---|---|\n"
        "| db | RLS | SR-1 |\n"
    )
    rep = vr.Report(_report_with_subsection("Tenancy Model", body))
    rep.check_tenancy_model_table()
    if not rep.errors:
        failures.append("missing Negative Test Result produced no error")
    else:
        joined = " ".join(rep.errors)
        if "| Data Store | Isolation Mechanism | Negative Test Result | Finding |" \
                not in joined:
            failures.append(
                "tenancy error does not quote the canonical contract: "
                f"{rep.errors}")
        if "Tenant Isolation Result" in joined:
            failures.append(
                f"tenancy error still quotes stale 'Tenant Isolation Result': "
                f"{rep.errors}")
    # No table -> warn quotes the canonical contract, not the stale one.
    rep = vr.Report(_report_with_subsection("Tenancy Model", "prose only"))
    rep.check_tenancy_model_table()
    if rep.errors:
        failures.append(f"no-table tenancy case should warn, got errors: {rep.errors}")
    if not any("Negative Test Result" in w for w in rep.warnings):
        failures.append(
            f"no-table tenancy warning misses canonical contract: {rep.warnings}")
    if any("Tenant Isolation Result" in w for w in rep.warnings):
        failures.append(
            f"no-table tenancy warning quotes stale contract: {rep.warnings}")
    return failures


# ---------------------------------------------------------------------------
# D6 -- null terminal_asset_id legal with terminal_data_class
# ---------------------------------------------------------------------------

def test_d6_terminal_asset_id_null_semantics() -> list[str]:
    failures = []
    findings = {"findings": [{"id": "SR-aaa111"}]}
    graph = {"assets": [{"id": "asset:db"}]}

    def run(ap):
        rep = vr.Report("x")
        vr.check_attack_paths_integrity(
            {**findings, "attack_paths": [ap]}, graph, rep)
        return rep.errors

    base = {
        "id": "AP-972e20b686",
        "actor": "ci_principal",
        "steps": [{"finding_id": "SR-aaa111"}],
        "blast_radius": "x",
        "cheapest_break": {},
    }
    # null terminal + data class -> legal
    errors = run({**base, "terminal_asset_id": None,
                  "terminal_data_class": "Credentials"})
    if errors:
        failures.append(
            f"null terminal with terminal_data_class errored: {errors}")
    # null terminal + no data class -> error
    errors = run({**base, "terminal_asset_id": None})
    if not any("terminal_data_class" in e or "terminal_asset_id" in e
               for e in errors):
        failures.append(
            "null terminal without terminal_data_class produced no error")
    # non-null terminal missing from assets[] -> still an error
    errors = run({**base, "terminal_asset_id": "asset:ghost"})
    if not any("asset:ghost" in e for e in errors):
        failures.append(f"dangling terminal not flagged: {errors}")
    # valid terminal -> clean
    errors = run({**base, "terminal_asset_id": "asset:db"})
    if errors:
        failures.append(f"valid terminal errored: {errors}")
    # no arch-graph supplied: null+data_class still legal; null+none still errors
    rep = vr.Report("x")
    vr.check_attack_paths_integrity(
        {**findings, "attack_paths": [
            {**base, "terminal_asset_id": None, "terminal_data_class": "C"}]},
        None, rep)
    if rep.errors:
        failures.append(f"no-graph null+class errored: {rep.errors}")
    rep = vr.Report("x")
    vr.check_attack_paths_integrity(
        {**findings, "attack_paths": [{**base, "terminal_asset_id": None}]},
        None, rep)
    if not rep.errors:
        failures.append("no-graph null terminal without class produced no error")
    return failures


# ---------------------------------------------------------------------------
# D5 -- rationale.asset_id contradicting no-asset impact prose -> warn
# ---------------------------------------------------------------------------

def test_d5_asset_id_vs_prose() -> list[str]:
    failures = []
    findings = {
        "findings": [
            _finding("SR-9024a063c6", rationale={
                "likelihood": "x" * 25,
                "impact": "No modeled data asset is affected by this defect.",
                "asset_id": "asset:user-auth-material"}),
            _finding("SR-37d20ea523", rationale={
                "likelihood": "x" * 25,
                "impact": "asset_id is null -- a pure availability defect.",
                "asset_id": "asset:docs"}),
            _finding("SR-cccccccccc", rationale={
                "likelihood": "x" * 25,
                "impact": "Exposes the credential store to tenant users.",
                "asset_id": "asset:cred-store"}),
            _finding("SR-dddddddddd", rationale={
                "likelihood": "x" * 25,
                "impact": "No modeled data asset is affected.",
                "asset_id": None}),
        ]
    }
    rep = vr.Report("x")
    vr.check_rationale_asset_consistency(findings, rep)
    if rep.errors:
        failures.append(f"D5 must warn, not error: {rep.errors}")
    hit = [w for w in rep.warnings if "SR-9024a063c6" in w]
    if not hit:
        failures.append(f"no-asset prose + asset_id not flagged: {rep.warnings}")
    if not any("SR-37d20ea523" in w for w in rep.warnings):
        failures.append(f"'asset_id is null' prose not flagged: {rep.warnings}")
    if any("SR-cccccccccc" in w or "SR-dddddddddd" in w for w in rep.warnings):
        failures.append(
            f"consistent findings wrongly flagged: {rep.warnings}")
    return failures


# ---------------------------------------------------------------------------
# D11 -- violated flow_check without finding_id/evidence is a manifest error
# ---------------------------------------------------------------------------

def test_d11_violated_without_evidence_errors() -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        work = _work_dir(Path(td), {"sharedlibraries": ["comp-a"]})
        manifest = {
            "flow_checks": [
                {"flow_id": "F1", "property": "sibling-revocation",
                 "disposition": "violated"},
                {"flow_id": "F2", "property": "secret-in-url",
                 "disposition": "violated", "finding_id": "SR-PENDING-1"},
                {"flow_id": "F1", "property": "atomic-single-use",
                 "disposition": "verified"},
            ],
        }
        _write_group(work, "sharedlibraries", manifest)
        result = vg.verify(work, None)
        if result["ok"]:
            failures.append("violated-without-evidence did not fail verify")
        if not any("violated" in e for e in result["manifest_errors"]):
            failures.append(
                "violated row not reported in manifest_errors: "
                f"{result['manifest_errors']}")
        # evidence also satisfies the link requirement
        work2 = _work_dir(Path(td) / "w2", {"g": ["c"]})
        _write_group(work2, "g", {
            "flow_checks": [
                {"flow_id": "F1", "property": "p", "disposition": "violated",
                 "evidence": "src/x.py:10"}],
        })
        result2 = vg.verify(work2, None)
        if any("violated" in e for e in result2["manifest_errors"]):
            failures.append(
                f"violated+evidence wrongly errored: {result2['manifest_errors']}")
    return failures


# ---------------------------------------------------------------------------
# D12 -- recommendation coverage incl. recommendation_gaps[]
# ---------------------------------------------------------------------------

def test_d12_recommendation_gaps() -> list[str]:
    failures = []
    rec_section = "## So What? — Recommendations\n\n" \
        "### Priority Actions\n\n1. **Fix** — retires `SR-aaa111`.\n\n" \
        "## Appendix\n\nx\n"

    def run(findings, threat):
        rep = vr.Report(rec_section)
        vr.check_recommendations(rec_section, threat, {"findings": findings}, rep)
        return rep.errors, rep.warnings

    # uncovered Critical with a declared gap -> no error
    errors, warnings = run(
        [_finding("SR-aaa111"), _finding("SR-bbb222", "Critical")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111"]}],
         "recommendations_total": 1,
         "recommendation_gaps": [
             {"finding_id": "SR-bbb222", "reason": "mitigation is complete"}]},
    )
    if errors:
        failures.append(f"declared Critical gap still errored: {errors}")
    # uncovered Medium with a declared gap -> no warning
    errors, warnings = run(
        [_finding("SR-aaa111"), _finding("SR-mmm777", "Medium")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111"]}],
         "recommendations_total": 1,
         "recommendation_gaps": [
             {"finding_id": "SR-mmm777", "reason": "accepted as-is"}]},
    )
    if errors or any("SR-mmm777" in w for w in warnings):
        failures.append(
            f"declared Medium gap still flagged: {errors} {warnings}")
    # undeclared Medium still warns
    errors, warnings = run(
        [_finding("SR-aaa111"), _finding("SR-mmm777", "Medium")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111"]}],
         "recommendations_total": 1},
    )
    if not any("SR-mmm777" in w for w in warnings):
        failures.append("undeclared Medium gap did not warn")
    # dangling gap finding_id -> error
    errors, _ = run(
        [_finding("SR-aaa111")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111"]}],
         "recommendations_total": 1,
         "recommendation_gaps": [{"finding_id": "SR-ghost", "reason": "x"}]},
    )
    if not any("SR-ghost" in e for e in errors):
        failures.append(f"dangling gap id not flagged: {errors}")
    # gap without a reason -> warn
    errors, warnings = run(
        [_finding("SR-aaa111"), _finding("SR-bbb222", "Critical")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111"]}],
         "recommendations_total": 1,
         "recommendation_gaps": [{"finding_id": "SR-bbb222"}]},
    )
    if errors:
        failures.append(f"reason-less gap errored instead of warned: {errors}")
    if not any("reason" in w for w in warnings):
        failures.append(f"reason-less gap did not warn: {warnings}")
    # manifest recommendations[].finding_ids also count as coverage
    errors, _ = run(
        [_finding("SR-aaa111"), _finding("SR-bbb222", "Critical")],
        {"recommendations": [{"kind": "priority", "summary": "x",
                              "finding_ids": ["SR-aaa111", "SR-bbb222"]}],
         "recommendations_total": 1},
    )
    if any("SR-bbb222" in e for e in errors):
        failures.append(
            f"manifest-named finding counted uncovered: {errors}")
    return failures


# ---------------------------------------------------------------------------
# D13 -- signal_disposition[] coverage by key
# ---------------------------------------------------------------------------

def test_d13_signal_coverage_by_key() -> list[str]:
    failures = []
    facts = {
        "secret_candidates": [
            {"file": "src/app.py", "line": 12, "confidence": "high"},
            {"file": "cfg/.env", "line": 3, "confidence": "high"},
        ],
        "high_risk_code_patterns": [
            {"file": "src/util.py", "line": 40, "pattern": "eval"}],
        "iac_exposure_keys": [
            {"file": "deploy/main.tf", "line": 7, "pattern": "public"}],
        "runtime_security_settings": [
            {"file": "vite.config.ts", "line": 9, "setting": "cors"}],
    }

    def run(threat):
        rep = vr.Report("x")
        vr.check_signal_disposition(facts, threat, rep)
        return rep.errors, rep.warnings

    # no signal_disposition at all -> warn per uncovered signal (or a
    # class-level warning naming them); either way the keys must be visible
    errors, warnings = run({})
    if errors:
        failures.append(f"missing signal_disposition must warn, got errors: {errors}")
    joined = " ".join(warnings)
    for key in ("src/app.py:12", "cfg/.env:3", "src/util.py:40",
                "deploy/main.tf:7", "vite.config.ts:9"):
        if key not in joined:
            failures.append(f"uncovered signal {key} not surfaced: {warnings}")
    # fully dispositioned -> clean
    rows = [
        {"signal_class": "secret-candidate", "signal_key": "src/app.py:12",
         "disposition": "finding", "ref": "SR-PENDING-1"},
        {"signal_class": "secret-candidate", "signal_key": "cfg/.env:3",
         "disposition": "cleared", "reason": "test fixture"},
        {"signal_class": "code-pattern", "signal_key": "src/util.py:40",
         "disposition": "candidate", "ref": "DC-1"},
        {"signal_class": "iac-key", "signal_key": "deploy/main.tf:7",
         "disposition": "deferred", "reason": "out of scope"},
        {"signal_class": "runtime-setting",
         "signal_key": "vite.config.ts:9",
         "disposition": "cleared", "reason": "dev-only"},
    ]
    errors, warnings = run({"signal_disposition": rows})
    if errors or warnings:
        failures.append(f"fully dispositioned signals flagged: {errors} {warnings}")
    # invalid disposition -> error; cleared without reason -> warn
    errors, warnings = run({"signal_disposition": rows[:1] + [
        {"signal_class": "secret-candidate", "signal_key": "cfg/.env:3",
         "disposition": "bogus"},
        {"signal_class": "code-pattern", "signal_key": "src/util.py:40",
         "disposition": "cleared"},
        rows[3], rows[4],
    ]})
    if not any("bogus" in e for e in errors):
        failures.append(f"invalid disposition not errored: {errors}")
    if not any("reason" in w and "src/util.py:40" in w for w in warnings):
        failures.append(f"cleared-without-reason did not warn: {warnings}")
    # signal_disposition not a list -> error
    errors, _ = run({"signal_disposition": "nope"})
    if not any("not a list" in e for e in errors):
        failures.append(f"non-list signal_disposition not errored: {errors}")
    return failures


# ---------------------------------------------------------------------------
# D15 -- authored count claims vs manifest
# ---------------------------------------------------------------------------

def test_d15_authored_count_claims() -> list[str]:
    failures = []
    findings = {"findings": [
        _finding("SR-111", inferred=True), _finding("SR-222", inferred=True)]}
    threat = {"inferred_findings": ["SR-111", "SR-222"],
              "citations_verified": 40, "citations_unsupported": 2}

    def run(text, threat_arg=threat, findings_arg=findings):
        rep = vr.Report(text)
        vr.check_authored_count_claims(text, threat_arg, findings_arg, rep)
        return rep.errors

    # authored claim contradicting the register -> error
    errors = run("Verification bounds: 1 finding left Inferred, not confirmed.\n")
    if not any("Inferred" in e or "inferred" in e for e in errors):
        failures.append(f"drifted inferred count not flagged: {errors}")
    # matching claim -> clean
    errors = run("Verification bounds: 2 findings left Inferred, not confirmed.\n")
    if errors:
        failures.append(f"matching inferred claim errored: {errors}")
    # authored citations claim drift -> error
    errors = run("Threat Model QA left 3 citations unsupported.\n")
    if not any("citation" in e.lower() for e in errors):
        failures.append(f"drifted citation count not flagged: {errors}")
    # mechanical fragment owns the statement -> never flagged
    errors = run(
        "**Inferred findings.** 2 findings in the register remain(s) "
        "`Inferred, not confirmed` — rendered from the register.\n\n"
        "**Citation verification.** Threat Model QA recorded 40 citation(s) "
        "verified and 2 unsupported.\n")
    if errors:
        failures.append(f"mechanical fragment lines flagged: {errors}")
    # no manifest data -> skip (nothing to reconcile against)
    errors = run("1 finding left Inferred.\n", {}, None)
    if errors:
        failures.append(f"claim flagged without any manifest data: {errors}")
    return failures


# ---------------------------------------------------------------------------
# D17 -- acknowledged warnings
# ---------------------------------------------------------------------------

def test_d17_acknowledged_warnings() -> list[str]:
    failures = []
    rep = vr.Report("x")
    rep.warn("repo-facts.json contains 2 secret candidate(s) not referenced",
             cls="signal-disposition-coverage", key="secret-candidate:src/a.py:1")
    rep.warn("defect families declared 'not-swept': x",
             cls="sweep-disposition", key="x")
    rep.warn("a plain unclassified warning")
    rep.error("a hard error stays")

    with tempfile.TemporaryDirectory() as td:
        ack = Path(td) / "acknowledged-warnings.json"
        ack.write_text(json.dumps({
            "version": 1,
            "warnings": [
                {"class": "signal-disposition-coverage",
                 "fingerprint": "secret-candidate:src/a.py:1",
                 "reason": "test fixture, cleared"},
                {"class": "sweep-disposition", "fingerprint": "*",
                 "reason": "all declared not-swept families accepted"},
            ],
        }), encoding="utf-8")
        vr.apply_acknowledged_warnings(rep, ack)

        if len(rep.warnings) != 1 or "plain unclassified" not in rep.warnings[0]:
            failures.append(
                f"unexpected warnings survived: {rep.warnings}")
        if len(rep.notes) != 2:
            failures.append(f"expected 2 notes, got: {rep.notes}")
        if not all("acknowledged" in n for n in rep.notes):
            failures.append(f"notes lack provenance: {rep.notes}")
        if len(rep.errors) != 1:
            failures.append("error must never be downgraded")

        # malformed ack file -> warn, nothing downgraded
        rep2 = vr.Report("x")
        rep2.warn("keep me", cls="sweep-disposition", key="x")
        bad = Path(td) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        vr.apply_acknowledged_warnings(rep2, bad)
        if "keep me" not in rep2.warnings:
            failures.append("malformed ack file downgraded a warning")
        if not rep2.warnings or not any(
                "acknowledged-warnings" in w or "acknowledged" in w
                for w in rep2.warnings):
            failures.append("malformed ack file did not warn")

        # missing file -> silent no-op
        rep3 = vr.Report("x")
        rep3.warn("stay")
        vr.apply_acknowledged_warnings(rep3, Path(td) / "absent.json")
        if rep3.warnings != ["stay"] or rep3.notes:
            failures.append("missing ack file was not a no-op")
    return failures


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    failures = []
    for test in (
            test_d7_inventory_error_quotes_canonical_contract,
            test_d7_tenancy_error_quotes_canonical_contract,
            test_d6_terminal_asset_id_null_semantics,
            test_d5_asset_id_vs_prose,
            test_d11_violated_without_evidence_errors,
            test_d12_recommendation_gaps,
            test_d13_signal_coverage_by_key,
            test_d15_authored_count_claims,
            test_d17_acknowledged_warnings,
    ):
        for failure in test():
            failures.append(f"{test.__name__}: {failure}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_validator_gates_94.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
