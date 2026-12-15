#!/usr/bin/env python3
r"""Aggregate regression suite for the run-b768cb84 defect report (spec #87).

Each spec-87 ticket landed its fix with focused unit tests; this file
re-composes those fixtures so a single run exercises every D-item the
spec closed (defect list: research report
plugin-defect-report-b768cb84.md — a local research artifact; spec #87
is the durable reference):

- D1  -- ``secret_mask.mask_text``: the ``ado_password`` value class
  cannot eat a closing backtick/pipe (secrets-table rows keep their pipe
  count) and masking is idempotent over ``<redacted:*>`` spans.
- D2/D10/D3 -- ``qa_consolidate_findings.py`` merges per-group
  ``flow_checks[]``/``sweep_disposition[]`` into the consolidated
  manifest with ``flow_id`` canonicalized; the single-group fast path
  canonicalizes identically; late-merged pending ids still remap at
  assembly.
- D4  -- ``findings_state.py`` strips dropped ``supersedes`` hints
  (self-loops and 2-cycles) from the emitted field while honored hints
  survive.
- D5  -- the validator warns when a non-null ``rationale.asset_id``
  contradicts no-asset impact prose.
- D6  -- ``terminal_asset_id: null`` is legal when ``terminal_data_class``
  carries the destination, and public publishing surfaces get a fallback
  asset to bind.
- D7  -- canonical inventory/tenancy columns enforced and quoted at both
  gates (``verify_manifest.py`` post-discovery and ``validate_report.py``).
- D8  -- non-ASCII inside ```mermaid fences is repaired mechanically at
  the post-discovery gate, in place, idempotently.
- D9  -- candidate ``confidence`` is pinned to the taxonomy enum and
  ``question_to_verify`` is required on unpromoted candidates.
- D11 -- a ``violated`` ``flow_checks[]`` row with no
  ``finding_id``/``evidence`` errors at group verify, wired to one group
  retry then degrade.
- D12 -- recommendation coverage by key, including declared
  ``recommendation_gaps[]``.
- D13 -- ``signal_disposition[]`` coverage by key plus the mechanical
  multi-group merge.
- D14 -- an MFE/shared-runtime repo-facts signal forces the contract stub
  heading (mechanically under ``--repair``).
- D15 -- inferred-findings/citation counts render as mechanical
  fragments; authored count claims are cross-checked.
- D16 -- the remediate action carries the per-field authoritative-source
  table.
- D17 -- ``acknowledged-warnings.json`` downgrades matched warnings to
  notes; ``notes_for_appendix[]`` reaches the driver's notes feed.
- D18 -- ``persist_subagent_output.py`` masks ``.md`` prose at write;
  JSON stays verbatim for citation fidelity.

Driver wiring (discovery contract redrive, generalized group retry) is
re-run through the same harness ``test_sec_review_driver.py`` uses.

Usage
-----
    python tests/test_pipeline_defects_b768cb84.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
TESTS_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(TESTS_DIR))

import test_hardening_batch2 as hb2  # noqa: E402
import test_identify_assets as tia  # noqa: E402
import test_graph_population as tgp  # noqa: E402
import test_report_assembly_integrity as rai  # noqa: E402
import test_report_validation_counts as rvc  # noqa: E402
import test_sec_review_driver as drv  # noqa: E402
import test_validator_gates_94 as t94  # noqa: E402
import test_verify_manifest as tvm  # noqa: E402
import test_findings_state as tfs  # noqa: E402


# ---------------------------------------------------------------------------
# harness adapters — the landed tests come in three shapes: assert-style
# callables, ``-> list[str]`` failure collectors, and unittest.TestCase
# methods. Each adapter returns a list of failure strings.
# ---------------------------------------------------------------------------

def _assertions(fn) -> list[str]:
    """Run an assert-style landed test; empty list means pass."""
    try:
        fn()
        return []
    except Exception as exc:  # noqa: BLE001
        return [f"{fn.__module__}.{fn.__name__}: {exc!r}"]


def _collector(fn, *args) -> list[str]:
    """Run a landed ``-> list[str]`` test; its list IS the failures."""
    try:
        return [f"{fn.__module__}.{fn.__name__}: {f}" for f in fn(*args)]
    except Exception as exc:  # noqa: BLE001
        return [f"{fn.__module__}.{fn.__name__}: raised {exc!r}"]


def _cases(cls: type[unittest.TestCase], *methods: str) -> list[str]:
    """Run selected methods of a landed TestCase via unittest machinery
    (setUp/tearDown honored); return one string per failure/error."""
    failures = []
    for method in methods:
        result = unittest.TestResult()
        cls(method).run(result)
        for _, tb in list(result.failures) + list(result.errors):
            last = [ln for ln in tb.strip().splitlines() if ln.strip()][-1]
            failures.append(f"{cls.__name__}.{method}: {last}")
    return failures


# ---------------------------------------------------------------------------
# D1 -- mask table-row integrity + idempotence (ticket #92)
# ---------------------------------------------------------------------------

def test_d1_mask_table_row_and_idempotence() -> list[str]:
    # A `Password=...` span inside a code-span table cell must not swallow
    # the closing backtick (row pipe count survives), and a second pass
    # over <redacted:*> output must be a no-op.
    return (
        _assertions(hb2.test_mask_text_ado_password_table_row)
        + _assertions(hb2.test_mask_text_idempotent)
    )


# ---------------------------------------------------------------------------
# D2/D10/D3 -- consolidated manifest merge + canonical flow_id (tickets #89/#93)
# ---------------------------------------------------------------------------

def test_d2_d3_d10_consolidated_manifest_merge(tmp: Path) -> list[str]:
    del tmp  # fixtures are self-contained
    failures = _cases(
        tgp.TestQAConsolidate,
        "test_multi_group_manifest_merge",
        "test_single_group_manifest_inherits_canonicalized",
    )
    # Late-merged rows carrying SR-PENDING-*/AP-PENDING-* refs still close
    # at assembly — the placeholder class D2's merge would otherwise ship.
    with tempfile.TemporaryDirectory() as td:
        failures += _collector(rai.test_late_merged_pending_ids, Path(td))
    return failures


# ---------------------------------------------------------------------------
# D4 -- supersedes self-loops / 2-cycles stripped from the emitted field (#90)
# ---------------------------------------------------------------------------

def test_d4_supersedes_field_stripped(tmp: Path) -> list[str]:
    failures = []
    run1_dir = tmp / "run1"
    run1_dir.mkdir()
    # Run 1: three findings -> three stable ids.
    rc, run1, err = tfs._run({"findings": [
        tfs._finding("SR-PENDING-a", anchor="src/alpha.cs:10"),
        tfs._finding("SR-PENDING-b", anchor="src/beta.cs:20"),
        tfs._finding("SR-PENDING-c", anchor="src/gamma.cs:30"),
    ]}, run1_dir, [])
    if rc != 0:
        return [f"run-1 findings_state failed: {err}"]
    by_anchor = {f["evidence"][0]["reference"]: f["id"]
                 for f in run1["findings"]}
    id_a, id_b, id_c = (by_anchor["src/alpha.cs:10"],
                        by_anchor["src/beta.cs:20"],
                        by_anchor["src/gamma.cs:30"])
    previous = run1_dir / "previous.json"
    previous.write_text(json.dumps(run1), encoding="utf-8")

    # Run 2: alpha and beta persist (same anchors -> same stable ids).
    # alpha names its own id (self-loop) AND id_c (honored — gamma is gone
    # from the current register); beta names id_a (a live current id —
    # the cross edge of a would-be 2-cycle).
    run2_dir = tmp / "run2"
    run2_dir.mkdir()
    rc, run2, err = tfs._run({"findings": [
        tfs._finding("SR-PENDING-a2", anchor="src/alpha.cs:10",
                     extra={"supersedes": [id_a, id_c]}),
        tfs._finding("SR-PENDING-b2", anchor="src/beta.cs:20",
                     extra={"supersedes": [id_a]}),
    ]}, run2_dir, ["--previous", str(previous)])
    if rc != 0:
        return [f"run-2 findings_state failed: {err}"]
    emitted = {f["id"]: f for f in run2.get("findings", [])}
    a, b = emitted.get(id_a), emitted.get(id_b)
    if a is None or b is None:
        return [f"persisting findings missing: {list(emitted)}"]
    # D4: the self-loop is stripped; the honored prior-run hint survives.
    if a.get("supersedes") != [id_c]:
        failures.append(
            f"self-loop must be stripped, honored hint kept — got "
            f"{a.get('supersedes')!r}, want [{id_c!r}]")
    # D4: beta's edge into the live register (2-cycle half) is stripped.
    if b.get("supersedes"):
        failures.append(
            f"edge into the live register must be stripped — got "
            f"{b.get('supersedes')!r}")
    # The honored hint still dispositions the absent prior finding.
    resolved = {f["id"]: f for f in run2.get("resolved_findings", [])}
    if resolved.get(id_c, {}).get("resolution_kind") != "superseded" \
            or resolved.get(id_c, {}).get("superseded_by") != id_a:
        failures.append(
            f"honored hint must still supersede {id_c}: "
            f"{resolved.get(id_c)!r}")
    return failures


# ---------------------------------------------------------------------------
# D5 -- rationale.asset_id vs no-asset prose (ticket #94)
# ---------------------------------------------------------------------------

def test_d5_asset_id_vs_prose() -> list[str]:
    return _collector(t94.test_d5_asset_id_vs_prose)


# ---------------------------------------------------------------------------
# D6 -- legal null terminal_asset_id + publishing-surface assets (#91/#94)
# ---------------------------------------------------------------------------

def test_d6_terminal_null_and_publishing_assets() -> list[str]:
    return (
        _collector(t94.test_d6_terminal_asset_id_null_semantics)
        + _cases(tia.TestIdentifyAssets,
                 "test_publishing_surface_fallback",
                 "test_declared_asset_anchors_to_component_node",
                 "test_component_without_publish_edge_gets_no_asset")
    )


# ---------------------------------------------------------------------------
# D7 -- canonical table columns at both gates (tickets #91/#94)
# ---------------------------------------------------------------------------

def test_d7_canonical_table_columns() -> list[str]:
    return (
        _collector(t94.test_d7_inventory_error_quotes_canonical_contract)
        + _collector(t94.test_d7_tenancy_error_quotes_canonical_contract)
        + _cases(tvm.TestSectionContracts,
                 "test_inventory_table_missing_surface_column",
                 "test_tenancy_table_stale_header",
                 "test_missing_required_heading_errors")
    )


# ---------------------------------------------------------------------------
# D8 -- mermaid ASCII repair at the post-discovery gate (ticket #91)
# ---------------------------------------------------------------------------

def test_d8_mermaid_ascii_repair() -> list[str]:
    return _cases(
        tvm.TestMermaidAscii,
        "test_repair_rewrites_mermaid_only",
        "test_nonrepair_reports_error",
        "test_repair_is_idempotent",
    )


# ---------------------------------------------------------------------------
# D9 -- candidate confidence enum + question_to_verify (ticket #91)
# ---------------------------------------------------------------------------

def test_d9_candidate_schema() -> list[str]:
    return _cases(
        tvm.TestCandidateSchema,
        "test_serialized_none_confidence_rejected",
        "test_signal_label_confidence_rejected",
        "test_valid_confidence_enum_accepted",
        "test_question_to_verify_required_on_unpromoted",
        "test_promoted_candidate_needs_no_question",
    )


# ---------------------------------------------------------------------------
# D11 -- violated-without-evidence error + generalized retry (#94/#95)
# ---------------------------------------------------------------------------

def test_d11_violated_gate_and_group_retry() -> list[str]:
    return (
        _collector(t94.test_d11_violated_without_evidence_errors)
        + _assertions(drv.test_group_manifest_defect_retried_then_degraded)
        + _assertions(drv.test_group_manifest_defect_retry_resolved)
    )


# ---------------------------------------------------------------------------
# D12 -- recommendation coverage incl. recommendation_gaps[] (tickets #93/#94)
# ---------------------------------------------------------------------------

def test_d12_recommendation_gaps() -> list[str]:
    return _collector(t94.test_d12_recommendation_gaps)


# ---------------------------------------------------------------------------
# D13 -- signal_disposition[] coverage by key + merge (tickets #93/#94)
# ---------------------------------------------------------------------------

def test_d13_signal_disposition() -> list[str]:
    return (
        _collector(t94.test_d13_signal_coverage_by_key)
        + _cases(tgp.TestQAConsolidate,
                 "test_multi_group_signal_disposition_merge")
    )


# ---------------------------------------------------------------------------
# D14 -- MFE-heading stub/check, plus the contract-redrive wiring (#91/#95)
# ---------------------------------------------------------------------------

def test_d14_mfe_heading_and_contract_redrive() -> list[str]:
    return (
        _cases(tvm.TestSignalStubInsertion,
               "test_mfe_signal_inserts_stub",
               "test_mfe_signal_without_repair_errors",
               "test_no_signal_no_stub",
               "test_mfe_alias_heading_satisfies_signal")
        + _assertions(drv.test_discovery_contract_failure_redrive)
        + _assertions(drv.test_discovery_contract_failure_redrive_recovers)
    )


# ---------------------------------------------------------------------------
# D15 -- mechanical counts + authored-count contradiction check (#89/#94)
# ---------------------------------------------------------------------------

def test_d15_mechanical_counts(tmp: Path) -> list[str]:
    failures = _collector(t94.test_d15_authored_count_claims)
    with tempfile.TemporaryDirectory() as td:
        failures += _collector(
            rai.test_assurance_fragments_mechanical_counts, Path(td))
    return failures


# ---------------------------------------------------------------------------
# D16 -- remediate authority table (ticket #95); the same driver test also
# exercises the D17 notes_for_appendix channel end to end.
# ---------------------------------------------------------------------------

def test_d16_remediate_authority_table() -> list[str]:
    return _assertions(drv.test_remediate_authority_table_and_notes_channel)


# ---------------------------------------------------------------------------
# D17 -- acknowledged-warnings downgrade + notes_for_appendix (#94/#95)
# ---------------------------------------------------------------------------

def test_d17_acknowledged_warnings() -> list[str]:
    # The notes_for_appendix[] channel is covered end-to-end by the D16
    # driver test above; here the waiver file semantics.
    return _collector(t94.test_d17_acknowledged_warnings)


# ---------------------------------------------------------------------------
# D18 -- mask at write (ticket #92)
# ---------------------------------------------------------------------------

def test_d18_mask_at_write(tmp: Path) -> list[str]:
    del tmp  # the landed fixture allocates its own tempdir
    with tempfile.TemporaryDirectory() as td:
        return _collector(rvc.test_persist_masks_md_secrets, Path(td))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    tmp_tests = [
        test_d2_d3_d10_consolidated_manifest_merge,
        test_d4_supersedes_field_stripped,
        test_d15_mechanical_counts,
        test_d18_mask_at_write,
    ]
    plain_tests = [
        test_d1_mask_table_row_and_idempotence,
        test_d5_asset_id_vs_prose,
        test_d6_terminal_null_and_publishing_assets,
        test_d7_canonical_table_columns,
        test_d8_mermaid_ascii_repair,
        test_d9_candidate_schema,
        test_d11_violated_gate_and_group_retry,
        test_d12_recommendation_gaps,
        test_d13_signal_disposition,
        test_d14_mfe_heading_and_contract_redrive,
        test_d16_remediate_authority_table,
        test_d17_acknowledged_warnings,
    ]

    failures = []
    for test in plain_tests:
        failures += test()
    for test in tmp_tests:
        with tempfile.TemporaryDirectory() as td:
            failures += test(Path(td))

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_pipeline_defects_b768cb84.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
