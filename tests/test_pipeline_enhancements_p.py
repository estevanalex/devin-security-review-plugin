#!/usr/bin/env python3
r"""Aggregate regression suite for spec #88 — diagram & accuracy enhancements
P1–P10 (v0.11.0).

Each spec-88 ticket landed its change with focused unit tests; this file
re-composes those fixtures so a single run exercises every P-item the spec
adopted (spec #88 is the durable reference; the adopted scope is the delta
of research/devin-plugin-diagram-proposal.md against 0.10.x):

- P1  -- edge ``finding_ids[]``/``evidence[]`` annotations carried by
  ``merge_threat_graph_annotations.py``; the schema check rejects an edge
  with no evidence or an unknown control class (ticket #98).
- P2  -- ``deployable-units.json`` wired into ``arch-graph.json``
  (deployable nodes, compose service -> service/datastore/egress edge
  projection, ``replicas: 0``/``profiles:`` default-deployment signals)
  and ``render_dfd.py``'s projection drawing every compose service with
  its edges (tickets #98/#103). The compose-services eval corpus proves
  the chain end to end (ticket #107).
- P3/P4 -- one canonical visual grammar: control-class -> edge style +
  ``[OK|PART|UNVER|ABSENT]`` tag, finding id on every non-OK edge, legend
  under each figure, numbered ``Z<n>`` trust zones, ASCII-only labels;
  ``mermaid-conventions.md`` carries the same grammar for subagent-drawn
  flow diagrams incl. ``sequenceDiagram`` + ``autonumber`` (tickets #103/#104).
- P5  -- ``attack_paths[]`` card fields (``preconditions``,
  ``attack_technique``, per-step rating, ``detection``,
  ``default_deployed``) authored by QA, populated mechanically where a
  signal exists, and rendered on the per-path cards with never-truncated
  titles (tickets #102/#104).
- P6  -- the combined attack graph: one deterministic union renderer,
  nodes deduplicated by finding id, choke points labelled by path count
  (ticket #105).
- P7  -- fact gates on the adopted subset: stated-count reconciliation,
  rendered-diagram-edge <-> graph-edge consistency for the deterministic
  figures, and Dockerfile-``USER``/proxy-header claim gates backed by the
  keyed repo-facts extractors (tickets #101/#106).
- P8  -- ``not assessed`` roll-up column: a finding with no
  ``risk_after_mitigation`` never counts as residual High (ticket #99).
- P9  -- mermaid render check: structural lint inside
  ``validate_report.py`` (stdlib-only, ships) plus the dev-only
  ``mermaid-cli`` render harness in ``tests/`` that skips gracefully
  without npx/network (ticket #106).
- P10 -- publication guard residual: the CONFIDENTIAL marker spliced into
  the report header at assembly, and preflight warnings for git-tracked
  or docs-site report paths (ticket #100).

Usage
-----
    python tests/test_pipeline_enhancements_p.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "plugin" / "scripts"
TESTS_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(TESTS_DIR))

import test_attack_path_card_fields as apcf  # noqa: E402
import test_compose_corpus as tcc  # noqa: E402
import test_deployable_graph_wiring as dgw  # noqa: E402
import test_derive_units as tdu  # noqa: E402
import test_dfd_visual_grammar as dvg  # noqa: E402
import test_fact_claim_gates as fcg  # noqa: E402
import test_merge_threat_graph_annotations as mtga  # noqa: E402
import test_mermaid_lint as mlint  # noqa: E402
import test_mermaid_render as mren  # noqa: E402
import test_publication_guard as tpg  # noqa: E402
import test_render_attack_graph as rag  # noqa: E402
import test_render_attack_paths as rap  # noqa: E402
import test_rendered_edge_consistency as rec  # noqa: E402
import test_repo_facts_signals as rfs  # noqa: E402
import test_residual_risk_rollup as rrr  # noqa: E402

MERMAID_CONVENTIONS = (
    REPO_ROOT / "plugin" / "references" / "dfd" / "mermaid-conventions.md")


# ---------------------------------------------------------------------------
# harness adapters — the landed tests come in three shapes: assert-style
# callables, ``-> list[str]`` failure collectors, and unittest.TestCase
# methods; plus ``main()`` runners for the monolithic suites. Each adapter
# returns a list of failure strings.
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


def _main(mod) -> list[str]:
    """Run a monolithic landed suite's ``main()``; nonzero rc is a failure."""
    try:
        rc = mod.main()
        return [] if rc == 0 else [f"{mod.__name__}.main(): exit {rc}"]
    except Exception as exc:  # noqa: BLE001
        return [f"{mod.__name__}.main(): raised {exc!r}"]


# ---------------------------------------------------------------------------
# P1 -- edge finding_ids[]/evidence[] annotations (ticket #98)
# ---------------------------------------------------------------------------

def test_p1_edge_finding_annotations() -> list[str]:
    # merge_threat_graph_annotations is a monolithic suite: its cases cover
    # edge finding_ids[]/control/boundary_class merge, the no-evidence and
    # unknown-control-class rejections, and dangling-annotation drops.
    return _main(mtga)


# ---------------------------------------------------------------------------
# P2 -- deployable units -> arch-graph -> render_dfd (tickets #98/#103/#107)
# ---------------------------------------------------------------------------

def test_p2_deployable_wiring_and_projection() -> list[str]:
    return (
        _assertions(dgw.test_compose_repo_projects_deployables_and_runtime_edges)
        + _assertions(dgw.test_no_units_file_leaves_graph_unchanged)
        + _assertions(dgw.test_explicit_deployable_units_arg)
        + _assertions(dgw.test_stale_or_missing_units_is_fail_soft)
        + _assertions(tdu.test_compose_deployment_signals)
        + _assertions(tdu.test_scale_shorthand_counts_as_replicas)
        + _assertions(tdu.test_non_compose_units_carry_explicit_defaults)
        + _assertions(tdu.test_output_shape_fields_present)
    )


def test_p2_compose_corpus_end_to_end() -> list[str]:
    # The corpus ticket's own prove-the-chain suite: materialise ->
    # derive_units -> scout_repo -> render_dfd, plus the derived_units
    # producer and the evaluate.py scoring it enables.
    return (
        _assertions(tcc.test_derive_units_matches_expected)
        + _assertions(tcc.test_graph_and_render_draw_every_service)
        + _assertions(tcc.test_findings_state_populates_derived_units)
        + _assertions(tcc.test_evaluate_scores_expected_units)
    )


# ---------------------------------------------------------------------------
# P3/P4 -- one canonical visual grammar (tickets #103/#104)
# ---------------------------------------------------------------------------

def test_p3_p4_visual_grammar() -> list[str]:
    # dvg's monolithic suite enforces the grammar on the deterministic DFD
    # (tags, linkStyles, finding ids, numbered zones, legend, ASCII fold)
    # plus the marked report splice; the lint half (grammar tags legal,
    # sequenceDiagram autonumber) is exercised under P9 below.
    failures = _main(dvg)
    # The conventions doc carries the same grammar for subagent-drawn flow
    # diagrams -- a doc-code drift check, not prose.
    text = MERMAID_CONVENTIONS.read_text(encoding="utf-8")
    for token in ("[OK|PART|UNVER|ABSENT]", "autonumber", "sequenceDiagram"):
        if token not in text:
            failures.append(
                f"mermaid-conventions.md lost grammar token {token!r}")
    return failures


# ---------------------------------------------------------------------------
# P5 -- attack_paths[] card fields, authored + rendered (tickets #102/#104)
# ---------------------------------------------------------------------------

def test_p5_attack_path_cards() -> list[str]:
    return (
        _collector(apcf.test_schema_declares_card_fields)
        + _collector(apcf.test_default_deployed_signal_resolution)
        + _collector(apcf.test_consolidate_populates_default_deployed)
        + _collector(apcf.test_consolidate_remaps_detection_step_ref)
        + _collector(apcf.test_findings_state_remaps_detection_step_ref)
        + _collector(apcf.test_validator_rejects_malformed_card_fields)
        + _collector(apcf.test_validator_cross_checks_default_deployed_signal)
        + _main(rap)
    )


# ---------------------------------------------------------------------------
# P6 -- combined attack graph (ticket #105)
# ---------------------------------------------------------------------------

def test_p6_combined_attack_graph() -> list[str]:
    return _main(rag)


# ---------------------------------------------------------------------------
# P7 -- fact gates + keyed repo-facts extractors (tickets #101/#106)
# ---------------------------------------------------------------------------

def test_p7_repo_facts_extractors() -> list[str]:
    return (
        _cases(
            rfs.TestDockerfilesMissingUser,
            "test_single_stage_without_user_is_signalled",
            "test_single_stage_with_user_is_clean",
            "test_lowercase_user_directive_counts",
            "test_arg_indirect_user_counts",
            "test_multi_stage_user_only_in_builder_is_signalled",
            "test_multi_stage_user_in_final_stage_is_clean",
            "test_containerfile_is_covered",
            "test_commented_out_user_does_not_count",
        )
        + _cases(
            rfs.TestProxyHeaderSignals,
            "test_nginx_proxy_set_header_anchors",
            "test_uncategorized_conf_file_via_name_hint",
            "test_forwarded_marker_does_not_duplicate_x_forwarded_for",
            "test_compose_traefik_forwardedheaders",
            "test_settings_py_trusted_proxies_via_name_hint",
            "test_middleware_source_category",
            "test_iac_proxy_protocol",
            "test_docs_and_generated_output_are_not_scanned",
            "test_clean_repo_emits_empty_lists",
        )
    )


def test_p7_fact_gates_and_rendered_edge_consistency() -> list[str]:
    return (
        _collector(fcg.test_root_claim_contradicted_by_user_directive)
        + _collector(fcg.test_nonroot_claim_contradicted_by_missing_user)
        + _collector(fcg.test_consistent_root_claim_passes)
        + _collector(fcg.test_root_claim_on_unknown_container_file_warns)
        + _collector(fcg.test_proxy_absence_claim_contradicted)
        + _collector(fcg.test_proxy_presence_claim_verified_by_signal)
        + _collector(fcg.test_proxy_presence_claim_wrong_line_warns)
        + _collector(fcg.test_proxy_presence_claim_no_signal_warns)
        + _collector(fcg.test_phantom_missing_user_key_warns)
        + _collector(fcg.test_missing_repo_index_degrades_to_warning)
        + _collector(fcg.test_truncated_category_recovers_from_files)
        + _collector(fcg.test_no_findings_no_claims_is_quiet)
        + _collector(rec.test_dfd_consistent_passes)
        + _collector(rec.test_dfd_dropped_edge_errors)
        + _collector(rec.test_dfd_phantom_edge_errors)
        + _collector(rec.test_dfd_missing_block_warns_not_errors)
        + _collector(rec.test_ap_card_consistent_passes)
        + _collector(rec.test_ap_card_dropped_edge_errors)
        + _collector(rec.test_ap_card_phantom_edge_errors)
        + _collector(rec.test_union_graph_dropped_edge_errors)
        + _collector(rec.test_no_graph_no_findings_is_quiet)
    )


# ---------------------------------------------------------------------------
# P8 -- not-assessed roll-up column (ticket #99)
# ---------------------------------------------------------------------------

def test_p8_rollup_not_assessed_column() -> list[str]:
    return _main(rrr)


# ---------------------------------------------------------------------------
# P9 -- mermaid structural lint + dev render harness (ticket #106)
# ---------------------------------------------------------------------------

def test_p9_mermaid_checks() -> list[str]:
    failures = (
        _collector(mlint.test_missing_diagram_type_errors)
        + _collector(mlint.test_empty_block_errors)
        + _collector(mlint.test_good_flowchart_is_clean)
        + _collector(mlint.test_nonascii_label_in_generated_block_errors)
        + _collector(mlint.test_nonascii_label_in_authored_block_warns)
        + _collector(mlint.test_linkstyle_index_out_of_range_errors)
        + _collector(mlint.test_linkstyle_in_range_passes)
        + _collector(mlint.test_sequence_without_autonumber_warns)
        + _collector(mlint.test_sequence_with_autonumber_passes)
        + _collector(mlint.test_sequence_two_messages_no_autonumber_ok)
        + _collector(mlint.test_existing_checks_still_fire)
    )
    # The dev-only mermaid-cli harness skips cleanly without npx/network;
    # on a machine with both it renders the fixture blocks for real.
    failures += _main(mren)
    return failures


# ---------------------------------------------------------------------------
# P10 -- publication guard residual (ticket #100)
# ---------------------------------------------------------------------------

def test_p10_publication_guard() -> list[str]:
    return (
        _assertions(tpg.test_marker_inserted_under_title)
        + _assertions(tpg.test_marker_idempotent)
        + _assertions(tpg.test_marker_authored_variant_preserved)
        + _assertions(tpg.test_marker_missing_file)
        + _assertions(tpg.test_marker_no_title_prepends)
        + _assertions(tpg.test_find_publishable_reports_tracked)
        + _assertions(tpg.test_find_publishable_reports_docs_site_untracked)
        + _assertions(tpg.test_find_publishable_reports_dedup)
        + _assertions(tpg.test_find_publishable_reports_namespace_ignored)
        + _assertions(tpg.test_find_publishable_reports_clean)
        + _assertions(tpg.test_preflight_tracked_report_warns_not_fails)
        + _assertions(tpg.test_preflight_docs_site_report_warns)
        + _assertions(tpg.test_preflight_out_under_docs_root_warns)
        + _assertions(tpg.test_preflight_clean_repo_no_warning)
        + _assertions(tpg.test_preflight_ns_report_no_warning)
    )


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    tests = [
        test_p1_edge_finding_annotations,
        test_p2_deployable_wiring_and_projection,
        test_p2_compose_corpus_end_to_end,
        test_p3_p4_visual_grammar,
        test_p5_attack_path_cards,
        test_p6_combined_attack_graph,
        test_p7_repo_facts_extractors,
        test_p7_fact_gates_and_rendered_edge_consistency,
        test_p8_rollup_not_assessed_column,
        test_p9_mermaid_checks,
        test_p10_publication_guard,
    ]
    failures = []
    for test in tests:
        failures += test()
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_pipeline_enhancements_p.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
