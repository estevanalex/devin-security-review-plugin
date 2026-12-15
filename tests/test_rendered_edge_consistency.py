#!/usr/bin/env python3
"""Regression tests for the ticket-#106 rendered-edge consistency gate.

Spec #88 item 10: every edge a deterministic renderer draws must map to an
arch-graph edge, and every in-scope graph edge must be drawn -- the gate
catches projection drops by replaying the renderer's own deterministic
projection and diffing it against the edges parsed out of the marked figure
spliced into the report.

Covered:

- ``<!-- arch-graph-diagram -->`` block: drawn edges must equal the
  ``render_dfd`` filter+collapse projection of ``--arch-graph`` exactly;
  a dropped edge and a phantom drawn edge are both errors.
- ``<!-- attack-path-diagram:AP-<id> -->`` blocks: drawn edges must equal
  the ``actor -> s1 -> ... -> sN -> term`` traversal the ``attack_paths[]``
  record implies.
- ``<!-- attack-graph-diagram -->`` block: drawn edges must equal
  ``render_attack_graph.build_union``'s transition set over the confirmed
  ``attack_paths[]``.

Usage
-----
    python tests/test_rendered_edge_consistency.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import render_attack_graph
import render_attack_paths
import render_dfd
import validate_report as vr


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

def _graph() -> dict:
    return {
        "nodes": [
            {"id": "svc/api", "name": "api", "kind": "deployable", "trust_zone": "public"},
            {"id": "svc/db", "name": "postgres", "kind": "data_store", "trust_zone": "private"},
            {"id": "ext/stripe", "name": "stripe", "kind": "external_service", "trust_zone": "external"},
        ],
        "edges": [
            {"from": "svc/api", "to": "svc/db", "kind": "write",
             "evidence": ["docker-compose.yml:10"], "boundary_class": "absent",
             "finding_ids": ["SR-aaaaaaaaaa"]},
            {"from": "svc/api", "to": "ext/stripe", "kind": "http",
             "evidence": ["api/app.py:4"], "crosses_boundary": True,
             "boundary_class": "partial", "finding_ids": ["SR-bbbbbbbbbb"]},
        ],
    }


def _dfd_figure(graph: dict) -> list[str]:
    """Replay render_dfd.main()'s default projection + figure emission."""
    filtered, excluded, _dropped = render_dfd.filter_graph(
        graph, render_dfd.DEFAULT_EXCLUDED_KINDS, True)
    filtered, collapse_counts, collapse_drops = render_dfd.collapse_deployables(filtered)
    figure, *_ = render_dfd.render_figure(
        filtered, excluded, collapse_counts, collapse_drops)
    return figure


def _findings() -> dict:
    return {
        "findings": [
            {"id": "SR-aaaaaaaaaa", "title": "First step"},
            {"id": "SR-bbbbbbbbbb", "title": "Second step"},
        ],
        "attack_paths": [{
            "id": "AP-0123abcdef",
            "actor": "external_attacker",
            "steps": [
                {"finding_id": "SR-aaaaaaaaaa"},
                {"finding_id": "SR-bbbbbbbbbb"},
            ],
            "terminal_asset_id": "asset:db:primary",
            "confirmed": True,
        }],
    }


def _report_with_dfd(graph: dict) -> str:
    figure = _dfd_figure(graph)
    lines = ["### High-level Component and Trust-boundary Diagram"]
    lines, _spliced = render_dfd.splice_report(lines, figure)
    return "\n".join(lines)


def _report_with_attack_sections(findings: dict) -> str:
    lines = ["### Attack Paths", "", "#### AP-0123abcdef", "", "prose"]
    titles = {f["id"]: f.get("title") for f in findings["findings"]}
    lines, _missing = render_attack_paths.splice_report(
        lines, findings["attack_paths"], titles, None)
    text = "\n".join(lines)
    figure, _stats = render_attack_graph.render_figure(
        findings["attack_paths"], titles, {}, {})
    lines, _spliced = render_attack_graph.splice_report(text.split("\n"), figure)
    return "\n".join(lines)


def _run(report_text: str, graph: dict | None, findings: dict | None):
    rep = vr.Report(report_text)
    vr.check_rendered_edge_consistency(report_text, graph, findings, rep)
    return rep


def _mermaid_lines(text: str) -> list[str]:
    return text.split("\n")


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_dfd_consistent_passes() -> list[str]:
    graph = _graph()
    rep = _run(_report_with_dfd(graph), graph, None)
    failures = []
    if rep.errors:
        failures.append(f"consistent figure errored: {rep.errors}")
    return failures


def test_dfd_dropped_edge_errors() -> list[str]:
    graph = _graph()
    text = _report_with_dfd(graph)
    # Drop the svc_api -> ext_stripe edge line from the spliced figure.
    lines = [l for l in text.split("\n") if "svc_api" not in l or "ext_stripe" not in l]
    rep = _run("\n".join(lines), graph, None)
    failures = []
    if not any("not rendered" in e or "missing" in e for e in rep.errors):
        failures.append(f"dropped rendered edge not flagged: {rep.errors}")
    return failures


def test_dfd_phantom_edge_errors() -> list[str]:
    graph = _graph()
    text = _report_with_dfd(graph)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if line.strip() == "end":
            # after subgraphs; insert a phantom edge before linkStyles
            continue
    # Append a phantom edge right after the last drawn edge line.
    for i, line in enumerate(lines):
        if "| svc_db" in line or "| ext_stripe" in line:
            last_edge = i
    lines.insert(last_edge + 1, '    svc_db -->|"bogus [UNVER]"| svc_api')
    rep = _run("\n".join(lines), graph, None)
    failures = []
    if not any("no arch-graph edge" in e or "phantom" in e or "not in the graph" in e
               for e in rep.errors):
        failures.append(f"phantom rendered edge not flagged: {rep.errors}")
    return failures


def test_dfd_missing_block_warns_not_errors() -> list[str]:
    rep = _run("### High-level Component and Trust-boundary Diagram\n\nprose\n",
               _graph(), None)
    failures = []
    if rep.errors:
        failures.append(f"missing block should warn, not error: {rep.errors}")
    if not rep.warnings:
        failures.append("missing injected figure was not warned on")
    return failures


def test_ap_card_consistent_passes() -> list[str]:
    findings = _findings()
    rep = _run(_report_with_attack_sections(findings), None, findings)
    failures = []
    if rep.errors:
        failures.append(f"consistent AP card errored: {rep.errors}")
    return failures


def test_ap_card_dropped_edge_errors() -> list[str]:
    findings = _findings()
    text = _report_with_attack_sections(findings)
    lines = [l for l in text.split("\n") if "| s2" not in l]
    rep = _run("\n".join(lines), None, findings)
    failures = []
    if not any("not rendered" in e or "missing" in e for e in rep.errors):
        failures.append(f"dropped card edge not flagged: {rep.errors}")
    return failures


def test_ap_card_phantom_edge_errors() -> list[str]:
    findings = _findings()
    text = _report_with_attack_sections(findings)
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if "| term" in line:
            lines.insert(i + 1, '    term -->|"bogus [UNVER]"| actor')
            break
    rep = _run("\n".join(lines), None, findings)
    failures = []
    if not any("no " in e and ("graph" in e or "traversal" in e) or "phantom" in e
               for e in rep.errors):
        failures.append(f"phantom card edge not flagged: {rep.errors}")
    return failures


def test_union_graph_dropped_edge_errors() -> list[str]:
    findings = _findings()
    text = _report_with_attack_sections(findings)
    # Drop the reach edge into the union terminal inside the combined block.
    in_union = False
    out = []
    for line in text.split("\n"):
        if line.strip().startswith("<!--") and "attack-graph-diagram" in line:
            in_union = not line.strip().startswith("<!-- /")
        if in_union and "-->|" in line and "term_" in line:
            continue  # drop the reach edge
        out.append(line)
    rep = _run("\n".join(out), None, findings)
    failures = []
    if not any("not rendered" in e or "missing" in e for e in rep.errors):
        failures.append(f"dropped union edge not flagged: {rep.errors}")
    return failures


def test_no_graph_no_findings_is_quiet() -> list[str]:
    rep = _run("### Attack Paths\n\nprose\n", None, None)
    failures = []
    if rep.errors or rep.warnings:
        failures.append(f"unexpected output: {rep.errors} {rep.warnings}")
    return failures


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    failures = []
    for test in (
            test_dfd_consistent_passes,
            test_dfd_dropped_edge_errors,
            test_dfd_phantom_edge_errors,
            test_dfd_missing_block_warns_not_errors,
            test_ap_card_consistent_passes,
            test_ap_card_dropped_edge_errors,
            test_ap_card_phantom_edge_errors,
            test_union_graph_dropped_edge_errors,
            test_no_graph_no_findings_is_quiet,
    ):
        for failure in test():
            failures.append(f"{test.__name__}: {failure}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_rendered_edge_consistency.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
