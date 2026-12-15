#!/usr/bin/env python3
"""Inject a Mermaid flow diagram under each confirmed attack-path subsection.

Threat-model QA authors ``### Attack Paths`` as prose -- one ``#### AP-<id>``
heading per confirmed chain with numbered, finding-cited steps. That prose is
the analysis; this script is the drawing. It reads the confirmed chains from
``findings.json``'s ``attack_paths[]`` and splices a deterministic
``flowchart LR`` diagram under each matching ``#### AP-<id>`` heading, between
marker comments so re-runs (assembly, remediation passes) replace rather than
duplicate.

Determinism is the point. Every node and edge derives from the structured
attack-path record -- ``actor`` (+ ``preconditions[]``), ordered
``steps[].finding_id`` (+ per-step ``risk_rating``, the ``detection`` point),
``attack_technique`` and the chain's own ``risk_rating``, the terminal asset
or data class (+ the mechanically-derived ``default_deployed`` flag), and
``cheapest_break.step_finding_id``. Every step label is the cited finding's
own title, never truncated -- a cut title can misstate the defect the card
names. Nothing is authored: the diagram cannot invent an edge the register
does not evidence, and the QA gate (``check_attack_path_diagrams`` in
``validate_report.py``) verifies the result by contract. Attack-path
*detection* stays organic (see decisions.md); this is deterministic
*rendering* of paths a QA pass already confirmed.

Edges carry the spec-#88 canonical visual grammar from ``mermaid_grammar.py``
(the same module ``render_dfd.py`` draws with -- this renderer delegates to
it rather than growing a second dialect):

- Every edge carries a ``[OK|PART|UNVER|ABSENT]`` tag -- a projection of the
  schema's six ``boundary_class``/``controls[].status`` values -- plus a
  matching ``linkStyle`` (solid green OK, dashed amber PART, dotted gray
  UNVER, solid red ABSENT). A step edge's tag resolves through the
  arch-graph edges ``merge_threat_graph_annotations.py`` annotated with
  that step's ``finding_id`` (``boundary_class``, else the named
  ``control``'s status, else unverified); least-controlled wins across
  multiple annotations, and an unannotated step is ``UNVER`` -- an edge no
  one classified is never silently OK. The edge into the terminal resolves
  the annotated edges landing on the terminal asset's ``stored_in[]`` nodes,
  falling back to the last step's annotation -- the traversal that lands at
  the destination.
- Finding ids print on every edge -- required on non-OK edges so the
  drawing carries the same linkage the findings register does.
- The ``cheapest_break`` step's incoming edge says so (``cheapest break``)
  and the node keeps its heavier ``:::cheapest`` stroke; the ``detection``
  step carries a ``detection point`` line and a ``detection`` class.
- A legend line renders under each figure -- a style with no legend is an
  unlabeled encoding -- and every label is ASCII-only via
  ``grammar.label_text``.

A chain whose ``terminal_asset_id`` is null draws a "no graph asset"
terminal node -- the same null-with-stated-reason disclosure the prose
carries -- rather than silently dropping the destination or inventing one.

Usage
-----
    render_attack_paths.py --report <report.md> --findings <findings.json>
        [--arch-graph <arch-graph.json>]

The report is rewritten in place. Exit is 0 on success and on "no confirmed
paths" / "no matching heading" -- this script draws what it can and notes
what it could not; ``validate_report.py`` is the authoritative gate that
every confirmed path actually carries a diagram.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import mermaid_grammar as grammar

MARK_OPEN = "<!-- attack-path-diagram:{apid} -->"
MARK_CLOSE = "<!-- /attack-path-diagram -->"
_MARK_ANY = re.compile(r"^\s*<!--\s*attack-path-diagram:AP-[0-9a-f]{10}\s*-->\s*$")
_HEADING = re.compile(r"^####\s+(AP-[0-9a-f]{10})\b")
_AP_ID = re.compile(r"^AP-[0-9a-f]{10}$")

# The ASCII fold and label sanitizer are canonical -- mermaid_grammar.py is
# the single source every deterministic renderer shares. The private aliases
# stay: verify_manifest.py imports `_ASCII_MAP` for its mermaid repair pass
# and this module's own labels read better through the local name.
_ASCII_MAP = grammar.ASCII_MAP
_label_text = grammar.label_text


# Least-controlled wins when a finding is annotated on several graph edges:
# a demonstrated gap (ABSENT) outranks a partial one, which outranks an
# unverified surface, which outranks a verified control -- the attacker
# takes the weakest annotated crossing.
_TAG_SEVERITY = {"OK": 0, "UNVER": 1, "PART": 2, "ABSENT": 3}


def _finding_edges(graph: dict | None) -> dict[str, list[dict]]:
    """finding_id -> [graph edges] index over the edge ``finding_ids[]``
    threat-model graph-annotation merges write (spec #88 item 3)."""
    out: dict[str, list[dict]] = {}
    for edge in (graph or {}).get("edges") or []:
        if not isinstance(edge, dict):
            continue
        for fid in edge.get("finding_ids") or []:
            if isinstance(fid, str) and fid:
                out.setdefault(fid, []).append(edge)
    return out


def _tag_for_edges(edges: list[dict], control_status: dict[str, str]) -> str:
    """Least-controlled tag across the matched edges; ``UNVER`` when no
    annotated edge resolves -- an unclassified traversal is never drawn OK.
    """
    if not edges:
        return "UNVER"
    worst = "OK"
    for edge in edges:
        tag = grammar.edge_tag(edge, control_status)
        if _TAG_SEVERITY[tag] > _TAG_SEVERITY[worst]:
            worst = tag
    return worst


def _traversal_label(tag: str, fids: list[str], cheapest: bool = False) -> str:
    """Canonical edge-label shape for a card traversal: ``[TAG] SR-...`` --
    tag first, then the finding ids whose defects enable that traversal
    (required on non-OK edges; printed whenever resolvable).
    ``cheapest break`` marks the edge into the cheapest-break step."""
    parts = [f"[{tag}]"]
    parts.extend(_label_text(f, 20) for f in fids if f)
    if cheapest:
        parts.append("(cheapest break)")
    return " ".join(parts)


def _legend_lines() -> list[str]:
    """The figure legend emitted directly below every fenced diagram -- a
    style with no legend is an unlabeled encoding. First two sentences match
    the canonical ``grammar.legend_lines()`` verbatim; the third names the
    card-specific marks (cheapest break, detection point) in place of the
    trust-zone sentence, which carries no meaning on a single-chain card."""
    return [
        "*Legend: edge tags [OK] enforced, [PART] partial or unpinned, "
        "[UNVER] unverified or unassessed, [ABSENT] absent or disabled. "
        "Edge style: solid green OK, dashed amber PART, dotted gray UNVER, "
        "solid red ABSENT. SR-* on an edge cites the finding enabling that "
        "traversal; the thick amber-outline step is the cheapest break and "
        "a blue-outline step is the detection point.*",
    ]


def _assets_index(graph: dict | None) -> dict[str, dict]:
    return {
        a["id"]: a
        for a in ((graph or {}).get("assets") or [])
        if isinstance(a, dict) and a.get("id")
    }


def _short_asset_id(asset_id: str) -> str:
    """`asset:datastore:compose:docker-compose.yml:postgres:credentials` ->
    `postgres:credentials` -- the distinguishing tail without the namespace."""
    parts = [p for p in str(asset_id).split(":") if p]
    return ":".join(parts[-2:]) if len(parts) >= 2 else str(asset_id)


def _terminal_label(ap: dict, assets: dict) -> str:
    tid = ap.get("terminal_asset_id")
    data_class = ap.get("terminal_data_class")
    if tid:
        asset = assets.get(tid) or {}
        name = asset.get("name") or _short_asset_id(tid)
        label = _label_text(name)
        if data_class:
            label += "<br/>" + _label_text(data_class)
        return label
    # Same disclosure the prose carries: no arch-graph assets[] entry models
    # this destination, so the chain ends at a data class, honestly labelled.
    label = _label_text(data_class or "terminal destination")
    return label + "<br/>no graph asset"


def render_diagram(ap: dict, titles: dict[str, str], graph: dict | None) -> list[str]:
    """Emit the `flowchart LR` body lines (no fences) for one confirmed path.

    Nodes: actor (rectangle, canonical actor id + one ``requires:`` line per
    ``preconditions[]`` entry), one step node per ``steps[]`` entry
    (``SR-<id>`` + the finding's own never-truncated title + ``rating:`` and
    ``detection point`` lines where the record carries them), and a cylinder
    terminal (asset name + data class -- or data class + "no graph asset" --
    plus ``technique:``, ``chain rating:`` and ``default deployment:`` lines
    where the record carries them). Edges are labelled ``-->|[TAG] SR-...|``
    in step order -- the enablement relation stays in prose; the diagram
    claims only sequence plus each traversal's classified control surface,
    which is what the structured record and the annotated graph evidence.
    The cheapest-break step keeps its `:::cheapest` stroke and its incoming
    edge says "cheapest break"; the detection step carries a
    ``detection`` class (blue stroke).
    """
    assets = _assets_index(graph)
    control_status = grammar.control_status_map(graph)
    fid_edges = _finding_edges(graph)
    all_edges = [
        e for e in ((graph or {}).get("edges") or []) if isinstance(e, dict)
    ]

    steps = [s for s in (ap.get("steps") or []) if isinstance(s, dict)]
    step_fids = [s.get("finding_id") for s in steps]
    step_fid_set = {f for f in step_fids if f}
    cheapest = (ap.get("cheapest_break") or {}).get("step_finding_id")
    detection = ap.get("detection") if isinstance(ap.get("detection"), dict) else {}
    detect_at = detection.get("at_step_finding_id")
    terminal_nodes = set(
        (assets.get(ap.get("terminal_asset_id") or "") or {}).get("stored_in") or []
    )

    lines = ["flowchart LR"]

    actor_label = _label_text(ap.get("actor") or "actor", 40)
    for cond in ap.get("preconditions") or []:
        if isinstance(cond, str) and cond.strip():
            # A precondition is a whole condition -- truncating it mid-word
            # would misstate what the chain requires, so no max_len.
            actor_label += "<br/>requires: " + _label_text(cond, None)
    lines.append(f'    actor["{actor_label}"]')

    detected_nids: list[str] = []
    edges: list[tuple[str, str, str, str]] = []  # (src, dst, label, tag)
    prev = "actor"
    for i, step in enumerate(steps, 1):
        nid = f"s{i}"
        fid = step.get("finding_id") or "<no finding_id>"
        title = titles.get(fid)
        detail = _label_text(title, None) if title else "finding not in register"
        label = f"{_label_text(fid, 20)}<br/>{detail}"
        rating = step.get("risk_rating")
        if isinstance(rating, str) and rating:
            label += f"<br/>rating: {_label_text(rating, 12)}"
        cls = ":::cheapest" if fid == cheapest else ""
        if detect_at and fid == detect_at:
            label += "<br/>detection point"
            detected_nids.append(nid)
        lines.append(f'    {nid}["{label}"]{cls}')
        tag = _tag_for_edges(fid_edges.get(fid or "", []), control_status)
        edges.append((prev, nid, _traversal_label(tag, [fid], fid == cheapest), tag))
        prev = nid

    term_label = _terminal_label(ap, assets)
    technique = ap.get("attack_technique")
    if isinstance(technique, dict) and technique.get("id"):
        t = f"technique: {_label_text(technique.get('id'), 16)}"
        if technique.get("name"):
            t += " " + _label_text(technique["name"], None)
        term_label += "<br/>" + t
    chain_rating = ap.get("risk_rating")
    if isinstance(chain_rating, str) and chain_rating:
        term_label += f"<br/>chain rating: {_label_text(chain_rating, 12)}"
    deployed = ap.get("default_deployed")
    flag = "yes" if deployed is True else "no" if deployed is False else "unknown"
    term_label += f"<br/>default deployment: {flag}"
    lines.append(f'    term[("{term_label}")]')

    # The edge into the terminal is the traversal that lands at the
    # destination: prefer annotated edges landing on the terminal asset's
    # stored_in[] nodes; fall back to the last step's own annotation.
    step_fid_list = [f for f in step_fids if f]
    t_edges = [
        e for e in all_edges
        if e.get("to") in terminal_nodes
        and step_fid_set & set(e.get("finding_ids") or [])
    ]
    if t_edges:
        t_tag = _tag_for_edges(t_edges, control_status)
        t_fids = sorted(
            {f for e in t_edges for f in (e.get("finding_ids") or [])
             if f in step_fid_set}
        )
    elif step_fid_list:
        last = step_fid_list[-1]
        t_tag = _tag_for_edges(fid_edges.get(last, []), control_status)
        t_fids = [last]
    else:
        t_tag, t_fids = "UNVER", []
    edges.append((prev, "term", _traversal_label(t_tag, t_fids), t_tag))

    for src, dst, label, _tag in edges:
        lines.append(f'    {src} -->|"{label}"| {dst}')
    for idx, (_src, _dst, _label, tag) in enumerate(edges):
        lines.append(f"    linkStyle {idx} {grammar.edge_link_style(tag)}")
    for nid in detected_nids:
        lines.append(f"    class {nid} detection")
    if cheapest in step_fid_set:
        lines.append("    classDef cheapest stroke:#b45309,stroke-width:3px")
    if detected_nids:
        lines.append("    classDef detection stroke:#0969da,stroke-width:2px")
    return lines


def _block_extras(ap: dict) -> list[str]:
    """Markdown lines rendered inside the marked block after the caption --
    the detection description (the point is marked on its step node; the
    prose names what to watch) when the record carries it."""
    detection = ap.get("detection")
    if isinstance(detection, dict) and isinstance(detection.get("description"), str) \
            and detection["description"].strip():
        return [f"*Detection: {detection['description'].strip()}*"]
    return []


def _strip_marked(lines: list[str]) -> list[str]:
    """Remove every injected diagram block (idempotent re-runs)."""
    out: list[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if _MARK_ANY.match(line):
            skipping = True
            continue
        if skipping:
            if stripped == MARK_CLOSE:
                skipping = False
            continue
        out.append(line)
    return out


def _inject(lines: list[str], apid: str, diagram: list[str], extras: list[str]) -> tuple[list[str], bool]:
    """Insert the marked diagram block directly under `#### AP-<id>`."""
    for idx, line in enumerate(lines):
        m = _HEADING.match(line)
        if not m or m.group(1) != apid:
            continue
        block = [
            "",
            MARK_OPEN.format(apid=apid),
            "```mermaid",
            *diagram,
            "```",
            "",
            *_legend_lines(),
            f"*Covers: {apid}*",
            *extras,
            MARK_CLOSE,
            "",
        ]
        return lines[: idx + 1] + block + lines[idx + 1 :], True
    return lines, False


def splice_report(
    report_lines: list[str],
    attack_paths: list[dict],
    titles: dict[str, str],
    graph: dict | None,
) -> tuple[list[str], list[str]]:
    """Strip stale injected blocks, then splice a diagram under every
    confirmed path's `#### AP-<id>` heading. Returns the new lines plus the
    ids of confirmed paths whose heading was not found (nothing was drawn
    for them -- the QA gate reports that as a contract error)."""
    lines = _strip_marked(report_lines)
    missing: list[str] = []
    for ap in attack_paths:
        if ap.get("confirmed") is False:
            continue
        apid = ap.get("id")
        if not (isinstance(apid, str) and _AP_ID.match(apid)):
            continue
        lines, ok = _inject(
            lines, apid, render_diagram(ap, titles, graph), _block_extras(ap)
        )
        if not ok:
            missing.append(apid)
    return lines, missing


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", required=True, help="assembled report to rewrite in place")
    ap.add_argument("--findings", required=True, help="findings.json holding attack_paths[]")
    ap.add_argument("--arch-graph", default=None, help="arch-graph.json for asset names and edge annotations")
    args = ap.parse_args(argv)

    report_path = Path(args.report).expanduser().resolve()
    findings_path = Path(args.findings).expanduser().resolve()
    if not report_path.is_file():
        print(f"[render_attack_paths] report not found: {report_path}", file=sys.stderr)
        return 2
    if not findings_path.is_file():
        print(f"[render_attack_paths] findings not found: {findings_path}", file=sys.stderr)
        return 2

    try:
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[render_attack_paths] findings.json unreadable: {exc}", file=sys.stderr)
        return 2

    graph: dict = {}
    if args.arch_graph:
        ag_path = Path(args.arch_graph).expanduser().resolve()
        if ag_path.is_file():
            try:
                loaded = json.loads(ag_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"[render_attack_paths] arch-graph unreadable: {exc}", file=sys.stderr)
            else:
                if isinstance(loaded, dict):
                    graph = loaded

    attack_paths = [
        entry for entry in (findings.get("attack_paths") or [])
        if isinstance(entry, dict)
    ]
    confirmed = [e for e in attack_paths if e.get("confirmed") is not False]
    titles = {
        f["id"]: f.get("title")
        for f in (findings.get("findings") or [])
        if isinstance(f, dict) and f.get("id")
    }

    text = report_path.read_text(encoding="utf-8")
    lines, missing = splice_report(text.split("\n"), attack_paths, titles, graph)
    report_path.write_text("\n".join(lines), encoding="utf-8")

    if missing:
        print(
            "[render_attack_paths] confirmed path(s) with no '#### <id>' "
            f"subsection to draw under: {', '.join(missing)} -- the QA gate "
            "reports these",
            file=sys.stderr,
        )
    print(
        f"[render_attack_paths] {len(confirmed)} confirmed path(s), "
        f"{len(confirmed) - len(missing)} diagram(s) injected into {report_path.name}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
