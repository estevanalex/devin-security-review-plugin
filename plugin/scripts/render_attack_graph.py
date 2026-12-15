#!/usr/bin/env python3
"""Inject the combined attack graph under the report's `### Attack Paths` heading.

`render_attack_paths.py` draws one `flowchart LR` per confirmed chain under
its `#### AP-<id>` subsection; this script draws the *union* of every
confirmed chain in `findings.json`'s `attack_paths[]` as a single
`flowchart LR` at the top of the section -- the figure that answers "where
do the chains converge". It is spliced between
`<!-- attack-graph-diagram -->` ... `<!-- /attack-graph-diagram -->`
markers directly under the `### Attack Paths` heading so re-runs (assembly,
remediation passes) replace rather than duplicate.

Determinism is the point -- nothing is authored:

- **Nodes deduplicate.** One actor rectangle per canonical actor id, one
  step node per `steps[].finding_id` (labelled `SR-<id>` + the register's
  own title, `render_attack_paths.py`'s convention), one terminal cylinder
  per `terminal_asset_id` (or per `terminal_data_class` when the asset id
  is null -- the same `no graph asset` disclosure the per-path cards
  carry). A step shared by N confirmed chains is drawn once.
- **Choke points carry their path count.** A node appearing on more than
  one confirmed path gets a `<br/>N paths` label line -- the structural
  choke points where one remediation retires several chains.
- **Canonical grammar throughout** (`mermaid_grammar.py`): every transition
  edge is tagged `[OK|PART|UNVER|ABSENT]` and styled with the matching
  `linkStyle`, and the figure closes with the canonical legend plus a
  second line explaining the path-count and cheapest-break notation.
- **Edge tags are derived, not invented.** A transition into a step is
  enabled by that step's finding, so the edge tags the *weakest* control
  class the finding is cited on across `arch-graph.json`'s
  `edges[].finding_ids[]` (absent/disabled worst, enforced best) -- the
  chain walks the least-controlled surface. The same rule tags the final
  `reach` edge into the terminal (enabled by the last step's finding). A
  finding no graph edge cites -- or a run with no `--arch-graph` -- tags
  UNVER, the grammar's own default for an unclassified edge: never
  silently OK. The arrow is `==>` when a citing graph edge crosses a
  trust boundary, `-->` otherwise.
- **Trust zones are not numbered here.** Zone numbering applies where the
  grammar says "where meaningful": the union graph's nodes are register
  entities (actors, findings, assets), not zone-bearing graph nodes, so a
  `Z<n>` frame would invent structure the evidence does not carry.
- The `:::cheapest` stroke from the per-path cards is kept: a step named
  by any confirmed chain's `cheapest_break.step_finding_id` carries it.

A single confirmed path degenerates cleanly: the union is the path itself
and no node carries a path count. Node order is sorted by node id and edge
order by `(from, to)`, so unchanged inputs render byte-identical output.

Usage
-----
    render_attack_graph.py --report <report.md> --findings <findings.json>
        [--arch-graph <arch-graph.json>]

The report is rewritten in place. Exit is 0 on success and on "no
confirmed paths" / "no `### Attack Paths` heading" -- the script draws
what it can and notes what it could not; `check_attack_path_diagrams` in
`validate_report.py` already errors when confirmed paths exist but the
section is absent, so this script stays fail-soft.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import mermaid_grammar as grammar
from render_attack_paths import _terminal_label
from render_dfd import sanitise_id

# Splice markers and the heading the figure lands under. The heading regex
# is case-insensitive to match the QA gate's own section lookup
# (`check_attack_path_diagrams` in validate_report.py).
MARK_OPEN = "<!-- attack-graph-diagram -->"
MARK_CLOSE = "<!-- /attack-graph-diagram -->"
_MARK_ANY = re.compile(r"^\s*<!--\s*attack-graph-diagram\s*-->\s*$")
_HEADING = re.compile(r"^###\s+Attack\s+Paths\b", re.IGNORECASE)

# Rank of each boundary_class value for "the weakest class the finding is
# cited on": the chain walks the least-controlled surface, so the union
# edge tags the worst class, not the best. `unpinned` ranks with `partial`
# (a control whose scope/version is unpinned is a partial guarantee, the
# same projection mermaid_grammar.CONTROL_TAG makes); `disabled` ranks
# with `absent` (no effective control).
_CLASS_RANK = {
    "enforced": 0,
    "partial": 1,
    "unpinned": 1,
    "unverified": 2,
    "disabled": 3,
    "absent": 3,
}


def terminal_key(ap: dict) -> str:
    """The dedup key for a chain's terminal node: the asset id when the
    chain names one, else the data class -- two chains ending at the same
    destination draw one cylinder."""
    tid = ap.get("terminal_asset_id")
    if isinstance(tid, str) and tid:
        return tid
    return f"class:{ap.get('terminal_data_class') or ''}"


def finding_edge_context(graph: dict | None) -> dict[str, tuple[str, bool]]:
    """`finding_id -> (weakest boundary_class, crosses_boundary)` over the
    arch-graph edges that cite the finding in `finding_ids[]`.

    Each entry answers "what does the graph say about the surface this
    finding sits on": the weakest control class among the citing edges
    (the chain walks the least-controlled surface) and whether any citing
    edge crosses a trust boundary (the traversal keeps `==>`). Findings no
    edge cites are simply absent from the map -- the caller's UNVER
    fallback is the grammar's own rule for unclassified edges.
    """
    control_status = grammar.control_status_map(graph or {})
    classes: dict[str, list[str]] = {}
    crosses: dict[str, bool] = {}
    for edge in (graph or {}).get("edges") or []:
        if not isinstance(edge, dict):
            continue
        fids = [
            fid for fid in (edge.get("finding_ids") or [])
            if isinstance(fid, str) and fid
        ]
        if not fids:
            continue
        cls = grammar.edge_control_class(edge, control_status)
        for fid in fids:
            classes.setdefault(fid, []).append(cls)
            crosses[fid] = crosses.get(fid, False) or bool(edge.get("crosses_boundary"))
    return {
        fid: (max(cls_list, key=lambda c: _CLASS_RANK.get(c, 2)), crosses[fid])
        for fid, cls_list in classes.items()
    }


def build_union(attack_paths: list[dict]) -> dict:
    """Fold the confirmed `attack_paths[]` records into one node/edge model.

    Returns a dict with `actors` (actor ids seen), `steps` (finding ids
    seen), `terminals` (terminal dedup key -> the chain record that first
    named it, for `_terminal_label`), `transitions`
    (`(from_node_id, to_node_id) -> (kind, enabling_finding_id)`),
    `path_counts` (node id -> number of distinct confirmed paths it sits
    on), `cheapest` (finding ids any confirmed chain names as its cheapest
    break) and `paths`/`skipped` counts for the caption.
    """
    actors: dict[str, None] = {}
    steps: dict[str, None] = {}
    terminals: dict[str, dict] = {}
    transitions: dict[tuple[str, str], tuple[str, str]] = {}
    path_counts: dict[str, int] = {}
    cheapest: set[str] = set()
    walked = 0
    skipped = 0

    for ap in attack_paths or []:
        if not isinstance(ap, dict) or ap.get("confirmed") is False:
            continue
        step_records = [s for s in (ap.get("steps") or []) if isinstance(s, dict)]
        if not step_records:
            # The schema requires steps minItems 1; a step-less record
            # carries no traversal to union -- skipped, counted, never
            # drawn as a phantom actor->terminal edge with no enabling
            # finding to tag.
            skipped += 1
            continue
        walked += 1

        actor = str(ap.get("actor") or "actor")
        actors[actor] = None
        tkey = terminal_key(ap)
        terminals.setdefault(tkey, ap)

        in_path: set[str] = set()
        prev = f"actor_{sanitise_id(actor)}"
        in_path.add(prev)
        for step in step_records:
            fid = str(step.get("finding_id") or "<no finding_id>")
            steps[fid] = None
            nid = f"s_{sanitise_id(fid)}"
            in_path.add(nid)
            # The traversal into a step is enabled by that step's own
            # finding -- the edge carries it for the tag and the SR-* cite.
            transitions.setdefault((prev, nid), ("step", fid))
            prev = nid
        term_nid = f"term_{sanitise_id(tkey)}"
        in_path.add(term_nid)
        last_fid = str(step_records[-1].get("finding_id") or "<no finding_id>")
        transitions.setdefault((prev, term_nid), ("reach", last_fid))

        for nid in in_path:
            path_counts[nid] = path_counts.get(nid, 0) + 1

        cb = (ap.get("cheapest_break") or {}).get("step_finding_id")
        if isinstance(cb, str) and cb:
            cheapest.add(cb)

    return {
        "actors": actors,
        "steps": steps,
        "terminals": terminals,
        "transitions": transitions,
        "path_counts": path_counts,
        "cheapest": cheapest,
        "paths": walked,
        "skipped": skipped,
    }


def _choke_suffix(path_counts: dict[str, int], node_id: str) -> str:
    count = path_counts.get(node_id, 0)
    return f"<br/>{count} paths" if count > 1 else ""


def render_figure(
    attack_paths: list[dict],
    titles: dict[str, str],
    assets: dict,
    edge_ctx: dict[str, tuple[str, bool]] | None = None,
) -> tuple[list[str], dict]:
    """Return `(figure_lines, stats)` for the combined attack graph.

    `figure_lines` is the whole figure -- caption paragraph, fenced
    `flowchart LR`, canonical legend + the combined-figure legend line --
    with no `#` heading, ready to splice under `### Attack Paths`. Zero
    confirmed paths returns an empty figure (the caller strips any stale
    block and injects nothing).
    """
    model = build_union(attack_paths)
    stats = {
        "paths": model["paths"],
        "skipped_empty": model["skipped"],
        "actors": len(model["actors"]),
        "step_nodes": len(model["steps"]),
        "terminals": len(model["terminals"]),
        "edges": len(model["transitions"]),
        "choke_points": sum(1 for c in model["path_counts"].values() if c > 1),
    }
    if not model["paths"]:
        return [], stats

    edge_ctx = edge_ctx or {}
    path_counts = model["path_counts"]
    cheapest_drawn = model["cheapest"] & set(model["steps"])

    lines = ["flowchart LR"]
    for actor in sorted(model["actors"]):
        nid = f"actor_{sanitise_id(actor)}"
        label = grammar.label_text(actor, 40) + _choke_suffix(path_counts, nid)
        lines.append(f'    {nid}["{label}"]')
    for fid in sorted(model["steps"]):
        nid = f"s_{sanitise_id(fid)}"
        title = titles.get(fid)
        detail = grammar.label_text(title) if title else "finding not in register"
        label = (
            f"{grammar.label_text(fid, 20)}<br/>{detail}"
            + _choke_suffix(path_counts, nid)
        )
        cls = ":::cheapest" if fid in cheapest_drawn else ""
        lines.append(f'    {nid}["{label}"]{cls}')
    for tkey in sorted(model["terminals"]):
        nid = f"term_{sanitise_id(tkey)}"
        label = _terminal_label(model["terminals"][tkey], assets) + _choke_suffix(
            path_counts, nid
        )
        lines.append(f'    {nid}[("{label}")]')

    link_styles: list[str] = []
    for index, ((frm, to), (kind, fid)) in enumerate(
        sorted(model["transitions"].items())
    ):
        cls, crosses = edge_ctx.get(fid, ("unverified", False))
        finding_ids = [fid] if fid != "<no finding_id>" else []
        synth = {"kind": kind, "boundary_class": cls, "finding_ids": finding_ids}
        arrow = "==>" if crosses else "-->"
        lines.append(f'    {frm} {arrow}|"{grammar.edge_label(synth)}"| {to}')
        link_styles.append(
            f"    linkStyle {index} {grammar.edge_link_style(grammar.edge_tag(synth))}"
        )
    lines.extend(link_styles)
    if cheapest_drawn:
        lines.append("    classDef cheapest stroke:#b45309,stroke-width:3px")

    caption = (
        f"Combined attack graph: union of {model['paths']} confirmed attack "
        f"path(s) -- {stats['actors']} actor(s), {stats['step_nodes']} step "
        f"node(s), {stats['terminals']} terminal(s), {stats['edges']} "
        f"traversal edge(s); {stats['choke_points']} node(s) sit on more "
        "than one chain and carry their path count. Nodes deduplicate by "
        "finding id; each edge tags the weakest control class the enabling "
        "finding is cited on in arch-graph.json (UNVER when no graph edge "
        "cites it), and ==> marks a traversal the graph annotates as "
        "crossing a trust boundary."
    )
    if model["skipped"]:
        caption += (
            f" {model['skipped']} confirmed path(s) carried no steps and "
            "drew nothing -- a step-less chain has no traversal to union."
        )

    figure = [caption, "", "```mermaid", "\n".join(lines), "```", ""]
    figure.extend(grammar.legend_lines())
    figure.append(
        "*Combined-figure notation: 'N paths' on a node counts the confirmed "
        "chains sharing it -- a choke point where one remediation retires "
        "several chains. The heavier-stroke step node is a chain's cheapest "
        "break.*"
    )
    return figure, stats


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


def splice_report(
    report_lines: list[str], figure: list[str] | None
) -> tuple[list[str], bool]:
    """Strip a stale injected block, then splice `figure` directly under
    the first `### Attack Paths` heading between markers. `figure=None`
    (no confirmed paths) strips without injecting. Returns the new lines
    plus whether the heading was found -- a missing heading leaves the
    report untouched and is reported to the caller, not hidden."""
    lines = _strip_marked(report_lines)
    for idx, line in enumerate(lines):
        if not _HEADING.match(line):
            continue
        if not figure:
            return lines, True
        block = [
            "",
            MARK_OPEN,
            *figure,
            MARK_CLOSE,
            "",
        ]
        return lines[: idx + 1] + block + lines[idx + 1 :], True
    return lines, False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", required=True, help="assembled report to rewrite in place")
    ap.add_argument("--findings", required=True, help="findings.json holding attack_paths[]")
    ap.add_argument(
        "--arch-graph",
        default=None,
        help="arch-graph.json for terminal asset names and edge control classes",
    )
    args = ap.parse_args(argv)

    report_path = Path(args.report).expanduser().resolve()
    findings_path = Path(args.findings).expanduser().resolve()
    if not report_path.is_file():
        print(f"[render_attack_graph] report not found: {report_path}", file=sys.stderr)
        return 2
    if not findings_path.is_file():
        print(f"[render_attack_graph] findings not found: {findings_path}", file=sys.stderr)
        return 2

    try:
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[render_attack_graph] findings.json unreadable: {exc}", file=sys.stderr)
        return 2
    if not isinstance(findings, dict):
        print("[render_attack_graph] findings.json must contain a JSON object", file=sys.stderr)
        return 2

    assets: dict = {}
    edge_ctx: dict[str, tuple[str, bool]] = {}
    if args.arch_graph:
        ag_path = Path(args.arch_graph).expanduser().resolve()
        if ag_path.is_file():
            try:
                graph = json.loads(ag_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"[render_attack_graph] arch-graph unreadable: {exc}", file=sys.stderr)
            else:
                assets = {
                    a["id"]: a
                    for a in (graph.get("assets") or [])
                    if isinstance(a, dict) and a.get("id")
                }
                edge_ctx = finding_edge_context(graph)
        else:
            print(f"[render_attack_graph] arch-graph not found: {ag_path} -- "
                  "edges tag UNVER and terminals use id tails", file=sys.stderr)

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

    figure, stats = render_figure(attack_paths, titles, assets, edge_ctx)

    text = report_path.read_text(encoding="utf-8")
    lines, spliced = splice_report(text.split("\n"), figure or None)
    report_path.write_text("\n".join(lines), encoding="utf-8")

    if not spliced:
        print(
            "[render_attack_graph] report has no '### Attack Paths' heading "
            "-- figure not spliced; the QA gate reports the missing section "
            "when confirmed paths exist",
            file=sys.stderr,
        )
    print(json.dumps({
        "confirmed_paths": stats["paths"],
        "skipped_empty_paths": stats["skipped_empty"],
        "actors": stats["actors"],
        "step_nodes": stats["step_nodes"],
        "terminals": stats["terminals"],
        "edges": stats["edges"],
        "choke_points": stats["choke_points"],
        "report_spliced": spliced,
    }, indent=2))
    print(
        f"[render_attack_graph] {len(confirmed)} confirmed path(s), "
        f"{stats['step_nodes']} step node(s), {stats['choke_points']} "
        f"choke point(s); figure {'spliced' if spliced else 'not spliced'} "
        f"into {report_path.name}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
