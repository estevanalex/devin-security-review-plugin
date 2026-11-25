#!/usr/bin/env python3
"""Structural diff between two architecture graph snapshots.

Usage
-----
    diff_graph.py --before <path-to-old-arch-graph.json> --after <path-to-new-arch-graph.json> \
        --out <path-to-diff-report.json> [--markdown <path-to-diff-report.md>]

Compares two `arch-graph.json` snapshots (see
`references/arch-graph-schema.json`), e.g. this run vs. a stored baseline, and
reports structural changes: nodes/edges/assets added or removed, security
controls removed or weakened, and boundary controls that regressed (got weaker
rather than merely "changed"). This makes "a security control was removed" a
first-class, machine-detectable signal rather than something a reviewer has
to notice in prose.

This is a reporting tool, not a gate: it always exits 0 on a successful diff,
even when regressions are found. A caller inspects the `has_regressions` flag
(or the `summary` counts) and decides what to do with it.

Exit codes
----------
    0   success; diff report written to --out (and --markdown if given) and a
        JSON summary printed to stdout, regardless of whether regressions were found
    2   hard failure: --before or --after is missing/unreadable, not valid
        JSON, or missing required top-level keys (`nodes`, `edges`)
"""

import argparse
import json
import sys
from pathlib import Path

REQUIRED_TOP_LEVEL_KEYS = ("nodes", "edges")

# Ordered from strongest to weakest so we can detect "got weaker" transitions.
BOUNDARY_STRENGTH = {"enforced": 5, "partial": 4, "unverified": 3, "unpinned": 2, "disabled": 1, "absent": 0}
CONTROL_STRENGTH = {"enforced": 5, "partial": 4, "unverified": 3, "unpinned": 2, "disabled": 1, "absent": 0}


def load_graph(label: str, graph_path: Path) -> dict:
    try:
        raw = graph_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"[diff_graph] cannot read {label} graph {graph_path}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[diff_graph] {label} graph {graph_path} is not valid JSON: {exc}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, dict):
        print(f"[diff_graph] {label} graph {graph_path} must contain a JSON object", file=sys.stderr)
        sys.exit(2)
    missing = [k for k in REQUIRED_TOP_LEVEL_KEYS if k not in data]
    if missing:
        print(
            f"[diff_graph] {label} graph {graph_path} is missing required top-level key(s): {', '.join(missing)}",
            file=sys.stderr,
        )
        sys.exit(2)
    if not isinstance(data["nodes"], list) or not isinstance(data["edges"], list):
        print(f"[diff_graph] {label} graph {graph_path}: 'nodes' and 'edges' must be arrays", file=sys.stderr)
        sys.exit(2)
    return data


def node_map(graph: dict) -> dict:
    out = {}
    for n in graph.get("nodes") or []:
        nid = n.get("id")
        if nid is not None:
            out[nid] = n
    return out


def edge_key(e: dict) -> tuple:
    return (e.get("from"), e.get("to"), e.get("kind"))


def edge_map(graph: dict) -> dict:
    out = {}
    for e in graph.get("edges") or []:
        out[edge_key(e)] = e
    return out


def control_map(graph: dict) -> dict:
    out = {}
    for c in graph.get("controls") or []:
        cid = c.get("id")
        if cid is not None:
            out[cid] = c
    return out


def asset_map(graph: dict) -> dict:
    out = {}
    for a in graph.get("assets") or []:
        aid = a.get("id")
        if aid is not None:
            out[aid] = a
    return out


def compute_diff(before: dict, after: dict) -> dict:
    before_nodes = node_map(before)
    after_nodes = node_map(after)
    before_edges = edge_map(before)
    after_edges = edge_map(after)
    before_controls = control_map(before)
    after_controls = control_map(after)
    before_assets = asset_map(before)
    after_assets = asset_map(after)

    nodes_added = [after_nodes[nid] for nid in sorted(set(after_nodes) - set(before_nodes))]
    nodes_removed = [before_nodes[nid] for nid in sorted(set(before_nodes) - set(after_nodes))]

    def edge_sort_key(k: tuple) -> tuple:
        return (k[0] or "", k[1] or "", k[2] or "")

    edges_added = [after_edges[k] for k in sorted(set(after_edges) - set(before_edges), key=edge_sort_key)]
    edges_removed = [before_edges[k] for k in sorted(set(before_edges) - set(after_edges), key=edge_sort_key)]

    controls_removed = []
    for cid in sorted(before_controls):
        b = before_controls[cid]
        b_status = b.get("status")
        if cid not in after_controls:
            controls_removed.append({
                "id": cid,
                "name": b.get("name"),
                "before_status": b_status,
                "after_status": None,
            })
            continue
        a = after_controls[cid]
        a_status = a.get("status")
        if b_status == "enforced" and a_status != "enforced":
            controls_removed.append({
                "id": cid,
                "name": a.get("name", b.get("name")),
                "before_status": b_status,
                "after_status": a_status,
            })

    boundary_class_regressions = []
    boundary_class_improvements = []
    common_edge_keys = sorted(set(before_edges) & set(after_edges), key=edge_sort_key)
    for k in common_edge_keys:
        b_edge = before_edges[k]
        a_edge = after_edges[k]
        b_bc = b_edge.get("boundary_class")
        a_bc = a_edge.get("boundary_class")
        if b_bc == a_bc:
            continue
        b_strength = BOUNDARY_STRENGTH.get(b_bc)
        a_strength = BOUNDARY_STRENGTH.get(a_bc)
        if b_strength is None or a_strength is None:
            continue
        entry = {
            "from": k[0],
            "to": k[1],
            "kind": k[2],
            "before_boundary_class": b_bc,
            "after_boundary_class": a_bc,
        }
        if a_strength < b_strength:
            boundary_class_regressions.append(entry)
        elif a_strength > b_strength:
            boundary_class_improvements.append(entry)

    assets_added = [after_assets[aid] for aid in sorted(set(after_assets) - set(before_assets))]
    assets_removed = [before_assets[aid] for aid in sorted(set(before_assets) - set(after_assets))]

    assets_changed = []
    for aid in sorted(set(before_assets) & set(after_assets)):
        b = before_assets[aid]
        a = after_assets[aid]
        if (
            b.get("name") != a.get("name")
            or b.get("worst_case") != a.get("worst_case")
            or set(b.get("data_classes") or []) != set(a.get("data_classes") or [])
            or set(b.get("regulated_by") or []) != set(a.get("regulated_by") or [])
            or set(b.get("stored_in") or []) != set(a.get("stored_in") or [])
        ):
            assets_changed.append({
                "id": aid,
                "before_name": b.get("name"),
                "after_name": a.get("name"),
                "before_data_classes": sorted(set(b.get("data_classes") or [])),
                "after_data_classes": sorted(set(a.get("data_classes") or [])),
                "before_worst_case": b.get("worst_case"),
                "after_worst_case": a.get("worst_case"),
            })

    commit_delta = {"before": before.get("commit_sha"), "after": after.get("commit_sha")}

    diff = {
        "schema_version": "1.0",
        "commit_delta": commit_delta,
        "nodes_added": nodes_added,
        "nodes_removed": nodes_removed,
        "edges_added": edges_added,
        "edges_removed": edges_removed,
        "controls_removed": controls_removed,
        "boundary_class_regressions": boundary_class_regressions,
        "boundary_class_improvements": boundary_class_improvements,
        "assets_added": assets_added,
        "assets_removed": assets_removed,
        "assets_changed": assets_changed,
    }
    diff["summary"] = {
        "nodes_added": len(nodes_added),
        "nodes_removed": len(nodes_removed),
        "edges_added": len(edges_added),
        "edges_removed": len(edges_removed),
        "controls_removed": len(controls_removed),
        "boundary_class_regressions": len(boundary_class_regressions),
        "boundary_class_improvements": len(boundary_class_improvements),
        "assets_added": len(assets_added),
        "assets_removed": len(assets_removed),
        "assets_changed": len(assets_changed),
    }
    diff["has_regressions"] = bool(
        controls_removed or boundary_class_regressions or nodes_removed or assets_removed
    )
    return diff


def _md_table(rows: list[dict], columns: list[str]) -> str:
    if not rows:
        return "No changes.\n"
    lines = ["| " + " | ".join(columns) + " |", "| " + " | ".join(["---"] * len(columns)) + " |"]
    for row in rows:
        cells = [str(row.get(c, "")).replace("\n", " ").replace("|", "/") for c in columns]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def render_markdown(diff: dict) -> str:
    parts = ["# Architecture Graph Diff Report", ""]
    delta = diff["commit_delta"]
    parts.append(f"**Commit delta:** `{delta.get('before')}` -> `{delta.get('after')}`")
    parts.append("")

    parts.append("## Regressions (attention required)")
    parts.append("")
    parts.append("### Controls removed or weakened")
    parts.append("")
    parts.append(_md_table(
        diff["controls_removed"],
        ["id", "name", "before_status", "after_status"],
    ))
    parts.append("### Boundary class regressions")
    parts.append("")
    parts.append(_md_table(
        diff["boundary_class_regressions"],
        ["from", "to", "kind", "before_boundary_class", "after_boundary_class"],
    ))
    parts.append("### Nodes removed")
    parts.append("")
    parts.append(_md_table(
        [{"id": n.get("id"), "kind": n.get("kind"), "name": n.get("name")} for n in diff["nodes_removed"]],
        ["id", "kind", "name"],
    ))

    parts.append("## Other changes")
    parts.append("")
    parts.append("### Nodes added")
    parts.append("")
    parts.append(_md_table(
        [{"id": n.get("id"), "kind": n.get("kind"), "name": n.get("name")} for n in diff["nodes_added"]],
        ["id", "kind", "name"],
    ))
    parts.append("### Edges added")
    parts.append("")
    parts.append(_md_table(
        [{"from": e.get("from"), "to": e.get("to"), "kind": e.get("kind")} for e in diff["edges_added"]],
        ["from", "to", "kind"],
    ))
    parts.append("### Edges removed")
    parts.append("")
    parts.append(_md_table(
        [{"from": e.get("from"), "to": e.get("to"), "kind": e.get("kind")} for e in diff["edges_removed"]],
        ["from", "to", "kind"],
    ))
    parts.append("### Boundary class improvements")
    parts.append("")
    parts.append(_md_table(
        diff["boundary_class_improvements"],
        ["from", "to", "kind", "before_boundary_class", "after_boundary_class"],
    ))

    parts.append("### Assets added")
    parts.append("")
    parts.append(_md_table(
        [{"id": a.get("id"), "name": a.get("name"), "data_classes": a.get("data_classes")} for a in diff["assets_added"]],
        ["id", "name", "data_classes"],
    ))
    parts.append("### Assets removed")
    parts.append("")
    parts.append(_md_table(
        [{"id": a.get("id"), "name": a.get("name"), "data_classes": a.get("data_classes")} for a in diff["assets_removed"]],
        ["id", "name", "data_classes"],
    ))
    parts.append("### Assets changed")
    parts.append("")
    parts.append(_md_table(
        diff["assets_changed"],
        ["id", "before_name", "after_name", "before_data_classes", "after_data_classes"],
    ))

    return "\n".join(parts) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--before", required=True, help="path to the earlier arch-graph.json")
    ap.add_argument("--after", required=True, help="path to the later arch-graph.json")
    ap.add_argument("--out", required=True, help="path to write the JSON diff report")
    ap.add_argument("--markdown", help="optional path to write a human-readable Markdown summary")
    args = ap.parse_args(argv[1:])

    before_path = Path(args.before).expanduser()
    after_path = Path(args.after).expanduser()

    if not before_path.is_file():
        print(f"[diff_graph] before graph does not exist: {before_path}", file=sys.stderr)
        return 2
    if not after_path.is_file():
        print(f"[diff_graph] after graph does not exist: {after_path}", file=sys.stderr)
        return 2

    before = load_graph("before", before_path)
    after = load_graph("after", after_path)

    diff = compute_diff(before, after)

    out_path = Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(diff, indent=2) + "\n", encoding="utf-8")

    if args.markdown:
        md_path = Path(args.markdown).expanduser()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(diff), encoding="utf-8")

    summary = dict(diff["summary"])
    summary["has_regressions"] = diff["has_regressions"]
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
