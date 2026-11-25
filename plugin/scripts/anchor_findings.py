#!/usr/bin/env python3
"""Anchor per-group findings to the architecture graph.

Usage
-----
    anchor_findings.py \
      --findings <findings-aggregated.json> \
      --arch-graph <arch-graph.json> \
      --out <findings-anchored.json>

Why this exists
---------------
The threat-model QA subagent confirms attack paths against the graph, so it
needs to know which graph nodes a finding is anchored to. The per-group
`threat-model-subagent`
writes findings with file/line evidence, but it does not always name a graph
node id. This script maps each finding's evidence back to the graph and fills
in `rationale.graph_node`, `rationale.graph_edge`, and `rationale.asset_id`
when they are missing.

Anchoring rules
---------------
1. Build a file -> node index from the graph.
   - For each node, take its `id` and each `evidence[]` string.
   - Strip `:line-range` suffixes.
   - Map the file/directory path to the node id.
2. For each evidence item whose `reference` is a repo-relative file path, find
   the best-matching node whose path contains or is contained by that file.
3. The "primary" graph node for a finding is the node with the longest shared
   prefix with the finding's `component` or its evidence.
4. `rationale.graph_node` is set to that node id.
5. If the finding spans a boundary crossing (its evidence mentions multiple
   trust zones), `rationale.graph_edge` is set to a representative boundary
   edge key.
6. If `rationale.asset_id` is null, choose an asset whose `stored_in` contains
   the primary graph node and whose `data_classes` intersect the finding's
   evidence data classes or categories. If no exact match, pick any asset in
   the same component subtree with the highest-priority data class.

The script is non-destructive: it only fills null/empty fields; it never
overwrites a value the subagent provided.

Exit codes
----------
0   success
2   hard failure: missing/unreadable inputs, or --out could not be written
"""

import argparse
import json
import sys
from pathlib import Path


def _err(msg: str) -> None:
    print(f"[anchor_findings] {msg}", file=sys.stderr)


def _die(msg: str) -> int:
    _err(msg)
    return 2


def _load_json(path: Path, what: str, required: bool = True) -> dict | None:
    if not path.is_file():
        if required:
            return _die(f"{what} not found: {path}")
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        if required:
            return _die(f"cannot read {what} {path}: {exc}")
        _err(f"cannot read {what} {path}: {exc}")
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        if required:
            return _die(f"{what} is not valid JSON ({path}): {exc}")
        _err(f"{what} is not valid JSON ({path}): {exc}")
        return None


def _path_from_reference(ref: str) -> str:
    """Strip :line-range and any trailing whitespace from a file reference."""
    if not isinstance(ref, str):
        return ""
    # Handle `path:line` or `path:line-line`.
    return ref.split(":")[0].strip()


def _build_file_index(graph: dict) -> dict:
    """Return {file_or_dir: [node_id, ...]} for matching."""
    index: dict[str, set[str]] = {}
    for node in graph.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        node_id = node.get("id")
        if not node_id:
            continue

        # Index the node id itself if it looks like a path.
        if "/" in node_id or "\\" in node_id:
            index.setdefault(node_id.replace("\\", "/").lower(), set()).add(node_id)

        # Index every evidence path.
        for ev in node.get("evidence") or []:
            ev_path = _path_from_reference(ev).replace("\\", "/").lower()
            if ev_path:
                index.setdefault(ev_path, set()).add(node_id)
                # Also index the directory.
                while "/" in ev_path:
                    ev_path = ev_path.rsplit("/", 1)[0]
                    if ev_path:
                        index.setdefault(ev_path, set()).add(node_id)

    return {k: sorted(v) for k, v in index.items()}


def _longest_common_prefix(a: str, b: str) -> int:
    a = a.replace("\\", "/").lower()
    b = b.replace("\\", "/").lower()
    limit = min(len(a), len(b))
    for i in range(limit):
        if a[i] != b[i]:
            return i
    return limit


def _node_for_file(file_path: str, file_index: dict, node_index: dict) -> str | None:
    """Find the best-matching node for a file path."""
    file_path = file_path.replace("\\", "/").lower()
    if not file_path:
        return None

    # Exact file path match.
    if file_path in file_index:
        candidates = file_index[file_path]
        if len(candidates) == 1:
            return candidates[0]
        # Multiple: prefer the one whose id is a prefix of the file path.
        for c in candidates:
            if file_path.startswith(c.replace("\\", "/").lower()):
                return c
        return candidates[0]

    # Directory-prefix walk.
    best = None
    best_score = -1
    for key, candidates in file_index.items():
        if file_path.startswith(key + "/") or key.startswith(file_path + "/") or file_path == key:
            score = _longest_common_prefix(file_path, key)
            for c in candidates:
                if score > best_score:
                    best_score = score
                    best = c
    return best


def _data_classes_for_finding(finding: dict) -> set:
    classes = set()
    for ev in finding.get("evidence") or []:
        if isinstance(ev, dict):
            dc = ev.get("data_class")
            if dc:
                classes.add(dc.lower())
    for cat in finding.get("categories") or []:
        if not isinstance(cat, dict):
            continue
        # Framework ID may imply a data class, but we keep it literal.
    if finding.get("defect_class"):
        # Some defect classes imply a data class.
        dc = finding["defect_class"].lower()
        if "credential" in dc or "secret" in dc:
            classes.add("credentials")
        if "pii" in dc or "personal" in dc:
            classes.add("pii")
        if "financial" in dc:
            classes.add("financial")
        if "payment" in dc:
            classes.add("payment")
    return classes


def _asset_for_node(graph: dict, node_id: str, preferred_classes: set) -> str | None:
    """Pick the best asset for a node based on stored_in and data class overlap."""
    assets = [a for a in graph.get("assets") or [] if isinstance(a, dict)]
    if not assets:
        return None

    # First: assets whose stored_in contains this node.
    stored = [a for a in assets if node_id in (a.get("stored_in") or [])]
    if not stored:
        # Also consider assets stored in any data_store reachable from this node?
        # For now, fall back to all assets.
        stored = assets

    best = None
    best_score = -1
    for asset in stored:
        asset_classes = {c.lower() for c in asset.get("data_classes") or [] if isinstance(c, str)}
        overlap = len(asset_classes & preferred_classes)
        score = overlap * 10 + len(asset_classes)
        if score > best_score:
            best_score = score
            best = asset

    return best["id"] if best else None


def _boundary_edge_for_finding(graph: dict, node_id: str, finding: dict) -> str | None:
    """Find a boundary edge connected to the primary node that matches the finding."""
    if not node_id:
        return None
    node = next((n for n in graph.get("nodes") or [] if n.get("id") == node_id), None)
    if not node:
        return None
    zone = node.get("trust_zone")
    refs = {_path_from_reference(ev.get("reference", "")) for ev in finding.get("evidence") or [] if isinstance(ev, dict)}

    best = None
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if edge.get("from") != node_id and edge.get("to") != node_id:
            continue
        if not edge.get("crosses_boundary"):
            continue
        # Score by whether the edge evidence is in the finding evidence.
        edge_ev = {e.split(":")[0] for e in edge.get("evidence") or []}
        overlap = len(refs & {e.replace("\\", "/").lower() for e in edge_ev})
        if overlap:
            return f"{edge.get('from')}->{edge.get('to')}:{edge.get('kind')}"
        if best is None and edge.get("boundary_class") in ("unverified", "partial", "unpinned", "disabled", "absent"):
            best = f"{edge.get('from')}->{edge.get('to')}:{edge.get('kind')}"
    return best


def _anchor_finding(finding: dict, graph: dict, file_index: dict) -> dict:
    """Return a possibly-mutated copy with graph anchors filled in."""
    rationale = finding.setdefault("rationale", {})
    if not isinstance(rationale, dict):
        finding["rationale"] = rationale = {}

    if not rationale.get("graph_node"):
        best = None
        best_score = -1

        # Try finding component first.
        component = finding.get("component")
        if component:
            best = _node_for_file(component, file_index, {})

        # Try evidence references.
        if not best:
            for ev in finding.get("evidence") or []:
                if not isinstance(ev, dict):
                    continue
                ref = _path_from_reference(ev.get("reference", ""))
                node_id = _node_for_file(ref, file_index, {})
                if node_id:
                    score = _longest_common_prefix(ref, node_id)
                    if score > best_score:
                        best_score = score
                        best = node_id

        if best:
            rationale["graph_node"] = best

    if not rationale.get("graph_edge") and rationale.get("graph_node"):
        edge = _boundary_edge_for_finding(graph, rationale["graph_node"], finding)
        if edge:
            rationale["graph_edge"] = edge

    if rationale.get("asset_id") is None and rationale.get("graph_node"):
        preferred = _data_classes_for_finding(finding)
        asset_id = _asset_for_node(graph, rationale["graph_node"], preferred)
        if not asset_id and rationale.get("graph_edge"):
            # Try the destination side of the boundary edge.
            parts = rationale["graph_edge"].split("->")
            if len(parts) == 2:
                to_id = parts[1].rsplit(":", 1)[0]
                asset_id = _asset_for_node(graph, to_id, preferred)
        if asset_id:
            rationale["asset_id"] = asset_id

    return finding


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="path to findings-aggregated.json")
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--out", required=True, help="path to write findings-anchored.json")
    args = ap.parse_args(argv)

    findings_path = Path(args.findings).expanduser()
    graph_path = Path(args.arch_graph).expanduser()

    findings_doc = _load_json(findings_path, "findings", required=True)
    if findings_doc is None:
        return 2

    graph = _load_json(graph_path, "arch-graph", required=True)
    if graph is None:
        return 2

    findings = findings_doc.get("findings")
    if not isinstance(findings, list):
        return _die(f"{findings_path} must contain a top-level 'findings' array")

    file_index = _build_file_index(graph)
    anchored = 0
    assets_filled = 0
    edges_filled = 0

    out_findings = []
    for entry in findings:
        if isinstance(entry, dict) and "finding" in entry:
            finding = entry["finding"]
        else:
            finding = entry

        if not isinstance(finding, dict):
            out_findings.append(entry)
            continue

        before = (
            finding.get("rationale", {}).get("graph_node"),
            finding.get("rationale", {}).get("graph_edge"),
            finding.get("rationale", {}).get("asset_id"),
        )
        _anchor_finding(finding, graph, file_index)
        after = (
            finding.get("rationale", {}).get("graph_node"),
            finding.get("rationale", {}).get("graph_edge"),
            finding.get("rationale", {}).get("asset_id"),
        )
        if after[0] and not before[0]:
            anchored += 1
        if after[1] and not before[1]:
            edges_filled += 1
        if after[2] and not before[2]:
            assets_filled += 1

        out_findings.append(entry)

    out_doc = dict(findings_doc)
    out_doc["findings"] = out_findings
    out_doc["anchored_stats"] = {
        "graph_nodes_filled": anchored,
        "graph_edges_filled": edges_filled,
        "asset_ids_filled": assets_filled,
    }

    out_path = Path(args.out).expanduser()
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        return _die(f"cannot write {out_path}: {exc}")

    print(json.dumps(out_doc["anchored_stats"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
