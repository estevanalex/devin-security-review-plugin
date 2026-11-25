#!/usr/bin/env python3
"""Merge the discovery subagent's DFD graph additions into arch-graph.json.

Usage
-----
    merge_dfd_graph_edges.py --arch-graph <arch-graph.json> \
        --discovery-manifest <discovery-manifest.json> --out <arch-graph.json>

Why this exists
----------------
`references/arch-graph-schema.json`'s own description has always said
`arch-graph.json` is "edged with flows by the DFD subagent" -- but nothing
ever implemented that half of the design. `scout_repo.py` seeds only
structural edges (`project_ref`, `depends_on`) and a coarse default
`trust_zone` (`"application"`/`"data"`); DFD's flow analysis already knows
the real runtime hops (gateway to service to broker) and which nodes are
genuinely internet-facing, but that knowledge only ever landed in
`dfd-summary.md`'s prose and Mermaid diagrams, never back in the graph the
QA subagent walks when confirming attack paths. That gap is why a real run
positioned 0 of
8 canonical actors and found nothing to traverse even when positioned: the
graph had no edges representing the flows the report itself describes.

This script is the deterministic merge half of closing that gap. The
discovery subagent (which owns the DFD job) proposes graph additions (new
nodes for entities `scout_repo.py`
could not seed, edges for each flow's boundary sequence, and `trust_zone`/
`internet_facing` refinements on nodes it can now classify precisely) in
`discovery-manifest.json`'s `graph_additions` field; this script validates and
applies them. No subagent writes `arch-graph.json` directly -- same
discipline as every other deterministic step in this pipeline (compare
`scout_repo.py` / `derive_units.py` / `plan_review.py`).

`graph_additions` shape (all three keys optional; absent/malformed is a
coverage gap, not a hard failure -- see `--warnings-out`)
-----------------------------------------------------------------------
    {
      "nodes": [
        {"id": ..., "kind": ..., "name": ..., "evidence": [...], "confidence": ...,
         "trust_zone": ... (optional), "internet_facing": ... (optional)}
      ],
      "node_updates": [
        {"id": <must already exist>, "trust_zone": ... (optional), "internet_facing": ... (optional)}
      ],
      "edges": [
        {"from": <node id>, "to": <node id>, "kind": ..., "evidence": [...],
         "protocol": ... (optional), "data_classes": [...] (optional),
         "crosses_boundary": ... (optional), "boundary_class": ... (optional),
         "control": ... (optional)}
      ],
      "assets": [
        {"id": ..., "name": ..., "data_classes": [...], "worst_case": ...,
         "stored_in": [<node id>, ...], "evidence": [...],
         "owner": ... (optional), "regulated_by": [...] (optional),
         "source": "inferred" | "confirmed_context" | "declared_only" (optional)}
      ]
    }

Validation discipline
----------------------
- A new node must have a non-empty `evidence` list and a `kind` from the
  schema's enum -- never invented, never counter-based.
- A `node_updates` entry must target a node ID that already exists (either
  in the original graph or in this same batch's new nodes) -- an update is
  a refinement, never a way to sneak in an unevidenced node.
- An edge's `from`/`to` must both resolve to a real node ID after nodes and
  updates are applied, and `kind` must be from the schema's enum. An edge
  whose endpoints do not resolve is dropped and counted, not silently kept
  with a dangling reference downstream consumers would choke on.
- Assets must have the required `arch-graph-schema.json` fields, a non-empty
  `evidence` list, and every `stored_in` entry must resolve to a node that
  exists after nodes and node_updates are applied. Assets are deduplicated
  by `id`.
- Edges are deduplicated by `(from, to, kind)` against both the existing
  graph and each other -- a DFD flow re-describing a `project_ref`/
  `depends_on` edge `scout_repo.py` already seeded adds nothing.

Exit codes
----------
0   success (zero additions is a normal outcome if DFD proposed none)
2   hard failure: --arch-graph or --discovery-manifest missing/unreadable/malformed,
    or --out could not be written
"""

import argparse
import json
import re
import sys
from pathlib import Path

# C0 control characters (except tab, LF, CR) corrupt JSON and Markdown and must
# be stripped from any model-authored file before parsing. The DFD subagent may
# emit \x0b, \x0c or similar in prose embedded in the manifest.
_C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


NODE_KINDS = {
    "deployable", "component", "shared_library", "data_store",
    "external_service", "secret", "ai_model", "tool", "queue",
    "trust_zone", "package",
}
EDGE_KINDS = {
    "http", "rpc", "queue", "import", "project_ref", "depends_on",
    "deploy", "read", "write", "invoke", "prompt",
}
BOUNDARY_CLASSES = {"enforced", "partial", "unverified", "unpinned", "disabled", "absent", None}
NODE_CONFIDENCE = {"confirmed", "inferred", "declared_only"}
ASSET_SOURCES = {"confirmed_context", "inferred", "declared_only"}
ASSET_REQUIRED_KEYS = ("id", "name", "data_classes", "worst_case", "stored_in", "evidence")


def _err(msg: str) -> None:
    print(f"[merge_dfd_graph_edges] {msg}", file=sys.stderr)


def load_json(label: str, path: Path) -> dict:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        _err(f"cannot read {label} {path}: {exc}")
        sys.exit(2)
    # Strip C0 control characters that model output can introduce into JSON
    # strings.  This is a defensive normalization, not an endorsement of emitting
    # them: `agents/discovery-subagent.md`'s escaping rules forbid them, and the
    # QA gate still
    # rejects C0 controls in the final Markdown report.
    raw = _C0_CONTROL_RE.sub("", raw)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        _err(f"{label} {path} is not valid JSON: {exc}")
        sys.exit(2)
    if not isinstance(data, dict):
        _err(f"{label} {path} must contain a JSON object")
        sys.exit(2)
    return data


def _valid_new_node(node: dict, warnings: list) -> bool:
    if not isinstance(node, dict):
        warnings.append("skipped a non-object entry in graph_additions.nodes")
        return False
    node_id = node.get("id")
    if not node_id or not isinstance(node_id, str):
        warnings.append("skipped a node with no string 'id'")
        return False
    if node.get("kind") not in NODE_KINDS:
        warnings.append(f"skipped node '{node_id}': kind '{node.get('kind')}' is not in the schema's enum")
        return False
    if not node.get("name"):
        warnings.append(f"skipped node '{node_id}': missing 'name'")
        return False
    evidence = node.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        warnings.append(f"skipped node '{node_id}': 'evidence' must be a non-empty array -- a node with no citation is not evidence, it is an assertion")
        return False
    if node.get("confidence") not in NODE_CONFIDENCE:
        warnings.append(f"skipped node '{node_id}': confidence '{node.get('confidence')}' is not in the schema's enum")
        return False
    return True


def _valid_edge_shape(edge: dict, warnings: list) -> bool:
    if not isinstance(edge, dict):
        warnings.append("skipped a non-object entry in graph_additions.edges")
        return False
    if not edge.get("from") or not edge.get("to"):
        warnings.append(f"skipped an edge with a missing 'from' or 'to': {edge}")
        return False
    if edge.get("kind") not in EDGE_KINDS:
        warnings.append(f"skipped edge {edge.get('from')}->{edge.get('to')}: kind '{edge.get('kind')}' is not in the schema's enum")
        return False
    evidence = edge.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        warnings.append(f"skipped edge {edge.get('from')}->{edge.get('to')}: 'evidence' must be a non-empty array")
        return False
    if edge.get("boundary_class", None) not in BOUNDARY_CLASSES:
        warnings.append(f"skipped edge {edge.get('from')}->{edge.get('to')}: boundary_class '{edge.get('boundary_class')}' is not in the schema's enum")
        return False
    return True


def _valid_new_asset(asset: dict, warnings: list) -> bool:
    if not isinstance(asset, dict):
        warnings.append("skipped a non-object entry in graph_additions.assets")
        return False
    asset_id = asset.get("id")
    if not asset_id or not isinstance(asset_id, str):
        warnings.append("skipped an asset with no string 'id'")
        return False
    missing = [k for k in ASSET_REQUIRED_KEYS if k not in asset or asset[k] in (None, [])]
    if missing:
        warnings.append(f"skipped asset '{asset_id}': missing or empty required key(s): {', '.join(missing)}")
        return False
    if not isinstance(asset.get("data_classes"), list):
        warnings.append(f"skipped asset '{asset_id}': 'data_classes' must be a list")
        return False
    if not isinstance(asset.get("stored_in"), list):
        warnings.append(f"skipped asset '{asset_id}': 'stored_in' must be a list of node IDs")
        return False
    if not isinstance(asset.get("evidence"), list) or not asset["evidence"]:
        warnings.append(f"skipped asset '{asset_id}': 'evidence' must be a non-empty list")
        return False
    if asset.get("source") is not None and asset.get("source") not in ASSET_SOURCES:
        warnings.append(f"skipped asset '{asset_id}': source '{asset.get('source')}' is not in the allowed enum")
        return False
    return True


def merge(graph: dict, graph_additions: dict) -> dict:
    warnings: list[str] = []
    nodes = graph.get("nodes")
    edges = graph.get("edges")
    if not isinstance(nodes, list):
        nodes = []
    if not isinstance(edges, list):
        edges = []

    node_ids = {n.get("id") for n in nodes if isinstance(n, dict) and n.get("id")}
    existing_edge_keys = {
        (e.get("from"), e.get("to"), e.get("kind"))
        for e in edges if isinstance(e, dict)
    }

    nodes_added = 0
    for candidate in graph_additions.get("nodes") or []:
        if not _valid_new_node(candidate, warnings):
            continue
        node_id = candidate["id"]
        if node_id in node_ids:
            warnings.append(f"skipped node '{node_id}': a node with this ID already exists -- use node_updates to refine an existing node, not a new node entry")
            continue
        node = {
            "id": node_id,
            "kind": candidate["kind"],
            "name": candidate["name"],
            "evidence": sorted(set(candidate["evidence"])),
            "confidence": candidate["confidence"],
        }
        for optional in ("trust_zone", "internet_facing", "deployable_unit", "language", "owner"):
            if candidate.get(optional) is not None:
                node[optional] = candidate[optional]
        nodes.append(node)
        node_ids.add(node_id)
        nodes_added += 1

    node_updates_applied = 0
    node_index = {n["id"]: n for n in nodes if isinstance(n, dict) and n.get("id")}
    for update in graph_additions.get("node_updates") or []:
        if not isinstance(update, dict) or not update.get("id"):
            warnings.append("skipped a node_updates entry with no 'id'")
            continue
        target_id = update["id"]
        if target_id not in node_index:
            warnings.append(f"skipped node_updates for '{target_id}': no node with this ID exists -- an update refines an existing node, it never creates one")
            continue
        node = node_index[target_id]
        applied = False
        if "trust_zone" in update and update["trust_zone"] is not None:
            node["trust_zone"] = update["trust_zone"]
            applied = True
        if "internet_facing" in update and update["internet_facing"] is not None:
            node["internet_facing"] = update["internet_facing"]
            applied = True
        if applied:
            node_updates_applied += 1
        else:
            warnings.append(f"node_updates entry for '{target_id}' set neither trust_zone nor internet_facing -- nothing to apply")

    edges_added = 0
    edges_deduplicated = 0
    edges_dangling = 0
    for candidate in graph_additions.get("edges") or []:
        if not _valid_edge_shape(candidate, warnings):
            continue
        from_id, to_id, kind = candidate["from"], candidate["to"], candidate["kind"]
        if from_id not in node_ids or to_id not in node_ids:
            edges_dangling += 1
            warnings.append(
                f"skipped edge {from_id}->{to_id}:{kind}: endpoint(s) do not resolve to a node ID in "
                "the graph after nodes/node_updates were applied -- a dangling edge is worse than a missing one"
            )
            continue
        key = (from_id, to_id, kind)
        if key in existing_edge_keys:
            edges_deduplicated += 1
            continue
        edge = {
            "from": from_id,
            "to": to_id,
            "kind": kind,
            "evidence": sorted(set(candidate["evidence"])),
        }
        for optional in ("protocol", "data_classes", "crosses_boundary", "boundary_class", "control"):
            if candidate.get(optional) is not None:
                edge[optional] = candidate[optional]
        edges.append(edge)
        existing_edge_keys.add(key)
        edges_added += 1

    # Merge DFD-proposed assets. Assets are validated, deduplicated by id,
    # and their stored_in node IDs must resolve after nodes/node_updates.
    existing_assets: dict[str, dict] = {}
    for a in (graph.get("assets") or []):
        if isinstance(a, dict) and a.get("id"):
            existing_assets[a["id"]] = a

    assets_added = 0
    assets_deduplicated = 0
    for candidate in (graph_additions.get("assets") or []):
        if not _valid_new_asset(candidate, warnings):
            continue
        asset_id = candidate["id"]
        if asset_id in existing_assets:
            assets_deduplicated += 1
            continue
        missing_stores = [s for s in candidate["stored_in"] if s not in node_ids]
        if missing_stores:
            warnings.append(
                f"skipped asset '{asset_id}': stored_in node(s) do not resolve: {missing_stores}"
            )
            continue
        asset = {
            "id": asset_id,
            "name": candidate["name"],
            "data_classes": sorted(set(candidate["data_classes"])),
            "worst_case": candidate["worst_case"],
            "stored_in": sorted(set(candidate["stored_in"])),
            "source": candidate.get("source", "inferred"),
        }
        if candidate.get("owner") is not None:
            asset["owner"] = candidate["owner"]
        if candidate.get("regulated_by"):
            asset["regulated_by"] = sorted(set(candidate["regulated_by"]))
        if candidate.get("evidence"):
            asset["evidence"] = sorted(set(candidate["evidence"]))
        existing_assets[asset_id] = asset
        assets_added += 1

    graph["nodes"] = nodes
    graph["edges"] = edges
    graph["assets"] = list(existing_assets.values())

    return {
        "graph": graph,
        "summary": {
            "nodes_added": nodes_added,
            "node_updates_applied": node_updates_applied,
            "edges_added": edges_added,
            "edges_deduplicated": edges_deduplicated,
            "edges_dangling": edges_dangling,
            "assets_added": assets_added,
            "assets_deduplicated": assets_deduplicated,
            "entries_skipped": len(warnings),
        },
        "warnings": warnings,
    }


def main(argv: list) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--discovery-manifest", required=True, help="path to discovery-manifest.json (carries graph_additions)")
    ap.add_argument("--out", required=True, help="path to write the merged arch-graph.json (may be the same path)")
    ap.add_argument(
        "--max-dangling",
        type=int,
        default=0,
        help="fail if more than this many DFD edges are dangling (default: 0)",
    )
    args = ap.parse_args(argv[1:])

    graph_path = Path(args.arch_graph).expanduser()
    disc_manifest_path = Path(args.discovery_manifest).expanduser()
    out_path = Path(args.out).expanduser()

    if not graph_path.is_file():
        _err(f"arch graph does not exist: {graph_path}")
        return 2
    if not disc_manifest_path.is_file():
        _err(f"discovery manifest does not exist: {disc_manifest_path}")
        return 2

    graph = load_json("arch graph", graph_path)
    dfd_manifest = load_json("discovery manifest", disc_manifest_path)

    if not isinstance(graph.get("nodes"), list) or not isinstance(graph.get("edges"), list):
        _err(f"arch graph {graph_path}: 'nodes' and 'edges' must both be arrays")
        return 2

    graph_additions = dfd_manifest.get("graph_additions")
    if not isinstance(graph_additions, dict):
        graph_additions = {}

    result = merge(graph, graph_additions)

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result["graph"], indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        _err(f"cannot write --out {out_path}: {exc}")
        return 2

    for w in result["warnings"]:
        print(f"[merge_dfd_graph_edges] WARNING: {w}", file=sys.stderr)
    print(json.dumps(result["summary"], indent=2))

    if result["summary"]["edges_dangling"] > args.max_dangling:
        _err(
            f"{result['summary']['edges_dangling']} DFD edges were dangling, "
            f"exceeding --max-dangling={args.max_dangling}. "
            "Ensure the DFD subagent creates graph_additions.nodes for every edge endpoint."
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
