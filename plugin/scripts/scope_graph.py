#!/usr/bin/env python3
"""Scope a full architecture graph to a single component group.

Usage
-----
    scope_graph.py \
      --arch-graph <arch-graph.json> \
      --component-groups <component-groups.json> \
      --group <group-name> \
      --out <arch-graph-scoped.json> \
      [--max-hops 3] [--full-assets]

Why this exists
---------------
The full `arch-graph.json` can be hundreds of thousands of lines. Per-group
threat-model subagents do not need the whole estate; they need the component
they are analysing and the nodes reachable across a small number of hops. This
script extracts a deterministic, stable sub-graph for one group so the subagent
has enough context to position actors and controls without being drowned by
the whole repository.

Scope rules
-----------
1. Seed nodes are the graph nodes whose `id` matches one of the group's
   `component` entries, or whose `name` or `evidence` contains the component
   name/path.
2. From each seed, walk directed `edges` up to `--max-hops` (default 3) using
   any edge kind. Collect all reached node ids.
3. Include assets whose `stored_in` node is in the reached set.
4. Include controls and actors that enforce or start on edges/nodes in the
   reached set. `enforces_edges` is matched against edge keys in the reached set.
5. Preserve the top-level graph metadata (`schema_version`, `repo_path`, etc.).
6. If `--full-assets` is set, copy the entire `assets[]` array (useful when the
   group needs to reason about assets it does not directly store).

Exit codes
----------
0   success
2   hard failure: missing input, unparseable JSON, or cannot write output
"""

import argparse
import json
import re
import sys
from collections import deque
from pathlib import Path


C0_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _err(msg: str) -> None:
    print(f"[scope_graph] {msg}", file=sys.stderr)


def _die(msg: str) -> int:
    _err(msg)
    return 2


def _normalise(obj):
    """Recursively strip C0 control characters from strings inside JSON data."""
    if isinstance(obj, str):
        return C0_CONTROL_RE.sub("", obj)
    if isinstance(obj, list):
        return [_normalise(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _normalise(v) for k, v in obj.items()}
    return obj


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
        return _normalise(json.loads(raw))
    except json.JSONDecodeError as exc:
        if required:
            return _die(f"{what} is not valid JSON ({path}): {exc}")
        _err(f"{what} is not valid JSON ({path}): {exc}")
        return None


def _edge_key(edge: dict) -> str:
    return f"{edge.get('from')}->{edge.get('to')}:{edge.get('kind')}"


def _merge_dfd_graph_additions(graph: dict, dfd_manifest: dict) -> dict:
    """Merge `graph_additions` from the DFD manifest into the architecture graph.

    This ensures DFD runtime flow edges and any nodes they introduce are present
    in the full graph before scoping, even if `merge_dfd_graph_edges.py` did not
    write them (for example, because the DFD manifest was repaired after the
    merge step). Edges whose endpoints do not exist in either the graph or the
    additions are dropped with a warning.
    """
    additions = dfd_manifest.get("graph_additions") if isinstance(dfd_manifest, dict) else None
    if not isinstance(additions, dict):
        return graph

    new_nodes = list(graph.get("nodes") or [])
    new_edges = list(graph.get("edges") or [])
    node_ids = {n.get("id") for n in new_nodes if n.get("id")}
    edge_keys = {_edge_key(e) for e in new_edges}

    added_nodes = additions.get("nodes") or []
    if isinstance(added_nodes, list):
        for node in added_nodes:
            if not isinstance(node, dict):
                continue
            nid = node.get("id")
            if not nid:
                continue
            if nid in node_ids:
                continue
            node_ids.add(nid)
            new_nodes.append(node)

    added_edges = additions.get("edges") or []
    if isinstance(added_edges, list):
        for edge in added_edges:
            if not isinstance(edge, dict):
                continue
            src = edge.get("from")
            dst = edge.get("to")
            if not src or not dst:
                continue
            if src not in node_ids or dst not in node_ids:
                _err(f"DFD edge {src}->{dst} skipped: endpoint not in graph or graph_additions.nodes")
                continue
            if _edge_key(edge) in edge_keys:
                continue
            edge_keys.add(_edge_key(edge))
            new_edges.append(edge)

    graph["nodes"] = new_nodes
    graph["edges"] = new_edges
    return graph


def _tokens(text: str) -> set:
    """Lowercase alnum tokens of length > 1 — for name-overlap matching."""
    return {t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if len(t) > 1}


def _component_index(discovery_manifest: dict | None) -> dict:
    """Map discovery-manifest component name -> its entry (root_path,
    entry_point, type), so name-only group entries can be matched against
    graph evidence paths."""
    index = {}
    for comp in (discovery_manifest or {}).get("components") or []:
        if isinstance(comp, dict) and comp.get("name"):
            index[comp["name"]] = comp
    return index


def _node_matches_component(node: dict, component: str, repo_path: str,
                            comp_meta: dict | None = None) -> bool:
    """Return True if `node` is a plausible graph representation of `component`."""
    node_id = node.get("id", "")
    name = node.get("name", "")

    if component == node_id or component == name:
        return True

    # Repo-rooted component names often become node ids with a common prefix.
    comp_path = component.replace("\\", "/")
    for field in (node_id, name):
        if field.startswith(comp_path) or comp_path.startswith(field):
            return True

    # Evidence strings may reference the component directory or a key file.
    for ev in node.get("evidence") or []:
        ev_path = ev.split(":")[0].replace("\\", "/")
        if ev_path == comp_path or ev_path.startswith(comp_path + "/"):
            return True
        if comp_path.startswith(ev_path):
            return True

    # Structured hints from the discovery manifest: the component's own
    # root_path / entry_point are authoritative evidence paths for it.
    if comp_meta:
        for hint in (comp_meta.get("root_path"), comp_meta.get("entry_point")):
            hint_path = (hint or "").split(":")[0].replace("\\", "/").strip("/")
            if not hint_path:
                continue
            for ev in node.get("evidence") or []:
                ev_path = ev.split(":")[0].replace("\\", "/")
                if (ev_path == hint_path or ev_path.startswith(hint_path + "/")
                        or hint_path.startswith(ev_path)):
                    return True

    # Fallback: normalised token overlap between the component name and the
    # node's name/id — catches renames like "CI pipeline" vs "GitHub Actions
    # CI — test job" and "PostgreSQL orders store" vs "PostgreSQL — orders".
    comp_toks = _tokens(component)
    node_toks = _tokens(name) | _tokens(node_id)
    if comp_toks and node_toks:
        shared = comp_toks & node_toks
        smaller = min(len(comp_toks), len(node_toks))
        if len(shared) >= 2 and len(shared) >= (smaller + 1) // 2:
            return True

    return False


def _find_seed_nodes(graph: dict, components: list, repo_path: str,
                     comp_index: dict | None = None) -> set:
    seeds = set()
    comp_index = comp_index or {}
    for node in graph.get("nodes") or []:
        for component in components:
            if _node_matches_component(node, component, repo_path,
                                       comp_index.get(component)):
                seeds.add(node["id"])
    return seeds


def _scope_graph(graph: dict, seed_ids: set, max_hops: int) -> set:
    """BFS from seed ids across directed edges, return reached node ids."""
    if not seed_ids:
        return set()

    node_index = {n["id"]: n for n in graph.get("nodes") or [] if n.get("id")}
    edges = graph.get("edges") or []
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        src = edge.get("from")
        dst = edge.get("to")
        if not src or not dst:
            continue
        adjacency.setdefault(src, []).append(dst)

    reached: set = set(seed_ids)
    queue = deque([(sid, 0) for sid in seed_ids])

    while queue:
        current, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for nxt in adjacency.get(current, []):
            if nxt not in reached:
                reached.add(nxt)
                queue.append((nxt, depth + 1))

    # Also include the other side of any boundary edge that touches a reached node:
    # a group's trust boundary is only meaningful if the peer zone is visible.
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        src = edge.get("from")
        dst = edge.get("to")
        if (src in reached and dst not in reached) or (dst in reached and src not in reached):
            if edge.get("crosses_boundary"):
                if src in reached:
                    reached.add(dst)
                else:
                    reached.add(src)

    return reached


def _filter_assets(graph: dict, reached: set, full_assets: bool) -> list:
    if full_assets:
        return list(graph.get("assets") or [])
    filtered = []
    for asset in graph.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        stored_in = asset.get("stored_in") or []
        for node_id in stored_in:
            if node_id in reached:
                filtered.append(asset)
                break
    return filtered


def _filter_controls(graph: dict, reached: set) -> list:
    edge_keys = set()
    for edge in graph.get("edges") or []:
        if isinstance(edge, dict) and edge.get("from") in reached and edge.get("to") in reached:
            edge_keys.add(_edge_key(edge))

    filtered = []
    for control in graph.get("controls") or []:
        if not isinstance(control, dict):
            continue
        enforces = control.get("enforces_edges") or []
        if any(e in edge_keys for e in enforces):
            filtered.append(control)
    return filtered


def _filter_actors(graph: dict, reached: set) -> list:
    reached_zones = {graph["nodes"][i].get("trust_zone") for i in range(len(graph.get("nodes") or [])) if graph["nodes"][i].get("id") in reached and graph["nodes"][i].get("trust_zone")}
    filtered = []
    for actor in graph.get("actors") or []:
        if not isinstance(actor, dict):
            continue
        if actor.get("starts_in") in reached_zones:
            filtered.append(actor)
    return filtered


def _build_scoped(graph: dict, group: str, components: list, max_hops: int, full_assets: bool, repo_path: str, comp_index: dict | None = None) -> dict:
    scoped: dict = {
        "schema_version": graph.get("schema_version", "1.0"),
        "repo_path": graph.get("repo_path", repo_path),
        "generated_at": graph.get("generated_at"),
        "commit_sha": graph.get("commit_sha"),
        "scoped_for_group": group,
        "scoped_components": components,
    }

    seed_ids = _find_seed_nodes(graph, components, repo_path, comp_index)
    reached = _scope_graph(graph, seed_ids, max_hops)
    # Always include seed nodes even if not reached (should not happen, but defensive).
    reached.update(seed_ids)

    node_index = {n["id"]: n for n in graph.get("nodes") or [] if n.get("id")}
    scoped["nodes"] = [node_index[nid] for nid in sorted(reached) if nid in node_index]

    scoped["edges"] = [
        e for e in graph.get("edges") or []
        if isinstance(e, dict) and e.get("from") in reached and e.get("to") in reached
    ]

    scoped["assets"] = _filter_assets(graph, reached, full_assets)
    scoped["controls"] = _filter_controls(graph, reached)
    scoped["actors"] = _filter_actors(graph, reached)

    return scoped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch-graph", required=True, help="path to full arch-graph.json")
    ap.add_argument("--component-groups", required=True, help="path to component-groups.json")
    ap.add_argument("--discovery-manifest", default=None, help="optional path to discovery-manifest.json; graph_additions are merged into the full graph before scoping and component root_path/entry_point hints improve seed-node matching")
    ap.add_argument("--group", help="group name to scope for (required unless --all-groups is set)")
    ap.add_argument("--out", required=True, help="path to write scoped arch-graph JSON (directory when --all-groups)")
    ap.add_argument("--max-hops", type=int, default=3, help="maximum BFS depth from seed nodes (default 3)")
    ap.add_argument("--full-assets", action="store_true", help="include all assets, not only those stored in reached nodes")
    ap.add_argument("--all-groups", action="store_true", help="scope every group in component-groups.json and write to threat-groups/<name>/arch-graph-scoped.json")
    args = ap.parse_args(argv)

    if args.all_groups and args.group:
        return _die("--group and --all-groups are mutually exclusive")
    if not args.all_groups and not args.group:
        return _die("--group is required unless --all-groups is set")

    arch_graph_path = Path(args.arch_graph).expanduser()
    graph = _load_json(arch_graph_path, "arch-graph", required=True)
    if graph is None:
        return 2

    comp_index = {}
    if args.discovery_manifest:
        disc = _load_json(Path(args.discovery_manifest).expanduser(),
                          "discovery-manifest", required=False)
        if disc:
            graph = _merge_dfd_graph_additions(graph, disc)
            comp_index = _component_index(disc)

    groups = _load_json(Path(args.component_groups).expanduser(), "component-groups", required=True)
    if groups is None:
        return 2
    if not isinstance(groups, dict):
        return _die("component-groups.json must be a JSON object")

    repo_path = graph.get("repo_path", "")

    if args.all_groups:
        empty_groups = []
        for group, components in groups.items():
            scoped = _build_scoped(graph, group, components, args.max_hops, args.full_assets, repo_path, comp_index)
            if not scoped["nodes"]:
                empty_groups.append(group)
                _err(f"group '{group}' scoped to 0 nodes — no component matched "
                     "a graph seed; the group will fall back to the full graph")
            out_path = Path(args.out).expanduser() / group / "arch-graph-scoped.json"
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(scoped, indent=2) + "\n", encoding="utf-8")
            except OSError as exc:
                return _die(f"cannot write {out_path}: {exc}")
        print(json.dumps({"ok": True, "groups_scoped": len(groups),
                          "empty_groups": empty_groups}))
        return 0

    if args.group not in groups:
        return _die(f"group '{args.group}' not found in component-groups.json")

    components = groups[args.group]
    if not isinstance(components, list):
        return _die(f"group '{args.group}' components is not a list")

    scoped = _build_scoped(graph, args.group, components, args.max_hops, args.full_assets, repo_path, comp_index)

    out_path = Path(args.out).expanduser()
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(scoped, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        return _die(f"cannot write {out_path}: {exc}")

    print(json.dumps({"ok": True, "group": args.group, "nodes": len(scoped["nodes"]), "edges": len(scoped["edges"]), "assets": len(scoped["assets"]), "controls": len(scoped["controls"]), "actors": len(scoped["actors"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
