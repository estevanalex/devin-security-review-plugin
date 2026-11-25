#!/usr/bin/env python3
"""Deterministic Mermaid flowchart renderer for an architecture graph.

Usage
-----
    render_dfd.py --graph <path-to-arch-graph.json> --out <path-to-output.md> \\
        [--title "Data Flow Diagram"] [--exclude-kinds package] [--include-all]

Renders `arch-graph.json` (see `references/arch-graph-schema.json`) into a
Mermaid `flowchart TD` diagram, grouped into `subgraph` blocks by
`trust_zone`, so the DFD subagent's diagrams are guaranteed to be
syntactically valid Mermaid rather than hand-written prose. Boundary-crossing
edges use a thick arrow (`==>`); edges whose `boundary_class` is `"absent"`
or `"disabled"` get a `NO CONTROL` marker appended to their label so an
unprotected boundary crossing is visually obvious.

Node and edge order in the rendered diagram is deterministic (sorted by
`(trust_zone, id)` for nodes and `(from, to, kind)` for edges) so repeated
runs against an unchanged graph produce byte-identical output.

Default node filtering
-------------------------------------------
`kind: "package"` nodes -- every direct and transitive dependency
`scout_repo.py` parsed out of a lockfile -- are excluded from the rendered
diagram **by default**. The contract scopes this diagram to "entry points, exit
points, and runtime infrastructure components" and trust boundaries; the contract is explicit that the layered technology/dependency view means "technology
dependencies (not software/package dependencies)". A lockfile can carry
hundreds or thousands of transitive `package` nodes on an ordinary
repository, which were never in scope for this diagram and drown the
components, data stores and trust zones the requirement actually asks for.

`package` nodes are not removed from `arch-graph.json` itself -- they remain
there as the dependency inventory the QA subagent draws on for blast-radius
reasoning. Only this diagram's *rendering* is filtered.
Pass `--include-all` to render every node (e.g. for debugging the graph
itself), or `--exclude-kinds` to name a different set.

Filtering is never silent: the caption states how many nodes of which
kind(s) were omitted, so a reader knows the diagram is scoped, not
incomplete by accident.

Default test-component filtering
---------------------------------
`component`/`deployable` nodes whose name or id carry a common test marker
(`__tests__`, `.test.`, `.spec.`, `e2e`, etc. -- the same vocabulary
`group_components.py` uses to drop test-only components from threat-model
grouping) are also excluded from the rendered diagram by default, so a
`.Tests`/`.spec` project sits alongside its production peers in
`arch-graph.json` for completeness but does not take a box in the one
diagram meant to show the system's shape. The marker check also splits
PascalCase/camelCase identifiers on case-transition boundaries before
matching (`TestBankManager` -> `Test Bank Manager`), so a compound name
with no `-`/`_`/`.` separator -- the shape `arch-graph.json` node names
take for a `.csproj` with no dotted/hyphenated prefix -- is not invisible
to the word-boundary check. Pass `--include-all` or
`--no-exclude-test-components` to render them.

Default deployable collapsing
------------------------------
Every node scout_repo.py's workspace/solution detectors produce for an
individual project/package carries `deployable_unit`, the id of its
workspace root (a `.sln`, a workspace-root `package.json`, `go.work`, etc.).
By default this renderer collapses each such member node into its
`deployable_unit` root -- the contract asks for "entry points, exit points, and
runtime infrastructure components," not one box per `.csproj`, and
`mermaid-conventions.md` caps a readable diagram at ~15 nodes, which a
192-project solution blows past by an order of magnitude before a single
data store or trust boundary is added. A collapsed root's label states how
many member projects were folded into it. Pass `--no-collapse-deployables`
or `--include-all` to render every project individually (e.g. for the
"detailed component graph" a report can offer as a drill-down alongside the
collapsed high-level diagram).

Exit codes
----------
    0   success; Markdown written to --out and a JSON summary printed to stdout
    2   hard failure: --graph is missing/unreadable, not valid JSON, or is
        missing required top-level keys (`nodes`, `edges`)
"""

import argparse
import json
import re
import sys
from pathlib import Path

REQUIRED_TOP_LEVEL_KEYS = ("nodes", "edges")

# Characters that are Mermaid syntax metacharacters inside `["label"]`.
_LABEL_STRIP_RE = re.compile(r'["\[\]|]')

# Anything that isn't alphanumeric becomes an underscore in a node id.
_ID_SANITISE_RE = re.compile(r"[^0-9A-Za-z]+")

WEAK_BOUNDARY_CLASSES = {"absent", "disabled"}

# Node kinds excluded from the rendered diagram by default -- see the
# "Default node filtering" note above. `arch-graph.json` itself is untouched;
# this only scopes what `render_mermaid()` draws.
DEFAULT_EXCLUDED_KINDS = frozenset({"package"})

# Synthetic "kind" key used in the excluded-by-kind caption/summary for
# test-only component/deployable nodes dropped by name/id marker -- see
# "Default test-component filtering" above. Kept distinct from a real graph
# `kind` value so the caption can tell a reader "these were excluded because
# they look like tests" rather than lumping them in with `package`.
TEST_COMPONENT_EXCLUSION_KEY = "test-component"

# Node kinds eligible for `deployable_unit` collapsing -- see "Default
# deployable collapsing" above. Only kinds scout_repo.py's workspace
# detectors actually produce with a `deployable_unit` link.
_COLLAPSIBLE_KINDS = frozenset({"component", "deployable"})

# Same test-marker vocabulary `scripts/group_components.py`'s
# `_is_test_component`/`_has_test_marker` use to drop test-only components
# from threat-model grouping -- kept in sync deliberately so a project this
# renderer excludes and a project the threat model skips are the same set.
_TEST_MARKERS = (
    "__tests__",
    ".test.",
    "_test_",
    ".spec.",
    "_spec_",
    "integration-test",
    "integration_test",
    "unit-test",
    "unit_test",
    "e2e",
)

# Boundary a PascalCase/camelCase identifier needs split at to expose an
# embedded word to the `\btests?\b`-style regex below: a lower-to-upper
# transition ("bankTest" -> "bank Test"), or an upper-run-to-Upper+lower
# transition for an acronym run followed by a capitalised word
# ("HTTPTestClient" -> "HTTP Test Client"). Without this, a name like
# `TestBankManager` -- one unbroken token with no `-`/`_`/`.` separator --
# never exposes "Test" as a `\b`-bounded word, so the hyphen/underscore/dot
# normalization below has nothing to split on and the node is missed.
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _split_camel_case(text: str) -> str:
    return _CAMEL_BOUNDARY_RE.sub(" ", text)


def _has_test_marker(text: str) -> bool:
    if not text:
        return False
    lower = text.lower()
    for marker in _TEST_MARKERS:
        if marker in lower:
            return True
    normalized = re.sub(r"[-_.]+", " ", lower)
    if re.search(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b", normalized):
        return True
    # camelCase/PascalCase pass: split on case-transition boundaries before
    # re-checking, so a compound identifier with no other separator (e.g.
    # `TestBankManager`, `BankManagerTests`) still exposes "test" as its own
    # word instead of being invisible to word-boundary matching.
    camel_normalized = re.sub(r"[-_.]+", " ", _split_camel_case(text).lower())
    return bool(re.search(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b", camel_normalized))


def looks_like_test_node(node: dict) -> bool:
    """True if a component/deployable node's name or id is test-only.

    Mirrors `group_components.py`'s `_is_test_component`, scoped to
    `component`/`deployable` nodes only -- a `data_store` or
    `external_service` node is never excluded on a name-marker match alone.
    """
    if node.get("kind") not in _COLLAPSIBLE_KINDS:
        return False
    if node.get("test_only") or node.get("is_test"):
        return True
    return _has_test_marker(str(node.get("name") or "")) or _has_test_marker(str(node.get("id") or ""))


def sanitise_id(raw_id: str) -> str:
    """Turn an arbitrary graph node id into a Mermaid-safe identifier."""
    sanitised = _ID_SANITISE_RE.sub("_", raw_id or "")
    if not sanitised or sanitised[0].isdigit():
        sanitised = f"n_{sanitised}"
    return sanitised


def clean_label(text: str) -> str:
    """Strip Mermaid label metacharacters. No attempt at full escaping."""
    return _LABEL_STRIP_RE.sub("", text or "")


def load_graph(graph_path: Path) -> dict:
    try:
        raw = graph_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"[render_dfd] cannot read graph file {graph_path}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"[render_dfd] graph file {graph_path} is not valid JSON: {exc}", file=sys.stderr)
        sys.exit(2)
    if not isinstance(data, dict):
        print(f"[render_dfd] graph file {graph_path} must contain a JSON object", file=sys.stderr)
        sys.exit(2)
    missing = [k for k in REQUIRED_TOP_LEVEL_KEYS if k not in data]
    if missing:
        print(
            f"[render_dfd] graph file {graph_path} is missing required top-level key(s): {', '.join(missing)}",
            file=sys.stderr,
        )
        sys.exit(2)
    if not isinstance(data["nodes"], list) or not isinstance(data["edges"], list):
        print(f"[render_dfd] graph file {graph_path}: 'nodes' and 'edges' must be arrays", file=sys.stderr)
        sys.exit(2)
    return data


def node_zone_key(node: dict) -> str:
    zone = node.get("trust_zone")
    return zone if isinstance(zone, str) and zone else ""


def filter_graph(
    graph: dict, exclude_kinds: frozenset[str], exclude_test_components: bool = False
) -> tuple[dict, dict[str, int]]:
    """Return `(filtered_graph, excluded_by_kind)`.

    Drops every node whose `kind` is in `exclude_kinds`, then -- when
    `exclude_test_components` is set -- also drops any `component`/
    `deployable` node whose name or id matches a test marker (see
    `looks_like_test_node`), counted under the synthetic
    `TEST_COMPONENT_EXCLUSION_KEY`. Either way, every edge that references a
    dropped node is dropped too (an edge naming a node that is no longer in
    the diagram would otherwise render as a dangling arrow to an ID that was
    never declared). `excluded_by_kind` counts what was removed, per
    kind/reason, so the caller can state it in the diagram's caption rather
    than filtering silently.
    """
    all_nodes = graph.get("nodes") or []
    all_edges = graph.get("edges") or []

    if not exclude_kinds and not exclude_test_components:
        return graph, {}

    excluded_by_kind: dict[str, int] = {}
    kept_nodes = []
    kept_ids: set[str] = set()
    for node in all_nodes:
        kind = node.get("kind", "")
        if kind in exclude_kinds:
            excluded_by_kind[kind] = excluded_by_kind.get(kind, 0) + 1
            continue
        if exclude_test_components and looks_like_test_node(node):
            excluded_by_kind[TEST_COMPONENT_EXCLUSION_KEY] = excluded_by_kind.get(TEST_COMPONENT_EXCLUSION_KEY, 0) + 1
            continue
        kept_nodes.append(node)
        kept_ids.add(node.get("id", ""))

    if not excluded_by_kind:
        return graph, {}

    kept_edges = [
        edge for edge in all_edges
        if edge.get("from") in kept_ids and edge.get("to") in kept_ids
    ]

    filtered = dict(graph)
    filtered["nodes"] = kept_nodes
    filtered["edges"] = kept_edges
    return filtered, excluded_by_kind


def collapse_deployables(graph: dict) -> tuple[dict, dict[str, int]]:
    """Collapse `component`/`deployable` nodes into their `deployable_unit` root.

    Every member node scout_repo.py's workspace/solution detectors produce
    carries `deployable_unit`, the id of its workspace root node. This
    drops each such member from the rendered node set and redirects any
    edge that named it to the root instead, deduplicating edges that
    collapse onto the same `(from, to, kind)` triple (e.g. two sibling
    projects both importing the same package, once collapsed, would
    otherwise draw two identical root-to-package edges) and dropping any
    edge that collapses into a self-loop (a `project_ref` from the root to
    a member becomes a root-to-root edge once the member disappears).

    Returns `(collapsed_graph, collapse_counts)`, where `collapse_counts`
    maps a root node id to how many member nodes were folded into it, so
    the caller can annotate the root's label (`render_mermaid` does this)
    instead of collapsing silently. A root with no members collapsed into
    it is absent from `collapse_counts`, not present with a count of zero.
    """
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    node_ids = {n.get("id") for n in nodes}

    redirect: dict[str, str] = {}
    counts: dict[str, int] = {}
    for node in nodes:
        unit = node.get("deployable_unit")
        node_id = node.get("id")
        if unit and unit in node_ids and unit != node_id:
            redirect[node_id] = unit
            counts[unit] = counts.get(unit, 0) + 1

    if not redirect:
        return graph, {}

    kept_nodes = [n for n in nodes if n.get("id") not in redirect]

    seen_edges: set[tuple[str, str, str]] = set()
    kept_edges = []
    for edge in edges:
        from_id = redirect.get(edge.get("from"), edge.get("from"))
        to_id = redirect.get(edge.get("to"), edge.get("to"))
        if from_id == to_id:
            continue
        key = (from_id, to_id, edge.get("kind", ""))
        if key in seen_edges:
            continue
        seen_edges.add(key)
        collapsed_edge = dict(edge)
        collapsed_edge["from"] = from_id
        collapsed_edge["to"] = to_id
        kept_edges.append(collapsed_edge)

    collapsed = dict(graph)
    collapsed["nodes"] = kept_nodes
    collapsed["edges"] = kept_edges
    return collapsed, counts


def render_mermaid(
    graph: dict,
    title: str,
    excluded_by_kind: dict[str, int] | None = None,
    collapse_counts: dict[str, int] | None = None,
) -> tuple[str, int, int, int]:
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    collapse_counts = collapse_counts or {}

    sorted_nodes = sorted(nodes, key=lambda n: (node_zone_key(n), n.get("id", "")))

    zones: dict[str, list[dict]] = {}
    for node in sorted_nodes:
        zone_key = node_zone_key(node) or "Ungrouped"
        zones.setdefault(zone_key, []).append(node)
    zone_names = sorted(zones.keys())

    lines = ["flowchart TD"]

    if not nodes:
        lines.append("    %% empty graph: no nodes present")

    node_id_map: dict[str, str] = {}
    for node in sorted_nodes:
        node_id_map[node.get("id", "")] = sanitise_id(node.get("id", ""))

    for zone_key in zone_names:
        subgraph_id = sanitise_id(zone_key) or "n_Ungrouped"
        subgraph_label = clean_label(zone_key)
        lines.append(f'    subgraph {subgraph_id}["{subgraph_label}"]')
        for node in zones[zone_key]:
            node_id = node_id_map[node.get("id", "")]
            name = clean_label(node.get("name", node.get("id", "")))
            kind = clean_label(node.get("kind", ""))
            label = f"{name} ({kind})" if kind else name
            member_count = collapse_counts.get(node.get("id", ""))
            if member_count:
                plural = "s" if member_count != 1 else ""
                label = f"{label} + {member_count} project{plural}"
            lines.append(f'        {node_id}["{label}"]')
        lines.append("    end")

    sorted_edges = sorted(
        edges,
        key=lambda e: (e.get("from", ""), e.get("to", ""), e.get("kind", "")),
    )

    if not sorted_edges and nodes:
        lines.append("    %% no edges present")

    for edge in sorted_edges:
        from_id = sanitise_id(edge.get("from", ""))
        to_id = sanitise_id(edge.get("to", ""))
        kind = clean_label(edge.get("kind", ""))
        boundary_class = edge.get("boundary_class")
        label = kind
        if boundary_class in ("absent", "disabled"):
            label = f"{kind} (NO CONTROL)" if kind else "NO CONTROL"
        elif boundary_class in ("unverified", "partial"):
            label = f"{kind} ({boundary_class.upper()})" if kind else boundary_class.upper()
        arrow = "==>" if edge.get("crosses_boundary") else "-->"
        if label:
            lines.append(f"    {from_id} {arrow}|{label}| {to_id}")
        else:
            lines.append(f"    {from_id} {arrow} {to_id}")

    body = "\n".join(lines)

    generated_at = graph.get("generated_at", "unknown")
    caption = (
        f"Rendered {len(nodes)} node(s), {len(sorted_edges)} edge(s), "
        f"{len(zone_names)} trust zone(s) from a graph generated at {generated_at}."
    )
    if excluded_by_kind:
        excluded_total = sum(excluded_by_kind.values())
        excluded_parts = ", ".join(
            f"{count} {kind}" for kind, count in sorted(excluded_by_kind.items())
        )
        caption += (
            f" {excluded_total} node(s) omitted from this diagram by kind ({excluded_parts}) "
            "per the contract -- out of scope for the trust-boundary/component view; "
            "the full dependency graph is unchanged in arch-graph.json for reachability "
            "and blast-radius analysis. Pass --include-all to render them."
        )
    if collapse_counts:
        collapsed_total = sum(collapse_counts.values())
        caption += (
            f" {collapsed_total} project node(s) collapsed into {len(collapse_counts)} "
            "deployable node(s) by their deployable_unit; a collapsed node's label states "
            "how many projects it stands in for. Pass --no-collapse-deployables or "
            "--include-all to render every project individually."
        )

    out = [f"# {title}", "", caption, "", "```mermaid", body, "```", ""]
    return "\n".join(out), len(nodes), len(sorted_edges), len(zone_names)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", required=True, help="absolute path to arch-graph.json")
    ap.add_argument("--out", required=True, help="path to write the rendered Markdown/Mermaid diagram")
    ap.add_argument("--title", default="Data Flow Diagram", help="Markdown heading title")
    ap.add_argument(
        "--exclude-kinds",
        default=",".join(sorted(DEFAULT_EXCLUDED_KINDS)),
        help=(
            "comma-separated list of node 'kind' values to omit from the rendered "
            f"diagram (default: {','.join(sorted(DEFAULT_EXCLUDED_KINDS))!r}). "
            "arch-graph.json itself is never modified -- only the rendered diagram is scoped."
        ),
    )
    ap.add_argument(
        "--include-all",
        action="store_true",
        help=(
            "disable default node-kind filtering, test-component filtering, and "
            "deployable collapsing -- render every node in the graph individually"
        ),
    )
    ap.add_argument(
        "--no-exclude-test-components",
        action="store_true",
        help="render component/deployable nodes that look test-only (see module docstring)",
    )
    ap.add_argument(
        "--no-collapse-deployables",
        action="store_true",
        help="render every project node individually instead of collapsing by deployable_unit",
    )
    args = ap.parse_args(argv[1:])

    if args.include_all:
        exclude_kinds = frozenset()
        exclude_test_components = False
        collapse_deployable_units = False
    else:
        exclude_kinds = frozenset(k.strip() for k in args.exclude_kinds.split(",") if k.strip())
        exclude_test_components = not args.no_exclude_test_components
        collapse_deployable_units = not args.no_collapse_deployables

    graph_path = Path(args.graph).expanduser()
    out_path = Path(args.out).expanduser()

    if not graph_path.is_file():
        print(f"[render_dfd] graph file does not exist: {graph_path}", file=sys.stderr)
        return 2

    graph = load_graph(graph_path)
    total_nodes_before = len(graph.get("nodes") or [])
    filtered_graph, excluded_by_kind = filter_graph(graph, exclude_kinds, exclude_test_components)
    collapse_counts: dict[str, int] = {}
    if collapse_deployable_units:
        filtered_graph, collapse_counts = collapse_deployables(filtered_graph)
    rendered, node_count, edge_count, zone_count = render_mermaid(
        filtered_graph, args.title, excluded_by_kind, collapse_counts
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")

    print(json.dumps({
        "output_path": str(out_path),
        "node_count": node_count,
        "edge_count": edge_count,
        "trust_zone_count": zone_count,
        "total_nodes_in_graph": total_nodes_before,
        "excluded_by_kind": excluded_by_kind,
        "collapsed_deployable_units": len(collapse_counts),
        "collapsed_project_nodes": sum(collapse_counts.values()),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
