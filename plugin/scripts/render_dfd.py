#!/usr/bin/env python3
"""Deterministic Mermaid flowchart renderer for an architecture graph.

Usage
-----
    render_dfd.py --graph <path-to-arch-graph.json> --out <path-to-output.md> \\
        [--title "Data Flow Diagram"] [--exclude-kinds package] [--include-all] \\
        [--report <report.md>]

Renders `arch-graph.json` (see `references/arch-graph-schema.json`) into a
Mermaid `flowchart TD` diagram, grouped into numbered `subgraph` blocks by
`trust_zone`, so the report's high-level trust-boundary diagram is
guaranteed syntactically valid Mermaid drawn from the graph itself rather
than hand-written prose.

Visual grammar
--------------
Every rendered figure follows the canonical grammar in
`references/dfd/mermaid-conventions.md`, implemented by the shared
`mermaid_grammar` module:

- Every edge carries its control class as a `[OK|PART|UNVER|ABSENT]` tag --
  resolved from `boundary_class`, else the status of the `controls[]` entry
  the edge's `control` field names, else `unverified` (an edge nobody
  classified is never silently OK) -- plus a matching `linkStyle`: solid
  green OK, dashed amber PART, dotted gray UNVER, solid red ABSENT.
- `finding_ids[]` print on the edge label -- required on every non-OK edge,
  so the diagram names the finding a reader should look up.
- Boundary-crossing edges keep the thick `==>` arrow.
- Trust zones are numbered `Z<n> - <name>` in deterministic sorted order.
- A legend line renders directly under each figure.
- All labels are ASCII-only (`mermaid_grammar.label_text`).
- `kind: "deployable"` nodes marked `default_deployed: false` (compose
  `replicas: 0` / `profiles:`) carry a `(not deployed by default)` suffix.

Projection diagnostics
----------------------
The renderer is a projection over `arch-graph.json`: every node and edge it
draws corresponds to a graph record, and it warns rather than silently lose
an edge. Drop accounting is emitted in the stdout JSON summary under
`edge_diagnostics` and mirrored to stderr as `[render_dfd] WARNING` lines
when: an edge references a node id absent from the graph (a projection-data
inconsistency, never a documented exclusion); a runtime-kind edge
(`http`/`rpc`/`queue`/`read`/`write`/`invoke`/`prompt`/`deploy`) is dropped
for any reason; or the graph carried edges but the rendered diagram has
none -- the "181 edges -> 5 nodes, 0 drawn" failure class, now impossible
without a visible warning.

Node and edge order in the rendered diagram is deterministic (sorted by
`(trust_zone, id)` for nodes and `(from, to, kind)` for edges) so repeated
runs against an unchanged graph produce byte-identical output.

Report splicing
---------------
With `--report`, the rendered figure (caption + fenced diagram + legend) is
also spliced into the named report file under the `### High-level Component
and Trust-boundary Diagram` heading, between
`<!-- arch-graph-diagram -->` ... `<!-- /arch-graph-diagram -->` markers so
re-runs replace rather than duplicate -- the same contract
`render_attack_paths.py` follows for `#### AP-<id>` subsections.
`finalize_report.py` invokes this mode at assembly time so the shipped
figure renders the post-merge graph (Discovery `graph_additions` and
threat-model edge annotations included) and no hand-drawn substitute is
needed. A report with no matching heading is left untouched with a stderr
note -- the QA gate reports the gap.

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
deployable-unit node (a compose-service or workspace root). By default this
renderer collapses each such member node into its `deployable_unit` root --
the contract asks for "entry points, exit points, and runtime
infrastructure components," not one box per `.csproj`, and
`mermaid-conventions.md` caps a readable diagram at ~15 nodes, which a
192-project solution blows past by an order of magnitude before a single
data store or trust boundary is added. A collapsed root's label states how
many member projects were folded into it, and member edges are projected
onto the root (self-loops and duplicates dropped -- counted, never silent).
Pass `--no-collapse-deployables` or `--include-all` to render every project
individually (e.g. for the "detailed component graph" a report can offer as
a drill-down alongside the collapsed high-level diagram).

Exit codes
----------
    0   success; Markdown written to --out (and --report spliced, if given)
        and a JSON summary printed to stdout
    2   hard failure: --graph is missing/unreadable, not valid JSON, or is
        missing required top-level keys (`nodes`, `edges`); or --report is
        missing/unreadable
"""

import argparse
import json
import re
import sys
from pathlib import Path

import mermaid_grammar as grammar

REQUIRED_TOP_LEVEL_KEYS = ("nodes", "edges")

# Anything that isn't alphanumeric becomes an underscore in a node id.
_ID_SANITISE_RE = re.compile(r"[^0-9A-Za-z]+")

# Node kinds excluded from the rendered diagram by default -- see the
# "Default node filtering" note above. `arch-graph.json` itself is untouched;
# this only scopes what `render_figure()` draws.
DEFAULT_EXCLUDED_KINDS = frozenset({"package"})

# Synthetic "kind" key used in the excluded-by-kind caption/summary for
# test-only component/deployable nodes dropped by name/id marker -- see
# "Default test-component filtering" above. Kept distinct from a real graph
# `kind` value so the caption can tell a reader "these were excluded because
# they look like tests" rather than lumping them in with `package`.
TEST_COMPONENT_EXCLUSION_KEY = "test-component"

# Node kinds eligible for test-marker exclusion -- see "Default
# test-component filtering" above.
_COLLAPSIBLE_KINDS = frozenset({"component", "deployable"})

# Report-splice markers and the heading the figure lands under -- see
# "Report splicing" above.
MARK_OPEN = "<!-- arch-graph-diagram -->"
MARK_CLOSE = "<!-- /arch-graph-diagram -->"
_MARK_ANY = re.compile(r"^\s*<!--\s*arch-graph-diagram\s*-->\s*$")
_HEADING = re.compile(
    r"^###\s+High-level Component and Trust-boundary Diagram\b"
)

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
) -> tuple[dict, dict[str, int], list[dict]]:
    """Return `(filtered_graph, excluded_by_kind, dropped_edges)`.

    Drops every node whose `kind` is in `exclude_kinds`, then -- when
    `exclude_test_components` is set -- also drops any `component`/
    `deployable` node whose name or id matches a test marker (see
    `looks_like_test_node`), counted under the synthetic
    `TEST_COMPONENT_EXCLUSION_KEY`. Either way, every edge that references a
    dropped node is dropped too (an edge naming a node that is no longer in
    the diagram would otherwise render as a dangling arrow to an ID that was
    never declared). `excluded_by_kind` counts what was removed, per
    kind/reason, so the caller can state it in the diagram's caption rather
    than filtering silently; `dropped_edges` lists the edge records that did
    not survive, so the caller can run the projection diagnostics.
    """
    all_nodes = graph.get("nodes") or []
    all_edges = graph.get("edges") or []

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

    # Edges are partitioned even when no node was excluded: an edge naming a
    # node id absent from the graph is dropped too -- Mermaid would
    # otherwise auto-declare an unlabeled implicit node, which is exactly
    # the silent-projection defect the diagnostics exist to surface.
    kept_edges = []
    dropped_edges = []
    for edge in all_edges:
        if edge.get("from") in kept_ids and edge.get("to") in kept_ids:
            kept_edges.append(edge)
        else:
            dropped_edges.append(edge)

    if not excluded_by_kind and not dropped_edges:
        return graph, {}, []

    filtered = dict(graph)
    filtered["nodes"] = kept_nodes
    filtered["edges"] = kept_edges
    return filtered, excluded_by_kind, dropped_edges


def collapse_deployables(graph: dict) -> tuple[dict, dict[str, int], dict[str, int]]:
    """Collapse `component`/`deployable` member nodes into their
    `deployable_unit` root.

    Every member node scout_repo.py's workspace/solution detectors produce
    carries `deployable_unit`, the id of its deployable-unit node. This
    drops each such member from the rendered node set and redirects any
    edge that named it to the root instead, deduplicating edges that
    collapse onto the same `(from, to, kind)` triple (e.g. two sibling
    projects both importing the same package, once collapsed, would
    otherwise draw two identical root-to-package edges) and dropping any
    edge that collapses into a self-loop (a `project_ref` from the root to
    a member becomes a root-to-root edge once the member disappears).

    Returns `(collapsed_graph, collapse_counts, dropped)`, where
    `collapse_counts` maps a root node id to how many member nodes were
    folded into it (a root with no members collapsed into it is absent, not
    present with a count of zero) and `dropped` counts edges lost to
    collapsing by reason (`self_loop`, `duplicate`) so the projection
    diagnostics stay honest.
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

    dropped = {"self_loop": 0, "duplicate": 0}
    if not redirect:
        return graph, {}, dropped

    kept_nodes = [n for n in nodes if n.get("id") not in redirect]

    seen_edges: set[tuple[str, str, str]] = set()
    kept_edges = []
    for edge in edges:
        from_id = redirect.get(edge.get("from"), edge.get("from"))
        to_id = redirect.get(edge.get("to"), edge.get("to"))
        if from_id == to_id:
            dropped["self_loop"] += 1
            continue
        key = (from_id, to_id, edge.get("kind", ""))
        if key in seen_edges:
            dropped["duplicate"] += 1
            continue
        seen_edges.add(key)
        collapsed_edge = dict(edge)
        collapsed_edge["from"] = from_id
        collapsed_edge["to"] = to_id
        kept_edges.append(collapsed_edge)

    collapsed = dict(graph)
    collapsed["nodes"] = kept_nodes
    collapsed["edges"] = kept_edges
    return collapsed, counts, dropped


def render_figure(
    graph: dict,
    excluded_by_kind: dict[str, int] | None = None,
    collapse_counts: dict[str, int] | None = None,
    drop_counts: dict[str, int] | None = None,
) -> tuple[list[str], int, int, int]:
    """Return `(figure_lines, node_count, edge_count, zone_count)`.

    `figure_lines` is the whole rendered figure -- caption paragraph, fenced
    `flowchart TD` body, and the grammar legend -- with no `#` heading, so it
    can be written under a Markdown title or spliced under an existing
    report heading unchanged.
    """
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    collapse_counts = collapse_counts or {}
    control_status = grammar.control_status_map(graph)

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

    for zone_number, zone_key in enumerate(zone_names, 1):
        subgraph_id = f"z{zone_number}"
        subgraph_label = grammar.zone_label(zone_number, zone_key)
        lines.append(f'    subgraph {subgraph_id}["{subgraph_label}"]')
        for node in zones[zone_key]:
            node_id = node_id_map[node.get("id", "")]
            name = grammar.label_text(node.get("name", node.get("id", "")), 56)
            kind = grammar.label_text(node.get("kind", ""), 24)
            label = f"{name} ({kind})" if kind else name
            member_count = collapse_counts.get(node.get("id", ""))
            if member_count:
                plural = "s" if member_count != 1 else ""
                label = f"{label} + {member_count} project{plural}"
            if node.get("default_deployed") is False:
                label += grammar.NOT_DEFAULT_DEPLOYED_SUFFIX
            lines.append(f'        {node_id}["{label}"]')
        lines.append("    end")

    sorted_edges = sorted(
        edges,
        key=lambda e: (e.get("from", ""), e.get("to", ""), e.get("kind", "")),
    )

    if not sorted_edges and nodes:
        lines.append("    %% no edges present")

    link_styles: list[str] = []
    for index, edge in enumerate(sorted_edges):
        from_id = sanitise_id(edge.get("from", ""))
        to_id = sanitise_id(edge.get("to", ""))
        label = grammar.edge_label(edge, control_status)
        arrow = "==>" if edge.get("crosses_boundary") else "-->"
        lines.append(f'    {from_id} {arrow}|"{label}"| {to_id}')
        link_styles.append(
            f"    linkStyle {index} {grammar.edge_link_style(grammar.edge_tag(edge, control_status))}"
        )
    lines.extend(link_styles)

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
    if drop_counts:
        dropped_parts = ", ".join(
            f"{count} {reason.replace('_', ' ')}"
            for reason, count in sorted(drop_counts.items())
            if count
        )
        if dropped_parts:
            caption += f" Edges dropped while projecting: {dropped_parts}."

    figure = [caption, "", "```mermaid", body, "```", ""]
    figure.extend(grammar.legend_lines())
    return figure, len(nodes), len(sorted_edges), len(zone_names)


def render_mermaid(
    graph: dict,
    title: str,
    excluded_by_kind: dict[str, int] | None = None,
    collapse_counts: dict[str, int] | None = None,
    drop_counts: dict[str, int] | None = None,
) -> tuple[str, int, int, int]:
    figure, node_count, edge_count, zone_count = render_figure(
        graph, excluded_by_kind, collapse_counts, drop_counts
    )
    out = [f"# {title}", ""] + figure + [""]
    return "\n".join(out), node_count, edge_count, zone_count


# ---------------------------------------------------------------------------
# Report splicing (--report)
# ---------------------------------------------------------------------------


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


def splice_report(report_lines: list[str], figure: list[str]) -> tuple[list[str], bool]:
    """Strip a stale injected block, then splice `figure` under the
    `### High-level Component and Trust-boundary Diagram` heading between
    markers. Returns the new lines plus whether the heading was found --
    a missing heading leaves the report untouched and is reported to the
    caller, not hidden."""
    lines = _strip_marked(report_lines)
    for idx, line in enumerate(lines):
        if not _HEADING.match(line):
            continue
        block = [
            "",
            MARK_OPEN,
            *figure,
            MARK_CLOSE,
            "",
        ]
        return lines[: idx + 1] + block + lines[idx + 1 :], True
    return lines, False


def projection_diagnostics(
    graph: dict,
    dropped_filter: list[dict],
    collapse_drops: dict[str, int],
    rendered_edge_count: int,
) -> tuple[dict, list[str]]:
    """Account for every edge that did not reach the rendered figure.

    Returns `(edge_diagnostics, warnings)` -- the diagnostics dict always
    lands in the stdout JSON summary; warnings are mirrored to stderr.
    Warned-on classes: edges referencing node ids absent from the graph
    (projection-data inconsistency), dropped runtime-kind edges (the flows
    the diagram exists to show), and the zero-rendered-with-input-edges
    signature of the historical "181 edges -> 0 drawn" failure. Drops from
    documented filtering (excluded-endpoint) and collapsing (self-loop,
    duplicate) are counted, not warned -- the caption already discloses the
    scoping.
    """
    all_nodes = graph.get("nodes") or []
    all_edges = graph.get("edges") or []
    node_ids = {n.get("id") for n in all_nodes}

    diag = {
        "edges_in_graph": len(all_edges),
        "edges_rendered": rendered_edge_count,
        "dropped_excluded_endpoint": 0,
        "dropped_dangling_endpoint": 0,
        "dropped_self_loop": collapse_drops.get("self_loop", 0),
        "dropped_duplicate": collapse_drops.get("duplicate", 0),
        "dropped_runtime_kind": 0,
    }

    first_dangling = None
    for edge in dropped_filter:
        frm, to = edge.get("from"), edge.get("to")
        if frm not in node_ids or to not in node_ids:
            diag["dropped_dangling_endpoint"] += 1
            if first_dangling is None:
                first_dangling = edge
        else:
            diag["dropped_excluded_endpoint"] += 1
        if edge.get("kind") in grammar.RUNTIME_EDGE_KINDS:
            diag["dropped_runtime_kind"] += 1

    warnings: list[str] = []
    if diag["dropped_dangling_endpoint"]:
        example = ""
        if first_dangling:
            example = (
                f" (e.g. {first_dangling.get('from')}->{first_dangling.get('to')}"
                f":{first_dangling.get('kind')})"
            )
        warnings.append(
            f"{diag['dropped_dangling_endpoint']} edge(s) referenced node id(s) "
            f"absent from arch-graph.json and were dropped{example} -- a "
            "projection-data inconsistency; fix the graph, not the diagram"
        )
    if diag["dropped_runtime_kind"]:
        warnings.append(
            f"{diag['dropped_runtime_kind']} runtime edge(s) "
            "(http/rpc/queue/read/write/invoke/prompt/deploy) dropped during "
            "projection -- filtering or collapsing removed them; "
            "--include-all / --no-collapse-deployables render the unscoped diagram"
        )
    if diag["edges_in_graph"] and rendered_edge_count == 0:
        warnings.append(
            f"the graph carried {diag['edges_in_graph']} edge(s) but the rendered "
            "diagram has none -- every edge was dropped by filtering or "
            "collapsing (the 'no edges drawn' failure class); pass "
            "--include-all to see the unscoped diagram"
        )
    return diag, warnings


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--graph", required=True, help="absolute path to arch-graph.json")
    ap.add_argument("--out", required=True, help="path to write the rendered Markdown/Mermaid diagram")
    ap.add_argument("--title", default="Data Flow Diagram", help="Markdown heading title")
    ap.add_argument(
        "--report",
        default=None,
        help=(
            "optional report file to splice the rendered figure into, under "
            "'### High-level Component and Trust-boundary Diagram' between "
            "arch-graph-diagram markers (idempotent; the file is rewritten "
            "in place)"
        ),
    )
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
    filtered_graph, excluded_by_kind, dropped_filter = filter_graph(
        graph, exclude_kinds, exclude_test_components
    )
    collapse_counts: dict[str, int] = {}
    collapse_drops = {"self_loop": 0, "duplicate": 0}
    if collapse_deployable_units:
        filtered_graph, collapse_counts, collapse_drops = collapse_deployables(filtered_graph)
    # Caption-level drop disclosure covers collapse losses only -- edges
    # dropped with an excluded endpoint are already accounted for by the
    # excluded-nodes caption, and anomalous drops go to the diagnostics.
    drop_counts = collapse_drops
    figure, node_count, edge_count, zone_count = render_figure(
        filtered_graph, excluded_by_kind, collapse_counts, drop_counts
    )
    rendered = "\n".join([f"# {args.title}", ""] + figure + [""])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")

    spliced = False
    if args.report:
        report_path = Path(args.report).expanduser()
        if not report_path.is_file():
            print(f"[render_dfd] report file does not exist: {report_path}", file=sys.stderr)
            return 2
        report_lines = report_path.read_text(encoding="utf-8").split("\n")
        report_lines, spliced = splice_report(report_lines, figure)
        if spliced:
            report_path.write_text("\n".join(report_lines), encoding="utf-8")
        else:
            print(
                "[render_dfd] report has no '### High-level Component and "
                "Trust-boundary Diagram' heading -- figure not spliced; the "
                "QA gate reports the missing section",
                file=sys.stderr,
            )

    edge_diagnostics, warnings = projection_diagnostics(
        graph, dropped_filter, collapse_drops, edge_count
    )
    for warning in warnings:
        print(f"[render_dfd] WARNING: {warning}", file=sys.stderr)

    print(json.dumps({
        "output_path": str(out_path),
        "node_count": node_count,
        "edge_count": edge_count,
        "trust_zone_count": zone_count,
        "total_nodes_in_graph": total_nodes_before,
        "excluded_by_kind": excluded_by_kind,
        "collapsed_deployable_units": len(collapse_counts),
        "collapsed_project_nodes": sum(collapse_counts.values()),
        "edge_diagnostics": edge_diagnostics,
        "report_spliced": spliced,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
