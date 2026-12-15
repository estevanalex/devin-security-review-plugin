#!/usr/bin/env python3
"""Identify and populate arch-graph.json assets[].

A deterministic Phase 2d script. It reads the architecture graph after the DFD
graph merge (so it sees all nodes and edges), plus the DFD manifest, discovery
manifest, and optional business context, then populates `arch-graph.json`
`assets[]` with logical data/value assets backed by physical graph nodes.

Assets are assembled in priority order:

1. Assets already in `graph["assets"]` (from `merge_dfd_graph_edges.py` or a
   previous run) are kept.
2. Human-confirmed `context.json` `fields.assets` override or add assets,
   and may carry a declared `criticality` (`crown-jewel`|`standard`|`low`)
   that is propagated onto the arch-graph asset for impact reasoning.
3. Discovery-proposed `assets[]` are added if they do not duplicate an existing
   stored-in node.
4. `data_store_asset_map` from the discovery manifest supplies per-store data
   classes to the fallback inference.
5. Any remaining `data_store` / `queue` / `external_service` / `secret` node gets
   a deterministic fallback asset inferred from its edges and kind. A
   `component` / `deployable` node that is the target of a `deploy`/`write`
   edge carrying public-class data is a **public publishing surface** (a
   Pages/docs/SaaS-hosted surface) and likewise gets a fallback asset — so an
   attack path terminating on published content has a `terminal_asset_id`
   to bind (run-b768cb84 defect D6).
"""

import argparse
import json
import re
import sys
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path


def _err(msg: str) -> None:
    print(f"error: identify_assets: {msg}", file=sys.stderr)


def load_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _err(f"cannot read {path}: {exc}")
        return None


# Closed vocabulary from context-schema.json
# fields.assets[].value[].criticality -- optional human-declared business
# criticality. Deliberately not the risk-rating words high|medium|low. Only
# context.json assets may carry it; discovery-proposed assets cannot
# self-declare criticality (it is user-owned judgment, not model output).
CRITICALITY_VALUES = {"crown-jewel", "standard", "low"}

# Closed vocabulary from references/discovery/data-classification.md
DATA_CLASS_PRIORITY = {
    "health": 5,
    "payment": 4,
    "credentials": 4,
    "pii": 4,
    "financial": 3,
    "business-confidential": 2,
    "internal-confidential": 1,
    "public / non-sensitive": 0,
    "public": 0,
    "non-sensitive": 0,
}


def normalize_data_class(dc: str) -> str:
    dc = dc.strip().lower()
    if dc in ("public / non-sensitive", "public/non-sensitive"):
        return "public / non-sensitive"
    if dc == "public" or dc == "non-sensitive":
        return "public / non-sensitive"
    if dc == "business confidential":
        return "business-confidential"
    if dc == "internal confidential":
        return "internal-confidential"
    return dc


def data_class_priority(dc: str) -> int:
    return DATA_CLASS_PRIORITY.get(normalize_data_class(dc), 1)


def highest_data_class(dclasses: Iterable[str]) -> str | None:
    if not dclasses:
        return None
    return max(dclasses, key=data_class_priority)


WORST_CASE_BY_CLASS = {
    "pii": "Exposure of personal information for data subjects.",
    "payment": "Exposure or manipulation of payment-card or banking data.",
    "credentials": "Credential compromise enabling account takeover or lateral movement.",
    "financial": "Exposure or manipulation of financial tenant data.",
    "health": "Exposure of protected health information.",
    "business-confidential": "Exposure of business-confidential information such as contracts, pricing, or strategy.",
    "internal-confidential": "Exposure of internal-only information.",
    "public / non-sensitive": "Disclosure of public or non-sensitive reference data with no business impact.",
}


def worst_case_for(dclasses: list[str]) -> str:
    if not dclasses:
        return "No data class could be inferred from repository evidence; impact cannot be determined without a confirmed classification."
    highest = highest_data_class(dclasses)
    if highest:
        return WORST_CASE_BY_CLASS.get(
            normalize_data_class(highest),
            "Compromise of the asset may affect the confidentiality, integrity, or availability of the data it holds.",
        )
    return "Compromise of the asset may affect the confidentiality, integrity, or availability of the data it holds."


def regulated_by_for(dclasses: list[str]) -> list[str]:
    regs = set()
    norm = {normalize_data_class(dc) for dc in dclasses}
    if "pii" in norm:
        regs.add("GDPR")  # default; context.json can override in Increment B
    if "payment" in norm:
        regs.add("PCI-DSS")
    if "health" in norm:
        regs.add("HIPAA")
    return sorted(regs)


ASSET_LOCATION_KINDS = {"data_store", "queue", "external_service", "secret"}

# Kinds a declared asset's `stored_in` may anchor to: beyond the store kinds
# above, a public publishing surface is legitimately a `component` or
# `deployable` node (e.g. the docs site the pipeline publishes to) — the
# anchor restriction lives in the fuzzy-match side, since an exact node `id`
# in `stored_in` resolves regardless of kind.
DECLARED_ASSET_ANCHOR_KINDS = ASSET_LOCATION_KINDS | {"component", "deployable"}

# A component/deployable node becomes a publishing surface when it is the
# target of a deploy/write edge carrying public-class data (CI pushing a
# Pages/docs/static site, or publishing content to a hosted surface).
PUBLISHING_SURFACE_KINDS = {"component", "deployable"}
_PUBLISH_EDGE_KINDS = {"deploy", "write"}

PUBLISHING_SURFACE_WORST_CASE = (
    "Tampering with publicly served content — defacement or injection of "
    "attacker-controlled content reaches every reader of the published "
    "surface."
)


def clean_name_from_id(node_id: str) -> str:
    s = re.sub(r"^(datastore|data_store|queue|external_service|secret|tool|pkg):", "", node_id)
    s = s.replace("_", " ").replace(":", " - ").replace("/", " / ")
    return s.strip() or node_id


def node_display_name(node: dict) -> str:
    if node.get("name"):
        return str(node["name"])
    return clean_name_from_id(node.get("id", ""))


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def asset_id_for_node(node_id: str, data_classes: list[str]) -> str:
    if data_classes:
        highest = highest_data_class(data_classes)
        return f"asset:{node_id}:{slugify(highest or 'data')}"
    return f"asset:{node_id}"


def collect_edge_data_classes(node_id: str, edges: list[dict]) -> set[str]:
    dclasses: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if edge.get("from") == node_id or edge.get("to") == node_id:
            for dc in edge.get("data_classes") or []:
                if dc:
                    dclasses.add(dc)
    return dclasses


def infer_data_classes_for_node(node: dict, edges: list[dict]) -> list[str]:
    kind = node.get("kind")
    dclasses = collect_edge_data_classes(node.get("id"), edges)
    dclasses.update(node.get("data_classes") or [])

    if kind == "secret" and "credentials" not in dclasses:
        dclasses.add("credentials")

    return sorted({normalize_data_class(dc) for dc in dclasses}, key=data_class_priority, reverse=True)


def normalize_store_name(name: str) -> str:
    name = name.lower()
    name = re.sub(r'[`"]', "", name)
    name = re.sub(r"[^a-z0-9]+", " ", name)
    return name.strip()


def match_store_name(name: str, nodes: list[dict],
                     kinds: set[str] = ASSET_LOCATION_KINDS) -> str | None:
    """Fuzzy-match a human-readable store name to a graph node ID.

    `kinds` restricts which node kinds count as anchors -- the default is the
    data-store set; declared assets (`stored_in`) widen it to include the
    component/deployable nodes that can host a public publishing surface."""
    norm_store = normalize_store_name(name)
    store_tokens = set(norm_store.split())
    if not store_tokens:
        return None
    best_node = None
    best_score = 0
    for node in nodes:
        if node.get("kind") not in kinds:
            continue
        node_id = node.get("id", "")
        node_name = node.get("name") or node_id
        candidate_text = f"{node_name} {node_id}".lower()
        norm_text = re.sub(r"[^a-z0-9]+", " ", candidate_text)
        node_tokens = set(norm_text.split())
        score = len(store_tokens & node_tokens)
        for s in store_tokens:
            if s in node_tokens:
                continue
            if any(n in s or s in n for n in node_tokens):
                score += 1
        if score > best_score:
            best_score = score
            best_node = node
    if best_node and best_score > 0:
        return best_node["id"]
    return None


def match_discovery_stores(nodes: list[dict], discovery_data: dict | None) -> dict[str, str]:
    """Return {node_id: discovery_store_name} for fuzzy-matched data stores."""
    if not discovery_data:
        return {}
    matches: dict[str, str] = {}
    entries = discovery_data.get("tenancy_negative_test") or []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        store_name = entry.get("data_store")
        if not store_name:
            continue
        matched = match_store_name(store_name, nodes)
        if matched:
            matches[matched] = store_name
    return matches


def match_asset_stored_in(stored_in: list, nodes: list[dict]) -> list[str] | None:
    """Resolve a list of store names or node IDs to graph node IDs.

    Every entry must resolve; if any cannot, the whole asset is considered
    unanchored and None is returned.
    """
    if not isinstance(stored_in, list) or not stored_in:
        return None
    node_index = {n.get("id"): n for n in nodes if n.get("id")}
    resolved: list[str] = []
    for s in stored_in:
        if s in node_index:
            resolved.append(s)
            continue
        matched = match_store_name(
            str(s), nodes, kinds=DECLARED_ASSET_ANCHOR_KINDS)
        if matched:
            resolved.append(matched)
        else:
            return None
    return resolved


def build_declared_asset(declared: dict, stored_in: list[str], nodes: list[dict], edges: list[dict]) -> dict:
    """Build an asset from a Discovery/DFD declaration with resolved stored_in."""
    node_index = {n.get("id"): n for n in nodes if n.get("id")}
    primary_node = node_index.get(stored_in[0]) if stored_in else None
    name = declared.get("name") or (node_display_name(primary_node) if primary_node else declared.get("id"))
    dclasses = [normalize_data_class(dc) for dc in (declared.get("data_classes") or [])]
    if not dclasses and primary_node:
        dclasses = infer_data_classes_for_node(primary_node, edges)
    highest = highest_data_class(dclasses)
    if highest:
        name = f"{name} ({highest})"
    asset_id = declared.get("id")
    if not asset_id and stored_in:
        asset_id = asset_id_for_node(stored_in[0], dclasses)
    asset = {
        "id": asset_id,
        "name": name,
        "data_classes": dclasses,
        "worst_case": declared.get("worst_case") or worst_case_for(dclasses),
        "owner": declared.get("owner"),
        "stored_in": sorted(set(stored_in)),
        "regulated_by": sorted(set(declared.get("regulated_by") or regulated_by_for(dclasses))),
        "source": declared.get("source") or "declared_only",
    }
    if declared.get("evidence"):
        asset["evidence"] = sorted(set(declared["evidence"]))
    return asset


def is_publishing_surface(node: dict, edges: list[dict]) -> bool:
    """A component/deployable node that is the target of a deploy/write edge
    carrying public-class data -- CI pushing a Pages/docs/static site or other
    hosted public content. Its published content is a bindable asset."""
    if node.get("kind") not in PUBLISHING_SURFACE_KINDS:
        return False
    node_id = node.get("id")
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        if edge.get("to") != node_id or edge.get("kind") not in _PUBLISH_EDGE_KINDS:
            continue
        if any(normalize_data_class(dc) == "public / non-sensitive"
               for dc in (edge.get("data_classes") or [])):
            return True
    return False


def build_asset(
    node: dict,
    edges: list[dict],
    discovery_store_match: dict[str, str],
    context_data_classes: list[str],
    source_promotion: bool,
    proposed_data_classes: list[str] | None = None,
    publishing_surface: bool = False,
) -> dict:
    node_id = node.get("id")
    kind = node.get("kind")
    name = node_display_name(node)

    dclasses = infer_data_classes_for_node(node, edges)
    if proposed_data_classes:
        dclasses = sorted(
            {normalize_data_class(dc) for dc in dclasses + proposed_data_classes},
            key=data_class_priority,
            reverse=True,
        )

    # Conservative fallback: only if the discovery manifest named this store and
    # the graph itself gave us no data classes. Uses context_data_classes if
    # available, otherwise leaves the asset unclassified.
    if not dclasses and kind in {"data_store", "queue"} and node_id in discovery_store_match:
        if context_data_classes:
            dclasses = [normalize_data_class(dc) for dc in context_data_classes]

    asset_name = name
    if dclasses:
        highest = highest_data_class(dclasses)
        if highest:
            asset_name = f"{name} ({highest})"

    asset = {
        "id": asset_id_for_node(node_id, dclasses),
        "name": asset_name,
        "data_classes": dclasses,
        "worst_case": worst_case_for(dclasses),
        "owner": None,
        "stored_in": [node_id],
        "regulated_by": regulated_by_for(dclasses),
        "source": "inferred",
    }

    if publishing_surface:
        # The salient risk on a publishing surface is integrity (defacement /
        # injected content), not disclosure of the public class itself.
        asset["worst_case"] = PUBLISHING_SURFACE_WORST_CASE

    if source_promotion and context_data_classes and dclasses:
        norm_ctx = {normalize_data_class(dc) for dc in context_data_classes}
        norm_asset = {normalize_data_class(dc) for dc in dclasses}
        if norm_asset.issubset(norm_ctx):
            asset["source"] = "confirmed_context"

    return asset


def identify_assets(
    graph: dict,
    discovery_data: dict | None,
    context_data: dict | None,
) -> tuple[list[dict], dict]:
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []

    # 1. Existing assets are the primary set (e.g. from merge_dfd_graph_edges).
    existing_assets: dict[str, dict] = {}
    covered_node_ids: set[str] = set()
    for a in (graph.get("assets") or []):
        if not isinstance(a, dict) or not a.get("id"):
            continue
        existing_assets[a["id"]] = a
        for s in (a.get("stored_in") or []):
            covered_node_ids.add(s)

    discovery_store_match = match_discovery_stores(nodes, discovery_data)

    context_data_classes: list[str] = []
    source_promotion = False
    context_assets: list[dict] = []
    if context_data and context_data.get("fields") and isinstance(context_data["fields"], dict):
        dc_field = context_data["fields"].get("data_classes")
        if dc_field and dc_field.get("value"):
            context_data_classes = dc_field["value"]
            if dc_field.get("source") == "confirmed":
                source_promotion = True
        assets_field = context_data["fields"].get("assets")
        if assets_field and assets_field.get("value"):
            context_assets = assets_field["value"]
            if assets_field.get("source") == "confirmed":
                source_promotion = True

    stats = {
        "candidates": 0,
        "existing_assets": len(existing_assets),
        "created": 0,
        "skipped_existing": 0,
        "matched_discovery_stores": len(discovery_store_match),
        "empty_data_classes": 0,
        "confirmed_context": 0,
        "criticality_propagated": 0,
        "criticality_invalid": [],
        "publishing_surface_assets": 0,
    }

    # 2. Human-confirmed context assets win.
    for ctx_asset in context_assets:
        if not isinstance(ctx_asset, dict):
            continue
        stored_in = match_asset_stored_in(ctx_asset.get("stored_in") or [], nodes)
        if not stored_in:
            continue
        asset = build_declared_asset(ctx_asset, stored_in, nodes, edges)
        asset["source"] = "confirmed_context"
        # Propagate only a valid declared criticality; an invalid value is
        # dropped here (validate_user_inputs.py is the rejecting gate) and
        # recorded so the drop is visible rather than silent.
        crit = ctx_asset.get("criticality")
        if crit is not None:
            if isinstance(crit, str) and crit in CRITICALITY_VALUES:
                asset["criticality"] = crit
                stats["criticality_propagated"] += 1
            else:
                stats["criticality_invalid"].append(asset["id"])
        asset_id = asset["id"]
        existing_assets[asset_id] = asset
        for s in stored_in:
            covered_node_ids.add(s)
        stats["created"] += 1
        stats["confirmed_context"] += 1

    # 3. Discovery-proposed assets (declared_only by default).
    if discovery_data and isinstance(discovery_data, dict):
        for disc_asset in (discovery_data.get("assets") or []):
            if not isinstance(disc_asset, dict):
                continue
            stored_in = match_asset_stored_in(disc_asset.get("stored_in") or [], nodes)
            if not stored_in:
                continue
            if any(s in covered_node_ids for s in stored_in):
                continue
            asset = build_declared_asset(disc_asset, stored_in, nodes, edges)
            asset_id = asset["id"]
            if asset_id in existing_assets:
                continue
            existing_assets[asset_id] = asset
            for s in stored_in:
                covered_node_ids.add(s)
            stats["created"] += 1

    # 4. Discovery data_store_asset_map supplies per-node data classes.
    store_data_class_map: dict[str, list[str]] = {}
    if discovery_data and isinstance(discovery_data, dict):
        for entry in (discovery_data.get("data_store_asset_map") or []):
            if not isinstance(entry, dict):
                continue
            store_name = entry.get("data_store")
            if not store_name:
                continue
            matched = match_store_name(store_name, nodes)
            if matched:
                store_data_class_map[matched] = [
                    normalize_data_class(dc) for dc in (entry.get("data_classes") or [])
                ]

    # 5. Fallback inference for uncovered location nodes -- and for the
    #    component/deployable nodes that are public publishing surfaces.
    for node in nodes:
        publishing = is_publishing_surface(node, edges)
        if node.get("kind") not in ASSET_LOCATION_KINDS and not publishing:
            continue
        stats["candidates"] += 1
        node_id = node.get("id")
        if node_id in covered_node_ids:
            stats["skipped_existing"] += 1
            continue

        proposed = store_data_class_map.get(node_id, [])
        asset = build_asset(
            node, edges, discovery_store_match, context_data_classes, source_promotion,
            proposed_data_classes=proposed,
            publishing_surface=publishing,
        )

        if asset["id"] in existing_assets:
            stats["skipped_existing"] += 1
            continue

        if not asset["data_classes"]:
            stats["empty_data_classes"] += 1

        if asset["source"] == "confirmed_context":
            stats["confirmed_context"] += 1

        if publishing:
            stats["publishing_surface_assets"] += 1

        existing_assets[asset["id"]] = asset
        covered_node_ids.add(node_id)
        stats["created"] += 1

    return list(existing_assets.values()), stats


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Identify and populate arch-graph.json assets[]")
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--discovery-manifest", default=None, help="path to discovery-manifest.json (optional)")
    ap.add_argument("--context", default=None, help="path to context.json (optional)")
    ap.add_argument("--out", required=True, help="path to write enriched arch-graph.json")
    ap.add_argument("--pretty", action="store_true", help="pretty-print output JSON")
    args = ap.parse_args(argv[1:])

    arch_path = Path(args.arch_graph).expanduser()
    out_path = Path(args.out).expanduser()

    if not arch_path.is_file():
        _err(f"arch graph not found: {arch_path}")
        return 2

    graph = load_json(arch_path)
    if graph is None:
        return 2

    discovery_data = load_json(Path(args.discovery_manifest).expanduser()) if args.discovery_manifest else None
    if args.context:
        context_path = Path(args.context).expanduser()
        if context_path.is_file():
            context_data = load_json(context_path)
        else:
            # Missing user context is not an error; the script falls back to DFD/discovery inference.
            context_data = None
    else:
        context_data = None

    assets, stats = identify_assets(graph, discovery_data, context_data)

    graph["assets"] = assets
    graph["asset_identified_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        indent = 2 if args.pretty else None
        out_path.write_text(json.dumps(graph, indent=indent) + "\n", encoding="utf-8")
    except OSError as exc:
        _err(f"cannot write {out_path}: {exc}")
        return 2

    print(json.dumps({"status": "ok", "assets_count": len(assets), "stats": stats}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
