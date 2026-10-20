#!/usr/bin/env python3
"""Regression test for merge_dfd_graph_edges.py.

Asserts:

1. A valid new node, a valid node_update, and a valid edge are all applied.
2. An edge duplicating an existing structural edge (same from/to/kind) is
   deduplicated, not appended twice.
3. A node with no evidence is skipped, not appended as an unevidenced
   assertion.
4. A node_updates entry targeting a non-existent node ID is skipped -- an
   update never creates a node.
5. An edge whose endpoint does not resolve to a real node ID is dropped,
   never left as a dangling reference.
6. An edge with an invalid `kind` is skipped.
7. Missing/absent `graph_additions` (e.g. an older discovery-manifest.json) is a
   normal, zero-addition outcome, not an error.
8. A duplicate `id` proposed for a new node (colliding with an existing
   node) is skipped, directing the caller to node_updates instead.

Usage
-----
    python scripts/test_merge_dfd_graph_edges.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import merge_dfd_graph_edges as mdge


def _base_graph():
    return {
        "schema_version": "1.0",
        "repo_path": "/repo",
        "generated_at": "2026-01-01T00:00:00Z",
        "nodes": [
            {"id": "app/service.csproj", "kind": "component", "name": "Service", "evidence": ["app/service.csproj:1"], "confidence": "confirmed"},
        ],
        "edges": [
            {"from": "app/service.csproj", "to": "app/service.csproj", "kind": "project_ref", "evidence": ["app/service.csproj:5"]},
        ],
        "assets": [],
        "actors": [],
        "controls": [],
    }


def main() -> int:
    failures = []

    # --- 1, 2: valid additions applied; duplicate structural edge deduped ---
    additions = {
        "nodes": [
            {"id": "external_service:access-identity", "kind": "external_service", "name": "Access Identity",
             "evidence": ["Startup.cs:71-87"], "confidence": "confirmed", "internet_facing": False},
        ],
        "node_updates": [
            {"id": "app/service.csproj", "trust_zone": "authenticated", "internet_facing": True},
        ],
        "edges": [
            {"from": "external_service:access-identity", "to": "app/service.csproj", "kind": "http",
             "evidence": ["Startup.cs:77-101"], "crosses_boundary": True, "boundary_class": "unpinned"},
            {"from": "app/service.csproj", "to": "app/service.csproj", "kind": "project_ref", "evidence": ["app/service.csproj:5"]},
        ],
    }
    result = mdge.merge(_base_graph(), additions)
    if result["summary"]["nodes_added"] != 1:
        failures.append(f"expected 1 node added, got {result['summary']['nodes_added']}")
    if result["summary"]["node_updates_applied"] != 1:
        failures.append(f"expected 1 node_update applied, got {result['summary']['node_updates_applied']}")
    if result["summary"]["edges_added"] != 1:
        failures.append(f"expected 1 edge added, got {result['summary']['edges_added']}")
    if result["summary"]["edges_deduplicated"] != 1:
        failures.append(f"expected 1 edge deduplicated, got {result['summary']['edges_deduplicated']}")
    updated_node = next(n for n in result["graph"]["nodes"] if n["id"] == "app/service.csproj")
    if updated_node.get("trust_zone") != "authenticated" or updated_node.get("internet_facing") is not True:
        failures.append(f"node_update was not applied correctly: {updated_node}")

    # --- 3: node with no evidence is skipped ---
    no_evidence = {"nodes": [{"id": "x", "kind": "component", "name": "X", "evidence": [], "confidence": "confirmed"}]}
    r3 = mdge.merge(_base_graph(), no_evidence)
    if r3["summary"]["nodes_added"] != 0:
        failures.append("a node with empty evidence must not be added")

    # --- 4: node_updates targeting a non-existent node is skipped ---
    bad_update = {"node_updates": [{"id": "does-not-exist", "trust_zone": "internal"}]}
    r4 = mdge.merge(_base_graph(), bad_update)
    if r4["summary"]["node_updates_applied"] != 0:
        failures.append("a node_updates entry targeting a non-existent node must not be applied")

    # --- 5: edge with a dangling endpoint is dropped ---
    dangling = {"edges": [{"from": "app/service.csproj", "to": "nonexistent-node", "kind": "http", "evidence": ["x:1"]}]}
    r5 = mdge.merge(_base_graph(), dangling)
    if r5["summary"]["edges_added"] != 0:
        failures.append("an edge with a dangling endpoint must not be added")

    # --- 6: edge with an invalid kind is skipped ---
    bad_kind = {"edges": [{"from": "app/service.csproj", "to": "app/service.csproj", "kind": "teleport", "evidence": ["x:1"]}]}
    r6 = mdge.merge(_base_graph(), bad_kind)
    if r6["summary"]["edges_added"] != 0:
        failures.append("an edge with an invalid kind must not be added")

    # --- 7: absent graph_additions is a normal, zero-addition outcome ---
    r7 = mdge.merge(_base_graph(), {})
    if r7["summary"] != {"nodes_added": 0, "node_updates_applied": 0, "edges_added": 0, "edges_deduplicated": 0, "edges_dangling": 0, "assets_added": 0, "assets_deduplicated": 0, "entries_skipped": 0}:
        failures.append(f"expected an all-zero summary for empty graph_additions, got {r7['summary']}")

    # --- 8: colliding new-node ID is skipped, not silently overwritten ---
    collide = {"nodes": [{"id": "app/service.csproj", "kind": "component", "name": "Renamed",
                          "evidence": ["x:1"], "confidence": "confirmed"}]}
    r8 = mdge.merge(_base_graph(), collide)
    if r8["summary"]["nodes_added"] != 0:
        failures.append("a new node colliding with an existing node ID must be skipped")
    unchanged = next(n for n in r8["graph"]["nodes"] if n["id"] == "app/service.csproj")
    if unchanged["name"] != "Service":
        failures.append("a colliding node proposal must not overwrite the existing node's fields")

    # --- 9: valid asset is merged ---
    g9 = _base_graph()
    g9["nodes"].append({"id": "datastore:postgres", "kind": "data_store", "name": "PostgreSQL",
                        "evidence": ["docker-compose.yml:12"], "confidence": "confirmed"})
    additions9 = {
        "assets": [{
            "id": "asset:contacts",
            "name": "Contacts (pii)",
            "data_classes": ["pii"],
            "worst_case": "Exposure of personal information for data subjects.",
            "stored_in": ["datastore:postgres"],
            "evidence": ["src/services/ContactService.cs:34"],
        }]
    }
    r9 = mdge.merge(g9, additions9)
    if r9["summary"]["assets_added"] != 1:
        failures.append(f"expected 1 asset added, got {r9['summary']['assets_added']}")
    g9_assets = r9["graph"].get("assets") or []
    if not g9_assets or g9_assets[0]["id"] != "asset:contacts":
        failures.append("merged asset was not present in graph assets")

    # --- 10: asset with empty evidence is skipped ---
    g10 = _base_graph()
    g10["nodes"].append({"id": "datastore:postgres", "kind": "data_store", "name": "PostgreSQL",
                         "evidence": ["docker-compose.yml:12"], "confidence": "confirmed"})
    r10 = mdge.merge(g10, {"assets": [{"id": "asset:x", "name": "X", "data_classes": ["pii"],
                                        "worst_case": "x", "stored_in": ["datastore:postgres"], "evidence": []}]})
    if r10["summary"]["assets_added"] != 0:
        failures.append("an asset with empty evidence must not be added")

    # --- 11: asset with dangling stored_in is skipped ---
    g11 = _base_graph()
    r11 = mdge.merge(g11, {"assets": [{"id": "asset:x", "name": "X", "data_classes": ["pii"],
                                        "worst_case": "x", "stored_in": ["nonexistent"],
                                        "evidence": ["x:1"]}]})
    if r11["summary"]["assets_added"] != 0:
        failures.append("an asset with a dangling stored_in must not be added")

    # --- 12: duplicate asset id is deduplicated ---
    g12 = _base_graph()
    g12["assets"] = [{"id": "asset:x", "name": "X", "data_classes": ["pii"], "worst_case": "x",
                      "stored_in": ["app/service.csproj"], "source": "inferred"}]
    r12 = mdge.merge(g12, {"assets": [{"id": "asset:x", "name": "Y", "data_classes": ["payment"],
                                        "worst_case": "y", "stored_in": ["app/service.csproj"],
                                        "evidence": ["x:1"]}]})
    if r12["summary"]["assets_deduplicated"] != 1:
        failures.append(f"expected 1 duplicate asset, got {r12['summary']['assets_deduplicated']}")
    if len(r12["graph"].get("assets") or []) != 1:
        failures.append("a duplicate asset proposal must not create a second asset entry")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_merge_dfd_graph_edges.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
