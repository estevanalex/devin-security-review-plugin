#!/usr/bin/env python3
"""Rank deployable units by exposure and produce a budgeted review plan.

Usage
-----
    plan_review.py --units <deployable-units.json> --arch-graph <arch-graph.json>
                    [--discovery-manifest <discovery-manifest.json>]
                    --out <review-plan.json> [--max-units N]

Supersedes the "max 5 then chunk" behaviour of `group_components.py` for
monorepo-scale reviews with explicit, ranked, budgeted planning:

1. Shared libraries in the architecture graph (`kind: "shared_library"`) are
   modelled once. Their fan-in (the number of distinct deployable units that
   import/depend on them) is computed from the graph's edges and recorded so
   later phases do not have to reconstruct blast radius from prose.

2. Every deployable unit gets an `exposure_score` combining its
   internet-facing hint, a (currently coarse) asset-sensitivity signal derived
   from the architecture graph's `assets[]` array, and a fan-in boost from any
   shared libraries it depends on.

3. Units are ranked descending by exposure score (ties broken by `id`).

4. If `--max-units` is given and there are more units than the budget, the
   lowest-ranked overflow is explicitly deferred with a stated reason instead
   of being silently sliced off in manifest order.

`--units` and `--arch-graph` are produced by `derive_units.py` and
`scout_repo.py` respectively. `--discovery-manifest` is optional and currently
unused for scoring (reserved for future refinement); its presence or absence
does not change the exit code.

Missing or unreadable `--units` / `--arch-graph` inputs do not fail the run:
the script degrades gracefully (zero units / zero fan-in) and records a
warning in the output plan and on stderr.

Exit codes
----------
    0   plan produced (possibly with warnings)
    2   `--out` directory does not exist and could not be created

Output is `<--out>/review-plan.json`-shaped JSON (schema_version 1.0, see
`shared_libraries`, `planned_units`, `deferred_units`, `warnings`), and a
human-readable plan summary is printed to stdout before analysis begins,
followed by a single-line JSON summary object for calling code.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def _load_json(path: Path, warnings: list[str], label: str) -> dict | None:
    """Best-effort JSON load. Returns None and records a warning on failure."""
    if not path.is_file():
        warnings.append(f"{label} not found: {path}")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        warnings.append(f"{label} could not be read ({exc}): {path}")
        return None
    if not isinstance(data, dict):
        warnings.append(f"{label} is not a JSON object, ignoring: {path}")
        return None
    return data


def _node_unit_id(node_id: str, nodes_by_id: dict) -> str:
    """Resolve the deployable unit id that "owns" a graph node.

    Uses the node's `deployable_unit` field if set; otherwise falls back to
    the node's own id (either because it IS a deployable, or, best-effort,
    because no owning deployable is recorded).
    """
    node = nodes_by_id.get(node_id)
    if node is None:
        return node_id
    owner = node.get("deployable_unit")
    if owner:
        return owner
    return node_id


def compute_shared_libraries(arch_graph: dict) -> list[dict]:
    """Return shared_library entries with fan-in and consuming unit ids."""
    nodes = arch_graph.get("nodes")
    edges = arch_graph.get("edges")
    if not isinstance(nodes, list):
        nodes = []
    if not isinstance(edges, list):
        edges = []

    nodes_by_id = {n.get("id"): n for n in nodes if isinstance(n, dict) and n.get("id")}
    shared_lib_nodes = [n for n in nodes if isinstance(n, dict) and n.get("kind") == "shared_library"]

    shared_libraries = []
    for lib in shared_lib_nodes:
        lib_id = lib.get("id")
        if not lib_id:
            continue
        consumers: set[str] = set()
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            if edge.get("to") != lib_id:
                continue
            if edge.get("kind") not in ("import", "depends_on"):
                continue
            from_id = edge.get("from")
            if not from_id:
                continue
            consumers.add(_node_unit_id(from_id, nodes_by_id))
        shared_libraries.append(
            {
                "id": lib_id,
                "name": lib.get("name") or lib_id,
                "fan_in": len(consumers),
                "consumed_by": sorted(consumers),
            }
        )
    return shared_libraries


def _internet_facing_score(hint) -> float:
    if hint is True:
        return 3.0
    if hint is False:
        return 0.5
    return 1.0  # null / unknown / missing


def _asset_sensitivity_score(unit: dict, arch_graph: dict) -> float:
    """Best-effort asset sensitivity score derived from arch-graph assets[]."""
    assets = arch_graph.get("assets")
    if not isinstance(assets, list) or not assets:
        # No asset info at all: unknown, don't penalise.
        return 1.0

    nodes = arch_graph.get("nodes")
    if not isinstance(nodes, list):
        nodes = []
    nodes_by_id = {n.get("id"): n for n in nodes if isinstance(n, dict) and n.get("id")}

    source_roots = unit.get("source_roots") or []
    if isinstance(source_roots, str):
        source_roots = [source_roots]
    source_roots = [str(r).strip("/").lower() for r in source_roots if r]
    unit_id = str(unit.get("id") or "").strip("/").lower()
    candidates = set(source_roots)
    if unit_id:
        candidates.add(unit_id)
    if not candidates:
        return 1.0

    for asset in assets:
        if not isinstance(asset, dict):
            continue
        data_classes = asset.get("data_classes") or []
        # "anything other than empty/generic" - ignore assets with no real classification.
        meaningful = [dc for dc in data_classes if dc and str(dc).lower() not in ("generic", "unknown", "none")]
        if not meaningful:
            continue
        for store_id in asset.get("stored_in") or []:
            store = nodes_by_id.get(store_id)
            if not store:
                continue
            evidence = store.get("evidence") or []
            for ev in evidence:
                ev_norm = str(ev).strip("/").lower()
                for cand in candidates:
                    if cand and (ev_norm.startswith(cand + "/") or ev_norm == cand or cand.startswith(ev_norm + "/")):
                        return 3.0
    return 1.0


def build_plan(units_doc: dict | None, arch_graph_doc: dict | None, max_units: int | None, warnings: list[str]) -> dict:
    arch_graph = arch_graph_doc if isinstance(arch_graph_doc, dict) else {}
    units = []
    if units_doc is not None:
        raw_units = units_doc.get("units")
        if isinstance(raw_units, list):
            units = [u for u in raw_units if isinstance(u, dict) and u.get("id")]
        else:
            warnings.append("deployable-units.json has no 'units' list; treating as zero units")
    if not units:
        warnings.append("no deployable units available to plan; producing an empty plan")

    shared_libraries = compute_shared_libraries(arch_graph)
    fan_in_by_lib_id = {lib["id"]: lib["fan_in"] for lib in shared_libraries}
    consumers_by_unit: dict[str, list[str]] = {}
    for lib in shared_libraries:
        for consumer in lib["consumed_by"]:
            consumers_by_unit.setdefault(consumer, []).append(lib["id"])

    scored = []
    for unit in units:
        uid = unit["id"]
        internet_facing_hint = unit.get("internet_facing_hint")
        shared_deps = sorted(consumers_by_unit.get(uid, []))
        fan_in_score = 1 + sum(fan_in_by_lib_id.get(lib_id, 0) for lib_id in shared_deps)
        score = _internet_facing_score(internet_facing_hint) * _asset_sensitivity_score(unit, arch_graph) * fan_in_score
        score = round(score, 2)
        scored.append(
            {
                "id": uid,
                "name": unit.get("name") or uid,
                "kind": unit.get("kind") or "unknown",
                "exposure_score": score,
                "internet_facing_hint": internet_facing_hint,
                "shared_dependencies": shared_deps,
            }
        )

    scored.sort(key=lambda u: (-u["exposure_score"], u["id"]))

    planned_units = []
    deferred_units = []
    if max_units is not None and len(scored) > max_units:
        included = scored[:max_units]
        excluded = scored[max_units:]
        lowest_included_score = included[-1]["exposure_score"] if included else None
        for rank, u in enumerate(included, start=1):
            planned_units.append({**u, "rank": rank})
        for u in excluded:
            reason = (
                f"exposure score {u['exposure_score']} ranks below the --max-units={max_units} "
                f"cutoff (lowest included score: {lowest_included_score})"
            )
            deferred_units.append(
                {
                    "id": u["id"],
                    "name": u["name"],
                    "exposure_score": u["exposure_score"],
                    "reason": reason,
                }
            )
    else:
        for rank, u in enumerate(scored, start=1):
            planned_units.append({**u, "rank": rank})

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "max_units": max_units,
        "shared_libraries": shared_libraries,
        "planned_units": planned_units,
        "deferred_units": deferred_units,
        "warnings": warnings,
    }


def print_human_plan(plan: dict) -> None:
    print("Review plan")
    print("===========")
    if not plan["planned_units"]:
        print("(no units planned)")
    else:
        print(f"{'rank':>4}  {'exposure':>8}  {'kind':<24}  id")
        for u in plan["planned_units"]:
            print(f"{u['rank']:>4}  {u['exposure_score']:>8}  {u['kind']:<24}  {u['id']}")

    if plan["deferred_units"]:
        print()
        print("DEFERRED (not reviewed this run)")
        print("---------------------------------")
        for u in plan["deferred_units"]:
            print(f"  {u['id']} (exposure {u['exposure_score']}): {u['reason']}")

    if plan["warnings"]:
        print()
        print("Warnings:")
        for w in plan["warnings"]:
            print(f"  - {w}")
    print()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--units", required=True, help="deployable-units.json path")
    ap.add_argument("--arch-graph", required=True, help="arch-graph.json path")
    ap.add_argument("--discovery-manifest", help="discovery-manifest.json path (optional)")
    ap.add_argument("--out", required=True, help="review-plan.json output path")
    ap.add_argument("--max-units", type=int, default=None, help="cap on planned units; overflow is deferred")
    args = ap.parse_args(argv[1:])

    warnings: list[str] = []

    units_path = Path(args.units)
    arch_graph_path = Path(args.arch_graph)
    units_doc = _load_json(units_path, warnings, "deployable-units.json")
    arch_graph_doc = _load_json(arch_graph_path, warnings, "arch-graph.json")

    if args.discovery_manifest:
        dm_path = Path(args.discovery_manifest)
        if not dm_path.is_file():
            warnings.append(f"discovery-manifest.json not found: {dm_path}")

    plan = build_plan(units_doc, arch_graph_doc, args.max_units, warnings)

    out_path = Path(args.out)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[plan_review] cannot create output directory {out_path.parent}: {exc}", file=sys.stderr)
        return 2

    try:
        out_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"[plan_review] cannot write {out_path}: {exc}", file=sys.stderr)
        return 2

    print_human_plan(plan)
    print(
        json.dumps(
            {
                "review_plan_path": str(out_path),
                "planned_count": len(plan["planned_units"]),
                "deferred_count": len(plan["deferred_units"]),
                "shared_library_count": len(plan["shared_libraries"]),
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
