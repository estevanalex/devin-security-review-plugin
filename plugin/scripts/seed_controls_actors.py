#!/usr/bin/env python3
"""Seed controls and actors into arch-graph.json from DFD boundary data and trust zones.

Usage
-----
    seed_controls_actors.py \
      --arch-graph <arch-graph.json> \
      --discovery-manifest <discovery-manifest.json> \
      [--out <arch-graph.json>]

Why this exists
---------------
The per-group `threat-model-subagent` is responsible for confirming controls and
positioning canonical actors for its component group, but in large repositories
it often emits empty `graph-annotations.json` sidecars. This script is a
deterministic fallback: it seeds `arch-graph.json` `controls[]` and `actors[]`
from the discovery subagent's DFD boundary analysis and from the graph's own trust zones,
so the QA subagent has something
real to walk and verify or refine.

Seeding rules
-------------
Controls:
  - For every DFD flow boundary that has a `control` string, create a control
    entry with `status` set to the boundary's `class` (`enforced`, `unverified`,
    `partial`, `unpinned`, `disabled`, `absent`) -- under the same
    falsification cap the merge step applies, `enforced` seeds only when the
    boundary control carries `falsification.result == "verified"`; otherwise
    it seeds `unverified` (the mechanism exists; the guarantee was never
    exercised). The `enforces_edges` list contains any graph edge
    whose `from`/`to` are in the source/destination component set of the flow.
  - If a graph edge already has a `control` object, derive a control from it if
    the DFD did not provide one.
  - `kind` is inferred from the control text / flow category (authn, authz,
    encryption-in-transit, encryption-at-rest, rate-limit, input-validation,
    network-policy).
  - Controls are deduplicated by deterministic id: `ctl-<sha256(name|kind|sorted edges)[:10]>`.

Actors:
  - `anon_internet`: starts in any `internet_facing` node's trust_zone.
  - `tenant_user` and `other_tenant`: start in `application` / `service` trust_zones.
  - `low_priv_employee`: starts in any non-internet `application` zone.
  - `ci_principal`: starts in `ci` / `build` / `deploy` zones.
  - `compromised_dependency`: starts in `package` nodes (trust_zone of the node,
    or a synthetic `dependency` zone if the package has no explicit zone).
  - `network_adjacent`: starts in `data` / `database` / `queue` / `external_service` zones.
  - Actors are deduplicated by (id, starts_in).

The script is fail-soft: malformed inputs are skipped with a warning and the
graph is still written.

Exit codes
----------
0   success
2   hard failure: --arch-graph missing/unreadable, or --out could not be written
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def _err(msg: str) -> None:
    print(f"[seed_controls_actors] {msg}", file=sys.stderr)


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


def _safe_str(value) -> str:
    """Return a string for text operations, never crash on dict/list inputs."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _edge_key(edge: dict) -> str:
    return f"{edge.get('from')}->{edge.get('to')}:{edge.get('kind')}"


CANONICAL_ACTOR_IDS = {
    "anon_internet",
    "tenant_user",
    "other_tenant",
    "low_priv_employee",
    "ci_principal",
    "compromised_dependency",
    "compromised_model",
    "network_adjacent",
}


def _control_fingerprint(name: str, kind: str, edges: list) -> str:
    edge_part = "|".join(sorted(str(e) for e in edges))
    body = f"{name}|{kind}|{edge_part}"
    return "ctl-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:10]


def _infer_control_kind(category: str, name: str) -> str:
    category = _safe_str(category).lower()
    name = _safe_str(name).lower()
    if "authoris" in name or "authz" in name or "permission" in name or "tenant" in name:
        return "authz"
    if "authentic" in name or "jwt" in name or "oidc" in name or "bearer" in name or "authn" in name:
        return "authn"
    if "tls" in name or "ssl" in name or "https" in name or "transport" in name or "encrypt" in name:
        return "encryption-in-transit"
    if "rate" in name or "throttle" in name or "limit" in name:
        return "rate-limit"
    if "input" in name or "valid" in name or "sanit" in name or "inject" in name:
        return "input-validation"
    if "network" in name or "waf" in name or "firewall" in name or "isolation" in name or "ip" in name:
        return "network-policy"
    if "secret" in name or "credential" in name or "key" in name:
        return "secret-binding"
    if "encrypt" in name or "at rest" in name:
        return "encryption-at-rest"
    if "audit" in name or "log" in name:
        return "audit-logging"
    if "category" in category:
        return category.split()[0].lower()
    return "control"


def _component_nodes(graph: dict, component_name: str) -> set:
    """Return node ids that represent a named source/destination component."""
    found = set()
    component_path = _safe_str(component_name).replace("\\", "/").lower()
    for node in graph.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        node_id = _safe_str(node.get("id")).lower()
        name = _safe_str(node.get("name")).lower()
        if component_path in node_id or component_path in name or name in component_path:
            found.add(_safe_str(node.get("id")))
            continue
        for ev in node.get("evidence") or []:
            ev_path = _safe_str(ev).split(":")[0].replace("\\", "/").lower()
            if ev_path == component_path or ev_path.startswith(component_path + "/") or component_path.startswith(ev_path):
                found.add(_safe_str(node.get("id")))
                break
    return found


def _matching_edges(graph: dict, source: str, destination: str, protocol: str | None = None) -> list[dict]:
    """Find graph edges that connect nodes belonging to the source and destination component strings."""
    src_nodes = _component_nodes(graph, source)
    dst_nodes = _component_nodes(graph, destination)
    matches = []
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if edge.get("from") in src_nodes and edge.get("to") in dst_nodes:
            matches.append(edge)
    return matches


def _seed_controls_from_dfd(graph: dict, dfd: dict) -> list[dict]:
    controls: dict[str, dict] = {}
    node_index = {_safe_str(n.get("id")): n for n in graph.get("nodes") or [] if n.get("id")}

    for flow in dfd.get("flows") or []:
        if not isinstance(flow, dict):
            continue
        source = _safe_str(flow.get("source"))
        destination = _safe_str(flow.get("destination"))
        category = flow.get("category", "")
        for boundary in flow.get("boundaries") or []:
            if not isinstance(boundary, dict):
                continue
            control = boundary.get("control")
            if control is None:
                # Absent boundary: no control exists to seed -- expected shape,
                # not a defect worth a warning.
                continue
            if isinstance(control, dict):
                control_name = control.get("name") or control.get("type") or control.get("id")
            else:
                control_name = control
            if not isinstance(control_name, str) or not control_name:
                _err(f"skipped non-string control name in DFD boundary: {control!r}")
                continue
            status = _safe_str(boundary.get("class")) or "absent"
            evidence = boundary.get("evidence") or []

            # Falsification cap (matches merge_threat_graph_annotations.py):
            # 'enforced' seeds only when a recorded bypass attempt held;
            # presence of a mechanism alone is 'unverified'.
            falsification = control.get("falsification") if isinstance(control, dict) else None
            guarantee = control.get("guarantee") if isinstance(control, dict) else None
            if status == "enforced" and not (
                isinstance(falsification, dict)
                and falsification.get("result") == "verified"
            ):
                status = "unverified"

            # Attach the control to the edges between the flow source and destination.
            matching = _matching_edges(graph, source, destination)
            enforces = [_edge_key(e) for e in matching]

            if not enforces:
                # If no edge matched, this boundary still exists in the architecture;
                # attach it to the seed nodes so it is not lost.
                for node_id in _component_nodes(graph, source):
                    for out in graph.get("edges") or []:
                        if out.get("from") == node_id and out.get("to") in _component_nodes(graph, destination):
                            enforces.append(_edge_key(out))

            kind = _infer_control_kind(category, control_name)
            fp = _control_fingerprint(control_name, kind, enforces)
            entry = {
                "id": fp,
                "name": control_name,
                "kind": kind,
                "status": status,
                "evidence": evidence,
                "enforces_edges": enforces,
            }
            if isinstance(guarantee, str) and guarantee:
                entry["guarantee"] = guarantee
            if isinstance(falsification, dict):
                entry["falsification"] = falsification
            controls[fp] = entry

    # Also harvest controls already embedded on graph edges.
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        edge_control = edge.get("control")
        if not isinstance(edge_control, dict):
            continue
        name = edge_control.get("name", "")
        if not isinstance(name, str) or not name:
            _err(f"skipped non-string control name on graph edge: {name!r}")
            continue
        evidence = edge_control.get("evidence") or []
        status = _safe_str(edge.get("boundary_class")) or "unpinned"
        falsification = edge_control.get("falsification")
        guarantee = edge_control.get("guarantee")
        if status == "enforced" and not (
            isinstance(falsification, dict)
            and falsification.get("result") == "verified"
        ):
            status = "unverified"
        kind = _infer_control_kind("", name)
        enforces = [_edge_key(edge)]
        fp = _control_fingerprint(name, kind, enforces)
        if fp not in controls:
            entry = {
                "id": fp,
                "name": name,
                "kind": kind,
                "status": status,
                "evidence": evidence,
                "enforces_edges": enforces,
            }
            if isinstance(guarantee, str) and guarantee:
                entry["guarantee"] = guarantee
            if isinstance(falsification, dict):
                entry["falsification"] = falsification
            controls[fp] = entry

    return list(controls.values())


def _seed_actors(graph: dict) -> list[dict]:
    actors: list[dict] = []
    seen = set()
    zones: dict[str, set[str]] = {}

    node_index = {_safe_str(n.get("id")): n for n in graph.get("nodes") or [] if n.get("id")}

    for node in graph.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        trust_zone = node.get("trust_zone")
        if not trust_zone:
            # Packages and some nodes may not have a trust_zone; give them a synthetic one.
            if _safe_str(node.get("kind")) == "package":
                trust_zone = "dependency"
            else:
                continue

        zones.setdefault(_safe_str(trust_zone), set()).add(_safe_str(node.get("id")))

    # Map zones to canonical actors.
    for zone, node_ids in zones.items():
        zone_lower = _safe_str(zone).lower()
        candidate_actors = set()

        # Determine internet-facing from any node in the zone.
        internet_facing = any(
            node_index.get(nid, {}).get("internet_facing")
            for nid in node_ids
            if nid in node_index
        )

        if internet_facing or "internet" in zone_lower or "public" in zone_lower or "dmz" in zone_lower:
            candidate_actors.add("anon_internet")
            candidate_actors.add("tenant_user")
            candidate_actors.add("other_tenant")

        if "application" in zone_lower or "web" in zone_lower or "ui" in zone_lower or "service" in zone_lower or "api" in zone_lower:
            candidate_actors.update({"tenant_user", "other_tenant", "low_priv_employee"})

        if "ci" in zone_lower or "build" in zone_lower or "deploy" in zone_lower or "pipeline" in zone_lower:
            candidate_actors.add("ci_principal")

        if "dependency" in zone_lower or "package" in zone_lower or "registry" in zone_lower:
            candidate_actors.add("compromised_dependency")

        if "data" in zone_lower or "database" in zone_lower or "queue" in zone_lower or "external_service" in zone_lower or "message" in zone_lower:
            candidate_actors.update({"other_tenant", "network_adjacent"})

        # Default: every zone can also be reached by a low-privileged insider or adjacent actor.
        if not candidate_actors or "application" in zone_lower:
            candidate_actors.update({"low_priv_employee", "network_adjacent"})

        for actor_id in candidate_actors:
            if actor_id not in CANONICAL_ACTOR_IDS:
                continue
            key = (actor_id, zone)
            if key in seen:
                continue
            seen.add(key)
            credentials = []
            if actor_id == "anon_internet":
                credentials = ["none"]
            elif actor_id == "tenant_user":
                credentials = ["valid tenant session token"]
            elif actor_id == "other_tenant":
                credentials = ["valid tenant session token for another tenant"]
            elif actor_id == "low_priv_employee":
                credentials = ["employee credential"]
            elif actor_id == "ci_principal":
                credentials = ["pipeline token / deployment credential"]
            elif actor_id == "compromised_dependency":
                credentials = ["trusted dependency identity"]
            elif actor_id == "network_adjacent":
                credentials = ["network position"]
            actors.append({
                "id": actor_id,
                "starts_in": zone,
                "credentials_held": credentials,
            })

    return actors


def _merge_controls(existing: list[dict], seeded: list[dict]) -> list[dict]:
    by_id = {c["id"]: c for c in existing if isinstance(c, dict) and c.get("id")}
    for c in seeded:
        by_id.setdefault(c["id"], c)
    return list(by_id.values())


def _merge_actors(existing: list[dict], seeded: list[dict]) -> list[dict]:
    by_key = {(a["id"], a["starts_in"]): a for a in existing if isinstance(a, dict) and a.get("id") and a.get("starts_in")}
    for a in seeded:
        key = (a["id"], a["starts_in"])
        by_key.setdefault(key, a)
    return list(by_key.values())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--discovery-manifest", required=True, help="path to discovery-manifest.json (carries flows[])")
    ap.add_argument("--out", help="output arch-graph.json path; defaults to --arch-graph")
    args = ap.parse_args(argv)

    graph_path = Path(args.arch_graph).expanduser()
    dfd_path = Path(args.discovery_manifest).expanduser()

    graph = _load_json(graph_path, "arch-graph", required=True)
    if graph is None:
        return 2

    dfd = _load_json(dfd_path, "discovery-manifest", required=True)
    if dfd is None:
        return 2

    existing_controls = [c for c in graph.get("controls") or [] if isinstance(c, dict)]
    existing_actors = [a for a in graph.get("actors") or [] if isinstance(a, dict)]

    seeded_controls = _seed_controls_from_dfd(graph, dfd)
    seeded_actors = _seed_actors(graph)

    graph["controls"] = _merge_controls(existing_controls, seeded_controls)
    graph["actors"] = _merge_actors(existing_actors, seeded_actors)

    out_path = Path(args.out).expanduser() if args.out else graph_path
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        return _die(f"cannot write {out_path}: {exc}")

    print(json.dumps({
        "ok": True,
        "controls_seeded": len(seeded_controls),
        "controls_total": len(graph["controls"]),
        "actors_seeded": len(seeded_actors),
        "actors_total": len(graph["actors"]),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
