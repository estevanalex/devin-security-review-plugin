#!/usr/bin/env python3
"""Merge per-group `graph-annotations.json` sidecars into `arch-graph.json`.

Usage
-----
    merge_threat_graph_annotations.py \
      --arch-graph <arch-graph.json> \
      --annotations-dir <threat-groups-dir> \
      [--out <arch-graph.json>]

or with explicit files:

    merge_threat_graph_annotations.py \
      --arch-graph <arch-graph.json> \
      --annotations <group1/graph-annotations.json> [<group2/graph-annotations.json> ...] \
      [--out <arch-graph.json>]

The per-group threat-model subagent emits a `graph-annotations.json` sidecar
containing `controls[]`, `actors[]` and `edges[]` it could confidently
position for its component group. This script validates and merges those
sidecars into the main architecture graph before the QA subagent walks it.

Merge policy
------------
- `actors[]`: keyed by canonical actor `id`. `starts_in` conflicts are resolved
  by preferring a value that matches an existing node `trust_zone` in the graph;
  otherwise the most frequently proposed value (then first). `credentials_held`
  are unioned.
- `controls[]`: each control is identified by a deterministic `id` when the
  subagent does not provide one: the SHA-256 of
  `name|kind|sorted_enforces_edges`. Controls with the same `id` have their
  evidence and `enforces_edges` unioned. `status` conflicts are resolved to the
  strongest (`enforced` > `partial` > `unverified` > `unpinned` > `disabled` >
  `absent`) -- with a falsification cap: the merged status may only be
  `enforced` when a contributing record carries `falsification.result ==
  "verified"`, and is capped at `partial` when a record reports a violated
  guarantee. Presence evidence alone merges no higher than `unverified`.
- `edges[]`: keyed by the `from->to:kind` composite. Matching an existing edge
  unions `evidence`/`finding_ids`/`data_classes` and fills in
  `boundary_class`/`protocol`/`crosses_boundary`/`control` only where the edge
  does not already carry them -- the merge refines, it does not clobber. An
  annotation whose endpoints both resolve to existing nodes is added as a new
  edge; one whose endpoints do not resolve is dropped with a warning, because
  a real edge needs real endpoints. Entries with an empty `evidence` list, a
  `kind` outside the schema enum, or a `boundary_class` outside the enum are
  rejected: an evidence-less edge is an assertion, not an observation, and an
  unknown control class means the sidecar drifted from the schema.

The script is fail-soft: malformed sidecar entries are skipped with a warning
and the graph is still written. Only a missing or unreadable `--arch-graph`
exits 2.

Standard library only. No third-party dependencies.
"""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

REQUIRED_CONTROL_KEYS = ("name", "kind", "status", "evidence")
CONTROL_STATUS_ORDER = {
    "enforced": 5,
    "partial": 4,
    "unverified": 3,
    "unpinned": 2,
    "disabled": 1,
    "absent": 0,
}
FALSIFICATION_RESULT_ORDER = {"violated": 2, "verified": 1, "not-attempted": 0}
CANONICAL_ACTORS = {
    "anon_internet",
    "tenant_user",
    "other_tenant",
    "low_priv_employee",
    "ci_principal",
    "compromised_dependency",
    "compromised_model",
    "network_adjacent",
}

# Enums mirrored from plugin/references/arch-graph-schema.json. These are the
# contract the graph validates against; an edge annotation outside them is a
# schema violation, not a synonym to normalize.
EDGE_KINDS = {
    "http", "rpc", "queue", "import", "project_ref", "depends_on",
    "deploy", "read", "write", "invoke", "prompt",
}
BOUNDARY_CLASSES = set(CONTROL_STATUS_ORDER)


def warn(msg: str) -> None:
    print(f"[merge_threat_graph_annotations] WARNING: {msg}", file=sys.stderr)


def die(msg: str) -> int:
    print(f"[merge_threat_graph_annotations] ERROR: {msg}", file=sys.stderr)
    return 2


def load_json(path: Path, what: str, required: bool = True) -> dict | None:
    if not path.is_file():
        if required:
            die(f"{what} not found: {path}")
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        if required:
            die(f"cannot read {what} {path}: {exc}")
        warn(f"cannot read {what} {path}: {exc}")
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        if required:
            die(f"{what} is not valid JSON ({path}): {exc}")
        warn(f"{what} is not valid JSON ({path}): {exc}")
        return None
    if not isinstance(data, dict):
        if required:
            die(f"{what} must contain a JSON object ({path})")
        warn(f"{what} must contain a JSON object ({path})")
        return None
    return data


def _control_fingerprint(name: str, kind: str, edges: list) -> str:
    edge_part = "|".join(sorted(str(e) for e in edges))
    body = f"{name}|{kind}|{edge_part}"
    return "ctl-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:10]


def _stronger(a: str | None, b: str | None) -> str:
    a_strength = CONTROL_STATUS_ORDER.get(a, -1)
    b_strength = CONTROL_STATUS_ORDER.get(b, -1)
    return a if a_strength >= b_strength else b


def _weaker_cap(status: str | None, cap: str) -> str:
    """Clamp `status` so it never exceeds `cap` in CONTROL_STATUS_ORDER."""
    if CONTROL_STATUS_ORDER.get(status, -1) > CONTROL_STATUS_ORDER[cap]:
        return cap
    return status if status is not None else cap


def _valid_control(control: dict, source: str) -> tuple[bool, dict]:
    if not isinstance(control, dict):
        warn(f"control entry is not a JSON object in {source}")
        return False, {}

    missing = [k for k in REQUIRED_CONTROL_KEYS if k not in control]
    if missing:
        warn(f"control entry in {source} missing required key(s): {', '.join(missing)}")
        return False, {}

    status = control.get("status")
    if status not in CONTROL_STATUS_ORDER:
        warn(f"control entry in {source} has invalid status {status!r}")
        return False, {}

    evidence = control.get("evidence")
    if not isinstance(evidence, list) or not all(isinstance(e, str) for e in evidence):
        warn(f"control entry in {source} has invalid evidence")
        return False, {}

    name = str(control["name"])
    kind = str(control["kind"])
    edges = control.get("enforces_edges") or []
    if not isinstance(edges, list) or not all(isinstance(e, str) for e in edges):
        warn(f"control entry in {source} has invalid enforces_edges")
        return False, {}

    falsification = control.get("falsification")
    if falsification is not None:
        if not isinstance(falsification, dict) or falsification.get("result") not in FALSIFICATION_RESULT_ORDER:
            warn(f"control entry in {source} has invalid falsification")
            return False, {}
        if not isinstance(falsification.get("attempt"), str) or not isinstance(falsification.get("evidence"), list):
            warn(f"control entry in {source} has incomplete falsification record")
            return False, {}

    guarantee = control.get("guarantee")
    if guarantee is not None and not isinstance(guarantee, str):
        warn(f"control entry in {source} has non-string guarantee")
        return False, {}

    fingerprint = _control_fingerprint(name, kind, edges)
    provided_id = control.get("id")

    return True, {
        "id": provided_id or fingerprint,
        "fingerprint": fingerprint,
        "name": name,
        "kind": kind,
        "status": status,
        "evidence": evidence,
        "enforces_edges": edges,
        "guarantee": guarantee,
        "falsification": falsification,
    }


def _valid_actor(actor: dict, source: str) -> tuple[bool, dict]:
    if not isinstance(actor, dict):
        warn(f"actor entry is not a JSON object in {source}")
        return False, {}

    aid = actor.get("id")
    if aid not in CANONICAL_ACTORS:
        warn(f"actor entry in {source} has non-canonical id {aid!r}")
        return False, {}

    starts_in = actor.get("starts_in")
    if starts_in is not None and not isinstance(starts_in, str):
        warn(f"actor entry {aid} in {source} has non-string starts_in")
        return False, {}

    credentials = actor.get("credentials_held") or []
    if not isinstance(credentials, list) or not all(isinstance(c, str) for c in credentials):
        warn(f"actor entry {aid} in {source} has invalid credentials_held")
        return False, {}

    return True, {
        "id": aid,
        "starts_in": starts_in,
        "credentials_held": credentials,
    }


def _valid_edge_annotation(edge: dict, source: str) -> tuple[bool, dict]:
    if not isinstance(edge, dict):
        warn(f"edge entry is not a JSON object in {source}")
        return False, {}

    from_id, to_id, kind = edge.get("from"), edge.get("to"), edge.get("kind")
    if not isinstance(from_id, str) or not from_id or not isinstance(to_id, str) or not to_id:
        warn(f"edge entry in {source} has a missing 'from' or 'to'")
        return False, {}
    if kind not in EDGE_KINDS:
        warn(f"edge entry {from_id}->{to_id} in {source} has kind {kind!r} not in the schema enum")
        return False, {}

    evidence = edge.get("evidence")
    if not isinstance(evidence, list) or not evidence or not all(isinstance(e, str) for e in evidence):
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has no evidence -- an edge with no citation is an assertion")
        return False, {}

    finding_ids = edge.get("finding_ids") or []
    if not isinstance(finding_ids, list) or not all(isinstance(f, str) for f in finding_ids):
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has invalid finding_ids")
        return False, {}

    boundary_class = edge.get("boundary_class")
    if boundary_class is not None and boundary_class not in BOUNDARY_CLASSES:
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has unknown control class {boundary_class!r}")
        return False, {}

    protocol = edge.get("protocol")
    if protocol is not None and not isinstance(protocol, str):
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has non-string protocol")
        return False, {}

    crosses_boundary = edge.get("crosses_boundary")
    if crosses_boundary is not None and not isinstance(crosses_boundary, bool):
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has non-boolean crosses_boundary")
        return False, {}

    data_classes = edge.get("data_classes") or []
    if not isinstance(data_classes, list) or not all(isinstance(d, str) for d in data_classes):
        warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has invalid data_classes")
        return False, {}

    control = edge.get("control")
    if control is not None:
        if not isinstance(control, dict) or not isinstance(control.get("name"), str) \
                or not isinstance(control.get("evidence"), list):
            warn(f"edge entry {from_id}->{to_id}:{kind} in {source} has invalid control record")
            return False, {}

    return True, {
        "from": from_id,
        "to": to_id,
        "kind": kind,
        "evidence": evidence,
        "finding_ids": finding_ids,
        "boundary_class": boundary_class,
        "protocol": protocol,
        "crosses_boundary": crosses_boundary,
        "data_classes": data_classes,
        "control": control,
    }


def merge_edge_annotations(graph: dict, annotations: list[dict]) -> dict[str, int]:
    """Merge validated edge annotations into graph["edges"] in place."""
    stats = {"edges_annotated": 0, "edges_added": 0, "edges_dangling": 0}
    edges = graph.get("edges")
    if not isinstance(edges, list):
        edges = []
        graph["edges"] = edges
    node_ids = {
        n.get("id") for n in graph.get("nodes") or []
        if isinstance(n, dict) and isinstance(n.get("id"), str)
    }
    by_key = {
        (e.get("from"), e.get("to"), e.get("kind")): e
        for e in edges if isinstance(e, dict)
    }
    for ann in annotations:
        key = (ann["from"], ann["to"], ann["kind"])
        target = by_key.get(key)
        if target is None:
            if ann["from"] not in node_ids or ann["to"] not in node_ids:
                warn(
                    f"edge annotation {ann['from']}->{ann['to']}:{ann['kind']} dropped: "
                    "endpoint(s) do not resolve to a graph node"
                )
                stats["edges_dangling"] += 1
                continue
            target = {"from": ann["from"], "to": ann["to"], "kind": ann["kind"], "evidence": []}
            edges.append(target)
            by_key[key] = target
            stats["edges_added"] += 1
        else:
            stats["edges_annotated"] += 1
        target["evidence"] = sorted(set(target.get("evidence") or []) | set(ann["evidence"]))
        if ann["finding_ids"]:
            target["finding_ids"] = sorted(set(target.get("finding_ids") or []) | set(ann["finding_ids"]))
        for opt in ("boundary_class", "protocol", "crosses_boundary", "control"):
            if ann[opt] is not None and target.get(opt) is None:
                target[opt] = ann[opt]
        if ann["data_classes"]:
            target["data_classes"] = sorted(set(target.get("data_classes") or []) | set(ann["data_classes"]))
    return stats


def _collect_sidecars(annotations_dir: Path | None, annotations: list[Path]) -> list[Path]:
    sidecars = list(annotations)
    if annotations_dir is not None and annotations_dir.is_dir():
        for sidecar in sorted(annotations_dir.rglob("graph-annotations.json")):
            sidecars.append(sidecar)
    return sidecars


def _existing_trust_zones(graph: dict) -> set[str]:
    zones: set[str] = set()
    for node in graph.get("nodes") or []:
        if isinstance(node, dict):
            zone = node.get("trust_zone")
            if isinstance(zone, str):
                zones.add(zone)
    return zones


def _resolve_starts_in(candidates: list[str], existing_zones: set[str]) -> str | None:
    if not candidates:
        return None

    # Prefer a candidate that matches an existing trust_zone in the graph.
    for c in candidates:
        if c in existing_zones:
            return c

    # Otherwise, use the most frequent; ties go to the first occurrence.
    counts = Counter(candidates)
    return counts.most_common(1)[0][0]


def merge_actors(actors: list[dict], existing_zones: set[str]) -> list[dict]:
    by_id: dict[str, dict] = {}
    for actor in actors:
        aid = actor["id"]
        if aid not in by_id:
            by_id[aid] = actor
            continue

        current = by_id[aid]
        current_starts = current.get("starts_in")
        candidate_starts = [current_starts, actor.get("starts_in")]
        merged_starts = _resolve_starts_in([s for s in candidate_starts if s is not None], existing_zones)

        creds = set(current.get("credentials_held") or [])
        creds.update(actor.get("credentials_held") or [])

        current["starts_in"] = merged_starts
        current["credentials_held"] = sorted(creds)

    return [by_id[aid] for aid in sorted(by_id)]


def merge_controls(controls: list[dict]) -> list[dict]:
    by_fingerprint: dict[str, list[dict]] = {}
    for control in controls:
        if "fingerprint" not in control:
            control["fingerprint"] = _control_fingerprint(
                control.get("name", ""),
                control.get("kind", ""),
                control.get("enforces_edges") or [],
            )
        fp = control["fingerprint"]
        by_fingerprint.setdefault(fp, []).append(control)

    merged: list[dict] = []
    for fp in sorted(by_fingerprint):
        group = by_fingerprint[fp]

        # Choose an id. Prefer a non-empty, stable, group-agreed id; if the group
        # disagrees or uses the fingerprint itself, use the canonical fingerprint.
        provided_ids = [c["id"] for c in group if c.get("id") and not c["id"].startswith("ctl-")]
        # Also allow id that matches the fingerprint.
        all_ids = [c["id"] for c in group if c.get("id")]
        chosen_id = all_ids[0] if len(set(all_ids)) == 1 and all_ids else fp

        strongest_status = None
        evidence: set[str] = set()
        edges: set[str] = set()
        name = group[0]["name"]
        kind = group[0]["kind"]
        guarantee = None
        falsification = None
        falsification_rank = -1

        for control in group:
            strongest_status = _stronger(strongest_status, control.get("status"))
            evidence.update(control.get("evidence") or [])
            edges.update(control.get("enforces_edges") or [])

            g = control.get("guarantee")
            if isinstance(g, str) and (guarantee is None or len(g) > len(guarantee)):
                guarantee = g

            f = control.get("falsification")
            if isinstance(f, dict):
                rank = FALSIFICATION_RESULT_ORDER.get(f.get("result"), -1)
                if rank > falsification_rank:
                    falsification_rank = rank
                    falsification = f

        # Falsification cap: 'enforced' is a claim that a bypass was tried and
        # held, not that a mechanism exists. Presence evidence alone must never
        # merge up to it -- enforced-by-presence was the G1 failure mode.
        # A recorded 'violated' caps at 'partial' (the guarantee demonstrably
        # fails somewhere); anything short of 'verified' caps at 'unverified'.
        if falsification is not None and falsification.get("result") == "violated":
            strongest_status = _weaker_cap(strongest_status, "partial")
        elif not (falsification is not None and falsification.get("result") == "verified"):
            strongest_status = _weaker_cap(strongest_status, "unverified")

        merged_control = {
            "id": chosen_id,
            "name": name,
            "kind": kind,
            "status": strongest_status,
            "evidence": sorted(evidence),
            "enforces_edges": sorted(edges),
        }
        if guarantee is not None:
            merged_control["guarantee"] = guarantee
        if falsification is not None:
            merged_control["falsification"] = falsification
        merged.append(merged_control)

    return merged


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--annotations-dir", help="directory to scan for */graph-annotations.json")
    ap.add_argument("--annotations", nargs="*", default=[], help="explicit graph-annotations.json files")
    ap.add_argument("--out", help="output arch-graph.json path; defaults to --arch-graph")
    args = ap.parse_args(argv)

    arch_graph_path = Path(args.arch_graph).expanduser()
    graph = load_json(arch_graph_path, "arch-graph", required=True)
    if graph is None:
        return 2

    annotations_dir = None
    if args.annotations_dir:
        annotations_dir = Path(args.annotations_dir).expanduser()

    sidecars = _collect_sidecars(annotations_dir, [Path(p).expanduser() for p in args.annotations])

    all_controls: list[dict] = []
    all_actors: list[dict] = []
    all_edge_annotations: list[dict] = []
    warnings: list[str] = []
    empty_sidecars: list[str] = []
    malformed_sidecars: list[str] = []

    for sidecar in sidecars:
        data = load_json(sidecar, f"sidecar {sidecar}", required=False)
        if data is None:
            malformed_sidecars.append(str(sidecar))
            continue
        if not isinstance(data, dict):
            malformed_sidecars.append(str(sidecar))
            warn(f"sidecar {sidecar} is not a JSON object")
            continue

        controls = data.get("controls") or []
        actors = data.get("actors") or []
        edge_entries = data.get("edges") or []
        if not controls and not actors and not edge_entries:
            empty_sidecars.append(str(sidecar))

        for i, control in enumerate(controls):
            ok, valid = _valid_control(control, str(sidecar))
            if ok:
                all_controls.append(valid)
            else:
                warnings.append(f"{sidecar}: skipped control[{i}]")

        for i, actor in enumerate(actors):
            ok, valid = _valid_actor(actor, str(sidecar))
            if ok:
                all_actors.append(valid)
            else:
                warnings.append(f"{sidecar}: skipped actor[{i}]")

        for i, edge_entry in enumerate(edge_entries):
            ok, valid = _valid_edge_annotation(edge_entry, str(sidecar))
            if ok:
                all_edge_annotations.append(valid)
            else:
                warnings.append(f"{sidecar}: skipped edge[{i}]")

    if empty_sidecars:
        # Surface this loudly: empty sidecars mean the per-group subagent
        # did not position actors or identify controls.
        warn(f"{len(empty_sidecars)} sidecar(s) have empty controls[] and actors[]: " + ", ".join(empty_sidecars[:5]))
    if malformed_sidecars:
        warn(f"{len(malformed_sidecars)} sidecar(s) could not be read: " + ", ".join(malformed_sidecars[:5]))

    existing_zones = _existing_trust_zones(graph)

    merged_actors = merge_actors(all_actors, existing_zones)
    merged_controls = merge_controls(all_controls)
    edge_stats = merge_edge_annotations(graph, all_edge_annotations)

    # Do not clobber any actors/controls that were already present (e.g. from
    # a previous merge or from a future enrichment); merge with them.
    graph["actors"] = merge_actors((graph.get("actors") or []) + merged_actors, existing_zones)
    graph["controls"] = merge_controls((graph.get("controls") or []) + merged_controls)

    out_path = Path(args.out).expanduser() if args.out else arch_graph_path
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        return die(f"cannot write output {out_path}: {exc}")

    summary = {
        "ok": True,
        "sidecars_read": len(sidecars),
        "sidecars_empty": len(empty_sidecars),
        "sidecars_malformed": len(malformed_sidecars),
        "controls_merged": len(graph["controls"]),
        "actors_merged": len(graph["actors"]),
        "edges_annotated": edge_stats["edges_annotated"],
        "edges_added": edge_stats["edges_added"],
        "edges_dangling": edge_stats["edges_dangling"],
        "warnings": warnings[:20],
        "empty_sidecars_sample": empty_sidecars[:5],
    }
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
