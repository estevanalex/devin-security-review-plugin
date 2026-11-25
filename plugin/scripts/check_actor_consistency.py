#!/usr/bin/env python3
"""Flag findings whose `reachable_by` contradicts the boundary they cross.

Usage
-----
    check_actor_consistency.py \
      --findings <findings-anchored.json> \
      --arch-graph <arch-graph.json> \
      [--out <actor-consistency.json>]

Why this exists
----------------
`reachable_by` is authored, not derived. Two mechanical contradictions are
worth surfacing for adjudication rather than trusting the authored set:

1. An external/low-trust actor (`anon_internet`, `other_tenant`,
   `network_adjacent`) named reachable across a boundary whose
   `boundary_class` is `enforced` or `partial`. If the working control is
   real, the actor cannot cross; if the actor can cross, the boundary class
   (and the control claim it rests on) is wrong. Either way the pair is a
   mandatory adjudication item -- this is the actor-side of the control-vs-
   finding contradiction check.
2. A finding whose `defect_class` names a tenancy boundary violation but
   whose `reachable_by` omits `other_tenant` -- the canonical actor for
   cross-tenant reach. Either the actor set is under-populated or the
   defect class is mis-assigned.

This is a heuristic surface, not a verdict: a finding can legitimately name
an actor who reaches a defect *through* a control the finding itself breaks.
That is why output is an adjudication list for the QA stage
(`actor_consistency_path` in the task file), not a gate. The script never
fails -- conflicts are data, and absence of an output file means the check
did not run.

Standard library only.
"""

import argparse
import json
import sys
from pathlib import Path

EXTERNAL_ACTORS = {"anon_internet", "other_tenant", "network_adjacent"}
GUARDED_BOUNDARIES = {"enforced", "partial"}
TENANT_DEFECT_TOKENS = ("tenant", "idor", "bola")


def _load_json(path: Path, what: str):
    if not path.is_file():
        print(f"[check_actor_consistency] ERROR: {what} not found: {path}",
              file=sys.stderr)
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[check_actor_consistency] ERROR: cannot parse {what} {path}: {exc}",
              file=sys.stderr)
        return None


def _edge_index(graph: dict) -> dict:
    """'from->to:kind' -> edge dict, matching anchor_findings.py's key format."""
    index = {}
    for e in graph.get("edges") or []:
        if not isinstance(e, dict):
            continue
        key = f"{e.get('from')}->{e.get('to')}:{e.get('kind')}"
        index[key] = e
    return index


def check(findings_doc: dict, graph: dict) -> list:
    edges = _edge_index(graph)
    conflicts = []
    for f in findings_doc.get("findings") or []:
        if not isinstance(f, dict):
            continue
        fid = f.get("id")
        reachable = set(f.get("reachable_by") or [])
        edge_key = (f.get("rationale") or {}).get("graph_edge")
        if isinstance(edge_key, str):
            edge = edges.get(edge_key)
            if edge is not None:
                bclass = edge.get("boundary_class")
                if (
                    edge.get("crosses_boundary")
                    and bclass in GUARDED_BOUNDARIES
                    and reachable & EXTERNAL_ACTORS
                ):
                    conflicts.append({
                        "finding_id": fid,
                        "graph_edge": edge_key,
                        "boundary_class": bclass,
                        "reachable_by": sorted(reachable & EXTERNAL_ACTORS),
                        "kind": "actor-across-enforced-boundary",
                        "reason": "an external actor is claimed reachable "
                                  "across a boundary classed "
                                  f"'{bclass}' -- either the control does not "
                                  "hold (downgrade the boundary/control) or "
                                  "reachable_by is wrong",
                    })
        defect_class = str(f.get("defect_class") or "").lower()
        if (
            any(t in defect_class for t in TENANT_DEFECT_TOKENS)
            and reachable
            and "other_tenant" not in reachable
        ):
            conflicts.append({
                "finding_id": fid,
                "defect_class": f.get("defect_class"),
                "reachable_by": sorted(reachable),
                "kind": "tenant-defect-missing-other_tenant",
                "reason": "a tenancy-boundary defect class that omits "
                          "'other_tenant' from reachable_by is either "
                          "under-attributed or mis-classed",
            })
    return conflicts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True,
                    help="findings-anchored.json or findings.json")
    ap.add_argument("--arch-graph", required=True, help="arch-graph.json")
    ap.add_argument("--out", help="write conflicts JSON here (else stdout only)")
    args = ap.parse_args(argv)

    findings_doc = _load_json(Path(args.findings).expanduser(), "findings")
    if findings_doc is None:
        return 2
    # anchor_findings wraps entries as {"source_group", "finding"} in the
    # pre-consolidation file; findings.json stores them flat.
    flat = []
    for e in findings_doc.get("findings") or []:
        if isinstance(e, dict) and "finding" in e and isinstance(e["finding"], dict):
            flat.append(e["finding"])
        elif isinstance(e, dict):
            flat.append(e)
    findings_doc = {"findings": flat}

    graph = _load_json(Path(args.arch_graph).expanduser(), "arch-graph")
    if graph is None:
        return 2

    conflicts = check(findings_doc, graph)
    result = {
        "ok": not conflicts,
        "conflicts": conflicts,
        "conflict_count": len(conflicts),
        "findings_checked": len(flat),
    }
    out_text = json.dumps(result, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text, encoding="utf-8")
    print(out_text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
