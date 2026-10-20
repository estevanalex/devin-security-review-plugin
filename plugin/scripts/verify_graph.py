#!/usr/bin/env python3
"""Verify arch-graph.json has the expected graph-population shape.

Usage
-----
    verify_graph.py --arch-graph <arch-graph.json> \
      [--min-assets 1] [--min-actors 2] [--min-controls 1] \
      [--min-nodes 1] [--min-edges 1]

This is a deterministic health check, not a gate. It prints a JSON summary and
exits 0 unless the file is missing or unreadable. The orchestrator should read
the summary and carry any zero/minimum shortfall into the report's Coverage and
Limitations section.

Exit codes
----------
0   file read and summary printed
2   hard failure: --arch-graph missing/unreadable, or malformed JSON
"""

import argparse
import json
import sys
from pathlib import Path


def _err(msg: str) -> None:
    print(f"[verify_graph] {msg}", file=sys.stderr)


def _die(msg: str) -> int:
    _err(msg)
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--arch-graph", required=True)
    ap.add_argument("--min-assets", type=int, default=1)
    ap.add_argument("--min-actors", type=int, default=2)
    ap.add_argument("--min-controls", type=int, default=1)
    ap.add_argument("--min-nodes", type=int, default=1)
    ap.add_argument("--min-edges", type=int, default=1)
    args = ap.parse_args(argv)

    path = Path(args.arch_graph).expanduser()
    if not path.is_file():
        return _die(f"arch-graph not found: {path}")

    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return _die(f"cannot read {path}: {exc}")

    try:
        graph = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _die(f"{path} is not valid JSON: {exc}")

    if not isinstance(graph, dict):
        return _die(f"{path} must contain a JSON object")

    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    assets = graph.get("assets") or []
    controls = graph.get("controls") or []
    actors = graph.get("actors") or []

    summary = {
        "ok": True,
        "nodes": len(nodes),
        "edges": len(edges),
        "assets": len(assets),
        "controls": len(controls),
        "actors": len(actors),
        "checks": {},
    }

    checks = {
        "nodes": len(nodes) >= args.min_nodes,
        "edges": len(edges) >= args.min_edges,
        "assets": len(assets) >= args.min_assets,
        "controls": len(controls) >= args.min_controls,
        "actors": len(actors) >= args.min_actors,
    }
    summary["checks"] = checks
    summary["ok"] = all(checks.values())

    if not summary["ok"]:
        shortfalls = [k for k, v in checks.items() if not v]
        _err(f"graph population shortfall: {', '.join(shortfalls)}")

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
