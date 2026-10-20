#!/usr/bin/env python3
"""Smoke tests for plugin/scripts/diff_graph.py."""

import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "plugin" / "scripts"))

import diff_graph


def _make_graph(assets=None):
    return {
        "schema_version": "1.0",
        "repo_path": "/repo",
        "generated_at": "2026-01-01T00:00:00Z",
        "nodes": [],
        "edges": [],
        "assets": assets or [],
        "actors": [],
        "controls": [],
    }


def _asset(aid, data_classes=None, stored_in=None, name="Asset"):
    return {
        "id": aid,
        "name": name,
        "data_classes": data_classes or [],
        "worst_case": "worst",
        "stored_in": stored_in or [],
        "source": "inferred",
    }


def main() -> int:
    failures = []

    before = _make_graph(assets=[_asset("a1", ["pii"], ["n1"], "A1")])
    after = _make_graph(assets=[
        _asset("a1", ["pii"], ["n1"], "A1"),
        _asset("a2", ["payment"], ["n2"], "A2"),
    ])
    d = diff_graph.compute_diff(before, after)
    if d["summary"]["assets_added"] != 1:
        failures.append(f"expected 1 asset added, got {d['summary']['assets_added']}")

    before = _make_graph(assets=[_asset("a1", ["pii"], ["n1"], "A1")])
    after = _make_graph(assets=[])
    d = diff_graph.compute_diff(before, after)
    if d["summary"]["assets_removed"] != 1:
        failures.append(f"expected 1 asset removed, got {d['summary']['assets_removed']}")
    if d["has_regressions"] is not True:
        failures.append("asset removal must be flagged as a regression")

    before = _make_graph(assets=[_asset("a1", ["pii"], ["n1"], "A1")])
    after = _make_graph(assets=[_asset("a1", ["pii", "payment"], ["n1"], "A1")])
    d = diff_graph.compute_diff(before, after)
    if d["summary"]["assets_changed"] != 1:
        failures.append(f"expected 1 asset changed, got {d['summary']['assets_changed']}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_diff_graph.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
