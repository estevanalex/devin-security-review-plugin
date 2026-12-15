#!/usr/bin/env python3
"""Regression test for render_dfd.py's canonical visual grammar + diagnostics.

Spec #88 items 6-7 (ticket #103): on a compose-based repo every compose
service renders with its projected edges; every edge carries a control-class
`[OK|PART|UNVER|ABSENT]` tag and a matching `linkStyle`; finding ids print on
non-OK edges; trust zones are numbered `Z<n>`; a legend renders under the
figure; labels are ASCII-only; and projection diagnostics surface any dropped
edge rather than shipping the "181 edges -> 0 drawn" failure class silently.
`--report` splices the figure under `### High-level Component and
Trust-boundary Diagram` between markers, idempotently.

Usage
-----
    python tests/test_dfd_visual_grammar.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
RENDER_DFD = SCRIPTS_DIR / "render_dfd.py"

sys.path.insert(0, str(SCRIPTS_DIR))
import mermaid_grammar as grammar  # noqa: E402
import validate_report as vr  # noqa: E402


def compose_graph() -> dict:
    """A compose-shaped post-#98 graph: deployable nodes for `build:` services,
    a `datastore:compose:` node for the managed image, a `compose:` component
    for an image-only app service, and an `external:` egress node -- plus the
    edge annotations a threat-model merge would add."""
    return {
        "schema_version": "1.0",
        "repo_path": "/tmp/example",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "nodes": [
            {"id": "api", "kind": "deployable", "name": "api",
             "evidence": ["docker-compose.yml:3"], "confidence": "confirmed",
             "trust_zone": "public", "internet_facing": True,
             "default_deployed": True},
            {"id": "worker", "kind": "deployable", "name": "wörker svc",
             "evidence": ["docker-compose.yml:20"], "confidence": "confirmed",
             "trust_zone": "application"},
            {"id": "cron", "kind": "deployable", "name": "cron",
             "evidence": ["docker-compose.yml:40"], "confidence": "confirmed",
             "trust_zone": "application", "default_deployed": False},
            {"id": "datastore:compose:docker-compose.yml:postgres",
             "kind": "data_store", "name": "postgres",
             "evidence": ["docker-compose.yml:30"], "confidence": "inferred",
             "trust_zone": "data"},
            {"id": "compose:docker-compose.yml:proxy", "kind": "component",
             "name": "proxy", "evidence": ["docker-compose.yml:2"],
             "confidence": "inferred", "trust_zone": "public"},
            {"id": "external:api.stripe.com", "kind": "external_service",
             "name": "api.stripe.com",
             "evidence": ["docker-compose.yml:9"], "confidence": "inferred"},
        ],
        "edges": [
            {"from": "compose:docker-compose.yml:proxy", "to": "api",
             "kind": "http", "evidence": ["docker-compose.yml:5"]},
            {"from": "api", "to": "datastore:compose:docker-compose.yml:postgres",
             "kind": "write", "evidence": ["docker-compose.yml:8"],
             "protocol": "postgres",
             "control": {"name": "pg-auth", "evidence": ["db.conf:1"]}},
            {"from": "api", "to": "datastore:compose:docker-compose.yml:postgres",
             "kind": "read", "evidence": ["docker-compose.yml:9"],
             "protocol": "postgres"},
            {"from": "api", "to": "worker", "kind": "depends_on",
             "evidence": ["docker-compose.yml:10"]},
            {"from": "api", "to": "external:api.stripe.com", "kind": "http",
             "evidence": ["docker-compose.yml:11"], "protocol": "https",
             "crosses_boundary": True, "boundary_class": "absent",
             "finding_ids": ["SR-aabbccddee"]},
            {"from": "worker",
             "to": "datastore:compose:docker-compose.yml:postgres",
             "kind": "write", "evidence": ["docker-compose.yml:22"],
             "boundary_class": "partial",
             "finding_ids": ["SR-1122334455", "SR-6677889900"]},
        ],
        "controls": [
            {"id": "pg-auth", "name": "pg-auth", "kind": "authn",
             "status": "enforced", "evidence": ["db.conf:1"]},
        ],
        "assets": [], "actors": [],
    }


def run_render(graph_path: Path, out_path: Path, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(RENDER_DFD),
         "--graph", str(graph_path), "--out", str(out_path), *extra],
        capture_output=True, text=True,
    )


REPORT_HEADING = "### High-level Component and Trust-boundary Diagram"

REPORT_TEMPLATE = (
    "## Architecture Discovery\n\n"
    f"{REPORT_HEADING}\n\n"
    "Authored prose.\n\n"
    "### Other Section\n\nbody\n"
)


def main() -> int:
    failures = []

    # --- unit-level: grammar module contract ---
    for cls, tag in (("enforced", "OK"), ("partial", "PART"), ("unpinned", "PART"),
                     ("unverified", "UNVER"), ("disabled", "ABSENT"), ("absent", "ABSENT")):
        if grammar.CONTROL_TAG[cls] != tag:
            failures.append(f"CONTROL_TAG[{cls}] = {grammar.CONTROL_TAG[cls]}, expected {tag}")
    if grammar.edge_tag({}) != "UNVER":
        failures.append("edge_tag on an unclassified edge is not UNVER")
    if grammar.edge_tag({"boundary_class": "absent"}) != "ABSENT":
        failures.append("edge_tag ignored boundary_class")
    cmap = grammar.control_status_map(
        {"controls": [{"id": "c1", "name": "mtls", "status": "enforced"}]}
    )
    if grammar.edge_tag({"control": {"name": "mtls"}}, cmap) != "OK":
        failures.append("edge_tag did not resolve a controls[] status via the edge control ref")
    if "wörker" in grammar.label_text("wörker") or grammar.label_text("wörker") != "worker":
        failures.append(f"label_text did not ASCII-fold: {grammar.label_text('wörker')!r}")
    label = grammar.edge_label(
        {"kind": "read", "protocol": "postgres",
         "boundary_class": "partial", "finding_ids": ["SR-1122334455"]}
    )
    if label != "read (postgres) [PART] SR-1122334455":
        failures.append(f"edge_label unexpected: {label!r}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp).resolve()
        graph_path = tmp_path / "arch-graph.json"
        out_path = tmp_path / "dfd.md"
        report_path = tmp_path / "report.md"
        graph_path.write_text(json.dumps(compose_graph(), indent=2), encoding="utf-8")
        report_path.write_text(REPORT_TEMPLATE, encoding="utf-8")

        proc = run_render(graph_path, out_path, "--report", str(report_path))
        if proc.returncode != 0:
            failures.append(f"render_dfd failed: {proc.stderr}")
            print("FAILURES:")
            for f in failures:
                print(f"  - {f}")
            return 1
        summary = json.loads(proc.stdout)
        text = out_path.read_text(encoding="utf-8")
        report_text = report_path.read_text(encoding="utf-8")

        # --- compose fixture: every service rendered with its edges ---
        if summary["node_count"] != 6 or summary["edge_count"] != 6:
            failures.append(
                f"expected 6 nodes / 6 edges rendered, got "
                f"{summary['node_count']}/{summary['edge_count']}"
            )
        for needle in ("api.stripe.com (external_service)",
                       "postgres (data_store)", "proxy (component)",
                       "api (deployable)"):
            if needle not in text:
                failures.append(f"rendered diagram missing node label {needle!r}")
        for edge_kind in ("depends_on", "http", "read", "write"):
            if not re.search(rf'"{edge_kind} [(\[]', text):
                failures.append(f"rendered diagram dropped the {edge_kind} edge(s)")

        # --- grammar: tags, styles, finding ids, zones, legend, ASCII ---
        for tag in ("[OK]", "[PART]", "[UNVER]", "[ABSENT]"):
            if tag not in text:
                failures.append(f"rendered diagram missing edge tag {tag}")
        if 'http (https) [ABSENT] SR-aabbccddee' not in text:
            failures.append("non-OK edge does not carry its finding id")
        if 'SR-1122334455' not in text or 'SR-6677889900' not in text:
            failures.append("partial edge does not carry both finding ids")
        for style in ("stroke:#1a7f37", "stroke:#b45309",
                      "stroke:#6e7781", "stroke:#cf222e"):
            if style not in text:
                failures.append(f"rendered diagram missing linkStyle {style}")
        if text.count("linkStyle") != 6:
            failures.append(f"expected one linkStyle per edge (6), got {text.count('linkStyle')}")
        for zone in ('["Z1 - ', '["Z2 - ', '["Z3 - ', '["Z4 - '):
            if zone not in text:
                failures.append(f"trust zones are not numbered ({zone!r} absent)")
        if "*Legend: edge tags [OK] enforced" not in text:
            failures.append("no legend under the figure")
        if "(not deployed by default)" not in text:
            failures.append("default_deployed=false node not flagged")
        body = text.split("```mermaid", 1)[1].split("```", 1)[0]
        if any(ord(c) > 127 for c in body):
            failures.append("mermaid body contains non-ASCII characters")
        if "wörker" in body or "worker svc" not in body:
            failures.append("non-ASCII node name was not ASCII-folded")

        # --- splice: marked block under the heading, idempotent ---
        if not summary.get("report_spliced"):
            failures.append("report_spliced is not true")
        if report_text.count("```mermaid") != 1:
            failures.append("spliced report does not carry exactly one mermaid block")
        if not (report_text.index("<!-- arch-graph-diagram -->")
                > report_text.index(REPORT_HEADING)):
            failures.append("spliced block does not sit under the heading")
        proc2 = run_render(graph_path, out_path, "--report", str(report_path))
        text2 = report_path.read_text(encoding="utf-8")
        if proc2.returncode != 0 or text2.count("```mermaid") != 1:
            failures.append("re-run duplicated the spliced block")

        # --- the spliced block passes the shipped mermaid lint ---
        rep = vr.Report(report_text)
        rep.check_mermaid()
        if rep.errors or rep.warnings:
            failures.append(
                f"check_mermaid flags the deterministic render: "
                f"errors={rep.errors} warnings={rep.warnings}"
            )

        # --- diagnostics: dangling + runtime-kind drops warn ---
        graph = compose_graph()
        graph["edges"].append(
            {"from": "api", "to": "ghost-node", "kind": "http",
             "evidence": ["x:1"]}
        )
        dangling_path = tmp_path / "dangling.json"
        dangling_path.write_text(json.dumps(graph), encoding="utf-8")
        proc = run_render(dangling_path, tmp_path / "dangling.md")
        summary = json.loads(proc.stdout)
        diag = summary["edge_diagnostics"]
        if diag["dropped_dangling_endpoint"] != 1 or diag["dropped_runtime_kind"] != 1:
            failures.append(f"edge_diagnostics wrong: {diag}")
        if "WARNING" not in proc.stderr or "ghost-node" not in proc.stderr:
            failures.append("dangling-edge drop did not warn on stderr")
        if "ghost_node" in (tmp_path / "dangling.md").read_text(encoding="utf-8"):
            failures.append("dangling edge rendered an implicit node")

        # --- the 181->5 signature: edges in, zero rendered, warns ---
        empty_graph = {
            "schema_version": "1.0", "repo_path": "/tmp/e",
            "generated_at": "2026-01-01T00:00:00+00:00",
            "nodes": [
                {"id": "app", "kind": "component", "name": "app",
                 "evidence": ["a:1"], "confidence": "confirmed"},
                {"id": "pkg:x", "kind": "package", "name": "x",
                 "evidence": ["p:1"], "confidence": "confirmed"},
            ],
            "edges": [
                {"from": "app", "to": "pkg:x", "kind": "depends_on",
                 "evidence": ["p:1"]},
            ],
            "assets": [], "actors": [], "controls": [],
        }
        empty_path = tmp_path / "empty.json"
        empty_path.write_text(json.dumps(empty_graph), encoding="utf-8")
        proc = run_render(empty_path, tmp_path / "empty.md")
        summary = json.loads(proc.stdout)
        if summary["edge_count"] != 0 or "none" not in proc.stderr:
            failures.append(
                f"all-edges-dropped graph did not warn: stderr={proc.stderr!r}"
            )

        # --- a report without the heading is not spliced ---
        bare = tmp_path / "bare.md"
        bare.write_text("# report with no heading\n", encoding="utf-8")
        proc = run_render(graph_path, out_path, "--report", str(bare))
        summary = json.loads(proc.stdout)
        if summary.get("report_spliced"):
            failures.append("spliced into a report with no matching heading")
        if "mermaid" in bare.read_text(encoding="utf-8"):
            failures.append("heading-less report was modified anyway")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_dfd_visual_grammar.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
