#!/usr/bin/env python3
"""Regression tests for render_attack_graph.py -- the combined attack graph.

Spec #88 item 9 (P6): a deterministic renderer that splices the *union* of
every confirmed attack path under the report's `### Attack Paths` heading,
between `<!-- attack-graph-diagram -->` markers. Covers:

1. `render_figure` shape: actor rectangles deduplicated by actor id, step
   nodes deduplicated by finding id (`SR-<id>` + the register's own title),
   terminal cylinders deduplicated by asset/data class, labelled edges in
   traversal order, `:::cheapest`/`classDef` when a chain's
   `cheapest_break.step_finding_id` resolves, canonical legend lines.
2. Choke points: a node shared by N confirmed paths carries `<br/>N paths`;
   single-path nodes carry no count. Edge transitions deduplicate -- two
   paths starting on the same step draw one actor->step edge.
3. Edge tags: each transition edge tags the *weakest* control class the
   enabling finding is cited on via arch-graph `edges[].finding_ids`
   (`absent` > `unverified` > `partial`/`unpinned` > `enforced`), prints the
   enabling finding id, keeps `==>` when a citing graph edge crosses a
   trust boundary, and falls back to UNVER when no graph edge cites the
   finding (or no graph was supplied).
4. `splice_report`: inserts the marked block directly under the first
   `### Attack Paths` heading, is idempotent, reports a missing heading,
   strips stale marker blocks, and injects nothing when no path is
   confirmed.
5. Single-path input degenerates cleanly: the union is the path itself, no
   path-count labels.
6. Labels are ASCII-only (`mermaid_grammar.label_text` folding).
7. CLI end-to-end: report rewritten in place, exit 2 on unreadable inputs.

Usage
-----
    python tests/test_render_attack_graph.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import render_attack_graph as rag  # noqa: E402

SRV = Path(__file__).resolve().parents[1] / "plugin" / "scripts"

ASSET_ID = "asset:datastore:compose:docker-compose.yml:postgres:credentials"

FINDINGS = {
    "findings": [
        {"id": "SR-aaa111bbb2", "title": "Bootstrap admin accepts shipped default"},
        {"id": "SR-ccc333ddd4", "title": "Credential store readable over the wire"},
        {"id": "SR-eee555fff6", "title": "Session fixation — café bypass"},
        {"id": "SR-999888777a", "title": "Test endpoint reachable from a peer"},
    ],
    "attack_paths": [
        {
            "id": "AP-0123abcd45",
            "actor": "anon_internet",
            "steps": [
                {"finding_id": "SR-aaa111bbb2", "description": "gain the admin session"},
                {"finding_id": "SR-ccc333ddd4", "description": "exfiltrate the store"},
            ],
            "terminal_asset_id": ASSET_ID,
            "terminal_data_class": "Credentials",
            "blast_radius": {"description": "every stored credential leaves the host"},
            "cheapest_break": {"step_finding_id": "SR-aaa111bbb2",
                               "recommendation": "refuse default bootstrap"},
            "confirmed": True,
        },
        {
            "id": "AP-6789efab01",
            "actor": "anon_internet",
            "steps": [
                {"finding_id": "SR-aaa111bbb2", "description": "gain the admin session"},
                {"finding_id": "SR-eee555fff6", "description": "hijack a live session"},
                {"finding_id": "SR-ccc333ddd4", "description": "exfiltrate the store"},
            ],
            "terminal_asset_id": ASSET_ID,
            "terminal_data_class": "Credentials",
            "blast_radius": {"description": "every stored credential leaves the host"},
            "cheapest_break": {"step_finding_id": "SR-eee555fff6",
                               "recommendation": "rotate session ids"},
            "confirmed": True,
        },
        {
            "id": "AP-1122334455",
            "actor": "network_adjacent",
            "steps": [{"finding_id": "SR-999888777a", "description": "reach the test endpoint"}],
            "terminal_asset_id": None,
            "terminal_data_class": "Authentication material",
            "blast_radius": {"description": "session material readable from the segment"},
            "cheapest_break": {"step_finding_id": "SR-999888777a",
                               "recommendation": "bind the endpoint to loopback"},
            "confirmed": True,
        },
    ],
}

ARCH_GRAPH = {
    "assets": [
        {"id": ASSET_ID, "name": "Postgres credentials store"},
    ],
    "nodes": [],
    "edges": [
        {  # SR-aaa111bbb2 is cited on an enforced edge AND an absent one --
            # the union tags the weakest class the finding is cited on.
            "from": "inet", "to": "svc_admin", "kind": "http",
            "boundary_class": "enforced", "crosses_boundary": True,
            "finding_ids": ["SR-aaa111bbb2"],
            "evidence": ["a:1"],
        },
        {
            "from": "svc_admin", "to": "db", "kind": "read",
            "boundary_class": "absent", "crosses_boundary": True,
            "finding_ids": ["SR-aaa111bbb2"],
            "evidence": ["b:1"],
        },
        {
            "from": "svc_admin", "to": "db", "kind": "read",
            "boundary_class": "partial",
            "finding_ids": ["SR-ccc333ddd4"],
            "evidence": ["c:1"],
        },
    ],
}

TITLES = {f["id"]: f["title"] for f in FINDINGS["findings"]}
ASSETS = {a["id"]: a for a in ARCH_GRAPH["assets"]}


def _figure(attack_paths=None, graph=ARCH_GRAPH):
    ctx = rag.finding_edge_context(graph or {})
    figure, stats = rag.render_figure(
        attack_paths if attack_paths is not None else FINDINGS["attack_paths"],
        TITLES, ASSETS, ctx,
    )
    return figure, stats


def main() -> int:
    failures = []

    # -- 1. union shape ------------------------------------------------------------
    figure, stats = _figure()
    text = "\n".join(figure)
    if "```mermaid" not in text or "flowchart LR" not in text:
        failures.append(f"1: no fenced flowchart LR in figure: {text}")
    if stats.get("paths") != 3:
        failures.append(f"1: stats paths={stats.get('paths')}, want 3")
    if text.count('actor_anon_internet["anon_internet<br/>2 paths"]') != 1:
        failures.append(f"1: deduped actor node wrong: {text}")
    if 'actor_network_adjacent["network_adjacent"]' not in text:
        failures.append("1: second actor node missing")
    # step nodes deduplicated by finding id across two sharing paths
    for fid in ("SR_aaa111bbb2", "SR_ccc333ddd4"):
        if text.count(f"s_{fid}[") != 1:
            failures.append(f"1: step node s_{fid} drawn {text.count(f's_{fid}[')}x, want 1")
    if 's_SR_ccc333ddd4["SR-ccc333ddd4<br/>Credential store readable over the wire<br/>2 paths"]' not in text:
        failures.append(f"1: shared step label wrong: {text}")
    if 's_SR_999888777a["SR-999888777a<br/>Test endpoint reachable from a peer"]' not in text:
        failures.append(f"1: single-path step carries a count or wrong label: {text}")
    # cheapest-break class on each chain's cheapest step + one classDef
    if 's_SR_aaa111bbb2["SR-aaa111bbb2<br/>Bootstrap admin accepts shipped default<br/>2 paths"]:::cheapest' not in text:
        failures.append(f"1: cheapest class missing on shared step: {text}")
    if ":::cheapest" not in text or text.count("classDef cheapest stroke:#b45309,stroke-width:3px") != 1:
        failures.append(f"1: classDef cheapest wrong: {text}")
    # terminals deduplicated: one cylinder for the shared asset, one for the
    # null-asset data class
    if text.count('term_asset_datastore_compose_docker_compose_yml_postgres_credentials[("Postgres credentials store<br/>Credentials<br/>2 paths")]') != 1:
        failures.append(f"1: shared terminal wrong: {text}")
    if "Authentication material<br/>no graph asset" not in text:
        failures.append("1: null-asset terminal missing")
    # transition dedup: both paths start actor -> SR-a, drawn once
    if text.count("actor_anon_internet ==>|") != 1:
        failures.append(f"1: actor->step edge not deduplicated: {text}")
    # canonical legend + the combined-figure legend line
    if "*Legend: edge tags [OK] enforced" not in text:
        failures.append("1: canonical legend missing")
    if "choke point" not in text:
        failures.append("1: choke-point legend line missing")

    # -- 2. edge tags resolve weakest cited class -----------------------------------
    if 'actor_anon_internet ==>|"step [ABSENT] SR-aaa111bbb2"| s_SR_aaa111bbb2' not in text:
        failures.append(f"2: weakest-class tag (absent) wrong: {text}")
    if '-->|"reach [PART] SR-ccc333ddd4"|' not in text:
        failures.append(f"2: terminal reach edge tag wrong: {text}")
    if 's_SR_aaa111bbb2 -->|"step [PART] SR-ccc333ddd4"| s_SR_ccc333ddd4' not in text:
        failures.append(f"2: step->step edge tag wrong: {text}")
    if '-->|"step [UNVER] SR-eee555fff6"|' not in text:
        failures.append(f"2: uncited finding did not default UNVER: {text}")
    # every drawn edge carries a linkStyle, in order
    for i in range(stats.get("edges", 0)):
        if f"linkStyle {i} " not in text:
            failures.append(f"2: linkStyle {i} missing")
    if stats.get("edges") != 7:
        failures.append(f"2: stats edges={stats.get('edges')}, want 7")

    # -- 3. choke-point counting -----------------------------------------------------
    if stats.get("choke_points") != 4:  # actor, SR-a, SR-c? recount below
        # actor_anon_internet(2), s_SR_aaa111bbb2(2), s_SR_ccc333ddd4(2), term(2) = 4
        failures.append(f"3: choke_points={stats.get('choke_points')}, want 4: {stats}")

    # -- 4. single path degenerates --------------------------------------------------
    fig1, stats1 = _figure([FINDINGS["attack_paths"][0]], graph=None)
    t1 = "\n".join(fig1)
    if " paths\"" in t1 or "<br/>2 paths" in t1:
        failures.append(f"4: single path carries a choke label: {t1}")
    if stats1.get("paths") != 1 or stats1.get("choke_points") != 0:
        failures.append(f"4: single-path stats wrong: {stats1}")
    body1 = t1.split("```mermaid", 1)[1].split("```", 1)[0]
    if "UNVER" not in body1:  # no graph -> every tag unverified
        failures.append(f"4: no-graph tags should be UNVER: {t1}")
    if "[ABSENT]" in body1 or "[PART]" in body1 or "[OK]" in body1:
        failures.append(f"4: no-graph tags must not resolve classes: {t1}")

    # -- 5. unconfirmed / empty ------------------------------------------------------
    fig0, stats0 = _figure([dict(FINDINGS["attack_paths"][0], confirmed=False)])
    t0 = "\n".join(fig0)
    if stats0.get("paths") != 0:
        failures.append(f"5: unconfirmed path counted: {stats0}")
    if "flowchart" in t0:
        failures.append(f"5: unconfirmed path still drew a figure: {t0}")
    figE, _ = _figure([dict(FINDINGS["attack_paths"][0], steps=[])])
    if "flowchart" in "\n".join(figE):
        failures.append("5: empty-steps path still drew a figure")

    # -- 6. splice_report ------------------------------------------------------------
    report = (
        "## Threat Model\n\n### Attack Paths\n\nintro prose\n\n"
        "#### AP-0123abcd45 — anon_internet to Postgres credentials store\n\n"
        "1. **SR-aaa111bbb2** — step\n\n### Blast Radius\n\nx\n"
    ).split("\n")
    out, spliced = rag.splice_report(report, figure)
    rtext = "\n".join(out)
    if not spliced:
        failures.append("6: splice reported no heading")
    if rag.MARK_OPEN not in rtext or rag.MARK_CLOSE not in rtext:
        failures.append("6: markers missing after splice")
    h = rtext.index("### Attack Paths")
    if not (h < rtext.index(rag.MARK_OPEN) < rtext.index("#### AP-0123abcd45")):
        failures.append("6: figure not spliced under the section heading")
    # idempotent re-run
    out2, _ = rag.splice_report(out, figure)
    if "\n".join(out2).count("attack-graph-diagram") != 2:
        failures.append("6: re-run duplicated the marked block")
    # figure=None strips stale blocks, injects nothing
    out3, ok3 = rag.splice_report(out, None)
    if "attack-graph-diagram" in "\n".join(out3):
        failures.append("6: None figure left a stale block")
    if not ok3:  # heading still reported found
        failures.append("6: None figure should still report the heading found")
    # missing heading -> report untouched, spliced=False
    nohead = "## Threat Model\n\n### Blast Radius\n\nx\n".split("\n")
    out4, ok4 = rag.splice_report(nohead, figure)
    if ok4 or out4 != nohead:
        failures.append("6: missing heading not handled")
    # ### attack paths heading match is case-insensitive like the QA gate
    out5, ok5 = rag.splice_report("### attack paths\n\nx\n".split("\n"), figure)
    if not ok5:
        failures.append("6: case-insensitive heading not matched")

    # -- 7. ASCII folding ------------------------------------------------------------
    if "Session fixation - cafe bypass" not in text:
        failures.append(f"7: em-dash/accented title not folded to ASCII: {text}")
    body = text.split("```mermaid", 1)[1]
    if not all(ord(c) < 128 for c in body):
        failures.append("7: non-ASCII survives inside the mermaid block")

    # -- 8. CLI end-to-end -----------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        rep = tp / "report.md"
        rep.write_text(
            "## Threat Model\n\n### Attack Paths\n\n"
            "#### AP-0123abcd45 — anon_internet to Postgres credentials store\n\n"
            "1. **SR-aaa111bbb2** — prose\n",
            encoding="utf-8",
        )
        fi = tp / "findings.json"
        fi.write_text(json.dumps(FINDINGS), encoding="utf-8")
        ag = tp / "arch-graph.json"
        ag.write_text(json.dumps(ARCH_GRAPH), encoding="utf-8")
        rc = subprocess.run(
            [sys.executable, str(SRV / "render_attack_graph.py"),
             "--report", str(rep), "--findings", str(fi),
             "--arch-graph", str(ag)],
            capture_output=True, text=True,
        )
        if rc.returncode != 0:
            failures.append(f"8: CLI exited {rc.returncode}: {rc.stderr}")
        else:
            written = rep.read_text(encoding="utf-8")
            if "attack-graph-diagram" not in written or "flowchart LR" not in written:
                failures.append("8: CLI did not inject the combined figure")
        rc2 = subprocess.run(
            [sys.executable, str(SRV / "render_attack_graph.py"),
             "--report", str(rep), "--findings", str(tp / "missing.json")],
            capture_output=True, text=True,
        )
        if rc2.returncode != 2:
            failures.append(f"8: missing findings exited {rc2.returncode}, want 2")
        # missing heading -> exit 0, report untouched
        rep2 = tp / "report2.md"
        rep2.write_text("## Threat Model\n\nno section\n", encoding="utf-8")
        rc3 = subprocess.run(
            [sys.executable, str(SRV / "render_attack_graph.py"),
             "--report", str(rep2), "--findings", str(fi)],
            capture_output=True, text=True,
        )
        if rc3.returncode != 0 or "attack-graph-diagram" in rep2.read_text(encoding="utf-8"):
            failures.append(f"8: missing-heading run wrong (rc={rc3.returncode})")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_render_attack_graph.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
