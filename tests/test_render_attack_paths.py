#!/usr/bin/env python3
"""Regression tests for render_attack_paths.py + the validator checks behind it.

Covers the deterministic attack-path diagram feature end to end:

1. `render_diagram` emits a `flowchart LR` with the actor rectangle, one
   finding-id step node per `steps[]` entry (label = the register's own
   title, sanitized and never truncated), a cylinder terminal, labelled
   `-->|[TAG] SR-...|` edges in step order with matching `linkStyle`
   lines, and `:::cheapest`/`classDef` only when
   `cheapest_break.step_finding_id` matches a step.
2. The spec-#88 card fields render: `preconditions[]` as `requires:` lines
   on the actor, per-step `risk_rating`, `attack_technique` + chain
   `risk_rating` + `default deployment:` on the terminal, and the
   `detection` point marked on its step node (`detection` class) with the
   description rendered inside the marked block.
3. The canonical visual grammar: every edge carries an
   `[OK|PART|UNVER|ABSENT]` tag resolved from the annotated graph edges
   (`boundary_class`, else the named control's status, else UNVER; least
   controlled wins), the finding id prints on non-OK edges, the terminal
   edge resolves the annotated edges landing on the asset's `stored_in[]`
   nodes (falling back to the last step's annotation), and a legend line
   renders under the fenced figure inside the marked block.
4. `_label_text` neutralizes `"`/`;`/brackets/angle brackets/backslashes,
   maps common Unicode punctuation to ASCII, drops the rest, truncates on
   a word boundary, and honors `max_len=None` (titles never truncate).
5. `_terminal_label` prefers the arch-graph asset `name`, falls back to the
   asset-id tail, and draws `no graph asset` for null `terminal_asset_id`.
6. `splice_report` inserts a marked block under `#### AP-<id>`, is
   idempotent, skips unconfirmed paths, reports headings it cannot find,
   and strips stale marker blocks for paths no longer present.
7. `check_attack_path_diagrams` errors on a missing subsection, missing
   injected block, or missing `*Covers:` caption; warns on `#### AP-*`
   headings the register does not know, unmarked authored Mermaid, and step
   finding_ids not cited in the subsection.
8. `check_mermaid` grammar rules: `;` outside quotes errors in sequence and
   flowchart blocks (quoted `;` and `%%` comments are clean), a legal
   `loop..end` no longer reads as unbalanced, a bare `end` still errors,
   and non-ASCII content warns once per block.

Usage
-----
    python tests/test_render_attack_paths.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import render_attack_paths as rap  # noqa: E402
import validate_report as vr  # noqa: E402

SRV = Path(__file__).resolve().parents[1] / "plugin" / "scripts"

FINDINGS = {
    "findings": [
        {"id": "SR-aaa111bbb2", "title": "Bootstrap admin accepts shipped default; logs in"},
        {"id": "SR-ccc333ddd4", "title": 'Credential test "leaks" <secrets> [raw] \\path'},
    ],
    "attack_paths": [
        {
            "id": "AP-0123abcd45",
            "actor": "anon_internet",
            "steps": [
                {"finding_id": "SR-aaa111bbb2", "description": "gain the admin session"},
                {"finding_id": "SR-ccc333ddd4", "description": "exfiltrate the store"},
            ],
            "terminal_asset_id": "asset:datastore:compose:docker-compose.yml:postgres:credentials",
            "terminal_data_class": "Credentials",
            "blast_radius": {"description": "every stored credential leaves the host"},
            "cheapest_break": {"step_finding_id": "SR-aaa111bbb2",
                               "recommendation": "refuse default bootstrap"},
            "confirmed": True,
        },
        {
            "id": "AP-6789efab01",
            "actor": "network_adjacent",
            "steps": [{"finding_id": "SR-ccc333ddd4", "description": "reach the test endpoint"}],
            "terminal_asset_id": None,
            "terminal_data_class": "Authentication material",
            "blast_radius": {"description": "session material readable"},
            "cheapest_break": {"step_finding_id": "SR-ccc333ddd4",
                               "recommendation": "bound the test scope"},
            "confirmed": True,
        },
    ],
}

ASSET_ID = "asset:datastore:compose:docker-compose.yml:postgres:credentials"
ASSET_NODE = "datastore:compose:docker-compose.yml:postgres"
GRAPH = {
    "assets": [
        {"id": ASSET_ID, "name": "Postgres credentials store",
         "stored_in": [ASSET_NODE]},
    ],
    "controls": [
        {"id": "C-1", "name": "tenant-scoped-reads", "status": "partial"},
    ],
    "edges": [
        # SR-aaa annotated on an edge with no control at all -> ABSENT.
        {"from": "internet", "to": "svc", "kind": "http",
         "boundary_class": "absent", "finding_ids": ["SR-aaa111bbb2"],
         "evidence": ["routes/web.py:10"]},
        # SR-ccc annotated on two edges -- boundary_class enforced on one,
        # a partial control on the other: least-controlled wins (PART).
        {"from": "svc", "to": ASSET_NODE, "kind": "read",
         "boundary_class": "enforced", "finding_ids": ["SR-ccc333ddd4"],
         "evidence": ["db.py:5"]},
        {"from": "svc", "to": ASSET_NODE, "kind": "write",
         "control": {"name": "tenant-scoped-reads"},
         "finding_ids": ["SR-ccc333ddd4"], "evidence": ["db.py:9"]},
    ],
}

# An attack path exercising every spec-#88 card field.
FULL_AP = {
    "id": "AP-0123abcd45",
    "actor": "anon_internet",
    "preconditions": ["holds a valid tenant session",
                      "debug profile is enabled in the deployed overlay"],
    "attack_technique": {"framework": "MITRE-ATTACK", "id": "T1190",
                         "name": "Exploit Public-Facing Application"},
    "risk_rating": "Critical",
    "steps": [
        {"finding_id": "SR-aaa111bbb2", "description": "gain the admin session",
         "risk_rating": "High"},
        {"finding_id": "SR-ccc333ddd4", "description": "exfiltrate the store",
         "risk_rating": "Medium"},
    ],
    "terminal_asset_id": ASSET_ID,
    "terminal_data_class": "Credentials",
    "blast_radius": {"description": "every stored credential leaves the host"},
    "cheapest_break": {"step_finding_id": "SR-aaa111bbb2",
                       "recommendation": "refuse default bootstrap"},
    "detection": {"description": "Watch for credential-store reads outside "
                                 "the tenant predicate in the access log.",
                  "at_step_finding_id": "SR-ccc333ddd4"},
    "default_deployed": False,
    "confirmed": True,
}


def _titles(fi=None):
    return {f["id"]: f["title"] for f in (fi or FINDINGS)["findings"]}


def _report(subsections: dict[str, str]) -> str:
    body = "".join(f"#### {h}\n\n{b}\n" for h, b in subsections.items())
    return "## Threat Model\n\n### Attack Paths\n\nintro\n\n" + body + "### Blast Radius\n\nx\n"


def _marked_block(apid: str) -> str:
    return (
        f"<!-- attack-path-diagram:{apid} -->\n"
        "```mermaid\nflowchart LR\n    actor[\"a\"] --> s1[\"x\"]\n```\n\n"
        f"*Covers: {apid}*\n"
        "<!-- /attack-path-diagram -->"
    )


def main() -> int:
    failures = []

    # -- 1. render_diagram shape -------------------------------------------------
    ap = FINDINGS["attack_paths"][0]
    d = "\n".join(rap.render_diagram(ap, _titles(), GRAPH))
    if 'actor["anon_internet"]' not in d:
        failures.append(f"1: actor node missing: {d}")
    if 's1["SR-aaa111bbb2<br/>Bootstrap admin accepts shipped default, logs in"]:::cheapest' not in d:
        failures.append(f"1: step-1 label/cheapest wrong: {d}")
    if 'term[("Postgres credentials store<br/>Credentials<br/>default deployment: unknown")]' not in d:
        failures.append(f"1: terminal node wrong: {d}")
    # SR-aaa's annotated edge is boundary_class absent -> [ABSENT] + the
    # cheapest-break mark on its incoming edge; SR-ccc resolves PART
    # (enforced vs partial -> least controlled wins) on both its edges.
    for edge in (
        'actor -->|"[ABSENT] SR-aaa111bbb2 (cheapest break)"| s1',
        's1 -->|"[PART] SR-ccc333ddd4"| s2',
        's2 -->|"[PART] SR-ccc333ddd4"| term',
    ):
        if edge not in d:
            failures.append(f"1: edge '{edge}' missing: {d}")
    for style in (
        "linkStyle 0 stroke:#cf222e,stroke-width:3px",
        "linkStyle 1 stroke:#b45309,stroke-width:2px,stroke-dasharray:5 5",
        "linkStyle 2 stroke:#b45309,stroke-width:2px,stroke-dasharray:5 5",
    ):
        if style not in d:
            failures.append(f"1: style '{style}' missing: {d}")
    if "classDef cheapest" not in d:
        failures.append(f"1: classDef missing: {d}")

    d2 = "\n".join(rap.render_diagram(FINDINGS["attack_paths"][1], _titles(), GRAPH))
    if 'term[("Authentication material<br/>no graph asset<br/>default deployment: unknown")]' not in d2:
        failures.append(f"1b: null-asset terminal wrong: {d2}")
    # terminal edge falls back to the last step's annotation (SR-ccc -> PART)
    if 's1 -->|"[PART] SR-ccc333ddd4"| term' not in d2:
        failures.append(f"1b: null-asset terminal edge wrong: {d2}")

    # no graph at all -> every edge UNVER, still labelled, still styled
    d3 = "\n".join(rap.render_diagram(ap, _titles(), None))
    if 'actor -->|"[UNVER] SR-aaa111bbb2 (cheapest break)"| s1' not in d3:
        failures.append(f"1c: UNVER fallback edge wrong: {d3}")
    if "linkStyle 0 stroke:#6e7781,stroke-width:1px,stroke-dasharray:2 2" not in d3:
        failures.append(f"1c: UNVER linkStyle wrong: {d3}")

    # -- 2. spec-#88 card fields --------------------------------------------------
    d = "\n".join(rap.render_diagram(FULL_AP, _titles(), GRAPH))
    if "requires: holds a valid tenant session" not in d \
            or "requires: debug profile is enabled in the deployed overlay" not in d:
        failures.append(f"2: preconditions not on the actor node: {d}")
    if "SR-aaa111bbb2<br/>Bootstrap admin accepts shipped default, logs in<br/>rating: High" not in d:
        failures.append(f"2: per-step rating missing: {d}")
    if "rating: Medium<br/>detection point" not in d:
        failures.append(f"2: detection point not marked on its step: {d}")
    if "class s2 detection" not in d or "classDef detection" not in d:
        failures.append(f"2: detection class/classDef missing: {d}")
    if "technique: T1190 Exploit Public-Facing Application" not in d:
        failures.append(f"2: attack_technique missing: {d}")
    if "chain rating: Critical" not in d:
        failures.append(f"2: chain rating missing: {d}")
    if "default deployment: no" not in d:
        failures.append(f"2: default_deployed=no flag wrong: {d}")

    # default_deployed: true / absent degrade gracefully
    ap_yes = dict(FULL_AP, default_deployed=True)
    if "default deployment: yes" not in "\n".join(rap.render_diagram(ap_yes, _titles(), GRAPH)):
        failures.append("2b: default_deployed=yes flag wrong")
    ap_none = dict(FULL_AP)
    ap_none.pop("default_deployed", None)
    d = "\n".join(rap.render_diagram(ap_none, _titles(), GRAPH))
    if "default deployment: unknown" not in d:
        failures.append(f"2b: default_deployed absent flag wrong: {d}")
    # and without the optional fields nothing spurious renders
    d = "\n".join(rap.render_diagram(FINDINGS["attack_paths"][0], _titles(), GRAPH))
    if "technique:" in d or "requires:" in d or "chain rating:" in d or "detection" in d:
        failures.append(f"2b: absent optional fields rendered anyway: {d}")

    # a title longer than the old 64-char cap is never truncated
    long_fi = {"findings": [{"id": "SR-aaa111bbb2",
                             "title": "A " + "very " * 20 + "long title that must render whole"}]}
    d = "\n".join(rap.render_diagram(FULL_AP, _titles(long_fi), GRAPH))
    if "long title that must render whole" not in d or "..." in d:
        failures.append(f"2c: long title truncated: {d}")

    # detection description lands in the marked block, not the diagram
    extras = rap._block_extras(FULL_AP)
    if extras != ["*Detection: Watch for credential-store reads outside the "
                  "tenant predicate in the access log.*"]:
        failures.append(f"2d: detection block line wrong: {extras}")

    # -- 3. _label_text ----------------------------------------------------------
    cases = {
        'a "quoted" b': "a 'quoted' b",
        "x;y": "x,y",
        "a[b]c{d}e<f>g\\h": "a(b)c(d)e(f)g/h",
        "em — dash → arrow": "em - dash -> arrow",
        "naïve café": "naive cafe",
        "  spaced   out  ": "spaced out",
    }
    for src, want in cases.items():
        got = rap._label_text(src)
        if got != want:
            failures.append(f"3: _label_text({src!r}) -> {got!r}, want {want!r}")
    long = rap._label_text("word " * 30 + "tail", 30)
    if len(long) > 34 or not long.endswith("..."):
        failures.append(f"3: truncation wrong: {long!r}")
    if rap._label_text("word " * 30 + "tail", None) != "word " * 30 + "tail":
        failures.append("3: max_len=None still truncated")

    # -- 4. _terminal_label fallbacks -------------------------------------------
    assets = rap._assets_index(GRAPH)
    bare = dict(FINDINGS["attack_paths"][0], terminal_data_class=None)
    if rap._terminal_label(bare, assets) != "Postgres credentials store":
        failures.append(f"4: name-only label wrong: {rap._terminal_label(bare, assets)}")
    if rap._terminal_label(FINDINGS["attack_paths"][0], {}) != "postgres:credentials<br/>Credentials":
        failures.append(f"4: id-tail fallback wrong: {rap._terminal_label(FINDINGS['attack_paths'][0], {})}")
    if rap._terminal_label(FINDINGS["attack_paths"][1], assets) != "Authentication material<br/>no graph asset":
        failures.append("4: null-asset label wrong")
    if rap._terminal_label({"terminal_asset_id": None, "terminal_data_class": None}, {}) != \
            "terminal destination<br/>no graph asset":
        failures.append("4: empty terminal label wrong")

    # -- 5. splice_report --------------------------------------------------------
    report = (
        "### Attack Paths\n\n"
        "#### AP-0123abcd45 — anon_internet to Postgres credentials store\n\n"
        "1. **SR-aaa111bbb2** — prose step\n\n"
        "#### AP-6789efab01 — network_adjacent to Authentication material\n\n"
        "1. **SR-ccc333ddd4** — prose step\n"
    ).split("\n")
    out, missing = rap.splice_report(report, FINDINGS["attack_paths"], _titles(), GRAPH)
    text = "\n".join(out)
    if missing:
        failures.append(f"5: unexpected missing headings: {missing}")
    for apid in ("AP-0123abcd45", "AP-6789efab01"):
        if rap.MARK_OPEN.format(apid=apid) not in text or f"*Covers: {apid}*" not in text:
            failures.append(f"5: {apid} block/caption not injected")
    if "*Legend: edge tags [OK] enforced" not in text:
        failures.append("5: legend not injected under the figure")
    # diagram must sit after the heading and before the prose
    h = text.index("#### AP-0123abcd45")
    if not (h < text.index("<!-- attack-path-diagram:AP-0123abcd45 -->")
            < text.index("1. **SR-aaa111bbb2**")):
        failures.append("5: diagram not spliced between heading and prose")

    # the detection description renders inside the marked block
    out_f, _ = rap.splice_report(report, [FULL_AP], _titles(), GRAPH)
    if "*Detection: Watch for credential-store reads" not in "\n".join(out_f):
        failures.append("5: detection description missing from the block")

    # idempotent: second splice must not duplicate markers
    out2, _ = rap.splice_report(out, FINDINGS["attack_paths"], _titles(), GRAPH)
    if "\n".join(out2).count("attack-path-diagram:") != 2:
        failures.append("5: re-run duplicated marked blocks")

    # unconfirmed paths get nothing; stale markers are stripped
    stale = report + (
        "#### AP-deadbeef00 — x\n\n"
        "<!-- attack-path-diagram:AP-deadbeef00 -->\nold\n"
        "<!-- /attack-path-diagram -->\n"
    ).split("\n")
    out3, _ = rap.splice_report(stale, FINDINGS["attack_paths"], _titles(), GRAPH)
    if "AP-deadbeef00 -->" in "\n".join(out3):
        failures.append("5: stale marker block survived a splice")
    unconfirmed = [dict(FINDINGS["attack_paths"][0], confirmed=False)]
    out4, _ = rap.splice_report(report, unconfirmed, _titles(), GRAPH)
    if "attack-path-diagram" in "\n".join(out4):
        failures.append("5: unconfirmed path still got a diagram")

    # missing heading reported, not silently dropped
    nohead = "### Attack Paths\n\nNone identified.\n".split("\n")
    _, missing5 = rap.splice_report(nohead, FINDINGS["attack_paths"], _titles(), GRAPH)
    if missing5 != ["AP-0123abcd45", "AP-6789efab01"]:
        failures.append(f"5: missing-heading list wrong: {missing5}")

    # -- 6. CLI end-to-end --------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tp = Path(tmp)
        rep = tp / "report.md"
        rep.write_text(
            "### Attack Paths\n\n"
            "#### AP-0123abcd45 — anon_internet to Postgres credentials store\n\n"
            "1. **SR-aaa111bbb2** — prose\n",
            encoding="utf-8",
        )
        fi = tp / "findings.json"
        fi.write_text(json.dumps(FINDINGS), encoding="utf-8")
        gr = tp / "arch-graph.json"
        gr.write_text(json.dumps(GRAPH), encoding="utf-8")
        rc = subprocess.run(
            [sys.executable, str(SRV / "render_attack_paths.py"),
             "--report", str(rep), "--findings", str(fi),
             "--arch-graph", str(gr)],
            capture_output=True, text=True,
        )
        if rc.returncode != 0:
            failures.append(f"6: CLI exited {rc.returncode}: {rc.stderr}")
        else:
            body = rep.read_text(encoding="utf-8")
            if "attack-path-diagram:AP-0123abcd45" not in body:
                failures.append("6: CLI did not inject the diagram")
            if 'term[("Postgres credentials store' not in body:
                failures.append("6: CLI did not resolve the asset name")
            if 'actor -->|"[ABSENT] SR-aaa111bbb2 (cheapest break)"| s1' not in body:
                failures.append("6: CLI did not resolve the edge tag")

    # -- 7. check_attack_path_diagrams -------------------------------------------
    def _v(text):
        rep = vr.Report(text)
        vr.check_attack_path_diagrams(text, FINDINGS, rep)
        return rep.errors, rep.warnings

    good = _report({
        "AP-0123abcd45 — anon_internet to Postgres credentials store":
            _marked_block("AP-0123abcd45")
            + "\n1. **SR-aaa111bbb2** — step\n2. **SR-ccc333ddd4** — step\n",
        "AP-6789efab01 — network_adjacent to Authentication material":
            _marked_block("AP-6789efab01") + "\n1. **SR-ccc333ddd4** — step\n",
    })
    errors, warnings = _v(good)
    if errors:
        failures.append(f"7: clean report flagged: {errors}")
    if warnings:
        failures.append(f"7: clean report warned: {warnings}")

    # 7a. heading but no injected diagram -> error
    text = _report({
        "AP-0123abcd45 — x": "1. **SR-aaa111bbb2** — step\n",
        "AP-6789efab01 — x": _marked_block("AP-6789efab01"),
    })
    errors, _ = _v(text)
    if not any("#### AP-0123abcd45" in e and "no injected" in e for e in errors):
        failures.append(f"7a: missing diagram not flagged: {errors}")

    # 7b. marker but no Covers caption -> error
    body = _marked_block("AP-0123abcd45").replace("*Covers: AP-0123abcd45*\n", "")
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    errors, _ = _v(text)
    if not any("#### AP-0123abcd45" in e and "Covers" in e for e in errors):
        failures.append(f"7b: missing caption not flagged: {errors}")

    # 7c. no #### subsection at all -> error
    text = _report({"AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    errors, _ = _v(text)
    if not any("attack_paths[AP-0123abcd45]" in e and "no '####" in e for e in errors):
        failures.append(f"7c: missing subsection not flagged: {errors}")

    # 7d. unconfirmed path needs no diagram
    fi_d = json.loads(json.dumps(FINDINGS))
    fi_d["attack_paths"][1]["confirmed"] = False
    text = _report({"AP-0123abcd45 — x": _marked_block("AP-0123abcd45")})
    rep = vr.Report(text)
    vr.check_attack_path_diagrams(text, fi_d, rep)
    if rep.errors:
        failures.append(f"7d: unconfirmed path flagged: {rep.errors}")

    # 7e. #### heading citing an unknown AP id -> warning
    text = _report({
        "AP-0123abcd45 — x": _marked_block("AP-0123abcd45"),
        "AP-6789efab01 — x": _marked_block("AP-6789efab01"),
        "AP-0000ffff99 — x": "1. **SR-aaa111bbb2** — step\n",
    })
    _, warnings = _v(text)
    if not any("AP-0000ffff99" in w and "absent" in w for w in warnings):
        failures.append(f"7e: unknown heading id not warned: {warnings}")

    # 7f. authored (unmarked) mermaid inside a subsection -> warning
    body = (_marked_block("AP-0123abcd45")
            + "\n```mermaid\nflowchart LR\n    a --> b\n```\n"
            + "1. **SR-aaa111bbb2** — step\n")
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    _, warnings = _v(text)
    if not any("#### AP-0123abcd45" in w and "unmarked" in w for w in warnings):
        failures.append(f"7f: authored mermaid not warned: {warnings}")

    # 7g. no ### Attack Paths section at all -> error
    rep = vr.Report("## Threat Model\n\n### Blast Radius\n\nx\n")
    vr.check_attack_path_diagrams(rep.text, FINDINGS, rep)
    if not any("no '### Attack Paths'" in e for e in rep.errors):
        failures.append(f"7g: missing section not flagged: {rep.errors}")

    # 7h. step finding_id absent from subsection -> warning
    body = _marked_block("AP-0123abcd45")  # diagram node ids are generic here
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    _, warnings = _v(text)
    if not any("#### AP-0123abcd45" in w and "SR-aaa111bbb2" in w for w in warnings):
        failures.append(f"7h: unmentioned step id not warned: {warnings}")

    # 7i. a fully-rendered card passes the mermaid lint (quoted labels,
    # linkStyle lines, classDef/class statements all clean)
    rendered = rap.render_diagram(FULL_AP, _titles(), GRAPH)
    rep = vr.Report("## Data Flow Diagrams\n\n```mermaid\n" + "\n".join(rendered) + "\n```\n")
    rep.check_mermaid()
    if rep.errors or rep.warnings:
        failures.append(f"7i: rendered card flagged by check_mermaid: {rep.errors} {rep.warnings}")

    # -- 8. check_mermaid grammar rules ------------------------------------------
    def _mermaid_report(body: str) -> str:
        return f"## Data Flow Diagrams\n\n```mermaid\n{body}\n```\n"

    def _check(body: str):
        rep = vr.Report(_mermaid_report(body))
        rep.check_mermaid()
        return rep.errors, rep.warnings

    # 8a. `;` inside a sequence-diagram message -> error (the shipped-report defect)
    errors, _ = _check("sequenceDiagram\n    A->>B: verify user; store hash\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"8a: ';' in seq message not flagged: {errors}")

    # 8b. `;` inside a quoted flowchart label -> clean
    errors, _ = _check('flowchart LR\n    A["a;b"] --> B\n')
    if any("';'" in e for e in errors):
        failures.append(f"8b: quoted ';' flagged: {errors}")

    # 8c. `;` unquoted in a flowchart label -> error
    errors, _ = _check("flowchart LR\n    A[x;y] --> B\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"8c: unquoted ';' in label not flagged: {errors}")

    # 8d. legal `loop .. end` in a sequence diagram -> no balance error
    errors, _ = _check("sequenceDiagram\n    A->>B: m\n    loop retry\n        B->>A: n\n    end\n")
    if any("unclosed" in e or "'end' without" in e for e in errors):
        failures.append(f"8d: legal loop..end misflagged: {errors}")

    # 8e. bare `end` -> error
    errors, _ = _check("flowchart LR\n    A --> B\n    end\n")
    if not any("'end' without" in e for e in errors):
        failures.append(f"8e: bare 'end' not flagged: {errors}")

    # 8f. `;` on a %% comment line -> clean
    errors, _ = _check("flowchart LR\n    %% note; with semi\n    A --> B\n")
    if any("';'" in e for e in errors):
        failures.append(f"8f: ';' in comment flagged: {errors}")

    # 8g. non-ASCII label -> warn once
    _, warnings = _check('flowchart LR\n    A["café — ★"] --> B\n')
    if not any("non-ASCII" in w for w in warnings):
        failures.append(f"8g: non-ASCII not warned: {warnings}")

    # 8h. `;` as a second statement on a message line -> error (convention: one per line)
    errors, _ = _check("sequenceDiagram\n    A->>B: x; B->>C: y\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"8h: statement-chaining ';' not flagged: {errors}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_render_attack_paths.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
