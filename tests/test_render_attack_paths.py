#!/usr/bin/env python3
"""Regression tests for render_attack_paths.py + the validator checks behind it.

Covers the deterministic attack-path diagram feature end to end:

1. `render_diagram` emits a `flowchart LR` with the actor rectangle, one
   finding-id step node per `steps[]` entry (label = the register's own
   title, sanitized), a cylinder terminal, plain `-->` edges in step order,
   and `:::cheapest`/`classDef` only when `cheapest_break.step_finding_id`
   matches a step.
2. `_label_text` neutralizes `"`/`;`/brackets/angle brackets/backslashes,
   maps common Unicode punctuation to ASCII, drops the rest, and truncates
   on a word boundary.
3. `_terminal_label` prefers the arch-graph asset `name`, falls back to the
   asset-id tail, and draws `no graph asset` for null `terminal_asset_id`.
4. `splice_report` inserts a marked block under `#### AP-<id>`, is
   idempotent, skips unconfirmed paths, reports headings it cannot find,
   and strips stale marker blocks for paths no longer present.
5. `check_attack_path_diagrams` errors on a missing subsection, missing
   injected block, or missing `*Covers:` caption; warns on `#### AP-*`
   headings the register does not know, unmarked authored Mermaid, and step
   finding_ids not cited in the subsection.
6. `check_mermaid` grammar rules: `;` outside quotes errors in sequence and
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
ASSETS = {ASSET_ID: {"id": ASSET_ID, "name": "Postgres credentials store"}}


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
    d = "\n".join(rap.render_diagram(ap, _titles(), ASSETS))
    if 'actor["anon_internet"]' not in d:
        failures.append(f"1: actor node missing: {d}")
    if 's1["SR-aaa111bbb2<br/>Bootstrap admin accepts shipped default, logs in"]:::cheapest' not in d:
        failures.append(f"1: step-1 label/cheapest wrong: {d}")
    if 'term[("Postgres credentials store<br/>Credentials")]' not in d:
        failures.append(f"1: terminal node wrong: {d}")
    for edge in ("actor --> s1", "s1 --> s2", "s2 --> term"):
        if edge not in d:
            failures.append(f"1: edge '{edge}' missing: {d}")
    if "classDef cheapest" not in d:
        failures.append(f"1: classDef missing: {d}")

    d2 = "\n".join(rap.render_diagram(FINDINGS["attack_paths"][1], _titles(), ASSETS))
    if 'term[("Authentication material<br/>no graph asset")]' not in d2:
        failures.append(f"1b: null-asset terminal wrong: {d2}")

    # -- 2. _label_text ----------------------------------------------------------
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
            failures.append(f"2: _label_text({src!r}) -> {got!r}, want {want!r}")
    long = rap._label_text("word " * 30 + "tail", 30)
    if len(long) > 34 or not long.endswith("..."):
        failures.append(f"2: truncation wrong: {long!r}")

    # -- 3. _terminal_label fallbacks -------------------------------------------
    bare = dict(FINDINGS["attack_paths"][0], terminal_data_class=None)
    if rap._terminal_label(bare, ASSETS) != "Postgres credentials store":
        failures.append(f"3: name-only label wrong: {rap._terminal_label(bare, ASSETS)}")
    if rap._terminal_label(FINDINGS["attack_paths"][0], {}) != "postgres:credentials<br/>Credentials":
        failures.append(f"3: id-tail fallback wrong: {rap._terminal_label(FINDINGS['attack_paths'][0], {})}")
    if rap._terminal_label(FINDINGS["attack_paths"][1], ASSETS) != "Authentication material<br/>no graph asset":
        failures.append("3: null-asset label wrong")
    if rap._terminal_label({"terminal_asset_id": None, "terminal_data_class": None}, {}) != \
            "terminal destination<br/>no graph asset":
        failures.append("3: empty terminal label wrong")

    # -- 4. splice_report --------------------------------------------------------
    report = (
        "### Attack Paths\n\n"
        "#### AP-0123abcd45 — anon_internet to Postgres credentials store\n\n"
        "1. **SR-aaa111bbb2** — prose step\n\n"
        "#### AP-6789efab01 — network_adjacent to Authentication material\n\n"
        "1. **SR-ccc333ddd4** — prose step\n"
    ).split("\n")
    out, missing = rap.splice_report(report, FINDINGS["attack_paths"], _titles(), ASSETS)
    text = "\n".join(out)
    if missing:
        failures.append(f"4: unexpected missing headings: {missing}")
    for apid in ("AP-0123abcd45", "AP-6789efab01"):
        if rap.MARK_OPEN.format(apid=apid) not in text or f"*Covers: {apid}*" not in text:
            failures.append(f"4: {apid} block/caption not injected")
    # diagram must sit after the heading and before the prose
    h = text.index("#### AP-0123abcd45")
    if not (h < text.index("<!-- attack-path-diagram:AP-0123abcd45 -->")
            < text.index("1. **SR-aaa111bbb2**")):
        failures.append("4: diagram not spliced between heading and prose")

    # idempotent: second splice must not duplicate markers
    out2, _ = rap.splice_report(out, FINDINGS["attack_paths"], _titles(), ASSETS)
    if "\n".join(out2).count("attack-path-diagram:") != 2:
        failures.append("4: re-run duplicated marked blocks")

    # unconfirmed paths get nothing; stale markers are stripped
    stale = report + (
        "#### AP-deadbeef00 — x\n\n"
        "<!-- attack-path-diagram:AP-deadbeef00 -->\nold\n"
        "<!-- /attack-path-diagram -->\n"
    ).split("\n")
    out3, _ = rap.splice_report(stale, FINDINGS["attack_paths"], _titles(), ASSETS)
    if "AP-deadbeef00 -->" in "\n".join(out3):
        failures.append("4: stale marker block survived a splice")
    unconfirmed = [dict(FINDINGS["attack_paths"][0], confirmed=False)]
    out4, _ = rap.splice_report(report, unconfirmed, _titles(), ASSETS)
    if "attack-path-diagram" in "\n".join(out4):
        failures.append("4: unconfirmed path still got a diagram")

    # missing heading reported, not silently dropped
    nohead = "### Attack Paths\n\nNone identified.\n".split("\n")
    _, missing5 = rap.splice_report(nohead, FINDINGS["attack_paths"], _titles(), ASSETS)
    if missing5 != ["AP-0123abcd45", "AP-6789efab01"]:
        failures.append(f"4: missing-heading list wrong: {missing5}")

    # -- 5. CLI end-to-end --------------------------------------------------------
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
        rc = subprocess.run(
            [sys.executable, str(SRV / "render_attack_paths.py"),
             "--report", str(rep), "--findings", str(fi)],
            capture_output=True, text=True,
        )
        if rc.returncode != 0:
            failures.append(f"5: CLI exited {rc.returncode}: {rc.stderr}")
        elif "attack-path-diagram:AP-0123abcd45" not in rep.read_text(encoding="utf-8"):
            failures.append("5: CLI did not inject the diagram")

    # -- 6. check_attack_path_diagrams -------------------------------------------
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
        failures.append(f"6: clean report flagged: {errors}")
    if warnings:
        failures.append(f"6: clean report warned: {warnings}")

    # 6a. heading but no injected diagram -> error
    text = _report({
        "AP-0123abcd45 — x": "1. **SR-aaa111bbb2** — step\n",
        "AP-6789efab01 — x": _marked_block("AP-6789efab01"),
    })
    errors, _ = _v(text)
    if not any("#### AP-0123abcd45" in e and "no injected" in e for e in errors):
        failures.append(f"6a: missing diagram not flagged: {errors}")

    # 6b. marker but no Covers caption -> error
    body = _marked_block("AP-0123abcd45").replace("*Covers: AP-0123abcd45*\n", "")
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    errors, _ = _v(text)
    if not any("#### AP-0123abcd45" in e and "Covers" in e for e in errors):
        failures.append(f"6b: missing caption not flagged: {errors}")

    # 6c. no #### subsection at all -> error
    text = _report({"AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    errors, _ = _v(text)
    if not any("attack_paths[AP-0123abcd45]" in e and "no '####" in e for e in errors):
        failures.append(f"6c: missing subsection not flagged: {errors}")

    # 6d. unconfirmed path needs no diagram
    fi_d = json.loads(json.dumps(FINDINGS))
    fi_d["attack_paths"][1]["confirmed"] = False
    text = _report({"AP-0123abcd45 — x": _marked_block("AP-0123abcd45")})
    rep = vr.Report(text)
    vr.check_attack_path_diagrams(text, fi_d, rep)
    if rep.errors:
        failures.append(f"6d: unconfirmed path flagged: {rep.errors}")

    # 6e. #### heading citing an unknown AP id -> warning
    text = _report({
        "AP-0123abcd45 — x": _marked_block("AP-0123abcd45"),
        "AP-6789efab01 — x": _marked_block("AP-6789efab01"),
        "AP-0000ffff99 — x": "1. **SR-aaa111bbb2** — step\n",
    })
    _, warnings = _v(text)
    if not any("AP-0000ffff99" in w and "absent" in w for w in warnings):
        failures.append(f"6e: unknown heading id not warned: {warnings}")

    # 6f. authored (unmarked) mermaid inside a subsection -> warning
    body = (_marked_block("AP-0123abcd45")
            + "\n```mermaid\nflowchart LR\n    a --> b\n```\n"
            + "1. **SR-aaa111bbb2** — step\n")
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    _, warnings = _v(text)
    if not any("#### AP-0123abcd45" in w and "unmarked" in w for w in warnings):
        failures.append(f"6f: authored mermaid not warned: {warnings}")

    # 6g. no ### Attack Paths section at all -> error
    rep = vr.Report("## Threat Model\n\n### Blast Radius\n\nx\n")
    vr.check_attack_path_diagrams(rep.text, FINDINGS, rep)
    if not any("no '### Attack Paths'" in e for e in rep.errors):
        failures.append(f"6g: missing section not flagged: {rep.errors}")

    # 6h. step finding_id absent from subsection -> warning
    body = _marked_block("AP-0123abcd45")  # diagram node ids are generic here
    text = _report({"AP-0123abcd45 — x": body,
                    "AP-6789efab01 — x": _marked_block("AP-6789efab01")})
    _, warnings = _v(text)
    if not any("#### AP-0123abcd45" in w and "SR-aaa111bbb2" in w for w in warnings):
        failures.append(f"6h: unmentioned step id not warned: {warnings}")

    # -- 7. check_mermaid grammar rules ------------------------------------------
    def _mermaid_report(body: str) -> str:
        return f"## Data Flow Diagrams\n\n```mermaid\n{body}\n```\n"

    def _check(body: str):
        rep = vr.Report(_mermaid_report(body))
        rep.check_mermaid()
        return rep.errors, rep.warnings

    # 7a. `;` inside a sequence-diagram message -> error (the shipped-report defect)
    errors, _ = _check("sequenceDiagram\n    A->>B: verify user; store hash\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"7a: ';' in seq message not flagged: {errors}")

    # 7b. `;` inside a quoted flowchart label -> clean
    errors, _ = _check('flowchart LR\n    A["a;b"] --> B\n')
    if any("';'" in e for e in errors):
        failures.append(f"7b: quoted ';' flagged: {errors}")

    # 7c. `;` unquoted in a flowchart label -> error
    errors, _ = _check("flowchart LR\n    A[x;y] --> B\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"7c: unquoted ';' in label not flagged: {errors}")

    # 7d. legal `loop .. end` in a sequence diagram -> no balance error
    errors, _ = _check("sequenceDiagram\n    A->>B: m\n    loop retry\n        B->>A: n\n    end\n")
    if any("unclosed" in e or "'end' without" in e for e in errors):
        failures.append(f"7d: legal loop..end misflagged: {errors}")

    # 7e. bare `end` -> error
    errors, _ = _check("flowchart LR\n    A --> B\n    end\n")
    if not any("'end' without" in e for e in errors):
        failures.append(f"7e: bare 'end' not flagged: {errors}")

    # 7f. `;` on a %% comment line -> clean
    errors, _ = _check("flowchart LR\n    %% note; with semi\n    A --> B\n")
    if any("';'" in e for e in errors):
        failures.append(f"7f: ';' in comment flagged: {errors}")

    # 7g. non-ASCII label -> warn once
    _, warnings = _check('flowchart LR\n    A["café — ★"] --> B\n')
    if not any("non-ASCII" in w for w in warnings):
        failures.append(f"7g: non-ASCII not warned: {warnings}")

    # 7h. `;` as a second statement on a message line -> error (convention: one per line)
    errors, _ = _check("sequenceDiagram\n    A->>B: x; B->>C: y\n")
    if not any("';' outside quotes" in e for e in errors):
        failures.append(f"7h: statement-chaining ';' not flagged: {errors}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_render_attack_paths.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
