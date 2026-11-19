#!/usr/bin/env python3
"""Inject a Mermaid flow diagram under each confirmed attack-path subsection.

Threat-model QA authors ``### Attack Paths`` as prose -- one ``#### AP-<id>``
heading per confirmed chain with numbered, finding-cited steps. That prose is
the analysis; this script is the drawing. It reads the confirmed chains from
``findings.json``'s ``attack_paths[]`` and splices a deterministic
``flowchart LR`` diagram under each matching ``#### AP-<id>`` heading, between
marker comments so re-runs (assembly, remediation passes) replace rather than
duplicate.

Determinism is the point. Every node and edge derives from the structured
attack-path record -- ``actor``, ordered ``steps[].finding_id``, terminal
asset or data class, ``cheapest_break.step_finding_id`` -- and every step
label is the cited finding's own title, truncated. Nothing is authored: the
diagram cannot invent an edge the register does not evidence, and the QA gate
(``check_attack_path_diagrams`` in ``validate_report.py``) verifies the
result by contract. Attack-path *detection* stays organic (see decisions.md);
this is deterministic *rendering* of paths a QA pass already confirmed.

A chain whose ``terminal_asset_id`` is null draws a "no graph asset"
terminal node -- the same null-with-stated-reason disclosure the prose
carries -- rather than silently dropping the destination or inventing one.
The step named by ``cheapest_break.step_finding_id`` gets a heavier stroke
via a ``:::cheapest`` class so a reader sees where the chain breaks cheapest.

Usage
-----
    render_attack_paths.py --report <report.md> --findings <findings.json>
        [--arch-graph <arch-graph.json>]

The report is rewritten in place. Exit is 0 on success and on "no confirmed
paths" / "no matching heading" -- this script draws what it can and notes
what it could not; ``validate_report.py`` is the authoritative gate that
every confirmed path actually carries a diagram.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path

MARK_OPEN = "<!-- attack-path-diagram:{apid} -->"
MARK_CLOSE = "<!-- /attack-path-diagram -->"
_MARK_ANY = re.compile(r"^\s*<!--\s*attack-path-diagram:AP-[0-9a-f]{10}\s*-->\s*$")
_HEADING = re.compile(r"^####\s+(AP-[0-9a-f]{10})\b")
_AP_ID = re.compile(r"^AP-[0-9a-f]{10}$")

# Map the characters that survive longest in generated prose to ASCII before
# the label sanitizer drops the rest -- arrows and dashes carry meaning, so
# replace rather than discard.
_ASCII_MAP = {
    "\u2192": "->", "\u2190": "<-", "\u21d2": "=>", "\u21d0": "<=",
    "\u2014": "-", "\u2013": "-", "\u2026": "...",
    "‘": "'", "’": "'", "“": "'", "”": "'",
}


def _label_text(value: object, max_len: int = 64) -> str:
    """Make arbitrary prose safe inside a quoted Mermaid node label.

    Everything the generator emits is quoted, but quotes do not protect a
    label from an embedded ``"``, ``<br/>``-confusable angle brackets,
    bracket delimiters, or ``;`` (which splits statements in some diagram
    types). Non-ASCII is dropped after mapping common punctuation --
    renderer support varies and the conventions doc requires ASCII labels.
    """
    s = str(value or "")
    s = (
        s.replace('"', "'").replace(";", ",")
        .replace("[", "(").replace("]", ")")
        .replace("{", "(").replace("}", ")")
        .replace("<", "(").replace(">", ")")
        .replace("\\", "/")
    )
    for src, dst in _ASCII_MAP.items():
        s = s.replace(src, dst)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.encode("ascii", "ignore").decode("ascii")
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        cut = s[:max_len].rsplit(" ", 1)[0]
        s = (cut or s[:max_len]).rstrip() + "..."
    return s


def _short_asset_id(asset_id: str) -> str:
    """`asset:datastore:compose:docker-compose.yml:postgres:credentials` ->
    `postgres:credentials` -- the distinguishing tail without the namespace."""
    parts = [p for p in str(asset_id).split(":") if p]
    return ":".join(parts[-2:]) if len(parts) >= 2 else str(asset_id)


def _terminal_label(ap: dict, assets: dict) -> str:
    tid = ap.get("terminal_asset_id")
    data_class = ap.get("terminal_data_class")
    if tid:
        asset = assets.get(tid) or {}
        name = asset.get("name") or _short_asset_id(tid)
        label = _label_text(name)
        if data_class:
            label += "<br/>" + _label_text(data_class)
        return label
    # Same disclosure the prose carries: no arch-graph assets[] entry models
    # this destination, so the chain ends at a data class, honestly labelled.
    label = _label_text(data_class or "terminal destination")
    return label + "<br/>no graph asset"


def render_diagram(ap: dict, titles: dict[str, str], assets: dict) -> list[str]:
    """Emit the `flowchart LR` body lines (no fences) for one confirmed path.

    Nodes: actor (rectangle, canonical actor id), one step node per
    steps[] entry (`SR-<id>` + the finding's own truncated title), and a
    cylinder terminal (asset name + data class, or data class + "no graph
    asset"). Edges are plain `-->` in step order -- the enablement relation
    stays in prose; the diagram claims only sequence, which is what the
    structured record evidences. The cheapest-break step carries a
    `:::cheapest` class for a heavier stroke.
    """
    steps = [s for s in (ap.get("steps") or []) if isinstance(s, dict)]
    step_fids = {s.get("finding_id") for s in steps}
    cheapest = (ap.get("cheapest_break") or {}).get("step_finding_id")

    lines = ["flowchart LR"]
    actor = _label_text(ap.get("actor") or "actor", 40)
    lines.append(f'    actor["{actor}"]')
    prev = "actor"
    for i, step in enumerate(steps, 1):
        nid = f"s{i}"
        fid = step.get("finding_id") or "<no finding_id>"
        title = titles.get(fid)
        detail = _label_text(title) if title else "finding not in register"
        cls = ":::cheapest" if fid == cheapest else ""
        lines.append(f'    {nid}["{_label_text(fid, 20)}<br/>{detail}"]{cls}')
        lines.append(f"    {prev} --> {nid}")
        prev = nid
    lines.append(f'    term[("{_terminal_label(ap, assets)}")]')
    lines.append(f"    {prev} --> term")
    if cheapest in step_fids:
        lines.append("    classDef cheapest stroke:#b45309,stroke-width:3px")
    return lines


def _strip_marked(lines: list[str]) -> list[str]:
    """Remove every injected diagram block (idempotent re-runs)."""
    out: list[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if _MARK_ANY.match(line):
            skipping = True
            continue
        if skipping:
            if stripped == MARK_CLOSE:
                skipping = False
            continue
        out.append(line)
    return out


def _inject(lines: list[str], apid: str, diagram: list[str]) -> tuple[list[str], bool]:
    """Insert the marked diagram block directly under `#### AP-<id>`."""
    for idx, line in enumerate(lines):
        m = _HEADING.match(line)
        if not m or m.group(1) != apid:
            continue
        block = [
            "",
            MARK_OPEN.format(apid=apid),
            "```mermaid",
            *diagram,
            "```",
            "",
            f"*Covers: {apid}*",
            MARK_CLOSE,
            "",
        ]
        return lines[: idx + 1] + block + lines[idx + 1 :], True
    return lines, False


def splice_report(
    report_lines: list[str],
    attack_paths: list[dict],
    titles: dict[str, str],
    assets: dict,
) -> tuple[list[str], list[str]]:
    """Strip stale injected blocks, then splice a diagram under every
    confirmed path's `#### AP-<id>` heading. Returns the new lines plus the
    ids of confirmed paths whose heading was not found (nothing was drawn
    for them -- the QA gate reports that as a contract error)."""
    lines = _strip_marked(report_lines)
    missing: list[str] = []
    for ap in attack_paths:
        if ap.get("confirmed") is False:
            continue
        apid = ap.get("id")
        if not (isinstance(apid, str) and _AP_ID.match(apid)):
            continue
        lines, ok = _inject(lines, apid, render_diagram(ap, titles, assets))
        if not ok:
            missing.append(apid)
    return lines, missing


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", required=True, help="assembled report to rewrite in place")
    ap.add_argument("--findings", required=True, help="findings.json holding attack_paths[]")
    ap.add_argument("--arch-graph", default=None, help="arch-graph.json for terminal asset names")
    args = ap.parse_args(argv)

    report_path = Path(args.report).expanduser().resolve()
    findings_path = Path(args.findings).expanduser().resolve()
    if not report_path.is_file():
        print(f"[render_attack_paths] report not found: {report_path}", file=sys.stderr)
        return 2
    if not findings_path.is_file():
        print(f"[render_attack_paths] findings not found: {findings_path}", file=sys.stderr)
        return 2

    try:
        findings = json.loads(findings_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[render_attack_paths] findings.json unreadable: {exc}", file=sys.stderr)
        return 2

    assets: dict = {}
    if args.arch_graph:
        ag_path = Path(args.arch_graph).expanduser().resolve()
        if ag_path.is_file():
            try:
                graph = json.loads(ag_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"[render_attack_paths] arch-graph unreadable: {exc}", file=sys.stderr)
            else:
                assets = {
                    a["id"]: a
                    for a in (graph.get("assets") or [])
                    if isinstance(a, dict) and a.get("id")
                }

    attack_paths = [
        entry for entry in (findings.get("attack_paths") or [])
        if isinstance(entry, dict)
    ]
    confirmed = [e for e in attack_paths if e.get("confirmed") is not False]
    titles = {
        f["id"]: f.get("title")
        for f in (findings.get("findings") or [])
        if isinstance(f, dict) and f.get("id")
    }

    text = report_path.read_text(encoding="utf-8")
    lines, missing = splice_report(text.split("\n"), attack_paths, titles, assets)
    report_path.write_text("\n".join(lines), encoding="utf-8")

    if missing:
        print(
            "[render_attack_paths] confirmed path(s) with no '#### <id>' "
            f"subsection to draw under: {', '.join(missing)} -- the QA gate "
            "reports these",
            file=sys.stderr,
        )
    print(
        f"[render_attack_paths] {len(confirmed)} confirmed path(s), "
        f"{len(confirmed) - len(missing)} diagram(s) injected into {report_path.name}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
