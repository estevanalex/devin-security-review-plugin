#!/usr/bin/env python3
"""Canonical Mermaid visual grammar for the plugin's deterministic renderers.

Library module, not a CLI -- the single source for the diagram grammar
documented for humans in ``references/dfd/mermaid-conventions.md`` so every
renderer draws the same grammar instead of each carrying a private dialect.
``render_dfd.py`` is the canonical consumer; ``render_attack_paths.py``
imports it too, and the combined attack-graph renderer should.

The grammar:

- **Control class -> edge tag + edge style.** Every drawn edge carries one
  of ``[OK|PART|UNVER|ABSENT]`` resolved from the edge's control class
  (``boundary_class``, else the status of the ``controls[]`` entry its
  ``control`` field names, else unverified), and a ``linkStyle`` matching
  the tag: solid green OK, dashed amber PART, dotted gray UNVER, solid red
  ABSENT. ``unpinned`` maps to PART -- a control whose scope or version is
  not pinned is a partial guarantee, not an absent one.
- **Finding id on every non-OK edge.** ``finding_ids[]`` (merged by
  ``merge_threat_graph_annotations.py``) print on the edge label so the
  diagram carries the same linkage the findings register does. Ids print
  whenever present; the grammar only *requires* them on non-OK edges.
- **Legend under each figure.** ``legend_lines()`` returns the Markdown
  legend rendered directly below every fenced diagram -- a style with no
  legend is an unlabeled encoding.
- **Numbered trust zones.** Trust-zone ``subgraph`` titles are numbered
  ``Z<n> - <name>`` in deterministic (sorted) order so boundary tables and
  prose can cite a zone by number.
- **ASCII-only labels.** ``label_text()`` folds common punctuation to ASCII,
  NFKD-normalizes, strips remaining non-ASCII, neutralizes Mermaid
  metacharacters and collapses whitespace -- the same contract
  ``references/dfd/mermaid-conventions.md`` states for hand-drawn diagrams.

The four-tag vocabulary is a *projection* of the schema's six
``boundary_class``/``controls[].status`` values, not a new enum: the schema
keeps its fidelity and the diagram keeps four readable states.
"""

import re
import unicodedata

# Map the characters that survive longest in generated prose to ASCII before
# the sanitizer drops the rest -- arrows and dashes carry meaning, so replace
# rather than discard. Same map as render_attack_paths._ASCII_MAP (kept here
# as the canonical copy; that module predates this one).
ASCII_MAP = {
    "→": "->", "←": "<-", "⇒": "=>", "⇐": "<=",
    "—": "-", "–": "-", "…": "...",
    "‘": "'", "’": "'", "“": "'", "”": "'",
}


def label_text(value: object, max_len: int | None = 64) -> str:
    """Make arbitrary prose safe inside a quoted Mermaid node/edge label.

    Everything the renderers emit is quoted, but quotes do not protect a
    label from an embedded ``"``, ``<br/>``-confusable angle brackets,
    bracket delimiters, or ``;`` (which splits statements in some diagram
    types). Non-ASCII is dropped after mapping common punctuation -- renderer
    support varies and the conventions doc requires ASCII labels.
    ``max_len=None`` disables truncation -- finding titles and preconditions
    are never cut (spec #88: renderers never truncate titles).
    """
    s = str(value or "")
    s = (
        s.replace('"', "'").replace(";", ",")
        .replace("[", "(").replace("]", ")")
        .replace("{", "(").replace("}", ")")
        .replace("<", "(").replace(">", ")")
        .replace("\\", "/")
    )
    for src, dst in ASCII_MAP.items():
        s = s.replace(src, dst)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.encode("ascii", "ignore").decode("ascii")
    s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        cut = s[:max_len].rsplit(" ", 1)[0]
        s = (cut or s[:max_len]).rstrip() + "..."
    return s


# ---------------------------------------------------------------------------
# Control class -> tag -> edge style
# ---------------------------------------------------------------------------

# The six-class schema vocabulary projects onto four diagram tags.
CONTROL_TAG = {
    "enforced": "OK",
    "partial": "PART",
    "unpinned": "PART",
    "unverified": "UNVER",
    "disabled": "ABSENT",
    "absent": "ABSENT",
}

TAGS = ("OK", "PART", "UNVER", "ABSENT")

# linkStyle parameters per tag -- green solid enforced, amber dashed partial,
# gray dotted unverified, red uncontrolled.
EDGE_STYLES = {
    "OK": "stroke:#1a7f37,stroke-width:2px",
    "PART": "stroke:#b45309,stroke-width:2px,stroke-dasharray:5 5",
    "UNVER": "stroke:#6e7781,stroke-width:1px,stroke-dasharray:2 2",
    "ABSENT": "stroke:#cf222e,stroke-width:3px",
}

# Suffix appended to a node's label when the graph marks the unit as not
# deployed by default (compose `replicas: 0` / non-empty `profiles:`).
NOT_DEFAULT_DEPLOYED_SUFFIX = " (not deployed by default)"

# Edge kinds that carry actual data-flow / runtime semantics -- the flows the
# diagram exists to show. Structural kinds (`project_ref`, `depends_on`,
# `import`) describe build/dependency topology and are dropped by documented
# filtering without a warning; a dropped runtime edge is always surfaced
# because it means a projected flow silently vanished.
RUNTIME_EDGE_KINDS = frozenset(
    {"http", "rpc", "queue", "read", "write", "invoke", "prompt", "deploy"}
)


def control_status_map(graph: dict) -> dict[str, str]:
    """Index ``controls[]`` by id and name -> status, for edge ``control``
    references. An edge's ``control`` object carries ``name`` only; look it
    up against both fields so either convention resolves."""
    out: dict[str, str] = {}
    for control in (graph or {}).get("controls") or []:
        if not isinstance(control, dict):
            continue
        status = control.get("status")
        if not isinstance(status, str) or status not in CONTROL_TAG:
            continue
        for key in (control.get("id"), control.get("name")):
            if isinstance(key, str) and key and key not in out:
                out[key] = status
    return out


def edge_control_class(edge: dict, control_status: dict[str, str] | None = None) -> str:
    """Resolve an edge's control class to a ``boundary_class`` value.

    Precedence: the edge's own ``boundary_class``; then the status of the
    ``controls[]`` entry its ``control`` field names; then ``"unverified"``
    -- an edge no one classified is unverified, never silently OK.
    """
    boundary_class = (edge or {}).get("boundary_class")
    if isinstance(boundary_class, str) and boundary_class in CONTROL_TAG:
        return boundary_class
    control = (edge or {}).get("control")
    if isinstance(control, dict) and control_status:
        for key in (control.get("id"), control.get("name")):
            status = control_status.get(key or "")
            if status:
                return status
    return "unverified"


def edge_tag(edge: dict, control_status: dict[str, str] | None = None) -> str:
    """The edge's grammar tag: ``OK``/``PART``/``UNVER``/``ABSENT``."""
    return CONTROL_TAG[edge_control_class(edge, control_status)]


def edge_link_style(tag: str) -> str:
    """``linkStyle`` parameters for a tag (without the ``linkStyle <i>``
    prefix, which the renderer supplies per edge index)."""
    return EDGE_STYLES.get(tag, EDGE_STYLES["UNVER"])


def edge_label(edge: dict, control_status: dict[str, str] | None = None) -> str:
    """The canonical edge label: ``<kind> (<protocol>) [TAG] SR-...``.

    ``finding_ids[]`` print whenever present -- required on every non-OK
    edge so the drawing names the finding a reader should look up.
    """
    edge = edge or {}
    kind = label_text(edge.get("kind") or "flow")
    protocol = edge.get("protocol")
    parts = [kind]
    if isinstance(protocol, str) and protocol:
        parts.append(f"({label_text(protocol, 24)})")
    tag = edge_tag(edge, control_status)
    parts.append(f"[{tag}]")
    finding_ids = [
        str(fid) for fid in (edge.get("finding_ids") or [])
        if isinstance(fid, str) and fid
    ]
    parts.extend(label_text(fid, 20) for fid in sorted(finding_ids))
    return " ".join(parts)


def zone_label(number: int, name: str) -> str:
    """Numbered trust-zone subgraph title: ``Z<n> - <name>``."""
    return f"Z{number} - {label_text(name or 'Ungrouped', 48)}"


def legend_lines() -> list[str]:
    """The canonical figure legend -- emitted directly below every fenced
    diagram so a style never appears without its key. Kept identical to the
    block ``references/dfd/mermaid-conventions.md`` tells subagents to copy
    under hand-drawn diagrams."""
    return [
        "*Legend: edge tags [OK] enforced, [PART] partial or unpinned, "
        "[UNVER] unverified or unassessed, [ABSENT] absent or disabled. "
        "Edge style: solid green OK, dashed amber PART, dotted gray UNVER, "
        "solid red ABSENT; ==> crosses a trust boundary. Trust zones are "
        "numbered Z<n>; SR-* ids on an edge cite findings on that flow.*",
    ]


# ---------------------------------------------------------------------------
# Marked-figure splicing (report injection)
# ---------------------------------------------------------------------------
# The deterministic renderers (render_dfd.py, render_attack_paths.py,
# render_attack_graph.py) splice their figure between marker comments so
# re-runs -- assembly, remediation passes -- replace rather than duplicate.
# Each carries its own marker pair and heading; the strip-and-splice
# machinery is identical, so it lives here once.


def strip_marked(
    lines: list[str],
    open_re: "re.Pattern[str]",
    close_marker: str,
) -> list[str]:
    """Remove every marked diagram block from ``lines``.

    Drops each line from an ``open_re`` match through the matching
    ``close_marker`` line inclusive (an unclosed block drops to EOF), so a
    renderer's splice is idempotent.
    """
    out: list[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if open_re.match(line):
            skipping = True
            continue
        if skipping:
            if stripped == close_marker:
                skipping = False
            continue
        out.append(line)
    return out


def splice_under_heading(
    lines: list[str],
    heading_match,
    block: list[str],
) -> tuple[list[str], bool]:
    """Insert ``block`` directly under the first line ``heading_match``
    accepts; returns ``(lines, found)`` -- a missing heading leaves the
    report untouched for the caller to report, not hidden."""
    for idx, line in enumerate(lines):
        if heading_match(line):
            return lines[: idx + 1] + block + lines[idx + 1 :], True
    return lines, False


def splice_marked_figure(
    lines: list[str],
    open_re: "re.Pattern[str]",
    heading_re: "re.Pattern[str]",
    open_marker: str,
    close_marker: str,
    figure: list[str] | None,
) -> tuple[list[str], bool]:
    """Strip stale marked blocks, then splice ``figure`` between fresh
    markers under the first ``heading_re`` line. A falsy ``figure`` strips
    without injecting. Returns ``(lines, found)`` -- a missing heading
    leaves the report untouched."""
    stripped = strip_marked(lines, open_re, close_marker)
    for idx, line in enumerate(stripped):
        if not heading_re.match(line):
            continue
        if not figure:
            return stripped, True
        block = ["", open_marker, *figure, close_marker, ""]
        return stripped[: idx + 1] + block + stripped[idx + 1 :], True
    return stripped, False
