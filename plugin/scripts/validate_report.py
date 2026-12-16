#!/usr/bin/env python3
"""Structural validation of an assembled security review report.

Usage
-----
    validate_report.py --report <path> [--findings <path>] [--strict]
                         [--repo <path>]
                         [--discovery-manifest <path>]
                         [--threat-model-manifest <path>]
                         [--arch-graph <path>] [--review-plan <path>]

Exit codes
----------
0   passed (warnings may still be present)
1   failed  -- at least one error
2   could not run (report unreadable)

Scope
-----
Deterministic, mechanical checks only: section presence and order, Mermaid fence
and subgraph balance, findings table shape, ID uniqueness, register/JSON
agreement, universal scoring, citation coverage, required coverage disclosures
(the dependency-vulnerability scope statement and the exec-call telemetry
disclosure in Coverage and Limitations),
and — when the manifests are supplied — upstream manifest consistency.
Manifest checks cover
`security_finding_candidates` shape, `flows[]`/`flows_total` agreement, threat-model
candidate counts (`candidates_processed`/`confirmed`/`rejected`/`unverified`),
`flows_used` bounds, `findings_total` against `findings.json`, and `summary_pointers`
that name headings actually present in the report. Coverage contracts are
checked by key: every active Critical/High/Medium finding is named by a
recommendation or declared in `recommendation_gaps[]`, and every scoped
repo-facts signal in the four dispositioned classes has a
`signal_disposition[]` row keyed `{signal_class, signal_key}` — when that
array exists it replaces the legacy text-level repo-facts reconciliation
for those classes. Authored "N finding(s) left Inferred" / "N citations"
claims are cross-checked against the register and manifest wherever the
mechanical fragments do not already own the statement.

Warnings carry a class + stable fingerprint so
`<repo>/.devin/sec-review/acknowledged-warnings.json` (`--acknowledged-warnings`)
can downgrade a human-reviewed warning to a note — the acknowledged-warning
budget mechanism documented in references/acknowledged-warnings-schema.json.

Phase 9 adds integrity checks that were previously either unchecked or only
"checkable in principle": framework/technique IDs against the bundled corpus,
`defect_class` against the closed vocabulary, `rationale.asset_id` against
`arch-graph.json`, `reachable_by` against the canonical eight actors,
`attack_paths[]` referential integrity, cited line ranges (folding in
`validate_citations.py`'s prose-scanning logic), `arch-graph.json` graph
integrity (dangling edges, unanalysed planned units), and CVE fabrication
(a cited CVE is always an error -- the dependency-advisory subsystem that
could verify one was removed). All of the checks that require an
optional input (`--arch-graph`, `--review-plan`) degrade to a warning,
explaining the gap, when that input is not supplied -- but never downgrade
a genuine violation detected once the input *is* present.

What this cannot check is whether a citation actually supports its claim, or
whether an attack-path chain holds together end-to-end. That needs a reading
pass and is the job of report-qa-subagent. The two layers are complementary:
this one proves every register row has a likelihood value and every reference
resolves; only the reading pass can tell that the cited line says what the
report claims.

Standard library only. No third-party dependencies.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# Same-directory plugin script import, consistent with the
# merge_threat_model.py -> findings_state.py precedent already established in
# this codebase: reuse validate_citations.py's reference-checking logic rather
# than duplicating it.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_citations  # noqa: E402
import render_attack_paths  # noqa: E402  (marker constants shared with the injector)
import render_dfd  # noqa: E402  (projection replay for the rendered-edge gate)
import render_attack_graph  # noqa: E402  (union-model replay for the same gate)
import report_integrity  # noqa: E402  (mojibake + boundary/flow count helpers)
from aggregate_threat_groups import _control_finding_overlaps  # noqa: E402
from remap_pending_ids import PENDING_RE  # noqa: E402

REQUIRED_SECTIONS = [
    "Executive Summary",
    "Scope and Context",
    "Architecture Discovery",
    "Data Flow Diagrams",
    "Threat Model",
    "Findings Register",
    "So What? — Recommendations",
    "Appendix",
]

EXPECTED_COLUMNS = [
    "ID", "Status", "Component", "Category", "Defect Class", "Actor", "Finding",
    "Narrative", "Evidence", "L", "I", "Risk", "Mitigation", "Effort",
]

# Phase 9 demotion: this list previously mixed two different complaints --
# verbosity/register ("robust", "comprehensive") and genuine misleadingness
# (a construction that obscures what is actually known). Only the latter
# belongs in a QA *gate*, because failing a report for tone fights the
# senior-SME register the style rules in the agent profiles and skill
# instructions now ask for. "best practice",
# "industry-standard", "well-architected", "robust", "comprehensive",
# "leverages", "state-of-the-art" and "cutting-edge" are style complaints --
# they say nothing false, they are just vague filler. "robust", "comprehensive",
# "leverages", "best practice" and "well-architected" are already named in
# agent and skill style rules; "industry-standard", "state-of-the-art" and
# "cutting-edge" are not currently listed there -- adding them is register
# guidance, not a QA-gate change, so it is left for a separate style pass
# rather than folded into this one. None of the seven are enforced as a hard
# gate failure here any more. "may potentially" is kept: it is a redundant
# double-hedge that actively obscures how certain the author is (is it "may"
# or is it "potentially"?), which is a truth-adjacent defect, not a register
# one -- a reader cannot tell whether this is an inferred claim or a
# confirmed one hedged out of caution.
BANNED_PHRASES = [
    "may potentially",
]

CITATION_RE = re.compile(r"`[^`\n]+?\.[A-Za-z0-9]{1,10}(?::\d+(?:-\d+)?|#[\w.\-\[\]]+)?`")
LINE_CITATION_RE = re.compile(r"`[^`\n]+?:\d+(?:-\d+)?`|`[^`\n]+?#[\w.\-\[\]]+`")
LIKELIHOOD_RE = re.compile(r"\b(Low|Medium|High)\b")
RATING_RE = re.compile(r"\b(Low|Medium|High|Critical)\b")
ID_IN_TABLE_RE = re.compile(r"^\|\s*`?(SR-[0-9a-zA-Z][0-9a-zA-Z\-]*)`?\s*\|")
# C0 control characters (except tab, LF, CR) are never valid in a report and
# usually indicate a model-generation artifact (e.g. \x07, \x0b, \x0c).
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Same detection scripts/group_components.py's _has_test_marker() uses, so the
# report validator and the component-grouping script agree on what counts as
# test-only.
TEST_MARKER_RE = re.compile(r"\b(tests?|testing|specs?|fixtures?|mocks?)\b", re.IGNORECASE)
RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unrated": 4}

# Canonical per-flow property checklist (references/dfd/flow-property-checklist.md).
# Every flows[] entry in a security category must have all eight dispositioned.
FLOW_CHECK_PROPERTIES = [
    "flow-state-bound-to-initiator",
    "atomic-single-use",
    "server-side-expiry",
    "sibling-revocation",
    "redirect-allowlist",
    "secret-in-url",
    "destination-scheme-constraint",
    "unauth-initiation-bounds",
]
# Flow categories that carry the multi-step security semantics the checklist
# exists for. Matched case-insensitively, allowing "(inbound)" suffixes.
SECURITY_FLOW_CATEGORIES = {
    "authentication", "authorization", "webhooks", "webhooks (inbound)",
    "tenant lifecycle",
}
FLOW_CHECK_DISPOSITIONS = {"verified", "violated", "not-applicable", "not-checked"}

# Canonical disclosure paragraphs (OUT-16): each is emitted exactly once.
# Anchors are the same `**X.**` line-leads finalize_report.py refreshes
# idempotently -- the Detection coverage prefix covers the (heuristic) /
# (schema-verified) / (mixed) variants, which are the same paragraph.
CANONICAL_DISCLOSURE_ANCHORS = (
    "**Detection coverage (",
    "**Repository coverage facts.**",
    "**Exec-call telemetry.**",
    "**Control assurance.**",
    "**Defect-family sweep.**",
    "**Flow property checklist.**",
)

# The 3x3 L x I matrix from references/risk-matrix.md -- the validator
# recomputes every finding's cell rather than trusting the authored rating.
RISK_MATRIX = {
    ("High", "Low"): "Medium", ("High", "Medium"): "High", ("High", "High"): "Critical",
    ("Medium", "Low"): "Low", ("Medium", "Medium"): "Medium", ("Medium", "High"): "High",
    ("Low", "Low"): "Low", ("Low", "Medium"): "Low", ("Low", "High"): "Medium",
}
# Only flags absolute paths that carry a citation suffix (:line or #key). A bare
# absolute path is normally legitimate metadata -- the reviewed repository path in
# the header, or an artifact location in the Appendix -- and flagging those
# produced false positives that trained readers to ignore the warning.
ABSOLUTE_PATH_RE = re.compile(
    r"`(?:[A-Za-z]:[\\/]|/(?:home|Users|mnt|var|opt)/)[^`\n]*"
    r"(?::\d+(?:-\d+)?|#[\w.\-\[\]]+)`"
)

# --- Mermaid structural lint (spec #88 item 13) ------------------------------
# Marked-figure regions: the deterministic renderers' splice markers. Non-ASCII
# inside one is an error (those labels are mermaid_grammar.label_text output)
# instead of the authored-block warning.
_GENERATED_OPEN_RE = re.compile(
    r"^\s*<!--\s*(?:arch-graph-diagram|attack-graph-diagram"
    r"|attack-path-diagram:[^>]*?)\s*-->\s*$"
)
_GENERATED_CLOSE_RE = re.compile(
    r"^\s*<!--\s*/(?:arch-graph-diagram|attack-graph-diagram"
    r"|attack-path-diagram)\s*-->\s*$"
)
# First-statement diagram types Mermaid knows how to render -- an
# unrecognised first statement means the fence will not render as a
# diagram at all (mermaid's own error marker is the only output).
_MERMAID_TYPE_RE = re.compile(
    r"^(flowchart|graph|sequenceDiagram|classDiagram|stateDiagram(?:-v2)?|"
    r"erDiagram|gantt|pie|journey|gitGraph|mindmap|timeline|quadrantChart|"
    r"requirementDiagram|C4\w+|sankey(?:-beta)?|xychart-beta|block(?:-beta)?|"
    r"packet-beta|kanban|architecture-beta|zenuml|userJourney)\b"
)
# Edge/arrow shapes for counting drawn edges (flowchart) and messages
# (sequenceDiagram). Each arrow occurrence is one `linkStyle` index /
# one message.
_FLOWCHART_ARROW_RE = re.compile(
    r"={2,}>|-{2,}[xo>]|-\.->|-{2,}(?![-\w])"
)
_SEQ_ARROW_RE = re.compile(r"<<--?>>|--?>>|--?x|--?\)|->")

# Finding id on every non-OK edge (the mermaid_grammar.edge_label contract):
# a [PART]/[ABSENT] tag on a deterministic marked figure must name the
# SR-*/AP-* finding whose defect the classification evidences. UNVER edges
# are exempt -- an uncited traversal is *what makes* the edge unverified --
# and [OK] edges need no cite. Warn-level: an uncited non-OK edge is a
# linkage gap to fix, not a render failure.
_EDGE_LABEL_PIPE_RE = re.compile(r"\|([^|\n]*)\|")
_NONOK_TAG_RE = re.compile(r"\[(PART|ABSENT)\]")
_EDGE_FINDING_ID_RE = re.compile(r"\b(?:SR|AP)-[0-9a-zA-Z][0-9a-zA-Z-]*")


def _strip_markdown(cell: str) -> str:
    """Normalize a table cell for a content-equality comparison.

    Strips bold/code markers and collapses whitespace so `**Title.**` and
    `Title.` compare equal -- used to catch a 'Narrative' cell that just
    repeats 'Finding' in different formatting rather than adding architectural
    context.
    """
    stripped = re.sub(r"[*`]", "", cell)
    return re.sub(r"\s+", " ", stripped).strip().lower()


class Report:
    def __init__(self, text: str):
        self.text = text
        self.lines = text.splitlines()
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.notes: list[str] = []
        # Parallel to `warnings`: the warning class + optional stable key
        # each warning was emitted under, for the acknowledged-warnings
        # mechanism (D17). A record with `key=None` fingerprints by text
        # hash; a keyed record fingerprints by its stable key, which
        # survives text drift (reworded messages, reordered lists).
        self._warning_records: list[dict] = []

    def error(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str, cls: str | None = None, key: str | None = None) -> None:
        self.warnings.append(msg)
        self._warning_records.append(
            {"class": cls or "general", "key": key, "text": msg})

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    # ---- checks --------------------------------------------------------
    def check_sections(self) -> None:
        found = []
        for i, line in enumerate(self.lines, 1):
            m = re.match(r"^##\s+(.+?)\s*$", line)
            if m:
                found.append((m.group(1).strip(), i))

        names = [n for n, _ in found]
        for required in REQUIRED_SECTIONS:
            if required not in names:
                self.error(f"missing required section: '## {required}'")

        present = [n for n in names if n in REQUIRED_SECTIONS]
        expected_order = [s for s in REQUIRED_SECTIONS if s in present]
        if present != expected_order:
            self.error(
                "sections are out of the required order.\n"
                f"    expected: {' -> '.join(expected_order)}\n"
                f"    found:    {' -> '.join(present)}"
            )

        # Any top-level heading may appear only once.
        seen = {}
        for name, line_no in found:
            if name in seen:
                self.error(
                    f"duplicate top-level heading '## {name}' at lines "
                    f"{seen[name]} and {line_no}. Multi-group output must be "
                    f"merged into a single section, not concatenated verbatim."
                )
            else:
                seen[name] = line_no

    @staticmethod
    def _split_md_row(line: str) -> list[str]:
        """Split a Markdown table row into cells -- delegates to
        ``report_integrity.split_md_row``, the single implementation shared
        with ``finalize_report.py`` so a row the finalizer counts as
        well-formed is scored identically here."""
        return report_integrity.split_md_row(line)

    def check_table_column_counts(self) -> None:
        """Every Markdown table must have the same number of columns in its
        header row, delimiter row, and every data row. A delimiter with more or
        fewer cells than the header is a silent table-render defect: most
        renderers append empty columns or shift the whole register, making the
        report hard to read. This applies to every table in the report, not just
        the Findings Register.
        """
        delim_re = re.compile(r"^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$")
        lines = self.lines
        n = len(lines)
        i = 0
        while i < n:
            if (
                i + 1 < n
                and lines[i].strip().startswith("|")
                and delim_re.match(lines[i + 1].strip())
            ):
                j = i + 2
                while j < n and lines[j].strip().startswith("|"):
                    j += 1
                rows = lines[i:j]
                counts = []
                for row in rows:
                    counts.append(len(self._split_md_row(row)))
                if len(set(counts)) != 1:
                    self.error(
                        f"line {i + 1}: Markdown table has inconsistent column counts "
                        f"(header={counts[0]}, delimiter={counts[1]}, "
                        f"data={counts[2:]}). The table will not render correctly."
                    )
                i = j
            else:
                i += 1

    def check_table_well_formed(self) -> None:
        """A Markdown table that is not one contiguous, well-formed block does
        not render as a table at all -- worse than the wrong-format defect
        that the contract's own checks catch, because the table markup is
        present but broken, not merely absent. Two concrete failure modes
        found by reading a real generated report end to end:

        1. The delimiter row fused onto the same physical line as the first
           data row (`|---|---|---|| Surface | ... |`, no newline between
           them) -- the parser never sees a delimiter row on its own line.
        2. A blank line splitting one table into two blocks mid-way through,
           where the second block has no header/delimiter row of its own and
           is therefore not a table at all in most renderers, just literal
           pipe-delimited text.

        Applies to every table in the report, not just the two with their own
        dedicated column checks -- this defect is about Markdown mechanics,
        not about any one section's content.
        """
        lines = self.lines
        n = len(lines)

        fused_re = re.compile(r"(?:\|\s*:?-{2,}:?\s*){2,}\|\|")
        for i, line in enumerate(lines, 1):
            if fused_re.search(line):
                self.error(
                    f"line {i}: a table delimiter row is fused with the next row on the same "
                    "line (no newline between '|---|' and the following '|') -- the table will "
                    "not render; each row needs its own line"
                )

        delim_re = re.compile(r"^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$")
        i = 0
        while i < n:
            if lines[i].strip().startswith("|") and i + 1 < n and delim_re.match(lines[i + 1].strip()):
                j = i + 2
                while j < n and lines[j].strip().startswith("|"):
                    j += 1
                if j < n and lines[j].strip() == "":
                    k = j + 1
                    if k < n and lines[k].strip().startswith("|"):
                        is_new_table = k + 1 < n and delim_re.match(lines[k + 1].strip())
                        if not is_new_table:
                            self.error(
                                f"line {j + 1}: a blank line splits a Markdown table in two -- rows "
                                f"resume at line {k + 1} with no header/delimiter row of their own "
                                "and will not render as a table"
                            )
                i = j
            else:
                i += 1

    def check_mermaid(self) -> None:
        fences = [i for i, l in enumerate(self.lines, 1) if l.strip().startswith("```")]
        opens = [i for i, l in enumerate(self.lines, 1) if l.strip().startswith("```mermaid")]
        if len(fences) % 2 != 0:
            self.error(
                f"unbalanced code fences: {len(fences)} found (odd number). "
                "An unclosed fence renders the rest of the report as raw text."
            )

        # Per-block checks: `end` balance against every block-opening keyword
        # (subgraph in flowcharts; loop/alt/opt/par/rect/critical/break/box in
        # sequenceDiagram -- counting only 'subgraph' read a legal `loop..end`
        # pair as unbalanced), `;` outside quotes (it terminates a Mermaid
        # statement, so a semicolon inside message text or a label renders a
        # syntax wall instead of a diagram -- the defect a real run shipped),
        # a recognised diagram-type declaration on the first statement, a
        # non-empty body, `linkStyle` indices inside the drawn-edge range,
        # `autonumber` on sequence diagrams carrying 3+ messages, and
        # non-ASCII content -- counted per block; an *error* inside a
        # deterministic marked figure (arch-graph-diagram / attack-graph-
        # diagram / attack-path-diagram: those labels are sanitizer output,
        # so a non-ASCII glyph means the sanitizer regressed) and a warning
        # on authored blocks.
        in_block, start, depth = False, 0, 0
        in_generated = False
        diagram_type = None
        for i, line in enumerate(self.lines, 1):
            s = line.strip()
            if _GENERATED_OPEN_RE.match(line):
                in_generated = True
                continue
            if _GENERATED_CLOSE_RE.match(line):
                in_generated = False
                continue
            if s.startswith("```mermaid"):
                in_block, start, depth = True, i, 0
                block_generated = in_generated
                diagram_type, type_recognised = None, False
                block_statements = 0
                nonascii_lines = 0
                linkstyle_idx: list[int] = []
                edge_arrows = 0
                seq_messages = 0
                seq_autonumber = False
                frontmatter = False
                continue
            if in_block and s.startswith("```"):
                if depth != 0:
                    self.error(
                        f"mermaid block at line {start}: {depth} unclosed "
                        "block(s) ('subgraph', 'loop', 'alt', ...) -- the "
                        "diagram will not render"
                    )
                if block_statements == 0:
                    self.error(
                        f"mermaid block at line {start} is empty -- no "
                        "statements, nothing renders"
                    )
                elif not type_recognised:
                    self.error(
                        f"mermaid block at line {start}: first statement is "
                        "not a recognised diagram-type declaration "
                        "(flowchart/graph/sequenceDiagram/...) -- the block "
                        "will not render as a diagram"
                    )
                if seq_messages >= 3 and not seq_autonumber:
                    self.warn(
                        f"mermaid block at line {start}: sequenceDiagram "
                        f"carries {seq_messages} messages without "
                        "'autonumber' -- the conventions doc requires it on "
                        "flows of 3+ ordered messages "
                        "(references/dfd/mermaid-conventions.md)"
                    )
                for idx in linkstyle_idx:
                    if idx >= edge_arrows:
                        self.error(
                            f"mermaid block at line {start}: linkStyle {idx} "
                            f"but the block draws only {edge_arrows} edge(s) "
                            "-- index out of range"
                        )
                if nonascii_lines:
                    msg = (
                        f"mermaid block at line {start} contains "
                        f"{nonascii_lines} non-ASCII line(s) -- renderer "
                        "support varies; prefer ASCII in labels and edge "
                        "text (references/dfd/mermaid-conventions.md)"
                    )
                    if block_generated:
                        self.error(
                            msg + " -- this figure is generated, so "
                            "non-ASCII means the label sanitizer regressed"
                        )
                    else:
                        self.warn(msg)
                in_block = False
                continue
            if in_block:
                if frontmatter:
                    if s == "---":
                        frontmatter = False
                    continue
                if block_statements == 0 and s == "---":
                    # Mermaid frontmatter (`---\ntitle: T\n---`) is legal
                    # before the diagram-type declaration -- skip it rather
                    # than reading it as an untyped block.
                    frontmatter = True
                    continue
                if not s or s.startswith("%%"):
                    continue
                block_statements += 1
                if diagram_type is None:
                    tm = _MERMAID_TYPE_RE.match(s)
                    type_recognised = tm is not None
                    if s.startswith("sequenceDiagram"):
                        diagram_type = "sequence"
                    elif tm and re.match(r"^(flowchart|graph)\b", s):
                        diagram_type = "flowchart"
                    else:
                        diagram_type = "other"
                if s == "autonumber" or s.startswith("autonumber "):
                    seq_autonumber = True
                dequoted = re.sub(r'"[^"\n]*"', '""', s)
                if re.match(r"^(subgraph|loop|opt|alt|par|rect|critical|break|box)\b", s):
                    depth += 1
                elif s == "end":
                    depth -= 1
                    if depth < 0:
                        self.error(
                            f"mermaid block at line {start}: 'end' without a "
                            "matching block opener ('subgraph', 'loop', "
                            f"'alt', ...) at line {i}"
                        )
                        depth = 0
                if ";" in dequoted and not s.startswith("%%"):
                    kind = "sequence-diagram" if diagram_type == "sequence" else "mermaid"
                    self.error(
                        f"line {i}: {kind} line carries ';' outside quotes -- a "
                        "semicolon terminates the statement, so text after it "
                        "parses as a new (usually invalid) statement and the "
                        "diagram fails to render. Write one statement per line "
                        "and keep ';' inside quoted labels only "
                        "(references/dfd/mermaid-conventions.md)"
                    )
                # Edge/link accounting for linkStyle bounds and sequence
                # autonumber -- structural keywords and style statements
                # never carry an arrow.
                if s.startswith("linkStyle"):
                    lm = re.match(r"linkStyle\s+(\d+)\b", s)
                    if lm:
                        linkstyle_idx.append(int(lm.group(1)))
                elif not re.match(
                    r"^(classDef|class|style|click|direction|accTitle|accDescr)\b", s
                ):
                    if diagram_type == "sequence":
                        seq_messages += len(_SEQ_ARROW_RE.findall(dequoted))
                    else:
                        edge_arrows += len(_FLOWCHART_ARROW_RE.findall(dequoted))
                if any(ord(c) > 127 for c in s):
                    nonascii_lines += 1
                # Finding id on every non-OK edge -- deterministic figures
                # only. A [PART]/[ABSENT] tag must name the SR-*/AP-* finding
                # it evidences; UNVER legitimately carries no id (uncited is
                # what makes it UNVER). Warn-level, per the grammar contract.
                if block_generated:
                    for edge_text in _EDGE_LABEL_PIPE_RE.findall(s):
                        tag_m = _NONOK_TAG_RE.search(edge_text)
                        if tag_m and not _EDGE_FINDING_ID_RE.search(edge_text):
                            self.warn(
                                f"line {i}: [{tag_m.group(1)}] edge in a "
                                "generated figure names no SR-*/AP-* "
                                "finding id -- the grammar requires a "
                                "finding id on every non-OK edge so the "
                                "drawing carries the register linkage "
                                "(references/dfd/mermaid-conventions.md)"
                            )
                # Unquoted punctuation in labels is the most common render failure
                for label in re.findall(r"\[([^\]\n]*)\]", s):
                    if label and not label.startswith(('"', "(", "/", "\\", "[")):
                        if any(c in label for c in "(),:"):
                            self.warn(
                                f"line {i}: mermaid label [{label}] contains "
                                f"unquoted punctuation and may fail to parse -- "
                                f'use ["{label}"]'
                            )

                # Invalid shape delimiter: a slash and backslash immediately
                # adjacent at the bracket is never a real Mermaid shape token
                # (the parallelogram is `[/text/]`, not `[\/text\/]`) -- a
                # subagent "escaping" the shape delimiter itself, rather than
                # only punctuation inside the quoted label, breaks the whole
                # fence rather than degrading gracefully.
                if re.search(r"\[\s*\\/|/\s*\\\]|\[\s*/\\|\\\s*/\]", s):
                    self.error(
                        f"line {i}: mermaid shape delimiter mixes '/' and '\\\\' "
                        f"(e.g. '[\\\\/...\\\\/]') -- not a valid Mermaid shape; the "
                        f"queue/topic shape is '[/\"...\"/]' with no extra escaping "
                        f"(references/dfd/mermaid-conventions.md)"
                    )

                # Invalid shape delimiter: a parenthesis immediately inside a
                # slash delimiter is not a real Mermaid shape either -- e.g.
                # `broker[/("RabbitMQ and SQS")/]` combines the queue
                # delimiter (`[/ ... /]`) with the stadium delimiter
                # (`("...")`) inside it. This is the same defect class as the
                # backslash/slash check above (a subagent inventing a
                # delimiter combination that is not in the shape vocabulary),
                # found independently in a later real run with parentheses
                # instead of a backslash, which the check above does not
                # cover since it looks only for '/' and '\\' adjacency.
                if re.search(r"\[\s*/\s*\(|\)\s*/\s*\]", s):
                    self.error(
                        f"line {i}: mermaid shape delimiter combines '[/' or '/]' with '(' or ')' "
                        f"-- not a valid Mermaid shape; the queue/topic shape is '[/\"...\"/]' with "
                        f"nothing else inside the delimiters (references/dfd/mermaid-conventions.md)"
                    )
        if in_block:
            self.error(f"mermaid block opened at line {start} is never closed")

        if not opens:
            self.warn("no mermaid diagrams found -- the contract requires them")

    def find_findings_table(self):
        """Return (header_line_no, header_cells, data_rows) for the Active Findings register table."""
        for i, line in enumerate(self.lines, 1):
            if not line.strip().startswith("|"):
                continue
            cells = [c.strip() for c in self._split_md_row(line)]
            if cells != EXPECTED_COLUMNS:
                continue
            rows = []
            j = i + 1
            if j <= len(self.lines) and set(self.lines[j - 1].replace("|", "").strip()) <= set("-: "):
                j += 1
            while j <= len(self.lines) and self.lines[j - 1].strip().startswith("|"):
                rows.append((j, self.lines[j - 1]))
                j += 1
            return i, cells, rows
        return None, None, None

    def check_findings_table(self) -> list[str]:
        header_no, cells, rows = self.find_findings_table()
        if header_no is None:
            self.warn(
                "no findings register table located. If the review genuinely "
                "produced no findings, state that explicitly in the register section."
            )
            return []

        if cells != EXPECTED_COLUMNS:
            self.error(
                f"findings register columns do not match the template "
                f"(line {header_no}).\n"
                f"    expected: {' | '.join(EXPECTED_COLUMNS)}\n"
                f"    found:    {' | '.join(cells)}"
            )

        ids, seen = [], {}
        idx = {name: k for k, name in enumerate(EXPECTED_COLUMNS)}
        for line_no, row in rows:
            values = [c.strip() for c in self._split_md_row(row)]
            m = ID_IN_TABLE_RE.match(row.strip())
            if not m:
                continue
            fid = m.group(1)
            ids.append(fid)
            if fid in seen:
                self.error(
                    f"duplicate finding ID {fid} at lines {seen[fid]} and {line_no} "
                    "-- IDs must be unique for baseline tracking to work"
                )
            seen[fid] = line_no

            if fid.upper().startswith("SR-PENDING"):
                self.error(
                    f"line {line_no}: finding {fid} still has a placeholder ID. "
                    "Run findings_state.py to assign stable IDs"
                )

            if len(values) != len(EXPECTED_COLUMNS):
                self.error(
                    f"line {line_no}: finding {fid} has {len(values)} columns, "
                    f"expected {len(EXPECTED_COLUMNS)}"
                )
                continue

            lik, imp = values[idx["L"]], values[idx["I"]]
            risk = values[idx["Risk"]]
            if not LIKELIHOOD_RE.search(lik):
                self.error(
                    f"line {line_no}: finding {fid} has no valid likelihood "
                    f"(got '{lik}') -- the contract requires every finding be scored"
                )
            if not LIKELIHOOD_RE.search(imp):
                self.error(
                    f"line {line_no}: finding {fid} has no valid impact "
                    f"(got '{imp}') -- the contract requires every finding be scored"
                )
            if not RATING_RE.search(risk):
                self.error(f"line {line_no}: finding {fid} has no valid risk rating (got '{risk}')")

            # Matrix consistency: recompute the rating cell, not just the
            # Critical corner -- a Medium x Medium rated High passed silently
            # until the full 3x3 was enforced.
            lm, im = LIKELIHOOD_RE.search(lik), LIKELIHOOD_RE.search(imp)
            if lm and im:
                expected = RISK_MATRIX.get((lm.group(1), im.group(1)))
                rm = RATING_RE.search(risk)
                if rm and expected and rm.group(1) != expected:
                    self.error(
                        f"line {line_no}: finding {fid} is rated {rm.group(1)} but scored "
                        f"{lm.group(1)} x {im.group(1)} which is {expected} on the "
                        "matrix (references/risk-matrix.md) -- if a modifier applies, "
                        "it must change L or I, not bypass the matrix cell"
                    )

            if not values[idx["Evidence"]].strip():
                self.error(
                    f"line {line_no}: finding {fid} has no evidence reference "
                    "-- the contract requires a citation for every claim"
                )
            finding_cell = values[idx["Finding"]]
            narrative_cell = values[idx["Narrative"]] if "Narrative" in idx else ""
            if finding_cell and "<br/>" in finding_cell:
                self.warn(
                    f"line {line_no}: finding {fid}'s 'Finding' cell still contains '<br/>' -- "
                    "'Finding' is a bare title; the narrative belongs in the 'Narrative' column "
                    "instead (references/report-template.md)"
                )
            if not narrative_cell.strip():
                self.warn(
                    f"line {line_no}: finding {fid} has an empty 'Narrative' cell. Since '### "
                    "Threat Narrative by Component' was retired, this is the only place the "
                    "finding's architectural context is rendered (references/report-template.md)"
                )
            elif _strip_markdown(narrative_cell) == _strip_markdown(finding_cell):
                self.warn(
                    f"line {line_no}: finding {fid}'s 'Narrative' cell just restates 'Finding' -- "
                    "it should explain what the issue is and why it matters, not repeat the title"
                )
            if not values[idx["Effort"]].strip():
                self.warn(f"line {line_no}: finding {fid} has no effort estimate")
            if not values[idx["Status"]].strip():
                self.warn(f"line {line_no}: finding {fid} has no delta status")
            if not values[idx["Mitigation"]].strip():
                self.warn(
                    f"line {line_no}: finding {fid} has an empty 'Mitigation' cell -- "
                    "the mitigation is the required carrier of detection guidance "
                    "(a concrete detection signal, or an explicit 'no detection "
                    "surface applies' with justification; references/evidence-rules.md), "
                    "so an empty cell cannot satisfy it"
                )

        # Register must be sorted by risk, highest first.
        seen_ranks = []
        for line_no, row in rows:
            values = [c.strip() for c in self._split_md_row(row)]
            if len(values) != len(EXPECTED_COLUMNS):
                continue
            risk_raw = values[idx["Risk"]]
            risk_clean = re.sub(r"\*+", "", risk_raw).strip()
            seen_ranks.append((RISK_ORDER.get(risk_clean, 99), line_no, risk_raw))
        for i in range(1, len(seen_ranks)):
            if seen_ranks[i][0] < seen_ranks[i - 1][0]:
                self.error(
                    f"findings register is not sorted by risk at lines "
                    f"{seen_ranks[i - 1][1]} ({seen_ranks[i - 1][2]}) and "
                    f"{seen_ranks[i][1]} ({seen_ranks[i][2]}). "
                    f"Expected order: Critical -> High -> Medium -> Low -> Unrated."
                )
                break

        return ids

    def check_citations(self) -> None:
        # Phase 9: the citation-density ratio (citations / substantive sentences)
        # is removed. It penalised correctly terse, well-evidenced prose exactly
        # as much as vague, under-cited prose, and fought the senior-SME register
        # guidance to be concise. What is actually checkable -- whether a specific
        # claim has a citation -- is judgment work for report-qa-subagent, not a
        # ratio a script can compute honestly.
        for match in ABSOLUTE_PATH_RE.findall(self.text):
            self.warn(
                f"absolute path in citation {match} -- citations must be "
                "repository-relative so other readers can resolve them"
            )

    def check_banned_phrases(self) -> None:
        lowered = self.text.lower()
        for phrase in BANNED_PHRASES:
            for m in re.finditer(re.escape(phrase), lowered):
                line_no = lowered.count("\n", 0, m.start()) + 1
                self.warn(
                    f"line {line_no}: banned phrase '{phrase}' "
                    "(references/evidence-rules.md) -- name the specific "
                    "mechanism instead"
                )
                break  # one report per phrase is enough

    def check_qa_section(self) -> None:
        if "Outstanding QA Defects" not in self.text:
            self.warn(
                "Appendix has no 'Outstanding QA Defects' subsection. The contract "
                "requires the QA outcome be stated, even when the gate passed clean."
            )

    def check_dependency_scope_disclosure(self) -> None:
        """Coverage and Limitations must disclose the dependency-vulnerability
        scope boundary (ROADMAP W1.3).

        "No dependency findings" must never read as "no vulnerable
        dependencies": every report states that dependency-vulnerability
        assessment is out of scope (the deprecated
        `reachable-vulnerable-dependency` / `known-exploited-dependency`
        classes — the plugin performs no advisory lookups), that the
        third-party package inventory is captured in `arch-graph.json`, and
        that the SBOM export plus a downstream scanner is the intended path.
        Same severity class as `check_previous_missing_disclosure`: a
        required disclosure whose absence actively misleads a reader.
        """
        section = self._subsection_text("Coverage and Limitations")
        if not section.strip():
            self.error(
                "Appendix has no '### Coverage and Limitations' subsection -- "
                "the contract requires coverage limitations to be disclosed there, "
                "including the dependency-vulnerability scope statement"
            )
            return
        lowered = section.lower()
        elements = {
            "dependency-vulnerability scope statement": bool(
                re.search(r"dependenc", lowered)
                and re.search(r"vulnerab|cve|advisor|kev|exploit", lowered)
                and re.search(
                    r"out of scope|not (?:in )?scope|not assessed|"
                    r"not covered|not evaluated|not performed|not checked|"
                    r"not tested|not scanned|no advisory|without (?:an )?"
                    r"advisory|outside (?:the )?scope|beyond (?:the )?scope|"
                    r"does not|cannot|can't|won't|omits?",
                    lowered,
                )
            ),
            "package-inventory capture in arch-graph.json": bool(
                re.search(r"arch-graph|architecture graph|package_coordinates",
                          lowered)
                or (
                    re.search(r"package", lowered)
                    and re.search(r"inventor", lowered)
                )
            ),
            "SBOM/downstream-scanner intended path": bool(
                re.search(
                    r"sbom|cyclonedx|scanner|downstream|export_sbom|"
                    r"vulnerability scan",
                    lowered,
                )
            ),
        }
        missing = [name for name, present in elements.items() if not present]
        if missing:
            self.error(
                "Coverage and Limitations does not carry the "
                "dependency-vulnerability disclosure -- missing element(s): "
                + ", ".join(missing)
                + ". Every report must state that dependency-vulnerability "
                "assessment is out of scope (the deprecated "
                "reachable-vulnerable-dependency / known-exploited-dependency "
                "classes; no advisory feed), that the package "
                "inventory is captured in arch-graph.json, and that the SBOM "
                "export plus a downstream scanner is the intended path"
            )

    def check_exec_telemetry_disclosure(self) -> None:
        """Coverage and Limitations must disclose the session's exec-call
        telemetry (ticket #10 / ROADMAP W3.2).

        Every report states how many ``exec`` tool calls the review session
        made — or says plainly that the count is unavailable on this
        surface — and states the guardrail boundary: exec calls are counted
        and disclosed, never blocked; writes are guarded, while target-code
        execution remains instruction-bound, not mechanically enforced. The
        count is inserted mechanically by ``finalize_report.py``; a missing
        or hand-written disclosure fails here.
        """
        section = self._subsection_text("Coverage and Limitations")
        if not section.strip():
            self.error(
                "Appendix has no '### Coverage and Limitations' subsection -- "
                "the contract requires coverage limitations to be disclosed there, "
                "including the exec-call telemetry statement"
            )
            return
        lowered = section.lower()
        elements = {
            "exec calls named as the counted surface": bool(
                re.search(r"\bexec\b", lowered)
            ),
            "exec-call count or explicit unavailable state": bool(
                re.search(
                    r"\b\d[\d,]*\b[^\n]{0,120}\bexec\b|"
                    r"\bexec\b[^\n]{0,120}\b\d[\d,]*\b",
                    lowered,
                )
                or re.search(
                    r"unavailable|not available|unknown|cannot be (?:counted|"
                    r"determined|measured|reported)|no (?:exec[- ]call )?count|"
                    r"not (?:delivered|exposed|reported|enforced)",
                    lowered,
                )
            ),
            "disclose-only / instruction-bound boundary note": bool(
                re.search(
                    r"never blocked|not mechanically enforced|"
                    r"instruction-bound|disclosed only|counted and disclosed|"
                    r"counted-and-disclosed|no enforcement|does not block|"
                    r"not enforced",
                    lowered,
                )
            ),
        }
        missing = [name for name, present in elements.items() if not present]
        if missing:
            self.error(
                "Coverage and Limitations does not carry the exec-call "
                "telemetry disclosure -- missing element(s): "
                + ", ".join(missing)
                + ". Every report must state how many exec tool calls the "
                "review session made, or explicitly that the count is "
                "unavailable on this surface, and must state that exec "
                "calls are counted and disclosed only -- writes are "
                "guarded, while target-code execution remains "
                "instruction-bound, not mechanically enforced"
            )

    def check_inference_labels(self) -> None:
        hedges = re.findall(
            r"(?i)\b(?:probably|presumably|it seems|appears to|likely that|may be|might be)\b",
            self.text,
        )
        labels = len(re.findall(r"Inferred, not confirmed", self.text))
        if len(hedges) > 5 and labels == 0:
            self.warn(
                f"{len(hedges)} hedging expressions but no 'Inferred, not "
                "confirmed' labels. Speculative claims must be labeled"
            )

    def check_control_characters(self) -> None:
        """C0 control characters (other than tab, LF, CR) have no place in a
        Markdown report. They usually appear when the model emits a byte like
        \x07, \x0b or \x0c in place of the first character of a filename or
        citation. Flag every occurrence with its line and a readable escape.

        We split on '\n' explicitly here, because str.splitlines() treats \x0b
        and \x0c as line separators and would silently drop the very bytes we
        are trying to detect.
        """
        for i, line in enumerate(self.text.split("\n"), 1):
            for match in CONTROL_CHAR_RE.finditer(line):
                ch = match.group(0)
                escaped = f"\\x{ord(ch):02x}"
                # Show a short context so a reader can find the corruption.
                start = max(0, match.start() - 15)
                end = min(len(line), match.end() + 15)
                context = line[start:end].replace("\t", " ")
                self.error(
                    f"line {i}: report contains control character {escaped} "
                    f"('{context}'). This normally means a filename or citation "
                    "was corrupted during section generation."
                )

    def check_pending_ids(self) -> None:
        """No `SR-PENDING-*`/`AP-PENDING-*` placeholder may reach the shipped
        report.

        The register-table check only scans the ID column; placeholders also
        leak through late-merged manifest records (`flow_checks[]`,
        `sweep_disposition[]`), attack-path headings, and section prose —
        each rendering a reference a reader cannot follow to a stable
        artifact. Scan the whole report and name every distinct placeholder
        once, with its first line.
        """
        seen: dict[str, int] = {}
        for i, line in enumerate(self.text.split("\n"), 1):
            for m in PENDING_RE.finditer(line):
                pid = m.group(0)
                if pid in seen:
                    continue
                seen[pid] = i
                self.error(
                    f"line {i}: report still carries placeholder ID {pid} "
                    "-- pending IDs must be remapped to stable IDs before "
                    "publication (remap_pending_ids.py over the records that "
                    "carry it)")
                if len(seen) >= 10:
                    return

    def check_mojibake(self) -> None:
        """No utf-8-misread-as-cp1252 residue (the ``â€``-family) may reach
        the shipped report (ticket #71).

        ``persist_subagent_output.py``, ``assemble_report.normalise`` and
        ``finalize_report._repair_workdir_prose`` repair what is provably
        corrupted; a sequence that survives here is either unrecoverable or
        leaked through a path no repair seam covered -- both are gate
        failures, not style. Legitimate non-ASCII prose never matches the
        lead+continuation signature.
        """
        flagged = 0
        for i, line in enumerate(self.text.split("\n"), 1):
            m = report_integrity.MOJIBAKE_RE.search(line)
            if not m:
                continue
            start = max(0, m.start() - 15)
            end = min(len(line), m.end() + 15)
            context = line[start:end].replace("\t", " ")
            self.error(
                f"line {i}: report contains mojibake "
                f"({m.group(0)!r} in '{context}') -- utf-8 text misread as "
                "cp1252 that no repair seam could recover. Fix the emitting "
                "section or manifest, not the symptom"
            )
            flagged += 1
            if flagged >= 10:
                return

    def check_canonical_disclosure_uniqueness(self) -> None:
        """Each canonical disclosure paragraph is emitted exactly once
        (OUT-16). The mechanically emitted anchors are line-leads
        finalize_report.py refreshes idempotently; a second occurrence
        means assembly appended instead of replacing -- or prose copied
        the paragraph by hand."""
        lines = [ln.lstrip() for ln in self.text.split("\n")]
        for anchor in CANONICAL_DISCLOSURE_ANCHORS:
            hits = [i + 1 for i, ln in enumerate(lines)
                    if ln.startswith(anchor)]
            if len(hits) > 1:
                name = anchor.lstrip("*").rstrip("*").rstrip(".").rstrip("(")
                self.error(
                    f"canonical disclosure '{name}' appears {len(hits)} times "
                    f"(lines {', '.join(str(n) for n in hits)}) -- each "
                    "canonical disclosure paragraph is emitted exactly once "
                    "(OUT-16); re-assembly refreshes it, never duplicates it"
                )

    def check_trust_boundary_counts(self) -> None:
        """The `### Trust-boundary Assessment` header's stated counts must
        agree with the boundary table it summarizes (rule D5 / ticket #71).

        Three reconciliations, each mechanical: every class count stated in
        prose vs the count the table assigns that class; the stated
        "distinct boundaries" total vs the table's sum; and -- when no table
        is rendered -- the stated total vs the sum of the stated class
        counts (checked only when the prose enumerates at least two
        classes, since a single-class mention is incidental, not a claim of
        completeness)."""
        section = report_integrity.trust_boundary_section(self.text)
        if not section.strip():
            return
        parsed = report_integrity.parse_boundary_counts(section)
        stated = parsed["stated"]
        stated_total = parsed["stated_total"]

        if stated_total is not None and len(stated) >= 2 \
                and sum(stated.values()) != stated_total:
            self.error(
                f"Trust-boundary Assessment states {stated_total} distinct "
                f"boundaries but its stated class counts sum to "
                f"{sum(stated.values())} ({', '.join(f'{n} {c}' for c, n in stated.items())}) "
                "-- regenerate the header from the boundary table"
            )

        for table in (parsed["count_table"], parsed["row_table"]):
            if not table:
                continue
            for cls, n in table.items():
                if cls in stated and stated[cls] != n:
                    self.error(
                        f"Trust-boundary Assessment states {stated[cls]} "
                        f"{cls} boundary(ies) but the boundary table "
                        f"carries {n} -- regenerate the header from the "
                        "table (finalize_report regenerates it at assembly)"
                    )
            if stated_total is not None:
                table_total = sum(table.values())
                if table_total != stated_total:
                    self.error(
                        f"Trust-boundary Assessment states {stated_total} "
                        f"distinct boundaries but the boundary table "
                        f"carries {table_total} -- regenerate the header "
                        "from the table"
                    )

    def _section_text(self, heading: str) -> str:
        """Return text between `## <heading>` and the next `##` heading, or ''."""
        pattern = re.compile(rf"^##\s+{re.escape(heading)}\s*$", re.MULTILINE | re.IGNORECASE)
        m = pattern.search(self.text)
        if not m:
            return ""
        start = m.end()
        next_heading = re.compile(r"^##\s+.*$", re.MULTILINE)
        m2 = next_heading.search(self.text, start)
        end = m2.start() if m2 else len(self.text)
        return self.text[start:end]

    def _subsection_text(self, heading: str) -> str:
        """Return text between `### <heading>` and the next `##`/`###` heading, or ''."""
        pattern = re.compile(rf"^###\s+{re.escape(heading)}\s*$", re.MULTILINE | re.IGNORECASE)
        m = pattern.search(self.text)
        if not m:
            return ""
        start = m.end()
        next_heading = re.compile(r"^#{2,3}\s+.*$", re.MULTILINE)
        m2 = next_heading.search(self.text, start)
        end = m2.start() if m2 else len(self.text)
        return self.text[start:end]

    @staticmethod
    def _table_rows(section: str) -> list[list[str]]:
        """Return the data rows (each a list of trimmed cell strings) of the
        first Markdown table found in `section` -- header and delimiter rows
        excluded."""
        lines = section.splitlines()
        n = len(lines)
        i = 0
        while i < n:
            if lines[i].strip().startswith("|") and i + 1 < n and re.match(
                r"^\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)+\|?\s*$", lines[i + 1].strip()
            ):
                rows = []
                j = i + 2
                while j < n and lines[j].strip().startswith("|"):
                    rows.append([c.strip() for c in Report._split_md_row(lines[j])])
                    j += 1
                return rows
            i += 1
        return []

    def check_component_inventory_table(self) -> None:
        """'Component and Technology Inventory' is a fixed table.

        Same defect class as check_layered_technology_table() below, found in
        the same real-run review: a previous run rendered this section as a
        table; a later run rendered it as prose paragraphs, and nothing
        caught the drift because the contract never pinned a rendering format.

        Also checks the two information-disposition defects found in a later
        real run: a test-only component rendered as its own row (excludes test_only/is_test components from this table -- see
        agents/discovery-subagent.md rule 13), and a large family of
        components sharing an identical Type and Technology cell rendered as
        one near-identical row per instance instead of being consolidated.
        """
        section = self._subsection_text("Component and Technology Inventory")
        if not section.strip():
            return  # check_sections() covers the required '##' sections; a missing '###' subsection here is a separate, rarer failure not worth a second heading search.

        header_match = re.search(r"^\|.*\|\s*$", section, re.MULTILINE)
        if not header_match:
            self.error(
                "'### Component and Technology Inventory' has no Markdown table "
                "-- the contract requires one row per component with columns "
                "'| Component | Surface | Type and Technology | Evidence |' "
                "(references/report-template.md)"
            )
            return

        header_cells = [c.strip().lower() for c in self._split_md_row(header_match.group(0))]
        for required in ("surface", "type and technology", "evidence"):
            if required not in header_cells:
                self.error(
                    f"'### Component and Technology Inventory' table is missing "
                    f"the '{required.title()}' column -- the contract fixes the column order: "
                    "'| Component | Surface | Type and Technology | Evidence |'"
                )

        if "surface" not in header_cells or "type and technology" not in header_cells:
            return
        surface_idx = header_cells.index("surface")
        tech_idx = header_cells.index("type and technology")

        rows = self._table_rows(section)
        for row in rows:
            if surface_idx < len(row) and TEST_MARKER_RE.search(row[surface_idx]):
                self.error(
                    f"'### Component and Technology Inventory' row '{row[surface_idx]}' looks "
                    "test-only -- the contract excludes test_only/is_test components from this table; "
                    "state their count in a line beneath it instead (agents/discovery-subagent.md rule 13)"
                )

        tech_counts: dict[str, int] = {}
        for row in rows:
            if tech_idx < len(row) and row[tech_idx]:
                tech_counts[row[tech_idx]] = tech_counts.get(row[tech_idx], 0) + 1
        for tech, count in tech_counts.items():
            if count >= 8:
                self.warn(
                    f"'### Component and Technology Inventory' has {count} rows with the identical "
                    f"Type and Technology cell '{tech}' -- the contract expects a family of identical-technology "
                    "components consolidated into one row with a count and representative citation "
                    "(agents/discovery-subagent.md rule 13), not one row per instance"
                )

    def check_tenancy_model_table(self) -> None:
        """the Tenancy Model negative test is a fixed table with a
        Finding column cross-referencing the register, not a bold-paragraph
        block that leaves a reader to notice an unscoped-path citation
        matches a finding elsewhere by coincidence.
        """
        section = self._subsection_text("Tenancy Model")
        if not section.strip():
            return

        header_match = re.search(r"^\|.*\|\s*$", section, re.MULTILINE)
        if not header_match:
            self.warn(
                "'### Tenancy Model' has no Markdown table -- the contract expects "
                "'| Data Store | Isolation Mechanism | Negative Test Result | Finding |' "
                "(references/discovery/tenancy-isolation-patterns.md Step 3)"
            )
            return

        header_cells = [c.strip().lower() for c in self._split_md_row(header_match.group(0))]
        missing = [c for c in ("data store", "isolation mechanism", "negative test result", "finding") if c not in header_cells]
        if missing:
            self.error(
                f"'### Tenancy Model' table is missing column(s) {missing} -- the contract fixes the "
                "column order: '| Data Store | Isolation Mechanism | Negative Test Result | Finding |'"
            )
            return

        result_idx = header_cells.index("negative test result")
        finding_idx = header_cells.index("finding")
        for row in self._table_rows(section):
            if len(row) <= max(result_idx, finding_idx):
                continue
            result, finding = row[result_idx], row[finding_idx].strip().strip("*")
            if re.match(r"^unscoped\b", result, re.IGNORECASE) and finding in ("", "\u2014", "-", "none"):
                self.error(
                    "'### Tenancy Model' row reports an unscoped access path but its Finding cell "
                    "is empty/'\u2014' -- run scripts/link_tenancy_findings.py after Step 3f; if it "
                    "found no match the cell must say so explicitly, never a bare dash"
                )

    def check_layered_technology_table(self) -> None:
        """'Layered Technology and Dependency Architecture' is a fixed table.

        Prose describing what each layer relies on satisfied an earlier, looser
        version of the contract just as well as a table did, so nothing caught a run
        that produced one instead of the other. The contract now pins the column
        order (`references/report-template.md`); this is the mechanical check
        that a drift back to prose fails the QA gate instead of depending on a
        reader noticing.
        """
        section = self._subsection_text("Layered Technology and Dependency Architecture")
        if not section.strip():
            return  # check_sections() covers the required '##' sections; a missing '###' subsection here is a separate, rarer failure not worth a second heading search.

        header_match = re.search(r"^\|.*\|\s*$", section, re.MULTILINE)
        if not header_match:
            self.error(
                "'### Layered Technology and Dependency Architecture' has no Markdown table "
                "-- the contract requires one row per layer with columns "
                "'| Layer | Components and Dependencies | Security Observation |' "
                "(references/report-template.md)"
            )
            return

        header_cells = [c.strip().lower() for c in self._split_md_row(header_match.group(0))]
        for required in ("layer", "components and dependencies", "security observation"):
            if required not in header_cells:
                self.error(
                    f"'### Layered Technology and Dependency Architecture' table is missing "
                    f"the '{required.title()}' column -- the contract fixes the column order: "
                    "'| Layer | Components and Dependencies | Security Observation |'"
                )

    def check_threat_model_headings(self) -> None:
        """Enforce the merged threat-model heading structure."""
        section = self._section_text("Threat Model")
        if section:
            if re.search(r"^###\s+Threat\s+Narrative\s+by\s+Component\s*$", section, re.MULTILINE | re.IGNORECASE):
                self.error(
                    "## Threat Model contains a '### Threat Narrative by Component' heading -- "
                    "retired. Each finding's `description` is now its narrative, rendered "
                    "directly into the Findings Register's own `Narrative` column; a separate "
                    "by-component section collapsed into boilerplate at scale and is no "
                    "longer part of the contract (see the decision in decisions.md)."
                )
            if re.search(r"^###\s+Group:", section, re.MULTILINE | re.IGNORECASE):
                self.error(
                    "## Threat Model still contains '### Group:' headings; "
                    "aggregate_threat_groups.py's mechanical collection and the "
                    "threat-model-qa-subagent's consolidation should have produced a single "
                    "findings register with no per-group wrapper heading"
                )

        register_section = self._section_text("Findings Register")
        if register_section and not re.search(
            r"^###\s+Components\s+Assessed\s+.\s+No\s+Findings\s*$", register_section, re.MULTILINE | re.IGNORECASE
        ):
            self.error(
                "## Findings Register is missing '### Components Assessed — No Findings' "
                "(scripts/list_assessed_without_findings.py's output was not inserted)"
            )

    def check_previous_missing_disclosure(self, delta_summary: dict) -> None:
        """`findings-delta.json`'s `previous_missing: true` must be visible to a reader.

        `--previous` named a file that did not exist, so the delta below reads
        exactly like a genuine first run (`is_rerun: false`) even when it may not
        be one -- this is the failure mode that let a real run present "13 new, 0
        resolved" against a previous 68 findings with nothing to explain the drop.
        Require the report to say so in both places a reader would look, rather
        than trusting the orchestrator's prose instructions alone.
        """
        if not delta_summary.get("previous_missing"):
            return
        # Proximity check, not a same-sentence split: a naive split on "." would
        # itself break mid-sentence on a filename like "findings.json", severing
        # "previous" from "not found" even when a human reader would plainly see
        # them together.
        lowered = self.text.lower()
        window = 150
        disclosed = False
        for m in re.finditer(r"previous", lowered):
            nearby = lowered[m.end(): m.end() + window]
            if "missing" in nearby or "not found" in nearby:
                disclosed = True
                break
        if not disclosed:
            self.error(
                "findings-delta.json reports delta_summary.previous_missing=true, but the "
                "report text does not disclose it anywhere -- the Executive Summary's "
                "Findings delta bullet must state that the previous run's findings.json "
                "was not found, not present an unqualified 'N new' count"
            )

    def check_delta_summary_counts(self, delta_summary: dict) -> None:
        """The Executive Summary's delta bullet must quote `delta_summary`
        verbatim (references/report-template.md's pinned format:
        `New: n · Persisting: n · Resolved: n (retired r · superseded s ·
        accepted-risk a · false-positive f) · Not observed: m · Accepted: a`).

        Every number in that bullet is a claim about the register -- an
        authored count that drifted from `findings-delta.json` inflates or
        hides real movement, the same defect class the lifecycle buckets
        exist to kill. A stated count that disagrees, a nonzero bucket the
        bullet drops, a `Resolved` that skips its decomposition, and a
        re-run with no delta bullet at all are all errors; a first run
        (`is_rerun` false) may omit the bullet legitimately.
        """
        stated = report_integrity.delta_bullet_counts(self.text)
        if stated is None:
            if delta_summary.get("is_rerun"):
                self.error(
                    "findings-delta.json reports a re-run, but the Executive "
                    "Summary carries no 'Delta since last review' bullet "
                    "stating the New/Persisting/Resolved counts -- the "
                    "template requires it on every re-run"
                )
            return

        def _int(value) -> "int | None":
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        for key in ("new", "persisting", "resolved", "not_observed",
                    "accepted"):
            actual = _int(delta_summary.get(key))
            if key in stated:
                if actual is not None and stated[key] != actual:
                    self.error(
                        f"the delta bullet states {key}: {stated[key]} but "
                        f"delta_summary.{key} is {actual} -- the bullet must "
                        "quote findings-delta.json's delta_summary verbatim"
                    )
            elif actual:
                self.error(
                    f"the delta bullet omits '{key}' but delta_summary.{key} "
                    f"is {actual} -- every delta count the register computed "
                    "must be stated, a dropped count hides real movement"
                )

        decomp = {
            k: v for k, v in stated.items()
            if k in report_integrity.DELTA_DECOMP_KEYS
        }
        for key, value in decomp.items():
            actual = _int(delta_summary.get(key))
            if actual is not None and value != actual:
                self.error(
                    f"the delta bullet states {key}: {value} but "
                    f"delta_summary.{key} is {actual} -- the bullet must "
                    "quote findings-delta.json's delta_summary verbatim"
                )
        resolved_stated = stated.get("resolved", 0)
        if resolved_stated > 0:
            if not decomp:
                self.error(
                    f"the delta bullet states Resolved: {resolved_stated} "
                    "without the (retired · superseded · accepted-risk · "
                    "false-positive) decomposition the template requires -- "
                    "a bare Resolved count reads as 'fixed'"
                )
            elif sum(decomp.values()) != resolved_stated:
                self.error(
                    f"the delta bullet's Resolved decomposition "
                    f"({', '.join(f'{k} {v}' for k, v in decomp.items())}) "
                    f"sums to {sum(decomp.values())} but states "
                    f"Resolved: {resolved_stated} -- the parenthetical must "
                    "account for every exit"
                )


def check_scope_completeness(f: dict, rep: Report) -> None:
    """Flag findings that state a count of affected locations but name fewer.

    This is the mechanical half of the actionability rule in
    references/evidence-rules.md. A finding reading 'seven controllers accept
    tenant ids from the query string' whose mitigation says 'apply the pattern to
    all seven', while citing three, cannot be executed by the reader -- they have
    to redo the analysis to find the other four.
    """
    fid = f.get("id", "<no id>")
    evidence = f.get("evidence") or []
    if not isinstance(evidence, list):
        return

    affected = [
        e for e in evidence
        if isinstance(e, dict) and (e.get("role") or "affected") == "affected"
    ]
    scope = f.get("scope") if isinstance(f.get("scope"), dict) else {}
    kind = scope.get("kind")

    # 1. Explicit contract. Compared against the number of affected *entries*, not
    # distinct files: the author enumerates one entry per member, and two config
    # keys on adjacent lines of one file are two values to rotate even though they
    # are one file to edit.
    declared = scope.get("affected_count")
    if kind == "exhaustive" and isinstance(declared, int):
        if len(affected) < declared:
            rep.error(
                f"findings.json: {fid} declares scope.affected_count={declared} "
                f"but lists only {len(affected)} affected evidence entr"
                f"{'y' if len(affected) == 1 else 'ies'}. Exhaustive scope must "
                f"name every member -- the reader cannot remediate what is not "
                f"named (references/evidence-rules.md)"
            )

    # Phase 9: the prose-parsing half that used to run here (scanning title/
    # description/mitigation text for English number-words next to a noun like
    # "seven controllers", then cross-checking against affected_paths) is
    # removed. It policed how a finding was *worded*, not whether its claim was
    # true -- a rephrase from "seven controllers" to "all controllers in this
    # family" silently defeated it, while a genuinely well-evidenced finding
    # that happened to mention an unrelated number in passing tripped it. The
    # structured contract above (scope.affected_count vs evidence[] with
    # role="affected") is the real, checkable version of this rule; unstructured
    # prose scope claims are report-qa-subagent's reading-pass job now (it
    # already covers this under "Scope completeness and actionability").
    return


def check_findings_json(path: Path, table_ids: list[str], rep: Report, repo_path: Path | None = None) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        rep.error(f"findings.json could not be parsed ({path}): {exc}")
        return

    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        rep.error("findings.json must be an object with a 'findings' array")
        return

    json_ids = [f.get("id") for f in data["findings"] if isinstance(f, dict)]
    accepted = {
        f.get("id")
        for f in data["findings"]
        if isinstance(f, dict) and f.get("status") == "Accepted"
    }

    dupes = {i for i in json_ids if json_ids.count(i) > 1}
    for d in sorted(dupes):
        rep.error(f"findings.json contains duplicate ID {d}")

    if table_ids:
        only_json = set(json_ids) - set(table_ids) - accepted
        only_table = set(table_ids) - set(json_ids)
        for fid in sorted(only_json):
            rep.error(
                f"finding {fid} is in findings.json but not in the Markdown "
                "register -- the contract requires them to correspond exactly"
            )
        for fid in sorted(only_table):
            rep.error(
                f"finding {fid} is in the Markdown register but not in "
                "findings.json -- the contract requires them to correspond exactly"
            )

    for f in data["findings"]:
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        if not f.get("risk_rating"):
            rep.error(f"findings.json: {fid} has no risk_rating")
        rationale = f.get("rationale") or {}
        if not isinstance(rationale, dict) or not rationale.get("likelihood") or not rationale.get("impact"):
            rep.error(
                f"findings.json: {fid} is missing a scoring rationale for both "
                "axes -- the contract requires the reasoning, not just the score"
            )
        else:
            for axis in ("likelihood", "impact"):
                val = (rationale.get(axis) or "").strip()
                if len(val) < 20:
                    rep.warn(
                        f"findings.json: {fid} {axis} rationale is only "
                        f"{len(val)} chars -- restating the score is not a rationale"
                    )
        if not f.get("evidence"):
            rep.error(f"findings.json: {fid} has no evidence array")

        for ev in f.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            ref = ev.get("reference") or ""
            msg, is_error = _check_reference(repo_path, ref, fid)
            if msg:
                if is_error:
                    rep.error(msg)
                else:
                    rep.warn(msg)

        check_scope_completeness(f, rep)

        scope = f.get("scope") if isinstance(f.get("scope"), dict) else {}
        if scope.get("kind") == "exhaustive":
            affected = [
                e for e in (f.get("evidence") or [])
                if isinstance(e, dict) and (e.get("role") or "affected") == "affected"
            ]
            unclassified = [
                e.get("reference") for e in affected if not (e.get("data_class") or "").strip()
            ]
            if unclassified:
                rep.warn(
                    f"findings.json: {fid} is exhaustive-scope but "
                    f"{len(unclassified)} affected location(s) have no data_class. "
                    "A group rating derived from its worst member cannot be judged "
                    "without knowing what each member holds"
                )
            if not scope.get("worst_member"):
                rep.warn(
                    f"findings.json: {fid} is exhaustive-scope but names no "
                    "scope.worst_member -- state which location drives the rating"
                )

        mitigation = f.get("mitigation") or {}
        if isinstance(mitigation, dict):
            if not mitigation.get("existing_pattern") and not mitigation.get("greenfield"):
                rep.warn(
                    f"findings.json: {fid} mitigation cites no existing pattern "
                    "and is not flagged greenfield"
                )

    return data


def _parse_reference(ref: str) -> tuple[str, str | None, str | None]:
    """Return (path, line_or_range, config_key) for an evidence reference.

    Accepted shapes:
      - src/file.ts:42
      - src/file.ts:42-45
      - appsettings.json#Conn.Default
      - src/file.ts (no suffix)
    """
    if not ref or not isinstance(ref, str):
        return "", None, None
    if "#" in ref:
        path, key = ref.split("#", 1)
        # Tolerate "path:#key" -- a stray colon before the fragment left in
        # the path makes every file-existence check fail.
        return path.rstrip(":"), None, key
    if re.search(r":\d+(?:-\d+)?$", ref):
        path, line = ref.rsplit(":", 1)
        return path, line, None
    return ref, None, None


def _check_reference(repo_path: Path | None, ref: str, fid: str) -> tuple[str, bool]:
    """Return (message, is_error) if a reference cannot be resolved, else ("", False).

    This is a deterministic complement to report-qa-subagent's semantic check:
    it catches missing files and non-existent lines before the LLM audit runs.
    """
    if not repo_path:
        return "", False
    if not ref or not isinstance(ref, str):
        return f"findings.json: {fid} has an empty evidence reference", True

    # Absolute paths should not appear in evidence.
    if ref.startswith(("/", "\\")) or (len(ref) > 1 and ref[1] == ":"):
        return f"findings.json: {fid} cites an absolute path: {ref}", True

    path, line_range, key = _parse_reference(ref)
    if not path:
        return f"findings.json: {fid} has an unparsable reference: {ref}", True

    target = (repo_path / path).resolve()
    try:
        target.relative_to(repo_path.resolve())
    except ValueError:
        return (
            f"findings.json: {fid} cites a path outside the repo: {ref}",
            True,
        )

    if not target.is_file():
        return f"findings.json: {fid} cites a missing file: {ref}", True

    if key is not None:
        text = target.read_text(encoding="utf-8", errors="replace")
        if key not in text:
            return (
                f"findings.json: {fid} config key '{key}' not found in {path}",
                False,
            )
        return "", False

    if line_range is not None:
        try:
            start, end = (
                (int(line_range), int(line_range))
                if "-" not in line_range
                else tuple(int(x) for x in line_range.split("-", 1))
            )
        except ValueError:
            return f"findings.json: {fid} has an unparsable line range: {ref}", True
        try:
            with target.open("r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError as exc:
            return f"findings.json: {fid} could not read {path}: {exc}", True
        if start < 1 or end < 1 or end < start or start > len(lines) or end > len(lines):
            return (
                f"findings.json: {fid} cites a line outside {path} "
                f"(file has {len(lines)} line{'s' if len(lines) != 1 else ''}, requested {ref})",
                True,
            )

    return "", False


def _load_manifest(path: Path, label: str, rep: Report) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        rep.error(f"{label} could not be parsed ({path}): {exc}")
        return None


def _optional_int(manifest: dict, key: str, label: str, rep: Report) -> int | None:
    val = manifest.get(key)
    if val is None:
        rep.warn(f"{label} missing count field '{key}'")
        return None
    if isinstance(val, float) and val.is_integer():
        rep.warn(f"{label} '{key}' was a whole-number float ({val}); coerced to {int(val)}")
        return int(val)
    if not isinstance(val, int):
        rep.error(f"{label} '{key}' is not an integer (got {type(val).__name__})")
        return None
    return val


def _check_summary_pointers(label: str, manifest: dict | None, report_text: str,
                            rep: Report, key: str = "summary_pointers") -> None:
    if not manifest:
        return
    pointers = manifest.get(key) or []
    if not isinstance(pointers, list):
        rep.error(f"{label}: {key} is not a list")
        return
    for p in pointers:
        if not isinstance(p, str):
            rep.error(f"{label}: {key} entry is not a string: {p!r}")
            continue
        if p not in report_text:
            rep.warn(f"{label}: {key} heading '{p}' not found in report")


def check_manifests(
    discovery_path: Path | None,
    threat_path: Path | None,
    findings_data: dict | None,
    report_text: str,
    rep: Report,
) -> dict | None:
    """Run the manifest-consistency checks; returns the parsed
    threat-model manifest so main() can feed the repo-facts signal-coverage
    and recommendation-gap checks that read the same file."""
    discovery = _load_manifest(discovery_path, "discovery-manifest.json", rep) if discovery_path else None
    threat = _load_manifest(threat_path, "threat-model-manifest.json", rep) if threat_path else None

    _check_summary_pointers("discovery-manifest.json", discovery, report_text, rep)
    _check_summary_pointers("discovery-manifest.json", discovery, report_text, rep,
                            key="dfd_summary_pointers")

    if discovery:
        candidates = discovery.get("security_finding_candidates") or []
        if not isinstance(candidates, list):
            rep.error("discovery-manifest.json: security_finding_candidates is not a list")
            candidates = []
        for c in candidates:
            if not isinstance(c, dict):
                continue
            if not c.get("candidate_id"):
                rep.warn("discovery candidate missing candidate_id",
                         cls="discovery-candidate")
            if c.get("confidence") not in ("confirmed", "inferred", "needs_verification"):
                rep.warn(f"discovery candidate {c.get('candidate_id', '?')} has invalid confidence '{c.get('confidence')}'",
                         cls="discovery-candidate",
                         key=str(c.get('candidate_id')))
            if not c.get("question_to_verify"):
                rep.warn(f"discovery candidate {c.get('candidate_id', '?')} missing question_to_verify",
                         cls="discovery-candidate",
                         key=str(c.get('candidate_id')))

    flows: list = []
    if discovery:
        flows = discovery.get("flows") or []
        if not isinstance(flows, list):
            rep.error("discovery-manifest.json: flows is not a list")
            flows = []
        flows_total = _optional_int(discovery, "flows_total", "discovery-manifest.json", rep)
        if flows_total is not None and len(flows) != flows_total:
            rep.error(f"discovery-manifest.json: flows_total={flows_total} but flows[] has {len(flows)} entries")
        for i, f in enumerate(flows):
            if not isinstance(f, dict):
                continue
            if not f.get("flow_id"):
                rep.warn(f"dfd flow[{i}] missing flow_id")
            cids = f.get("candidate_ids")
            if cids is not None and not isinstance(cids, list):
                rep.warn(f"dfd flow {f.get('flow_id', '?')} candidate_ids is not a list")

    if threat and findings_data:
        findings_total = _optional_int(threat, "findings_total", "threat-model-manifest.json", rep)
        actual = len(findings_data.get("findings", []))
        if findings_total is not None and findings_total != actual:
            rep.error(f"threat-model-manifest.json: findings_total={findings_total} but findings.json has {actual}")

        processed = _optional_int(threat, "candidates_processed", "threat-model-manifest.json", rep)
        confirmed = _optional_int(threat, "candidates_confirmed", "threat-model-manifest.json", rep) or 0
        rejected = _optional_int(threat, "candidates_rejected", "threat-model-manifest.json", rep) or 0
        unverified = _optional_int(threat, "candidates_unverified", "threat-model-manifest.json", rep) or 0
        if processed is not None and confirmed + rejected + unverified != processed:
            rep.error(f"threat-model-manifest.json: candidates_processed={processed} != {confirmed}+{rejected}+{unverified}")

        flows_used = _optional_int(threat, "flows_used", "threat-model-manifest.json", rep)
        if discovery and flows_used is not None:
            if flows_used > len(flows):
                rep.error(f"threat-model-manifest.json: flows_used={flows_used} > dfd flows[]={len(flows)}")

    check_flow_checklists(discovery, threat, rep)
    check_flow_count_statements(report_text, discovery, threat, rep)
    check_sweep_disposition(threat, findings_data, rep)
    check_dfd_diagrams(report_text, discovery, rep)
    check_recommendations(report_text, threat, findings_data, rep)
    check_authored_count_claims(report_text, threat, findings_data, rep)
    return threat


def check_recommendations(report_text: str, threat: dict | None,
                          findings_data: dict | None, rep: Report) -> None:
    """The synthesis layer: every cited finding ID resolves; every active
    Critical/High is covered.

    `## So What? — Recommendations` is a required section -- check_sections
    already errors when it is absent; this checks its content against
    findings.json. Every `SR-*` ID cited in the section must name a real
    findings[] entry (error -- a recommendation may only retire real
    findings). Every active (New/Persisting, or unset status)
    Critical/High finding must be named by at least one recommendation --
    cited in the section or listed in a manifest `recommendations[]`
    entry's `finding_ids` -- or declared in the manifest's
    `recommendation_gaps[]` (error otherwise -- a register with no plan
    and no declared gap for its top findings is the defect the section
    exists to prevent); uncited, undeclared Medium findings warn. A
    declared gap is the audited "no fix worth recommending" that
    distinguishes a decision from an omission (D12); each
    `recommendation_gaps[]` `finding_id` resolves like a cited ID and a
    missing `reason` warns. The manifest's recommendations[] entries get
    the same ID-resolution check, and `recommendations_total` reconciles
    like `flows_total`. `--findings` is optional: without a register there
    is nothing to resolve against, so citation and coverage checks are
    skipped while kind/total reconciliation still runs.
    """
    m = re.search(
        r"^##\s+So\s+What\?\s*[-—]\s*Recommendations\s*$(.*?)(?=^##\s+.*$)",
        report_text, re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if not m:
        return  # missing section already errors in check_sections
    section = m.group(1)

    findings = (findings_data or {}).get("findings") or []
    known_ids = {
        f["id"] for f in findings
        if isinstance(f, dict) and isinstance(f.get("id"), str)
    }
    cited = set(re.findall(r"\bSR-[0-9a-zA-Z][0-9a-zA-Z\-]*", section))

    recs = (threat or {}).get("recommendations") or []
    if not isinstance(recs, list):
        rep.error("threat-model-manifest.json: recommendations is not a list")
        recs = []
    # A finding is "named by a recommendation" when the rendered section
    # cites it or a manifest `recommendations[]` entry lists it in
    # `finding_ids` -- both are the same recommendation, one reader-facing
    # and one machine-readable.
    named = set(cited)
    for r in recs:
        if isinstance(r, dict):
            named.update(
                fid for fid in (r.get("finding_ids") or [])
                if isinstance(fid, str))

    # recommendation_gaps[] -- the declared "no fix worth recommending"
    # ledger that distinguishes an audited gap from a forgotten one (D12).
    # Entries are manifest-only; each finding_id resolves like a cited ID
    # and a missing reason leaves the gap indistinguishable from "forgot".
    gaps = (threat or {}).get("recommendation_gaps")
    gap_ids: set[str] = set()
    if gaps is not None and not isinstance(gaps, list):
        rep.error(
            "threat-model-manifest.json: recommendation_gaps is not a list")
        gaps = None
    for i, g in enumerate(gaps or []):
        if not isinstance(g, dict):
            rep.warn(f"recommendation_gaps[{i}] is not an object")
            continue
        fid = g.get("finding_id")
        if not fid:
            rep.warn(f"recommendation_gaps[{i}] has no finding_id")
            continue
        if findings_data is not None and fid not in known_ids:
            rep.error(
                f"threat-model-manifest.json: recommendation_gaps[{i}] "
                f"cites finding_id '{fid}' not in findings.json"
            )
        if not g.get("reason"):
            rep.warn(
                f"threat-model-manifest.json: recommendation_gaps[{i}] "
                f"({fid}) has no reason -- the declared reason is what "
                "distinguishes 'no fix worth recommending' from 'forgot'",
                cls="recommendation-gaps", key=str(fid),
            )
        gap_ids.add(str(fid))

    if findings_data is not None:
        for fid in sorted(cited - known_ids):
            rep.error(
                f"Recommendations cites '{fid}' which is not in findings.json "
                "-- a recommendation may only retire real findings"
            )

        active = [
            f for f in findings
            if isinstance(f, dict) and isinstance(f.get("id"), str)
            and f.get("status") not in ("Resolved", "Accepted")
        ]
        missing_high = [
            f["id"] for f in active
            if f.get("risk_rating") in ("Critical", "High")
            and f["id"] not in named and f["id"] not in gap_ids
        ]
        if missing_high:
            rep.error(
                "Recommendations: active Critical/High finding(s) named by no "
                f"recommendation and declared in no recommendation_gaps[] "
                f"entry: {', '.join(missing_high)}"
            )
        missing_medium = [
            f["id"] for f in active
            if f.get("risk_rating") == "Medium"
            and f["id"] not in named and f["id"] not in gap_ids
        ]
        # One warning per uncovered Medium -- each is its own audited
        # decision, so each gets its own acknowledgeable fingerprint.
        for fid in missing_medium:
            rep.warn(
                "Recommendations: active Medium finding covered by no "
                "recommendation and declared in no recommendation_gaps[] "
                f"entry: {fid}",
                cls="recommendation-coverage", key=fid,
            )

    for i, r in enumerate(recs):
        if not isinstance(r, dict):
            continue
        if r.get("kind") not in ("priority", "systemic", "acceptance"):
            rep.warn(f"recommendations[{i}] has unknown kind '{r.get('kind')}'")
        if findings_data is not None:
            for fid in r.get("finding_ids") or []:
                if fid not in known_ids:
                    rep.error(
                        f"threat-model-manifest.json: recommendations[{i}] "
                        f"cites finding_id '{fid}' not in findings.json"
                    )
    if threat:
        total = _optional_int(threat, "recommendations_total",
                              "threat-model-manifest.json", rep)
        if total is not None and total != len(recs):
            rep.error(
                f"threat-model-manifest.json: recommendations_total={total} "
                f"but recommendations[] has {len(recs)} entries"
            )


def _normalised_search_text(findings_data: dict | None) -> str:
    """Serialize findings.json for substring searches."""
    if not findings_data:
        return ""
    try:
        return json.dumps(findings_data)
    except (TypeError, ValueError):
        return ""


def check_repo_facts(
    repo_facts_path: Path | None,
    findings_data: dict | None,
    report_text: str,
    rep: Report,
    threat: dict | None = None,
) -> None:
    """Warn when high-confidence repo-facts signals are not addressed by the report.

    This is a mechanical triage: a fact is considered addressed when its source
    file/path appears in the report text or in `findings.json`. The LLM audit in
    report-qa-subagent performs the deeper semantic check.

    When a threat-model manifest is supplied, the four classes
    `signal_disposition[]` owns (`secret_candidates`,
    `high_risk_code_patterns`, `iac_exposure_keys`,
    `runtime_security_settings`) are checked by key in
    `check_signal_disposition` instead -- text-level reconciliation cannot
    tell a `cleared` row from a never-triaged signal, which is the ambiguity
    the keyed ledger exists to remove (D13). The legacy text scan stays as
    the fallback for runs with no `--threat-model-manifest` at all.
    """
    if not repo_facts_path or not repo_facts_path.is_file():
        return
    try:
        facts = json.loads(repo_facts_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        rep.warn(f"repo-facts.json could not be read ({repo_facts_path}): {exc}")
        return
    if not isinstance(facts, dict):
        rep.warn("repo-facts.json is not a JSON object")
        return

    # The keyed check owns the four classes whenever the manifest contract
    # exists at all -- an absent/empty signal_disposition[] is itself the
    # defect check_signal_disposition reports per signal.
    keyed_coverage = threat is not None
    dispositioned_keys = set(SIGNAL_CLASS_SOURCES.values())

    findings_text = _normalised_search_text(findings_data)
    searchable = (report_text or "") + " " + findings_text

    # Categories that should not silently disappear.
    scan = [
        ("secret_candidates", "secret candidate"),
        ("unpinned_dependency_manifests", "unpinned dependency manifest"),
        ("iac_exposure_keys", "IaC exposure key"),
        ("runtime_security_settings", "runtime security setting"),
        ("api_contracts", "API contract"),
        ("high_risk_code_patterns", "high-risk code pattern"),
    ]

    missing: dict[str, list[str]] = {}
    for key, label in scan:
        if keyed_coverage and key in dispositioned_keys:
            continue  # check_signal_disposition owns these classes by key
        items = facts.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                ref = item.get("file") or item.get("path") or item.get("reference") or ""
                if key == "secret_candidates" and item.get("likely_reference"):
                    # Likely a package-source URL rather than an embedded credential.
                    if item.get("confidence") not in ("high",):
                        continue
                if key == "secret_candidates" and item.get("confidence") not in ("high",):
                    # For secret candidates, only require high-confidence hits.
                    continue
            else:
                ref = str(item)
            if not ref:
                continue
            ref = ref.lstrip("./")
            # Consider addressed if the file path (without leading ./) appears
            # anywhere in the report or findings.
            if ref in searchable:
                continue
            missing.setdefault(label, []).append(ref)

    for label, refs in missing.items():
        sample = refs[:5]
        rep.warn(
            f"repo-facts.json contains {len(refs)} {label}(s) not referenced in "
            f"the report or findings.json; examples: {', '.join(sample)}",
            cls="repo-facts-coverage", key=label,
        )

    # MFE/realtime category coverage is checked in the DFD section by
    # check_dfd_categories; avoid duplicate warnings here.


def check_dfd_categories(report_text: str, facts: dict | None, rep: Report) -> None:
    """Check that the DFD section contains the new flow-category headings when the
    repo-facts indicate such surfaces exist.
    """
    section_match = re.search(
        r"^##\s+Data\s+Flow\s+Diagrams\s*$(.*?)(?=^##\s+.*$)",
        report_text,
        re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if not section_match:
        return
    section = section_match.group(1)

    mfe = (facts or {}).get("mfe_boundaries") if isinstance(facts, dict) else None
    has_mfe = (
        isinstance(mfe, dict)
        and (mfe.get("mfe_modules") or mfe.get("shared_frontend_runtimes"))
    )
    if has_mfe and not re.search(
        r"^###\s+MFE\s*/\s*Shared\s+Runtime\s+Flows\s*$",
        section,
        re.MULTILINE | re.IGNORECASE,
    ):
        rep.warn(
            "DFD section missing '### Micro-Frontend / Shared Runtime Flows' despite "
            "repo-facts MFE/shared-runtime signals",
            cls="dfd-categories",
        )


# Canonical DFD flow categories -> regex matched against a manifest category
# string or a "###" subsection heading. Aliases cover the heading drift real
# reports show: UK "authorisation", the "MFE /" alias of "Micro-Frontend /",
# and "CI/CD" for the pipeline category.
_DFD_CATEGORY_PATTERNS = [
    ("authentication", re.compile(r"authentication", re.IGNORECASE)),
    ("authorization", re.compile(r"authori[sz]ation", re.IGNORECASE)),
    ("api consumption / crud", re.compile(r"api[\s-]*consumption|\bcrud\b", re.IGNORECASE)),
    ("micro-frontend / shared runtime", re.compile(r"micro[\s-]?frontend|\bmfe\b|shared\s*runtime", re.IGNORECASE)),
    ("realtime and async", re.compile(r"real[\s-]?time|\basync\b", re.IGNORECASE)),
    ("webhooks", re.compile(r"webhook", re.IGNORECASE)),
    ("third-party / saas outbound", re.compile(r"third[\s-]?party|\bsaas\b|outbound", re.IGNORECASE)),
    ("tenant lifecycle", re.compile(r"tenant[\s-]*lifecycle|deprovision|provisioning", re.IGNORECASE)),
    ("operational / pipeline", re.compile(r"operational|pipeline|ci[\s/]*cd|\bcicd\b", re.IGNORECASE)),
]


def _dfd_category_key(text: str) -> str | None:
    for key, pattern in _DFD_CATEGORY_PATTERNS:
        if pattern.search(text):
            return key
    return None


def check_dfd_diagrams(report_text: str, discovery: dict | None, rep: Report) -> None:
    """Every documented DFD flow category is drawn, not only annotated.

    The annotation table is the analysis; the Mermaid diagram is the
    deliverable -- evaluation reports showed most `### * Flows` subsections
    shipping annotation-only because nothing made the diagram a gate. For
    each category the manifest documents (`flow_categories_documented` plus
    every `flows[].category`), the matching `### ` subsection must contain at
    least one mermaid block -- an error, since the annotation already carries
    everything the drawing needs. Coverage is verified through the
    `*Covers: F<n>*` captions: every `flow_id` in `flows[]` must be named by
    a caption inside its category's subsection (error on an uncovered flow;
    warning on a caption naming a flow_id the manifest does not know). A
    category diagram may cover several flows sharing a control pattern -- the
    caption is what makes that auditable. The manifest `diagrams` count must
    equal the actual fence count, same convention as `flows_total` vs
    `flows[]`.
    """
    section_match = re.search(
        r"^##\s+Data\s+Flow\s+Diagrams\s*$(.*?)(?=^##\s+.*$)",
        report_text,
        re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if not section_match:
        return
    section = section_match.group(1)

    parts = re.split(r"(?m)^(### .+?)\s*$", section)
    subsections = [(parts[i], parts[i + 1]) for i in range(1, len(parts) - 1, 2)]

    documented: list[str] = []
    for c in (discovery or {}).get("flow_categories_documented") or []:
        if isinstance(c, str) and c not in documented:
            documented.append(c)
    flows = (discovery or {}).get("flows") or []
    if not isinstance(flows, list):
        flows = []
    for f in flows:
        if isinstance(f, dict):
            cat = f.get("category")
            if isinstance(cat, str) and cat and cat not in documented:
                documented.append(cat)

    all_flow_ids = {
        f["flow_id"] for f in flows
        if isinstance(f, dict) and isinstance(f.get("flow_id"), str)
    }

    patterns = dict(_DFD_CATEGORY_PATTERNS)
    unmatched: list[str] = []
    seen: set[str] = set()
    for cat in documented:
        key = _dfd_category_key(cat)
        norm = key or re.sub(r"[^a-z0-9]+", "", cat.lower())
        if norm in seen:
            continue
        seen.add(norm)
        if key is not None:
            matched = [(h, b) for h, b in subsections if patterns[key].search(h)]
            cat_flow_ids = [
                f["flow_id"] for f in flows
                if isinstance(f, dict) and isinstance(f.get("flow_id"), str)
                and isinstance(f.get("category"), str)
                and _dfd_category_key(f["category"]) == key
            ]
        else:
            matched = [
                (h, b) for h, b in subsections
                if norm and norm in re.sub(r"[^a-z0-9]+", "", h.lower())
            ]
            cat_flow_ids = [
                f["flow_id"] for f in flows
                if isinstance(f, dict) and isinstance(f.get("flow_id"), str)
                and isinstance(f.get("category"), str)
                and norm
                and (
                    norm in re.sub(r"[^a-z0-9]+", "", f["category"].lower())
                    or re.sub(r"[^a-z0-9]+", "", f["category"].lower()) in norm
                )
            ]
        if not matched:
            unmatched.append(cat)
            continue
        blocks = sum(b.count("```mermaid") for _, b in matched)
        if blocks == 0:
            rep.error(
                f"DFD: flow category '{cat}' is documented but its "
                f"subsection '{matched[0][0]}' embeds no Mermaid diagram -- "
                "every documented flow is drawn, not only annotated "
                "(references/dfd/mermaid-conventions.md 'Required diagrams')"
            )
            continue
        if not cat_flow_ids:
            continue
        caption_lines = [
            line for _, body in matched for line in body.splitlines()
            if re.match(r"\s*\**\s*covers\s*\**\s*:", line, re.IGNORECASE)
        ]
        if not caption_lines:
            rep.error(
                f"DFD: '{matched[0][0]}' documents {len(cat_flow_ids)} flow(s) "
                f"({', '.join(cat_flow_ids)}) but no diagram carries a "
                "'*Covers: F<n>*' caption -- each diagram names the manifest "
                "flow_ids it draws"
            )
            continue
        covered = {
            fid for fid in cat_flow_ids
            if any(
                re.search(
                    rf"(?<![A-Za-z0-9]){re.escape(fid)}(?![A-Za-z0-9])", line
                )
                for line in caption_lines
            )
        }
        if len(covered) < len(cat_flow_ids):
            missing = [f for f in cat_flow_ids if f not in covered]
            rep.error(
                f"DFD: '{matched[0][0]}' Covers caption(s) omit documented "
                f"flow(s) {', '.join(missing)} -- every documented flow_id "
                "must be named by a caption"
            )
        stray = sorted({
            tok for line in caption_lines
            for tok in re.findall(r"\bF\d+\b", line)
            if tok not in all_flow_ids
        })
        if stray:
            rep.warn(
                f"DFD: '{matched[0][0]}' Covers caption names flow_id(s) "
                f"absent from the manifest: {', '.join(stray)}"
            )
    if unmatched:
        rep.warn(
            "DFD: manifest documents flow categories matching no '### ' "
            f"subsection heading: {', '.join(unmatched)}"
        )

    if discovery:
        diagrams = _optional_int(discovery, "diagrams", "discovery-manifest.json", rep)
        if diagrams is not None:
            actual = section.count("```mermaid")
            if diagrams != actual:
                rep.error(
                    f"discovery-manifest.json: diagrams={diagrams} but the DFD "
                    f"section contains {actual} mermaid block(s)"
                )


# =====================================================================
# Phase 9 -- integrity checks (framework corpus, CVE traceability, defect
# class / actor vocabularies, arch-graph and attack-path referential
# integrity, citation line ranges, and egress conformance).
# =====================================================================

PLUGIN_ROOT = Path(__file__).resolve().parent.parent

DEFECT_CLASS_ROW_RE = re.compile(r"^\|\s*`([a-z0-9-]+)`", re.MULTILINE)
ACTOR_ROW_RE = re.compile(r"^\|\s*`([a-z0-9_]+)`", re.MULTILINE)

# Framework -> (bundled corpus file, ID-shaped-token extraction regex). Formats
# confirmed by reading each file under references/frameworks/: STRIDE uses a
# bare single letter in its "Category reference" table; the OWASP lists are
# year-qualified (A05:2025, API4:2023, LLM01:2026); OWASP-AGENTIC uses ASI-nn;
# MITRE-ATT&CK uses T-nnnn(.nnn) and TA-nnnn; MITRE-ATLAS namespaces the same
# shape under 'AML.'; CSA-MAESTRO uses its seven layer codes L1..L7; the three
# governance crosswalks use Annex A 'A.<n>.<n>' controls (ISO-27001), CSF 2.0
# '<FN>.<CAT>-<nn>' subcategories (NIST-CSF), and TSC '<series>.<n>' criteria
# (SOC2-TSC -- CC/PI/A/C/P series prefixes).
FRAMEWORK_SOURCES: dict[str, tuple[str, re.Pattern]] = {
    "STRIDE": ("stride-per-element.md", re.compile(r"^\|\s*([STRIDE])\s*\|", re.MULTILINE)),
    "OWASP-WEB": ("owasp-web-top10.md", re.compile(r"\bA\d{2}:20\d{2}\b")),
    "OWASP-API": ("owasp-api-top10.md", re.compile(r"\bAPI\d{1,2}:20\d{2}\b")),
    "OWASP-LLM": ("owasp-llm-top10.md", re.compile(r"\bLLM\d{2}:20\d{2}\b")),
    "OWASP-AGENTIC": ("owasp-agentic-top10.md", re.compile(r"\bASI\d{2}\b")),
    "MITRE-ATTACK": ("mitre-attack-subset.md", re.compile(r"\bT[A]?\d{4}(?:\.\d{3})?\b")),
    "MITRE-ATLAS": ("mitre-atlas-techniques.md", re.compile(r"\bAML\.(?:TA?)\d+(?:\.\d+)?\b")),
    "CSA-MAESTRO": ("csa-maestro-layers.md", re.compile(r"\bL[1-7]\b")),
    "ISO-27001": ("iso-27001-annex-a.md", re.compile(r"\bA\.\d+\.\d+\b")),
    "NIST-CSF": ("nist-csf-2.0.md", re.compile(r"\b(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}\b")),
    "SOC2-TSC": ("soc2-cc.md", re.compile(r"\b(?:CC\d{1,2}|PI\d{1,2}|[ACP]\d{1,2})\.\d{1,2}\b")),
}

CVE_RE = re.compile(r"\bCVE-\d{4}-\d+\b")

_vocabulary_cache: dict[str, set] = {}


def _load_vocabulary(path: Path, row_re: re.Pattern, rep: Report, label: str) -> set | None:
    """Parse a closed vocabulary from a `` | `id` `` markdown table, cached by path.

    Mirrors findings_state.py's `_load_defect_classes()`: the reference file is
    read at runtime rather than hardcoding a duplicate list, so the doc stays
    the single source of truth.
    """
    key = str(path)
    if key in _vocabulary_cache:
        return _vocabulary_cache[key]
    if not path.is_file():
        rep.error(f"{label} vocabulary file not found: {path}")
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        rep.error(f"{label} vocabulary file could not be read ({path}): {exc}")
        return None
    values = set(row_re.findall(text))
    if not values:
        rep.error(f"{label} vocabulary file {path} contains no recognisable `` | `id` `` rows")
        return None
    _vocabulary_cache[key] = values
    return values


def _load_framework_ids(framework: str, rep: Report) -> set | None:
    source = FRAMEWORK_SOURCES.get(framework)
    if not source:
        # Not reachable in practice: findings-schema.json's enum is the only
        # source of `framework` values and it matches FRAMEWORK_SOURCES exactly.
        rep.warn(f"no bundled corpus mapping known for framework {framework!r}")
        return None
    filename, id_re = source
    key = f"framework:{framework}"
    if key in _vocabulary_cache:
        return _vocabulary_cache[key]
    path = PLUGIN_ROOT / "references" / "frameworks" / filename
    if not path.is_file():
        rep.error(f"bundled framework corpus not found for {framework}: {path}")
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        rep.error(f"bundled framework corpus for {framework} could not be read ({path}): {exc}")
        return None
    ids = set(id_re.findall(text))
    if not ids:
        rep.error(f"bundled framework corpus for {framework} ({path}) yielded no extractable IDs")
        return None
    _vocabulary_cache[key] = ids
    return ids


def check_categories_against_corpus(findings_data: dict, rep: Report) -> None:
    """Every `categories[].id` must be a real ID from the bundled framework corpus.

    Previously unchecked: 'never invent a framework ID' was a rule with no
    enforcement, because nothing parsed the bundled corpus into a checkable set.
    """
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        for cat in f.get("categories") or []:
            if not isinstance(cat, dict):
                continue
            framework = cat.get("framework")
            cat_id = cat.get("id")
            if not framework or not cat_id:
                continue
            ids = _load_framework_ids(framework, rep)
            if ids is None:
                continue
            if cat_id not in ids:
                rep.error(
                    f"findings.json: {fid} cites {framework} category id "
                    f"{cat_id!r}, which is not in the bundled corpus "
                    f"references/frameworks/{FRAMEWORK_SOURCES[framework][0]} -- "
                    "framework IDs must never be invented or approximated"
                )


def check_defect_classes(findings_data: dict, rep: Report) -> None:
    path = PLUGIN_ROOT / "references" / "defect-classes.md"
    valid = _load_vocabulary(path, DEFECT_CLASS_ROW_RE, rep, "defect-classes.md")
    if valid is None:
        return
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        dc = f.get("defect_class")
        if not dc:
            rep.error(f"findings.json: {fid} has no defect_class (closed vocabulary, references/defect-classes.md)")
        elif dc not in valid:
            rep.error(
                f"findings.json: {fid} has defect_class={dc!r}, which is not in "
                "the closed vocabulary at references/defect-classes.md. Use the "
                "family's '-other' member if nothing else fits."
            )


def check_reachable_by(findings_data: dict, rep: Report) -> None:
    path = PLUGIN_ROOT / "references" / "threat-actors.md"
    valid = _load_vocabulary(path, ACTOR_ROW_RE, rep, "threat-actors.md")
    if valid is None:
        return
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        rb = f.get("reachable_by")
        if not isinstance(rb, list) or not rb:
            rep.error(
                f"findings.json: {fid} has no reachable_by actors -- "
                "threat-actors.md rule 5: 'no actor means no finding'"
            )
            continue
        for actor in rb:
            if actor not in valid:
                rep.error(
                    f"findings.json: {fid} reachable_by contains {actor!r}, "
                    "which is not one of the canonical eight actors in "
                    "references/threat-actors.md"
                )


def check_cve_fabrication(findings_data: dict, rep: Report) -> None:
    """Any CVE mentioned in a finding is an error.

    The dependency-advisory subsystem was removed (fetch_advisories.py /
    dependency-advisories.json), so nothing in the pipeline can verify a CVE
    identifier. An unverifiable CVE is a fabrication risk (see
    docs/guardrails.md and references/evidence-rules.md) and cannot be
    shipped -- the finding must cite the repository evidence for the
    vulnerable dependency instead.
    """
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        rationale = f.get("rationale") or {}
        mitigation = f.get("mitigation") or {}
        text = " ".join(
            str(x or "")
            for x in (
                f.get("title"),
                f.get("description"),
                rationale.get("likelihood") if isinstance(rationale, dict) else "",
                rationale.get("impact") if isinstance(rationale, dict) else "",
                mitigation.get("recommendation") if isinstance(mitigation, dict) else "",
            )
        )
        cves = sorted(set(CVE_RE.findall(text)))
        if cves:
            rep.error(
                f"findings.json: {fid} cites {', '.join(cves)} -- no advisory "
                "data source exists in this pipeline to verify a CVE identifier, "
                "so a cited CVE cannot be shipped. Cite the repository evidence "
                "(manifest pin, lockfile entry) for the vulnerable dependency instead"
            )


def check_asset_ids(findings_data: dict, arch_graph_data: dict | None, rep: Report) -> None:
    if arch_graph_data is None:
        return  # caller already warned that --arch-graph was not supplied
    asset_ids = {
        a.get("id") for a in (arch_graph_data.get("assets") or [])
        if isinstance(a, dict) and a.get("id")
    }
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        rationale = f.get("rationale") or {}
        if not isinstance(rationale, dict):
            continue
        asset_id = rationale.get("asset_id")
        if asset_id is None:
            continue
        if asset_id not in asset_ids:
            rep.error(
                f"findings.json: {fid} rationale.asset_id={asset_id!r} does not "
                "exist in arch-graph.json assets[]"
            )


# Prose shapes that declare a finding has no data-asset consequence -- the
# same "null with stated reason" discipline findings-schema.json places on
# rationale.asset_id. When the rationale text says there is no asset, a
# non-null asset_id is a dangling binding (defect D5).
_NO_ASSET_PROSE_RE = re.compile(
    r"asset_id\s+is\s+null"
    r"|no\s+(?:modeled|modelled)\s+(?:data[-\s]+)?asset"
    r"|no\s+data[-\s]+asset"
    r"|no\s+asset\s+(?:is\s+)?(?:affected|impacted|at\s+risk|consequence)",
    re.IGNORECASE,
)


def check_rationale_asset_consistency(findings_data: dict, rep: Report) -> None:
    """Warn when `rationale.asset_id` contradicts the analysis prose (D5).

    A finding whose `rationale.impact` text declares that no modeled data
    asset is affected ("asset_id is null", "no modeled data asset is
    affected") while the same `rationale.asset_id` is populated carries a
    dangling binding -- consolidation/QA populated the field against its
    own analysis. Warn-level: the prose is the author's stated intent and
    the field is mechanical, so the disagreement is the defect, not either
    half alone. Independent of --arch-graph -- the contradiction exists in
    findings.json itself.
    """
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        rationale = f.get("rationale") or {}
        if not isinstance(rationale, dict):
            continue
        asset_id = rationale.get("asset_id")
        if asset_id is None:
            continue
        impact_text = str(rationale.get("impact") or "")
        if _NO_ASSET_PROSE_RE.search(impact_text):
            rep.warn(
                f"findings.json: {fid} rationale.asset_id={asset_id!r} "
                "contradicts its own impact prose, which declares no "
                "modeled data asset -- set asset_id to null or reconcile "
                "the prose",
                cls="rationale-asset-consistency", key=str(fid),
            )


_AP_RATING_ENUM = frozenset({"Low", "Medium", "High", "Critical"})
_AP_TECHNIQUE_FRAMEWORKS = frozenset({"MITRE-ATTACK", "MITRE-ATLAS"})
_AP_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$|^AML\.T\d+(?:\.\d+)?$")


def _check_attack_path_card_fields(ap: dict, apid: str, rep: Report) -> None:
    """Malformed-value gate for the ticket-#102 card fields.

    Every new attack-path field is optional, so absence is legal -- but a
    present field must carry the contract's shape and vocabulary:
    ``preconditions`` is a list of non-empty strings, ``attack_technique``
    is a ``{framework, id}`` pair whose id is a technique (never a
    tactic) that exists verbatim in the named bundled corpus,
    ``risk_rating`` uses the findings enum on the path and on each step,
    ``detection`` carries a description and a step reference that
    resolves inside this chain, and ``default_deployed`` is a boolean or
    null.
    """
    rating = ap.get("risk_rating")
    if rating is not None and rating not in _AP_RATING_ENUM:
        rep.error(
            f"findings.json: attack_paths[{apid}] risk_rating={rating!r} "
            "is not one of Low|Medium|High|Critical (findings-schema.json)"
        )
    pre = ap.get("preconditions")
    if pre is not None:
        if not isinstance(pre, list):
            rep.error(
                f"findings.json: attack_paths[{apid}] preconditions must "
                "be an array of condition strings (findings-schema.json)"
            )
        else:
            for i, cond in enumerate(pre):
                if not isinstance(cond, str) or not cond.strip():
                    rep.error(
                        f"findings.json: attack_paths[{apid}] "
                        f"preconditions[{i}] is not a non-empty string "
                        "(findings-schema.json)"
                    )
    tech = ap.get("attack_technique")
    if tech is not None:
        if not isinstance(tech, dict):
            rep.error(
                f"findings.json: attack_paths[{apid}] attack_technique "
                "must be an object {framework, id} (findings-schema.json)"
            )
        else:
            framework = tech.get("framework")
            tech_id = tech.get("id")
            if framework not in _AP_TECHNIQUE_FRAMEWORKS:
                rep.error(
                    f"findings.json: attack_paths[{apid}] "
                    f"attack_technique.framework={framework!r} -- expected "
                    "MITRE-ATTACK or MITRE-ATLAS (findings-schema.json)"
                )
            elif not (isinstance(tech_id, str)
                      and _AP_TECHNIQUE_ID_RE.match(tech_id)):
                rep.error(
                    f"findings.json: attack_paths[{apid}] "
                    f"attack_technique.id={tech_id!r} is not a technique "
                    "id (T####/T####.### or AML.T####[.###]) -- a tactic "
                    "id or free text is malformed (findings-schema.json)"
                )
            else:
                ids = _load_framework_ids(framework, rep)
                if ids is not None and tech_id not in ids:
                    rep.error(
                        f"findings.json: attack_paths[{apid}] "
                        f"attack_technique.id={tech_id!r} is not in the "
                        f"bundled corpus references/frameworks/"
                        f"{FRAMEWORK_SOURCES[framework][0]} -- technique "
                        "ids must never be invented or approximated"
                    )
    detection = ap.get("detection")
    if detection is not None:
        if not isinstance(detection, dict):
            rep.error(
                f"findings.json: attack_paths[{apid}] detection must be "
                "an object {description, at_step_finding_id?} "
                "(findings-schema.json)"
            )
        else:
            if not (isinstance(detection.get("description"), str)
                    and detection["description"].strip()):
                rep.error(
                    f"findings.json: attack_paths[{apid}] "
                    "detection.description is required and must be a "
                    "non-empty string (findings-schema.json)"
                )
            det_fid = detection.get("at_step_finding_id")
            if det_fid is not None:
                step_fids = {
                    s.get("finding_id") for s in (ap.get("steps") or [])
                    if isinstance(s, dict)
                }
                if det_fid not in step_fids:
                    rep.error(
                        f"findings.json: attack_paths[{apid}] "
                        f"detection.at_step_finding_id={det_fid!r} does "
                        "not name one of this chain's steps[] "
                        "finding_ids -- the detection point must land on "
                        "the chain itself (findings-schema.json)"
                    )
    dd = ap.get("default_deployed")
    if dd is not None and not isinstance(dd, bool):
        rep.error(
            f"findings.json: attack_paths[{apid}] "
            f"default_deployed={dd!r} must be a boolean or null "
            "(findings-schema.json)"
        )


def check_attack_paths_integrity(
    findings_data: dict,
    arch_graph_data: dict | None,
    rep: Report,
) -> None:
    finding_ids = {
        f.get("id") for f in findings_data.get("findings", [])
        if isinstance(f, dict) and f.get("id")
    }
    asset_ids = None
    if arch_graph_data is not None:
        asset_ids = {
            a.get("id") for a in (arch_graph_data.get("assets") or [])
            if isinstance(a, dict) and a.get("id")
        }

    for ap in findings_data.get("attack_paths") or []:
        if not isinstance(ap, dict):
            continue
        apid = ap.get("id", "<no id>")
        for step in ap.get("steps") or []:
            if not isinstance(step, dict):
                continue
            step_fid = step.get("finding_id")
            if step_fid not in finding_ids:
                rep.error(
                    f"findings.json: attack_paths[{apid}] step cites "
                    f"finding_id={step_fid!r}, which does not exist in "
                    "findings[] -- a dangling reference fails the QA gate "
                    "(findings-schema.json)"
                )
            step_rating = step.get("risk_rating")
            if step_rating is not None and step_rating not in _AP_RATING_ENUM:
                rep.error(
                    f"findings.json: attack_paths[{apid}] step "
                    f"({step_fid!r}) risk_rating={step_rating!r} is not "
                    "one of Low|Medium|High|Critical "
                    "(findings-schema.json)"
                )
        _check_attack_path_card_fields(ap, apid, rep)
        terminal = ap.get("terminal_asset_id")
        if terminal is None:
            # Null is legal when `terminal_data_class` carries the
            # destination -- sec_review.py's THREAT_QA_PROMPT sanctions it
            # and render_attack_paths.py draws a deliberate "no graph
            # asset" terminal (findings-schema.json). The defect is a null
            # terminal with nothing stating the destination's data class.
            if not ap.get("terminal_data_class"):
                rep.error(
                    f"findings.json: attack_paths[{apid}] terminal_asset_id "
                    "is null and no terminal_data_class carries the "
                    "destination -- a confirmed chain must name the asset "
                    "or the data classification it ends on "
                    "(findings-schema.json)"
                )
        elif asset_ids is not None and terminal not in asset_ids:
            rep.error(
                f"findings.json: attack_paths[{apid}] terminal_asset_id="
                f"{terminal!r} does not exist in arch-graph.json assets[]"
            )
        cheapest = ap.get("cheapest_break") or {}
        if isinstance(cheapest, dict):
            step_fid = cheapest.get("step_finding_id")
            if step_fid and step_fid not in finding_ids:
                rep.error(
                    f"findings.json: attack_paths[{apid}] "
                    f"cheapest_break.step_finding_id={step_fid!r} does not "
                    "exist in findings[]"
                )
        # `default_deployed` is mechanical wherever the deployable-unit
        # signal resolves (qa_consolidate_findings.py writes it from the
        # graph). A field contradicting the signal -- or absent/null where
        # a signal exists, meaning the mechanical fill was bypassed -- is
        # a contract defect, not an authored judgment.
        signal = report_integrity.attack_path_default_deployed(
            ap, arch_graph_data)
        if signal is not None and ap.get("default_deployed") != signal:
            rep.error(
                f"findings.json: attack_paths[{apid}] "
                f"default_deployed={ap.get('default_deployed')!r} "
                f"contradicts the deployable-unit signal ({signal}) "
                "resolved from the terminal asset's stored_in[] nodes -- "
                "the flag is populated mechanically from the graph, not "
                "authored (findings-schema.json)"
            )


def check_attack_path_diagrams(
    report_text: str, findings_data: dict, rep: Report
) -> None:
    """Every confirmed attack path carries the injected Mermaid diagram.

    `render_attack_paths.py` splices a marked `flowchart LR` under each
    confirmed path's `#### AP-<id>` subsection at finalize time; the marker
    plus a `*Covers: AP-<id>*` caption are what make the drawing checkable
    rather than decorative. A confirmed chain with no subsection, no diagram,
    or no caption is a contract error -- the reader cannot see the chain the
    register asserts. Mermaid found inside an AP subsection *outside* the
    injected markers is warned on: authored diagrams in this section bypass
    the deterministic renderer's evidence boundary (every node/edge derives
    from `attack_paths[]`), which is the reason the diagrams are generated.
    """
    attack_paths = [
        ap for ap in (findings_data.get("attack_paths") or [])
        if isinstance(ap, dict) and isinstance(ap.get("id"), str)
    ]
    confirmed = [ap for ap in attack_paths if ap.get("confirmed") is not False]
    if not confirmed:
        return

    m = re.search(
        r"^###\s+Attack\s+Paths\s*$(.*?)(?=^#{2,3}\s|\Z)",
        report_text,
        re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )
    if m is None:
        rep.error(
            f"findings.json confirms {len(confirmed)} attack path(s) but the "
            "report has no '### Attack Paths' section -- confirmed chains "
            "are reported individually (references/report-template.md)"
        )
        return
    section = m.group(1)

    parts = re.split(r"(?m)^(####\s+AP-[0-9a-f]{10}\b[^\n]*)$", section)
    bodies: dict[str, str] = {}
    for i in range(1, len(parts) - 1, 2):
        apid_m = re.search(r"AP-[0-9a-f]{10}", parts[i])
        if apid_m:
            bodies[apid_m.group(0)] = parts[i + 1]

    known = {ap["id"] for ap in attack_paths}
    for ap in confirmed:
        apid = ap["id"]
        body = bodies.get(apid)
        if body is None:
            rep.error(
                f"attack_paths[{apid}] is confirmed but no '#### {apid}' "
                "subsection exists under ### Attack Paths -- confirmed "
                "chains are reported individually"
            )
            continue
        marker = render_attack_paths.MARK_OPEN.format(apid=apid)
        if marker not in body or "```mermaid" not in body:
            rep.error(
                f"#### {apid}: confirmed attack path carries no injected "
                "Mermaid diagram -- render_attack_paths.py splices one under "
                "every confirmed path's subsection at finalize time"
            )
        else:
            if not re.search(
                rf"(?im)^\s*\**\s*covers\s*:\s*{re.escape(apid)}\s*\**\s*$",
                body,
            ):
                rep.error(
                    f"#### {apid}: injected diagram has no '*Covers: {apid}*' "
                    "caption -- the caption ties the drawing to the register "
                    "entry"
                )
            outside = re.sub(
                r"<!--\s*attack-path-diagram:AP-[0-9a-f]{10}\s*-->"
                r".*?<!--\s*/attack-path-diagram\s*-->",
                "",
                body,
                flags=re.DOTALL,
            )
            if "```mermaid" in outside:
                rep.warn(
                    f"#### {apid}: an unmarked (authored) Mermaid block sits "
                    "inside the subsection -- attack-path diagrams are "
                    "generated by render_attack_paths.py so every node/edge "
                    "stays inside the attack_paths[] evidence boundary"
                )
        for step in ap.get("steps") or []:
            fid = step.get("finding_id") if isinstance(step, dict) else None
            if fid and fid not in body:
                rep.warn(
                    f"#### {apid}: step finding {fid} is not cited anywhere "
                    "in the subsection -- the prose and diagram should name "
                    "every step's finding_id"
                )
    for heading_id in bodies:
        if heading_id not in known:
            rep.warn(
                f"#### {heading_id}: subsection cites an attack path absent "
                "from findings.json attack_paths[]"
            )


# ---------------------------------------------------------------------------
# Rendered-edge <-> graph-edge consistency gate (spec #88 item 10)
# ---------------------------------------------------------------------------
# The deterministic renderers project arch-graph.json / attack_paths[] into
# the marked figures they splice into the report. The gate replays each
# renderer's projection and diffs it against the edges parsed out of the
# shipped figure: a drawn edge with no record behind it is a phantom, a
# record in render scope that was not drawn is a dropped projection edge --
# both are errors because the figure is supposed to be the graph, not an
# approximation of it.

_DFD_BLOCK_RE = re.compile(
    r"<!--\s*arch-graph-diagram\s*-->(.*?)<!--\s*/arch-graph-diagram\s*-->",
    re.DOTALL,
)
_UNION_BLOCK_RE = re.compile(
    r"<!--\s*attack-graph-diagram\s*-->(.*?)<!--\s*/attack-graph-diagram\s*-->",
    re.DOTALL,
)
_AP_BLOCK_RE = re.compile(
    r"<!--\s*attack-path-diagram:(AP-[0-9a-f]{10})\s*-->"
    r"(.*?)<!--\s*/attack-path-diagram\s*-->",
    re.DOTALL,
)
_MERMAID_FENCE_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)
# Arrow separator in a drawn edge statement, including an optional
# `|"label"|` payload -- labels are consumed with the separator so a `|` or
# arrow inside quoted text never splits the statement wrongly.
_DRAWN_ARROW_RE = re.compile(
    r"\s*(?:-{2,}[xo>]?|={2,}>|-\.->)\s*(?:\|[^\n]*\|)?\s*"
)
_DRAWN_NODE_RE = re.compile(r"([A-Za-z_]\w*)")
_DRAWN_SKIP_RE = re.compile(
    r"^(subgraph|end|linkStyle|classDef|class|style|click|direction"
    r"|accTitle|accDescr|autonumber)\b"
)
_CONSISTENCY_SAMPLE = 10


def _drawn_edge_pairs(mermaid_body: str) -> set[tuple[str, str]]:
    """`(src_id, dst_id)` pairs drawn by a fenced Mermaid body.

    Splits each statement on the arrow (+ optional `|label|`) so chains
    (`a --> b --> c`) count pairwise, then takes the leading identifier of
    each fragment (node ids, never label text). Lines that carry no arrow,
    or whose nodes do not start with an identifier, contribute nothing.
    """
    pairs: set[tuple[str, str]] = set()
    for raw in mermaid_body.splitlines():
        s = raw.strip()
        if not s or s.startswith("%%") or _DRAWN_SKIP_RE.match(s):
            continue
        parts = _DRAWN_ARROW_RE.split(s)
        if len(parts) < 2:
            continue
        nodes = []
        for part in parts:
            m = _DRAWN_NODE_RE.match(part)
            nodes.append(m.group(1) if m else None)
        if len(nodes) < 2 or any(n is None for n in nodes):
            continue
        pairs.update(zip(nodes, nodes[1:]))
    return pairs


def _drawn_in_blocks(blocks: list) -> set[tuple[str, str]]:
    drawn: set[tuple[str, str]] = set()
    for body in blocks:
        for fence in _MERMAID_FENCE_RE.findall(body):
            drawn |= _drawn_edge_pairs(fence)
    return drawn


def _diff_drawn_vs_expected(
    drawn: set[tuple[str, str]],
    expected: set[tuple[str, str]],
    describe: dict | None,
    label: str,
    rep: Report,
) -> None:
    """Error on both directions of a drawn-vs-expected edge mismatch."""
    extra = sorted(drawn - expected)
    for src, dst in extra[:_CONSISTENCY_SAMPLE]:
        rep.error(
            f"{label}: rendered edge {src} -> {dst} has no arch-graph edge "
            "behind it -- a phantom draw (the spliced figure was not "
            "generated from the supplied artifacts)"
        )
    if len(extra) > _CONSISTENCY_SAMPLE:
        rep.error(
            f"{label}: ... and {len(extra) - _CONSISTENCY_SAMPLE} more "
            "phantom rendered edge(s)"
        )
    missing = sorted(expected - drawn)
    for src, dst in missing[:_CONSISTENCY_SAMPLE]:
        desc = ""
        if describe and (src, dst) in describe:
            e = describe[(src, dst)]
            desc = (
                f" ({e.get('from')} -> {e.get('to')}, kind "
                f"{e.get('kind')})"
            )
        rep.error(
            f"{label}: edge {src} -> {dst}{desc} is in render scope but "
            "not rendered -- a dropped projection edge"
        )
    if len(missing) > _CONSISTENCY_SAMPLE:
        rep.error(
            f"{label}: ... and {len(missing) - _CONSISTENCY_SAMPLE} more "
            "dropped edge(s)"
        )


def check_rendered_edge_consistency(
    report_text: str,
    arch_graph_data: dict | None,
    findings_data: dict | None,
    rep: Report,
) -> None:
    """Every edge a deterministic figure draws maps to its model, and back.

    Three marked figures are in scope:

    - ``arch-graph-diagram``: expected edges replay
      ``render_dfd``'s default projection (package-kind exclusion,
      test-component exclusion, deployable collapsing) over
      ``--arch-graph``, keyed by the same ``sanitise_id`` the renderer
      prints.
    - ``attack-path-diagram:AP-<id>``: expected edges are the chain's own
      traversal ``actor -> s1 -> ... -> sN -> term`` from
      ``attack_paths[<id>]``.
    - ``attack-graph-diagram``: expected edges are
      ``render_attack_graph.build_union``'s transition set over the
      confirmed ``attack_paths[]``.
    """
    dfd_blocks = _DFD_BLOCK_RE.findall(report_text or "")
    if len(dfd_blocks) > 1:
        rep.warn(
            f"{len(dfd_blocks)} arch-graph-diagram marked blocks in the "
            "report -- the render_dfd.py splice is idempotent, so a "
            "duplicate means an earlier block was not stripped"
        )
    if arch_graph_data is not None:
        if not dfd_blocks:
            rep.warn(
                "--arch-graph supplied but the report carries no injected "
                "<!-- arch-graph-diagram --> figure to reconcile -- "
                "render_dfd.py splices the deterministic trust-boundary "
                "diagram at finalize; when it cannot (no matching heading) "
                "the section ships unrendered"
            )
        else:
            filtered, _excluded, _dropped = render_dfd.filter_graph(
                arch_graph_data, render_dfd.DEFAULT_EXCLUDED_KINDS, True
            )
            filtered, _counts, _drops = render_dfd.collapse_deployables(filtered)
            expected: dict[tuple[str, str], dict] = {}
            for edge in filtered.get("edges") or []:
                if not isinstance(edge, dict):
                    continue
                key = (
                    render_dfd.sanitise_id(str(edge.get("from") or "")),
                    render_dfd.sanitise_id(str(edge.get("to") or "")),
                )
                expected.setdefault(key, edge)
            _diff_drawn_vs_expected(
                _drawn_in_blocks(dfd_blocks), set(expected), expected,
                "arch-graph-diagram", rep,
            )

    ap_blocks = _AP_BLOCK_RE.findall(report_text or "")
    union_blocks = _UNION_BLOCK_RE.findall(report_text or "")
    if (ap_blocks or union_blocks) and findings_data is None:
        rep.warn(
            "attack-path figure edge consistency not checked: --findings "
            "was not supplied"
        )
        return
    if findings_data is None:
        return

    aps = {
        ap.get("id"): ap
        for ap in (findings_data.get("attack_paths") or [])
        if isinstance(ap, dict)
    }
    for apid, body in ap_blocks:
        ap = aps.get(apid)
        if ap is None:
            continue  # check_attack_path_diagrams warns on the unknown id
        steps = [s for s in (ap.get("steps") or []) if isinstance(s, dict)]
        expected_pairs: set[tuple[str, str]] = set()
        prev = "actor"
        for n, _step in enumerate(steps, 1):
            expected_pairs.add((prev, f"s{n}"))
            prev = f"s{n}"
        expected_pairs.add((prev, "term"))
        _diff_drawn_vs_expected(
            _drawn_in_blocks([body]), expected_pairs, None,
            f"attack-path card {apid}", rep,
        )

    confirmed = [
        ap for ap in aps.values() if ap.get("confirmed") is not False
    ]
    if union_blocks:
        if len(union_blocks) > 1:
            rep.warn(
                f"{len(union_blocks)} attack-graph-diagram marked blocks "
                "in the report -- the splice is idempotent, so a duplicate "
                "means an earlier block was not stripped"
            )
        model = render_attack_graph.build_union(
            [ap for ap in (findings_data.get("attack_paths") or [])
             if isinstance(ap, dict)]
        )
        _diff_drawn_vs_expected(
            _drawn_in_blocks(union_blocks), set(model["transitions"]), None,
            "combined attack graph", rep,
        )
    elif confirmed:
        rep.warn(
            f"{len(confirmed)} confirmed attack path(s) but no combined "
            "attack-graph-diagram figure was spliced under '### Attack "
            "Paths' -- render_attack_graph.py runs at finalize"
        )


# ---------------------------------------------------------------------------
# Repo-facts claim gates (spec #88 item 10)
# ---------------------------------------------------------------------------
# Findings that make checkable claims get checked against the keyed
# extractor signals:
# - a "runs as root / no USER directive" claim about a container file that
#   is NOT in dockerfiles_missing_user (i.e. it declares a final-stage
#   USER) is a contradiction -> error; the mirror claim ("runs as
#   non-root") about a file that IS listed is also a contradiction.
# - a "does not handle proxy/forwarded headers" claim about a file where
#   proxy_header_signals anchors markers is a contradiction -> error.
# - a "trusts/processes X-Forwarded-For" claim citing a file:line with no
#   matching signal (or a file with no signals at all) is unverifiable,
#   not false -- the proxy scan set is bounded -- so warn.
# Coverage of the container-file set derives from repo-index.json's
# categories.container_files plus the full files[] list (the category view
# is capped at 50; the extractor itself scanned the untruncated set).

# Mirrors scout_repo.py CATEGORY_PATTERNS["container_files"] -- the same
# shape, duplicated rather than imported because the validator keeps its
# dependency surface small; both are `(^|/)Dockerfile[^/]*$` /
# `(^|/)Containerfile[^/]*$`.
_CONTAINER_FILE_RE = re.compile(
    r"(^|/)(Dockerfile|Containerfile)[^/]*$", re.IGNORECASE
)
_CONTAINER_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_./\\-]*(?:Dockerfile|Containerfile)[A-Za-z0-9_.-]*"
)
_REF_SPLIT_RE = re.compile(
    r"^(?P<path>.+?)(?::(?P<line>\d+)(?:-\d+)?|#[\w.\-\[\]]+)?$"
)
_ROOT_USER_CLAIM_RE = re.compile(
    r"(?i)\b(?:runs?|running|executes?|defaults?)\s+as\s+(?:the\s+)?root\b"
    r"|\bUSER\s+root\b"
    r"|\bno\s+USER\s+(?:directive|instruction|line)\b"
    r"|\bUSER\s+(?:directive|instruction|line)\s+is\s+(?:absent|missing)\b"
    r"|\b(?:missing|lacks?|without)\s+(?:a\s+)?USER\s+(?:directive|instruction|line)\b"
)
_NONROOT_CLAIM_RE = re.compile(
    r"(?i)\b(?:runs?|running|executes?)\s+as\s+(?:a\s+)?non[-\s]?root\b"
    r"|\bnon[-\s]?root\s+(?:container\s+)?user\b"
    r"|\bdrops?\s+(?:to\s+a\s+|privileges\s+to\s+a\s+)?non[-\s]?root\b"
    r"|\bUSER\s+(?:directive|instruction)\s+is\s+(?:set|present|declared|configured)\b"
)
_PROXY_TERMS = (
    r"x[-_ ]?forwarded[-_ ]?for|x[-_ ]?real[-_ ]?ip|rfc\s*7239|"
    r"forwarded[-\s]?headers?|proxy[-\s]?headers?|trusted[-\s]?prox"
    r"|proxy[-\s]?protocol"
)
_PROXY_ABSENT_CLAIM_RE = re.compile(
    r"(?i)\b(?:does\s+not|doesn'?t|do\s+not|never)\s+"
    r"(?:trust|process|parse|read|honou?r|handle|forward|accept|consume|use)s?\s+"
    r"[^.\n]{0,60}?\b(?:" + _PROXY_TERMS + r")\b"
    r"|\bno\s+(?:proxy[-\s]?header|forwarded[-\s]?header"
    r"|x[-_ ]?forwarded[-_ ]?for)\s+"
    r"(?:handling|processing|support|trust|headers?|markers?|directives?)\b"
)
_PROXY_PRESENT_CLAIM_RE = re.compile(
    r"(?i)\b(?:trusts?|accepts?|honou?rs?|parses?|processes|reads?|consumes?"
    r"|relies?\s+on|uses?|forwards?)\s+[^.\n]{0,60}?\b(?:"
    + _PROXY_TERMS + r")\b"
)


def _finding_refs(finding: dict) -> list[tuple[str, int | None]]:
    """`(file, line|None)` per evidence[] reference, normalized."""
    refs: list[tuple[str, int | None]] = []
    for ev in finding.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        ref = str(ev.get("reference") or "").strip()
        if not ref:
            continue
        m = _REF_SPLIT_RE.match(ref)
        if not m:
            continue
        line = m.group("line")
        refs.append((
            _norm_signal_file(m.group("path")),
            int(line) if line else None,
        ))
    return refs


def check_fact_claim_gates(
    facts: dict | None,
    findings_data: dict | None,
    repo_index_data: dict | None,
    rep: Report,
) -> None:
    """Check Dockerfile-USER and proxy-header claims against repo-facts.

    Only `findings.json` entries are scanned -- the register mirrors them
    (OUT-2), so the finding is the claim-bearing record; report prose adds
    no second pass.
    """
    if not isinstance(facts, dict):
        return
    missing_user_entries = facts.get("dockerfiles_missing_user")
    proxy_entries = facts.get("proxy_header_signals")
    if not isinstance(missing_user_entries, list) and not isinstance(
        proxy_entries, list
    ):
        return

    missing_user: set[str] = set()
    for e in missing_user_entries or []:
        if isinstance(e, dict) and e.get("file"):
            missing_user.add(_norm_signal_file(e["file"]))
        else:
            rep.warn(
                "repo-facts dockerfiles_missing_user entry is malformed "
                "(no 'file' key)",
                cls="fact-claim-gate",
            )

    # Coverage of all Dockerfiles derives from repo-index.json: the capped
    # categories.container_files view UNION the never-truncated files[]
    # filtered by the same container-file pattern -- the extractor scanned
    # the untruncated set, so 'in container_files but not missing_user'
    # means a final-stage USER was observed.
    container_files: set[str] = set()
    index_ok = isinstance(repo_index_data, dict)
    if index_ok:
        cats = repo_index_data.get("categories") or {}
        for rel in cats.get("container_files") or []:
            container_files.add(_norm_signal_file(rel))
        for rel in repo_index_data.get("files") or []:
            nrel = _norm_signal_file(rel)
            if nrel and _CONTAINER_FILE_RE.search(nrel):
                container_files.add(nrel)
    if missing_user:
        if index_ok:
            for f in sorted(missing_user - container_files):
                rep.warn(
                    f"repo-facts dockerfiles_missing_user names {f!r} but "
                    "repo-index.json's container_files does not -- the two "
                    "artifacts disagree (stale index or a scan outside the "
                    "category)",
                    cls="fact-claim-gate",
                    key=f"dockerfile-user-phantom:{f}",
                )
        else:
            rep.warn(
                "container-file coverage of dockerfiles_missing_user not "
                "checked: --repo-index was not supplied",
                cls="fact-claim-gate",
            )

    proxy_signals = [
        e for e in proxy_entries or [] if isinstance(e, dict)
    ]
    sig_files = {
        _norm_signal_file(e["file"])
        for e in proxy_signals if e.get("file")
    }
    sig_keys = {
        k for k in (_signal_key(e) for e in proxy_signals) if k
    }
    sig_lines: dict[str, list[int]] = {}
    for e in proxy_signals:
        ef = _norm_signal_file(e.get("file"))
        el = e.get("line")
        if ef and isinstance(el, int) and not isinstance(el, bool):
            sig_lines.setdefault(ef, []).append(el)

    for finding in (findings_data or {}).get("findings") or []:
        if not isinstance(finding, dict):
            continue
        fid = finding.get("id", "<no id>")
        ftext = json.dumps(finding)
        refs = _finding_refs(finding)

        known_container = container_files | missing_user
        cited = {r[0] for r in refs if r[0]}
        for k in known_container | sig_files:
            if k and k in ftext:
                cited.add(k)
        for tok in _CONTAINER_TOKEN_RE.findall(ftext):
            tok = _norm_signal_file(tok)
            if not tok:
                continue
            matches = [
                k for k in known_container
                if k == tok or k.endswith("/" + tok)
            ]
            cited.add(matches[0] if len(matches) == 1 else tok)

        root_claim = bool(_ROOT_USER_CLAIM_RE.search(ftext))
        nonroot_claim = bool(_NONROOT_CLAIM_RE.search(ftext))
        if root_claim or nonroot_claim:
            cited_containers = {
                c for c in cited
                if c and (
                    _CONTAINER_FILE_RE.search(c)
                    or c in container_files or c in missing_user
                )
            }
            for c in sorted(cited_containers):
                if root_claim:
                    if c in missing_user:
                        pass
                    elif c in container_files:
                        rep.error(
                            f"findings.json: {fid} claims {c} runs as "
                            "root / has no USER directive, but "
                            "dockerfiles_missing_user does not list it -- "
                            "the extractor observed a final-stage USER; "
                            "the claim contradicts the evidence"
                        )
                    else:
                        rep.warn(
                            f"findings.json: {fid} asserts a runs-as-root "
                            f"/ missing-USER claim about {c!r}, which is "
                            "not a known container file (absent from "
                            "repo-index container_files) -- the claim is "
                            "unverifiable",
                            cls="fact-claim-gate",
                            key=f"dockerfile-user-claim:{fid}:{c}",
                        )
                if nonroot_claim:
                    if c in missing_user:
                        rep.error(
                            f"findings.json: {fid} claims {c} runs as "
                            "non-root / declares a USER directive, but "
                            "dockerfiles_missing_user lists it -- the "
                            "extractor found no final-stage USER; the "
                            "claim contradicts the evidence"
                        )
                    elif c not in container_files:
                        rep.warn(
                            f"findings.json: {fid} asserts a non-root "
                            f"claim about {c!r}, which is not a known "
                            "container file -- the claim is unverifiable",
                            cls="fact-claim-gate",
                            key=f"dockerfile-user-claim:{fid}:{c}",
                        )

        absent_claim = bool(_PROXY_ABSENT_CLAIM_RE.search(ftext))
        # A claim carrying both verbs ("does not process") is an absence
        # claim -- presence checks would double-report the same sentence.
        present_claim = (
            not absent_claim
            and bool(_PROXY_PRESENT_CLAIM_RE.search(ftext))
        )
        errored_files: set[str] = set()
        if absent_claim:
            for c in sorted(cited & sig_files):
                where = ", ".join(
                    f"{c}:{n}"
                    for n in sorted(set(sig_lines.get(c, [])))[:3]
                ) or c
                rep.error(
                    f"findings.json: {fid} claims {c} does not "
                    "trust/process proxy or forwarded headers, but "
                    f"proxy_header_signals anchors markers at {where} -- "
                    "the claim contradicts the extractor's evidence"
                )
                errored_files.add(c)
        if present_claim:
            for file, line in refs:
                if not file or file in errored_files:
                    continue
                if file in sig_files:
                    if line and f"{file}:{line}" not in sig_keys:
                        rep.warn(
                            f"findings.json: {fid} cites {file}:{line} "
                            "for a proxy-header claim but "
                            f"proxy_header_signals anchors {file} at "
                            f"line(s) {sorted(set(sig_lines[file]))[:5]} "
                            "-- verify the anchor",
                            cls="fact-claim-gate",
                            key=f"proxy-claim-anchor:{fid}:{file}:{line}",
                        )
                else:
                    rep.warn(
                        f"findings.json: {fid} asserts proxy-header "
                        f"handling in {file} but proxy_header_signals "
                        "records no marker there -- the bounded scan may "
                        "miss it; verify the claim",
                        cls="fact-claim-gate",
                        key=f"proxy-claim-unverified:{fid}:{file}",
                    )


def check_citation_line_ranges(findings_data: dict, repo_path: Path | None, rep: Report) -> None:
    """Fold validate_citations.py's prose-scanning logic into this validator.

    `_check_reference()` above already resolves every `evidence[].reference`.
    This closes the remaining gap: a `path:line` token written into `title`,
    `description`, or `mitigation.recommendation` prose (rather than the
    structured `evidence[]` array) that validate_citations.py would catch when
    run as the separate Step 6b, but which this script alone would otherwise
    wave through.
    """
    if repo_path is None:
        rep.warn("cited line ranges in prose not checked: --repo was not supplied")
        return
    for f in findings_data.get("findings", []):
        if not isinstance(f, dict):
            continue
        fid = f.get("id", "<no id>")
        mitigation = f.get("mitigation") or {}
        prose_parts = [str(f.get("title") or ""), str(f.get("description") or "")]
        if isinstance(mitigation, dict):
            prose_parts.append(str(mitigation.get("recommendation") or ""))
        for text in prose_parts:
            for token in validate_citations._extract_path_tokens(text):
                for err in validate_citations._validate_ref(repo_path, token):
                    rep.error(f"findings.json: {fid} prose citation: {err}")


def check_control_assurance(arch_graph_data: dict | None,
                            findings_data: dict | None,
                            rep: Report) -> None:
    """OUT-22: 'enforced' is earned by falsification, never by presence.

    Every controls[] entry claiming `enforced` must carry a falsification
    record whose result is 'verified' -- the G1 failure mode was crediting a
    guarantee because the mechanism existed. Separately, any remaining overlap
    between an enforced/partial/unverified control's evidence range and a
    finding's evidence range is surfaced as a warning: the same lines cannot
    silently prove a control holds and contain the defect that breaks it (G7).
    The merge stage should already have adjudicated these via
    control_conflicts[] -- what reaches the report unresolved is a defect the
    reader must see, not a silent contradiction.
    """
    if arch_graph_data is None:
        return
    controls = arch_graph_data.get("controls") or []
    for c in controls:
        if not isinstance(c, dict):
            continue
        status = c.get("status")
        if status != "enforced":
            continue
        fals = c.get("falsification")
        ok = isinstance(fals, dict) and fals.get("result") == "verified"
        if not ok:
            rep.error(
                f"arch-graph.json: control {c.get('id', c.get('name', '?'))!r} "
                "claims status 'enforced' without a falsification record whose "
                "result is 'verified' -- presence of a mechanism is 'unverified', "
                "not 'enforced' (OUT-22)"
            )
    if findings_data is None:
        return
    findings = findings_data.get("findings") or []
    conflicts = _control_finding_overlaps(arch_graph_data, findings)
    for conflict in conflicts[:20]:
        rep.warn(
            "control/finding evidence overlap (G7): "
            f"control {conflict['control_id']!r} ({conflict['control_status']}) "
            f"and finding {conflict['finding_id']!r} both cite "
            f"{conflict['shared_reference']} -- adjudicate: downgrade the "
            "control, fix the finding, or record why both hold",
            cls="control-finding-overlap",
            key=f"{conflict['control_id']}|{conflict['finding_id']}",
        )
    if len(conflicts) > 20:
        rep.warn(f"... and {len(conflicts) - 20} more control/finding overlaps",
                 cls="control-finding-overlap")


def check_flow_checklists(discovery: dict | None, threat: dict | None,
                          rep: Report) -> None:
    """OUT-22: every security-category flow has all checklist properties
    dispositioned in flow_checks[] -- absence of a row is how G3 happened."""
    if discovery is None or threat is None:
        return
    flows = discovery.get("flows") or []
    checks = threat.get("flow_checks") or []
    if not isinstance(checks, list):
        rep.error("threat-model-manifest.json: flow_checks is not a list")
        return
    by_flow: dict[str, dict[str, dict]] = {}
    for row in checks:
        if not isinstance(row, dict):
            continue
        fid = row.get("flow_id")
        prop = row.get("property")
        if isinstance(fid, str) and isinstance(prop, str):
            by_flow.setdefault(fid, {})[prop] = row
        disp = row.get("disposition")
        if disp is not None and disp not in FLOW_CHECK_DISPOSITIONS:
            rep.error(
                f"flow_checks row (flow {fid!r}, property {prop!r}) has invalid "
                f"disposition {disp!r}"
            )
        if disp in ("not-applicable", "not-checked") and not row.get("reason"):
            rep.error(
                f"flow_checks row (flow {fid!r}, property {prop!r}) is "
                f"'{disp}' without a required reason"
            )
        if disp == "violated" and not (row.get("finding_id") or row.get("evidence")):
            rep.warn(
                f"flow_checks row (flow {fid!r}, property {prop!r}) is "
                "'violated' but names no finding_id or evidence -- the defect "
                "must land in the register or a candidate, not just the row",
                cls="flow-checklist",
                key=f"{fid}:{prop}" if fid and prop else None,
            )
    for f in flows:
        if not isinstance(f, dict):
            continue
        cat = str(f.get("category") or "").strip().lower()
        if cat not in SECURITY_FLOW_CATEGORIES:
            continue
        fid = f.get("flow_id")
        if not fid:
            continue
        rows = by_flow.get(fid, {})
        missing = [p for p in FLOW_CHECK_PROPERTIES if p not in rows]
        if missing:
            rep.error(
                f"flow_checks[]: security-category flow {fid!r} ({f.get('category')}) "
                f"has no disposition for: {', '.join(missing)} -- a flow checked "
                "for one defect class only is how the review misses the rest "
                "(references/dfd/flow-property-checklist.md)"
            )


def _norm_flow_category(cat: object) -> str:
    """Normalize a flow-category label for the SECURITY_FLOW_CATEGORIES
    lookup: case-folded plus the 'isation'/'ization' spelling fold, so an
    inventory row authored 'Authorisation' reconciles with a manifest
    carrying 'Authorization'."""
    return str(cat or "").strip().lower().replace("isation", "ization")


def _fid_sort_key(fid: str):
    m = re.match(r"^F-?(\d+)$", fid, re.IGNORECASE)
    return (0, int(m.group(1))) if m else (1, 0)


def check_flow_count_statements(report_text: str, discovery: dict | None,
                                threat: dict | None, rep: Report) -> None:
    """Every flow-count a reader could compare must agree (ticket #71):

    - each ``F<n>`` the discovery manifest's ``flows[]`` carries -- and each
      ``flow_checks[]`` row's ``flow_id`` -- must appear in the rendered
      ``### Flow Inventory by Category`` table;
    - the generated ``N security-category flow(s) dispositioned (M property
      rows)`` statement must equal the ``flow_checks[]`` distinct-flow /
      row counts it was rendered from (or the manifest/inventory
      security-category count when flow_checks[] is absent);
    - ``flows_used`` must not exceed the rendered inventory size.
    """
    has_inventory = bool(re.search(
        r"^###\s+Flow\s+Inventory\s+by\s+Category\b",
        report_text, re.MULTILINE | re.IGNORECASE))
    inventory_rows = report_integrity.flow_inventory_rows(report_text)
    inventory_ids = {fid for fid, _ in inventory_rows}
    sec_rendered = {
        fid for fid, cat in inventory_rows
        if _norm_flow_category(cat) in SECURITY_FLOW_CATEGORIES
    }

    manifest_ids: set[str] = set()
    sec_manifest: set[str] = set()
    if isinstance(discovery, dict):
        for f in discovery.get("flows") or []:
            if not isinstance(f, dict) or not f.get("flow_id"):
                continue
            fid = report_integrity.normalize_flow_id(f["flow_id"])
            manifest_ids.add(fid)
            if _norm_flow_category(f.get("category")) in \
                    SECURITY_FLOW_CATEGORIES:
                sec_manifest.add(fid)

    checks: list = []
    if isinstance(threat, dict):
        raw = threat.get("flow_checks") or []
        checks = [r for r in raw if isinstance(r, dict)] \
            if isinstance(raw, list) else []
    check_ids = {
        report_integrity.normalize_flow_id(r.get("flow_id"))
        for r in checks if r.get("flow_id")
    }

    if has_inventory:
        for fid in sorted(manifest_ids - inventory_ids, key=_fid_sort_key):
            rep.error(
                f"discovery-manifest.json flow {fid} is missing from the "
                "rendered '### Flow Inventory by Category' table -- the "
                "inventory and the manifest disagree"
            )
        for fid in sorted(check_ids - inventory_ids, key=_fid_sort_key):
            rep.error(
                f"flow_checks[] row names flow {fid}, which is missing from "
                "the rendered '### Flow Inventory by Category' table"
            )

    # The generated "**Flow property checklist.** N security-category
    # flow(s) dispositioned (M property rows)" statement is rendered from
    # flow_checks[] -- those counts are the authoritative comparison.
    for m in report_integrity.FLOW_COUNT_STMT_RE.finditer(report_text):
        stated = int(m.group(1))
        if checks:
            if stated != len(check_ids):
                rep.error(
                    f"report states {stated} security-category flow(s) "
                    f"dispositioned but flow_checks[] covers {len(check_ids)} "
                    "distinct flow(s) -- regenerate the flow-checklist "
                    "disclosure from the manifest"
                )
        else:
            bases = set()
            if discovery is not None:
                bases.add(len(sec_manifest))
            if has_inventory:
                bases.add(len(sec_rendered))
            if bases and stated not in bases:
                rep.error(
                    f"report states {stated} security-category flow(s) "
                    f"but the manifest/inventory carries "
                    f"{'/'.join(str(n) for n in sorted(bases))} -- the "
                    "flow-count statement disagrees with the data"
                )
    for m in report_integrity.PROPERTY_ROWS_RE.finditer(report_text):
        stated = int(m.group(1))
        if isinstance(threat, dict) and stated != len(checks):
            rep.error(
                f"report states {stated} flow-check property row(s) but "
                f"threat-model-manifest.json flow_checks[] has {len(checks)} "
                "-- regenerate the disclosure from the manifest"
            )

    if isinstance(threat, dict) and has_inventory:
        flows_used = threat.get("flows_used")
        if isinstance(flows_used, int) and not isinstance(flows_used, bool) \
                and flows_used > len(inventory_ids):
            rep.error(
                f"threat-model-manifest.json: flows_used={flows_used} exceeds "
                f"the {len(inventory_ids)} flow(s) in the rendered '### Flow "
                "Inventory by Category' table"
            )


def check_sweep_disposition(threat: dict | None, findings_data: dict | None,
                            rep: Report) -> None:
    """Missing-family audit (warn-level): a defect family absent from the
    register with no 'swept, none' record in sweep_disposition[] may have been
    skipped silently rather than cleared."""
    if threat is None:
        return
    records = threat.get("sweep_disposition") or []
    if not isinstance(records, list):
        rep.error("threat-model-manifest.json: sweep_disposition is not a list")
        return
    swept = set()
    for r in records:
        if not isinstance(r, dict):
            continue
        fam = r.get("family")
        disp = r.get("disposition")
        if disp not in ("hits", "none", "not-swept", "not-applicable"):
            rep.warn(f"sweep_disposition entry for {fam!r} has invalid "
                     f"disposition {disp!r}",
                     cls="sweep-disposition", key=str(fam))
            continue
        if disp == "not-swept" and not r.get("reason"):
            rep.warn(f"sweep_disposition entry for {fam!r} is 'not-swept' "
                     "without a reason",
                     cls="sweep-disposition", key=str(fam))
        if disp in ("hits", "none"):
            swept.add(str(fam).lower())
    if not records:
        rep.warn(
            "threat-model-manifest.json carries no sweep_disposition[] -- the "
            "per-family sweep audit cannot distinguish 'checked, clean' from "
            "'never checked'",
            cls="sweep-disposition",
        )
        return
    if findings_data is None:
        return
    families_in_register = {
        str(f.get("defect_class") or "").lower()
        for f in findings_data.get("findings") or []
        if isinstance(f, dict)
    }
    # A defect class represented in the register is by definition 'hits'.
    for fam in families_in_register:
        swept.discard(fam)
    unswept_named = {
        str(r.get("family")).lower()
        for r in records
        if isinstance(r, dict) and r.get("disposition") == "not-swept"
    }
    if unswept_named:
        rep.warn(
            "defect families declared 'not-swept': "
            + ", ".join(sorted(unswept_named))
            + " -- these must be visible in Coverage and Limitations, not just the manifest",
            cls="sweep-disposition",
        )


# signal_disposition[] contract (agents/threat-model-subagent.md rule 6j,
# security-architecture-review-plugin-requirements.md "Repo-facts signal
# reconciliation"): one row per scoped repo-facts signal keyed
# `{signal_class, signal_key}`, where `signal_key` is the entry's
# `file:line` -- or its own `signal_key` field when carried (defect-pattern
# and ai-signal entries use `pattern@file:line`-style keys). Every
# enumerable signal category in repo-facts.json is dispositioned; the pure
# file-inventory lists (route_and_handler_files, auth_and_middleware_files,
# test_and_fixture_files, rest_and_http_test_files,
# generated_and_build_output) are hunting context, not signals, and stay
# undispositioned on purpose.
SIGNAL_CLASS_SOURCES = {
    "secret-candidate": "secret_candidates",
    "code-pattern": "high_risk_code_patterns",
    "defect-pattern": "defect_patterns",
    "iac-key": "iac_exposure_keys",
    "runtime-setting": "runtime_security_settings",
    "package-credential": "package_source_credentials",
    "unpinned-manifest": "unpinned_dependency_manifests",
    "dockerfile-no-user": "dockerfiles_missing_user",
    "proxy-header": "proxy_header_signals",
    "api-contract": "api_contracts",
    "ai-signal": "ai_agentic_signals",
    "large-binary": "large_or_binary_files",
    "sensitive-file": "sensitive_material_files",
    "gitignored-tracked": "gitignored_but_tracked",
}
SIGNAL_DISPOSITIONS = {"finding", "candidate", "cleared", "deferred"}
# Dispositions that must carry a `reason`; dispositions that must carry a
# `ref` naming the finding/candidate the signal became.
_SIGNAL_REASON_DISPOSITIONS = {"cleared", "deferred"}
_SIGNAL_REF_DISPOSITIONS = {"finding", "candidate"}


def _norm_signal_file(value: object) -> str:
    """Normalize a repo-facts `file`/`path` for signal-key comparison:
    forward slashes, no leading './' -- the same key an entry's `file:line`
    forms no matter which side of the merge authored it."""
    s = str(value or "").strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _norm_signal_key(value: object) -> str:
    """Normalize a manifest `signal_disposition[].signal_key` the same way
    `_signal_key` normalizes the `file` half of a repo-facts entry."""
    return _norm_signal_file(value)


def _signal_key(item: object) -> str | None:
    """`file:line` key for one repo-facts signal entry (rule 6j's
    `signal_key`). `file` alone when the entry carries no line; the entry's
    own `signal_key` field wins when present (defect-pattern and ai-signal
    entries carry `pattern@file:line`-style keys); a plain string item is a
    path and is its own key."""
    if isinstance(item, str):
        key = _norm_signal_file(item)
        return key or None
    if not isinstance(item, dict):
        return None
    explicit = _norm_signal_file(item.get("signal_key"))
    if explicit:
        return explicit
    f = _norm_signal_file(
        item.get("file") or item.get("path") or item.get("reference")
        or item.get("evidence"))
    if not f:
        return None
    line = item.get("line")
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        return f"{f}:{line}"
    return f


def check_signal_disposition(facts: dict | None, threat: dict | None,
                             rep: Report) -> None:
    """Per-signal coverage gate (D13): every scoped repo-facts signal in the
    four dispositioned classes has exactly one `signal_disposition[]` row.

    The keyed check replaces prose reconciliation for these classes: a
    signal's `file:line` must appear as `{signal_class, signal_key}` in the
    consolidated manifest, where `signal_class` is `secret-candidate`,
    `code-pattern`, `iac-key`, or `runtime-setting` and `disposition` is
    `finding`/`candidate`/`cleared`/`deferred`. Every signal reaches at
    least one group's scoped repo-facts file (scope_group_facts.py
    partitions `secret_candidates`/`high_risk_code_patterns` with an
    unassigned bucket delivered to every group and passes the other
    categories through untouched), so a signal with no row was never
    triaged -- warn-level, one warning per signal keyed `{class}:{key}`
    so acknowledged-warnings.json can retire each individually.
    """
    if not isinstance(facts, dict) or threat is None:
        return
    raw = threat.get("signal_disposition")
    rows = raw if isinstance(raw, list) else None
    if raw is not None and rows is None:
        rep.error("threat-model-manifest.json: signal_disposition is not a list")

    keyed: set[tuple[str, str]] = set()
    for i, r in enumerate(rows or []):
        if not isinstance(r, dict):
            rep.warn(f"signal_disposition[{i}] is not an object",
                     cls="signal-disposition")
            continue
        cls = r.get("signal_class")
        key = r.get("signal_key")
        disp = r.get("disposition")
        if cls not in SIGNAL_CLASS_SOURCES or not key:
            rep.warn(
                f"signal_disposition[{i}] has invalid/missing signal_class "
                f"({cls!r}) or signal_key -- one row per "
                "{signal_class, signal_key} is the contract (rule 6j)",
                cls="signal-disposition",
                key=f"{cls}:{key}" if cls and key else None,
            )
            continue
        nkey = _norm_signal_key(key)
        if disp not in SIGNAL_DISPOSITIONS:
            rep.error(
                f"signal_disposition row ({cls!r}, {nkey!r}) has invalid "
                f"disposition {disp!r} -- expected finding|candidate|"
                "cleared|deferred"
            )
        elif disp in _SIGNAL_REASON_DISPOSITIONS and not r.get("reason"):
            rep.warn(
                f"signal_disposition row ({cls!r}, {nkey!r}) is '{disp}' "
                "without a reason -- the reason is what distinguishes a "
                "declared gap from a silent skip",
                cls="signal-disposition", key=f"{cls}:{nkey}",
            )
        elif disp in _SIGNAL_REF_DISPOSITIONS and not r.get("ref"):
            rep.warn(
                f"signal_disposition row ({cls!r}, {nkey!r}) is '{disp}' "
                "without a ref naming the finding/candidate it produced",
                cls="signal-disposition", key=f"{cls}:{nkey}",
            )
        keyed.add((cls, nkey))

    emitted = False
    for cls, facts_key in SIGNAL_CLASS_SOURCES.items():
        items = facts.get(facts_key)
        if not isinstance(items, list):
            continue
        for item in items:
            k = _signal_key(item)
            if k is None or (cls, k) in keyed:
                continue
            emitted = True
            rep.warn(
                f"repo-facts.json signal {cls}:{k} has no "
                "signal_disposition[] row -- a signal with no row is "
                "indistinguishable from never triaged "
                "(agents/threat-model-subagent.md rule 6j)",
                cls="signal-disposition-coverage", key=f"{cls}:{k}",
            )
    if not emitted and rows is not None and not rows:
        has_signals = any(
            isinstance(facts.get(k), list) and facts.get(k)
            for k in SIGNAL_CLASS_SOURCES.values())
        if has_signals:
            rep.warn(
                "threat-model-manifest.json carries no signal_disposition[] "
                "-- the per-signal audit cannot distinguish 'checked, "
                "clean' from 'never triaged'",
                cls="signal-disposition-coverage",
            )


# Line-leads of the mechanical coverage-accounting fragments
# (finalize_report._insert_assurance_accounting): a count inside one of
# these lines is rendered from the artifacts, not authored, so the D15
# cross-check never reads it as drift.
_MECHANICAL_COUNT_ANCHORS = (
    "**Control assurance.**",
    "**Defect-family sweep.**",
    "**Flow property checklist.**",
    "**Inferred findings.**",
    "**Citation verification.**",
)
# Authored "N finding(s) left/remain Inferred" claims (defect D15's actual
# shape: "1 finding left Inferred, not confirmed").
_AUTHORED_INFERRED_RE = re.compile(
    r"\b(\d+)\s+findings?\s+(?:left|remaining|remains?|still)\b"
    r"[^.\n]{0,60}?\binferred\b",
    re.IGNORECASE,
)
# Authored "N citation(s) verified/unsupported/unverified" claims, in
# either order ("3 citations unsupported", "3 unsupported citations").
_AUTHORED_CITATIONS_RE = re.compile(
    r"\b(\d+)\s+citations?\s+(verified|unsupported|unverified)\b"
    r"|\b(\d+)\s+(unsupported|unverified)\s+citations?\b",
    re.IGNORECASE,
)


def _manifest_count(manifest: dict | None, key: str) -> int | None:
    """A manifest count field that may be an int or a list of ids."""
    if not isinstance(manifest, dict):
        return None
    val = manifest.get(key)
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, list):
        return len(val)
    return None


def check_authored_count_claims(report_text: str, threat: dict | None,
                                findings_data: dict | None,
                                rep: Report) -> None:
    """Cross-check authored count claims against the register/manifest (D15).

    report-qa and the orchestrator sometimes hand-write "N finding(s) left
    Inferred" / "N citations unsupported" sentences; those numbers drifted
    from `threat-model-manifest.json` in a real run (a claim of 1 inferred
    finding against a manifest listing 2). Where the mechanical fragments
    exist the count is rendered, not authored -- lines leading with the
    `**Inferred findings.**` / `**Citation verification.**` anchors are
    skipped entirely (they own the statement). Any other stated count that
    contradicts the register or the manifest is an error, same class as a
    drifted delta-bullet count.

    The inferred count is taken from `findings.json`'s `inferred` flags
    when the register is supplied, falling back to the manifest's
    `inferred_findings` (list or int). `citations_verified` /
    `citations_unsupported` come from the manifest only.
    """
    inferred_actual: int | None = None
    if findings_data is not None:
        inferred_actual = sum(
            1 for f in findings_data.get("findings") or []
            if isinstance(f, dict) and f.get("inferred"))
    if inferred_actual is None:
        inferred_actual = _manifest_count(threat, "inferred_findings")
    cv = _manifest_count(threat, "citations_verified")
    cu = _manifest_count(threat, "citations_unsupported")

    for line in report_text.splitlines():
        stripped = line.lstrip()
        if any(stripped.startswith(a) for a in _MECHANICAL_COUNT_ANCHORS):
            continue
        if inferred_actual is not None:
            for m in _AUTHORED_INFERRED_RE.finditer(stripped):
                stated = int(m.group(1))
                if stated != inferred_actual:
                    rep.error(
                        f"report states {stated} finding(s) left Inferred "
                        f"but the register/manifest carries "
                        f"{inferred_actual} -- the inferred count is "
                        "rendered from the artifacts, not authored prose"
                    )
        for m in _AUTHORED_CITATIONS_RE.finditer(stripped):
            stated = int(m.group(1) or m.group(3))
            label = (m.group(2) or m.group(4) or "").lower()
            actual = cv if label == "verified" else cu
            if actual is not None and stated != actual:
                rep.error(
                    f"report states {stated} {label} citation(s) but "
                    f"threat-model-manifest.json carries {actual} -- the "
                    "citation-verification count is rendered from the "
                    "manifest, not authored prose"
                )


def check_arch_graph_integrity(
    arch_graph_data: dict | None,
    review_plan_data: dict | None,
    findings_data: dict | None,
    rep: Report,
) -> None:
    if arch_graph_data is None:
        return  # caller already warned that --arch-graph was not supplied
    nodes = arch_graph_data.get("nodes") or []
    node_ids = {n.get("id") for n in nodes if isinstance(n, dict) and n.get("id")}
    for edge in arch_graph_data.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        frm, to = edge.get("from"), edge.get("to")
        if frm not in node_ids:
            rep.error(f"arch-graph.json: edge 'from'={frm!r} does not exist in nodes[] -- dangling edge")
        if to not in node_ids:
            rep.error(f"arch-graph.json: edge 'to'={to!r} does not exist in nodes[] -- dangling edge")

    if review_plan_data is None:
        rep.warn("planned-unit coverage not checked: --review-plan was not supplied")
        return

    findings_text = _normalised_search_text(findings_data)
    deferred_ids = {
        u.get("id") for u in (review_plan_data.get("deferred_units") or [])
        if isinstance(u, dict) and u.get("id")
    }
    for unit in review_plan_data.get("planned_units") or []:
        if not isinstance(unit, dict):
            continue
        uid = unit.get("id")
        if not uid or uid in deferred_ids:
            continue
        source_roots = unit.get("source_roots") or []
        if isinstance(source_roots, str):
            source_roots = [source_roots]
        haystack_keys = [uid] + [str(r) for r in source_roots if r]
        if not any(k and k in findings_text for k in haystack_keys):
            rep.warn(
                f"review-plan.json: planned unit {uid!r} does not appear to be "
                "referenced by any finding's component/evidence, and is not in "
                "deferred_units[] with a stated reason -- it may have been "
                "silently skipped"
            )


def _warning_fingerprint(record: dict) -> str:
    """The stable identity of one emitted warning for acknowledged-warnings
    matching: the check-supplied key when present (survives text edits),
    else a sha256 prefix of the warning text."""
    key = record.get("key")
    if key:
        return str(key)
    return "sha256:" + hashlib.sha256(
        record["text"].encode("utf-8")).hexdigest()[:16]


def apply_acknowledged_warnings(rep: Report, ack_path: Path | None) -> None:
    """Downgrade acknowledged warnings to notes (D17).

    `acknowledged-warnings.json` (default location
    `<repo>/.devin/sec-review/acknowledged-warnings.json`, alongside
    `baseline.json` but for report warnings only) is a JSON object:

        {"version": 1,
         "warnings": [{"class": "<warning-class>",
                       "fingerprint": "<key-or-sha256-prefix-or-*>",
                       "reason": "<why acknowledged>"}]}

    A warning matches an entry when `class` equals the class it was emitted
    under and `fingerprint` equals its key (or its text hash for unkeyed
    warnings); a `fingerprint` of `"*"` acknowledges the whole class.
    Matched warnings move to `rep.notes` -- they were reviewed and accepted
    by a human, so they no longer occupy the warning budget; anything new
    stays visible as a warning. A missing file is a no-op; a malformed file
    warns (nothing is silently waived).
    """
    if ack_path is None or not ack_path.is_file():
        return
    try:
        data = json.loads(ack_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        rep.warn(f"acknowledged-warnings.json could not be parsed "
                 f"({ack_path}): {exc} -- no warnings were acknowledged",
                 cls="acknowledged-warnings")
        return
    entries = data.get("warnings") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        rep.warn(
            f"acknowledged-warnings.json ({ack_path}) has no 'warnings' "
            "array -- expected {'version': 1, 'warnings': [...]}; no "
            "warnings were acknowledged",
            cls="acknowledged-warnings",
        )
        return
    exact: set[tuple[str, str]] = set()
    wildcards: set[str] = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        cls = e.get("class")
        fp = e.get("fingerprint")
        if not isinstance(cls, str) or not cls:
            continue
        if fp == "*":
            wildcards.add(cls)
        elif isinstance(fp, str) and fp:
            exact.add((cls, fp))

    kept_warnings: list[str] = []
    kept_records: list[dict] = []
    for text, record in zip(rep.warnings, rep._warning_records):
        cls = record["class"]
        fp = _warning_fingerprint(record)
        if cls in wildcards or (cls, fp) in exact:
            rep.note(f"{text} [acknowledged: {cls}/{fp}]")
        else:
            kept_warnings.append(text)
            kept_records.append(record)
    rep.warnings = kept_warnings
    rep._warning_records = kept_records


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--report", required=True)
    ap.add_argument("--findings")
    ap.add_argument("--repo", help="target repository for resolving evidence paths")
    ap.add_argument("--repo-facts", help="repo-facts.json for seed-evidence triage checks")
    ap.add_argument(
        "--repo-index",
        help="repo-index.json for category-coverage checks (the container-file "
        "set the Dockerfile-USER claim gate is checked against). Optional -- "
        "degrades to a warning when omitted.",
    )
    ap.add_argument("--discovery-manifest", help="discovery manifest for count and candidate checks")
    ap.add_argument("--dfd-manifest", help="deprecated alias for --discovery-manifest (merged manifest); ignored when --discovery-manifest is set")
    ap.add_argument("--threat-model-manifest", help="threat model manifest for finding and candidate counts")
    ap.add_argument(
        "--findings-delta",
        help="findings-delta.json for previous-run-comparison disclosure checks. Optional.",
    )
    ap.add_argument(
        "--arch-graph",
        help="arch-graph.json for asset/attack-path/graph-integrity checks (Phase 9). "
        "Optional -- degrades to a warning when omitted, never skips a violation once supplied.",
    )
    ap.add_argument(
        "--review-plan",
        help="review-plan.json for planned-unit coverage checks (Phase 9). Optional.",
    )
    ap.add_argument(
        "--acknowledged-warnings",
        help="acknowledged-warnings.json (warning class + fingerprint) -- "
        "acknowledged matches are downgraded from warn to note. Optional; "
        "defaults to <repo>/.devin/sec-review/acknowledged-warnings.json "
        "when --repo is supplied.",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help="treat warnings as errors",
    )
    args = ap.parse_args()

    report_path = Path(args.report)
    try:
        text = report_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"[validate_report] cannot read report: {exc}", file=sys.stderr)
        return 2

    rep = Report(text)

    # An input newer than the report means the artifact set mixes runs -- a
    # re-run regenerated .work/ artifacts after the report shipped (observed
    # in a real run: the shipped report was then scored against a manifest
    # written a day later). Warn so a surprising verdict is explainable
    # rather than looking like a defect the report committed.
    try:
        report_mtime = report_path.stat().st_mtime
    except OSError:
        report_mtime = None
    if report_mtime is not None:
        for label, cand in (
            ("--findings", args.findings),
            ("--repo-facts", args.repo_facts),
            ("--repo-index", args.repo_index),
            ("--discovery-manifest", args.discovery_manifest or args.dfd_manifest),
            ("--threat-model-manifest", args.threat_model_manifest),
            ("--findings-delta", args.findings_delta),
            ("--arch-graph", args.arch_graph),
            ("--review-plan", args.review_plan),
        ):
            if not cand:
                continue
            cpath = Path(cand).expanduser()
            try:
                newer = cpath.is_file() and cpath.stat().st_mtime > report_mtime + 1.0
            except OSError:
                newer = False
            if newer:
                rep.warn(
                    f"{label} input {cpath.name} was modified after the "
                    "report -- the artifact set may mix two runs; re-run "
                    "finalize before trusting this verdict"
                )

    rep.check_sections()
    rep.check_table_column_counts()
    rep.check_table_well_formed()
    rep.check_mermaid()
    table_ids = rep.check_findings_table()
    rep.check_citations()
    rep.check_banned_phrases()
    rep.check_qa_section()
    rep.check_dependency_scope_disclosure()
    rep.check_exec_telemetry_disclosure()
    rep.check_inference_labels()
    rep.check_control_characters()
    rep.check_mojibake()
    rep.check_pending_ids()
    rep.check_canonical_disclosure_uniqueness()
    rep.check_trust_boundary_counts()
    rep.check_component_inventory_table()
    rep.check_layered_technology_table()
    rep.check_tenancy_model_table()
    rep.check_threat_model_headings()

    if args.findings_delta:
        delta_path = Path(args.findings_delta)
        if delta_path.is_file():
            try:
                delta_data = json.loads(delta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                rep.error(f"--findings-delta could not be read ({delta_path}): {exc}")
                delta_data = None
            if isinstance(delta_data, dict) and isinstance(delta_data.get("delta_summary"), dict):
                rep.check_previous_missing_disclosure(delta_data["delta_summary"])
                rep.check_delta_summary_counts(delta_data["delta_summary"])
        else:
            rep.warn(f"--findings-delta path does not exist: {delta_path}")

    repo_path = Path(args.repo).expanduser().resolve() if args.repo else None
    if repo_path and not repo_path.is_dir():
        rep.error(f"--repo path does not exist: {repo_path}")

    findings_data: dict | None = None
    if args.findings:
        fpath = Path(args.findings)
        if fpath.is_file():
            findings_data = check_findings_json(fpath, table_ids, rep, repo_path)
        else:
            rep.error(f"findings.json not found at {fpath} (requires it)")

    arch_graph_path = Path(args.arch_graph).expanduser().resolve() if args.arch_graph else None
    arch_graph_data: dict | None = None
    if arch_graph_path is None:
        rep.warn(
            "asset/attack-path/graph-integrity checks not run: --arch-graph "
            "was not supplied"
        )
    elif not arch_graph_path.is_file():
        rep.warn(f"--arch-graph path does not exist: {arch_graph_path}")
    else:
        try:
            arch_graph_data = json.loads(arch_graph_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            rep.error(f"arch-graph.json could not be read ({arch_graph_path}): {exc}")

    review_plan_path = (
        Path(args.review_plan).expanduser().resolve() if args.review_plan else None
    )
    review_plan_data: dict | None = None
    if review_plan_path is not None:
        if review_plan_path.is_file():
            try:
                review_plan_data = json.loads(review_plan_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                rep.error(f"review-plan.json could not be read ({review_plan_path}): {exc}")
        else:
            rep.warn(f"--review-plan path does not exist: {review_plan_path}")

    if findings_data is not None:
        check_categories_against_corpus(findings_data, rep)
        check_defect_classes(findings_data, rep)
        check_reachable_by(findings_data, rep)
        check_cve_fabrication(findings_data, rep)
        check_asset_ids(findings_data, arch_graph_data, rep)
        check_rationale_asset_consistency(findings_data, rep)
        check_attack_paths_integrity(findings_data, arch_graph_data, rep)
        check_attack_path_diagrams(text, findings_data, rep)
        check_citation_line_ranges(findings_data, repo_path, rep)

    repo_index_path = (
        Path(args.repo_index).expanduser().resolve() if args.repo_index else None
    )
    repo_index_data: dict | None = None
    if repo_index_path is not None:
        if repo_index_path.is_file():
            try:
                repo_index_data = json.loads(
                    repo_index_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                rep.error(
                    f"repo-index.json could not be read ({repo_index_path}): {exc}")
        else:
            rep.warn(f"--repo-index path does not exist: {repo_index_path}")

    check_arch_graph_integrity(arch_graph_data, review_plan_data, findings_data, rep)
    check_control_assurance(arch_graph_data, findings_data, rep)
    check_rendered_edge_consistency(text, arch_graph_data, findings_data, rep)

    threat_manifest = check_manifests(
        Path(args.discovery_manifest or args.dfd_manifest)
        if (args.discovery_manifest or args.dfd_manifest) else None,
        Path(args.threat_model_manifest) if args.threat_model_manifest else None,
        findings_data,
        text,
        rep,
    )

    repo_facts_path = (
        Path(args.repo_facts).expanduser().resolve() if args.repo_facts else None
    )
    if repo_facts_path:
        check_repo_facts(repo_facts_path, findings_data, text, rep,
                         threat=threat_manifest)
        try:
            facts_data = json.loads(repo_facts_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            facts_data = None
        if isinstance(facts_data, dict):
            check_dfd_categories(text, facts_data, rep)
            check_signal_disposition(facts_data, threat_manifest, rep)
            check_fact_claim_gates(facts_data, findings_data,
                                   repo_index_data, rep)

    # D17: warnings a human already reviewed and accepted move to notes --
    # the file lives in the review namespace beside baseline.json.
    ack_path = (
        Path(args.acknowledged_warnings).expanduser().resolve()
        if args.acknowledged_warnings
        else (repo_path / ".devin" / "sec-review" / "acknowledged-warnings.json"
              if repo_path else None)
    )
    apply_acknowledged_warnings(rep, ack_path)

    print(f"Report        : {report_path}")
    print(f"Findings rows : {len(table_ids)}")
    print(f"Errors        : {len(rep.errors)}")
    print(f"Warnings      : {len(rep.warnings)}")
    print(f"Notes         : {len(rep.notes)}")

    if rep.errors:
        print("\nERRORS")
        for e in rep.errors:
            print(f"  [E] {e}")
    if rep.warnings:
        print("\nWARNINGS")
        for w in rep.warnings:
            print(f"  [W] {w}")
    if rep.notes:
        print("\nNOTES (acknowledged warnings)")
        for n in rep.notes:
            print(f"  [N] {n}")

    if rep.errors or (args.strict and rep.warnings):
        print("\nRESULT: FAILED")
        return 1
    print("\nRESULT: PASSED" + (" (with warnings)" if rep.warnings else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
