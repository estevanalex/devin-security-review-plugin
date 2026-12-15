#!/usr/bin/env python3
"""Deterministic report-integrity helpers (spec #67 / ticket #71).

Canonical, stdlib-only library module — not a CLI — shared by the
persistence, assembly and validation seams so the same text rules cannot
drift (same role as ``secret_mask.py`` and ``test_scope.py``):

- **Mojibake repair and detection.** ``repair_text`` undoes
  UTF-8-misread-as-cp1252/latin-1 corruption (the ``â€``-family) one
  sequence at a time, so recoverable corruption inside otherwise clean
  prose is fixed while legitimate non-ASCII text is left byte-for-byte
  unchanged. ``repair_jsonable`` applies it to every string inside a
  JSON-shaped structure. ``MOJIBAKE_RE`` is the residual signature
  ``validate_report.py`` fails the gate on.
- **Trust-boundary count reconciliation.** The ``### Trust-boundary
  Assessment`` header states per-class counts and a "distinct boundaries"
  total; ``trust_boundary_span``/``trust_boundary_section`` locate the
  subsection, ``parse_boundary_counts`` extracts both the stated numbers
  and the rendered boundary tables' numbers so ``finalize_report.py`` can
  regenerate the header (``rewrite_stated_counts``) and
  ``validate_report.py`` can fail a mismatch.
- **Flow-count reconciliation.** ``flow_inventory_rows`` reads the rendered
  ``### Flow Inventory by Category`` F<n> rows and
  ``FLOW_COUNT_STMT_RE``/``PROPERTY_ROWS_RE`` find the generated
  "N security-category flow(s)" / "N property rows" statements the gate
  reconciles against the inventory and the manifests.
- **Delta-bullet reconciliation.** ``delta_bullet_counts`` parses the
  Executive Summary's ``Delta since last review`` bullet into
  ``delta_summary`` keys so ``validate_report.py`` can fail a report whose
  authored delta counts disagree with ``findings-delta.json``.
- **Markdown table mechanics.** ``split_md_row``/``is_separator`` are the
  single row-splitting rules every consumer shares — pipes inside
  backtick code spans and ``\\|`` escapes are literal text, not
  delimiters — so a row one script counts as well-formed is never read
  differently by another.

Standard library only.
"""

import re

# =====================================================================
# Mojibake (utf-8 read back as cp1252 / latin-1)
# =====================================================================
#
# A UTF-8 multi-byte sequence mis-decoded as cp1252 produces one
# "lead-class" char — the cp1252 rendering of the sequence's lead byte
# (0xC2-0xF4 -> U+00C2-U+00F4) — followed by 1-3 "continuation-class"
# chars: the renderings of bytes 0x80-0xBF, which are U+00A0-U+00BF plus
# the cp1252 punctuation block (€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ). The same
# corruption through a latin-1 (or cp1252-lax) read surfaces raw C1 chars
# U+0080-U+009F where cp1252 has no glyph; both are handled by mapping each
# char back to its byte value before a strict UTF-8 decode.

_LEAD_CHARS = frozenset(chr(c) for c in range(0xC2, 0xF5))
_CONT_CHARS = frozenset(
    [chr(c) for c in range(0x80, 0xC0)]          # raw byte chars + U+00A0-U+00BF
    + list("ŒœŠšŸŽžƒˆ˜–—‘’‚“”„†‡•…‰‹›€™")
)

# Residual-corruption signature: a lead-class char immediately followed by
# a continuation-class char. Legitimate prose essentially never produces
# this pair (an accented letter is followed by an ASCII letter or a space);
# any occurrence in shipped prose is a defect, not a style choice.
MOJIBAKE_RE = re.compile(
    "[" + re.escape("".join(_LEAD_CHARS)) + "]["
    + re.escape("".join(_CONT_CHARS)) + "]"
)


def _to_byte(ch: str) -> int | None:
    """Map a mojibake char back to the byte it was misread from.

    U+0000-U+00FF chars map to their own ordinal (identical under latin-1
    and cp1252 for 0xA0-0xFF; the C1 range 0x80-0x9F is undefined in cp1252
    but is exactly how a latin-1/cp1252-lax misread preserves those bytes).
    Anything taller must encode to a single cp1252 byte (the 0x80-0x9F
    punctuation block) or the sequence is unrecoverable.
    """
    o = ord(ch)
    if o <= 0xFF:
        return o
    try:
        return ch.encode("cp1252")[0]
    except (UnicodeEncodeError, IndexError):
        return None


def _seq_len(lead_byte: int) -> int:
    """UTF-8 sequence length implied by a lead byte, or 0 when invalid."""
    if 0xC2 <= lead_byte <= 0xDF:
        return 2
    if 0xE0 <= lead_byte <= 0xEF:
        return 3
    if 0xF0 <= lead_byte <= 0xF4:
        return 4
    return 0


def repair_text(text: str) -> tuple[str, int]:
    """Repair recoverable mojibake sequences in ``text``.

    Returns ``(repaired_text, segments_repaired)``. Each lead-class char
    starts a candidate segment of the exact length its byte value implies;
    the segment is rewritten only when every continuation char maps back to
    a byte and the whole segment decodes as strict UTF-8 to a printable
    character. Everything else — legitimate non-ASCII text, unrecoverable
    corruption — is passed through untouched, the latter left for the
    validator to flag rather than silently dropped.
    """
    if not any(ch in _LEAD_CHARS for ch in text):
        return text, 0
    out: list[str] = []
    i, n, repaired = 0, len(text), 0
    while i < n:
        ch = text[i]
        if ch not in _LEAD_CHARS:
            out.append(ch)
            i += 1
            continue
        lead = _to_byte(ch)
        seqlen = _seq_len(lead) if lead is not None else 0
        seg = text[i:i + seqlen] if seqlen else ""
        decoded = None
        if len(seg) == seqlen and all(c in _CONT_CHARS for c in seg[1:]):
            raw = [lead] + [_to_byte(c) for c in seg[1:]]
            if all(b is not None for b in raw):
                try:
                    decoded = bytes(raw).decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    decoded = None
        # A decoded char must be printable text — not a control byte — for
        # the repair to be legitimate. U+00A0 (NBSP) is the one non-
        # 'printable' char worth keeping: "Â\xa0" is its canonical mojibake.
        if decoded is not None and all(
            ord(c) >= 0x20 and not 0x7F <= ord(c) <= 0x9F for c in decoded
        ):
            out.append(decoded)
            i += seqlen
            repaired += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out), repaired


def repair_jsonable(
    obj: object,
    *,
    path: str = "$",
    changes: "list[str] | None" = None,
) -> int:
    """Apply ``repair_text`` to every string inside a JSON-shaped
    structure in place. Returns the number of segments repaired.

    When ``changes`` is a list, each repaired field also appends
    ``"<json-path>: repaired double-encoded text"`` -- the per-field
    accounting ``verify_manifest.py --repair`` reports, collected here so
    the traversal has exactly one implementation."""
    total = 0
    if isinstance(obj, dict):
        for key, val in list(obj.items()):
            child = f"{path}.{key}"
            if isinstance(val, str):
                fixed, n = repair_text(val)
                if n:
                    obj[key] = fixed
                    total += n
                    if changes is not None:
                        changes.append(
                            f"{child}: repaired double-encoded text")
            else:
                total += repair_jsonable(val, path=child, changes=changes)
    elif isinstance(obj, list):
        for i, val in enumerate(obj):
            child = f"{path}[{i}]"
            if isinstance(val, str):
                fixed, n = repair_text(val)
                if n:
                    obj[i] = fixed
                    total += n
                    if changes is not None:
                        changes.append(
                            f"{child}: repaired double-encoded text")
            else:
                total += repair_jsonable(val, path=child, changes=changes)
    return total


# =====================================================================
# Trust-boundary Assessment count reconciliation
# =====================================================================

BOUNDARY_CLASSES = (
    "enforced", "unverified", "partial", "unpinned", "disabled", "absent",
)
_CLASS_ALT = "|".join(BOUNDARY_CLASSES)
_CLASS_WORD_RE = re.compile(r"\b(%s)\b" % _CLASS_ALT, re.IGNORECASE)
# Stated counts, both orders: "4 enforced" and "enforced: 4" / "enforced — 4".
_COUNT_FIRST_RE = re.compile(
    r"\b(\d+)\s+(%s)\b" % _CLASS_ALT, re.IGNORECASE)
_CLASS_FIRST_RE = re.compile(
    r"\b(%s)\b\s*[:=·•\-–—]?\s*(\d+)\b" % _CLASS_ALT, re.IGNORECASE)
# "N distinct [trust] boundar..." — the header's total claim. The digits
# may sit inside bold markers ("**9** distinct"), which is why the count
# group tolerates trailing '*' before the whitespace.
_DISTINCT_RE = re.compile(
    r"\b(\d+)\*{0,2}\s*distinct\b[^.\n]{0,40}?boundar", re.IGNORECASE)


def trust_boundary_span(text: str) -> "tuple[int, int] | None":
    """Return ``(start, end)`` offsets of the ``### Trust-boundary
    Assessment`` subsection body, or ``None`` when absent.

    The span form (rather than a text slice) is what callers that splice a
    regenerated section back into the document need —
    ``finalize_report._reconcile_trust_boundary_header`` writes
    ``text[:start] + new_section + text[end:]``."""
    m = re.search(
        r"^###\s+Trust[-\s]*boundar\w*\s+Assessment\s*$",
        text, re.MULTILINE | re.IGNORECASE)
    if not m:
        return None
    start = m.end()
    nxt = re.search(r"^#{2,3}\s", text[start:], re.MULTILINE)
    end = start + nxt.start() if nxt else len(text)
    return start, end


def trust_boundary_section(text: str) -> str:
    """Return the body of the ``### Trust-boundary Assessment`` subsection,
    or '' when absent."""
    span = trust_boundary_span(text)
    return text[span[0]:span[1]] if span else ""


def split_md_row(line: str) -> list[str]:
    """Split a Markdown table row into cells — the single rule shared by
    ``report_integrity``, ``finalize_report.py`` and
    ``validate_report.py`` so a row one script counts as well-formed is
    never read differently by another. A naive ``split("|")`` miscounts
    cells that carry grep-pattern enumerations like ``SELECT\\|FROM`` or
    ``a|b`` inside backticks — both render as literal text, not
    delimiters."""
    s = line.strip().strip("|")
    cells, cur, in_code, esc = [], [], False, False
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
            cur.append(ch)
        elif ch == "`":
            in_code = not in_code
            cur.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    cells.append("".join(cur))
    return cells


def is_separator(line: str) -> bool:
    """True when ``line`` is a Markdown table's `|---|---|` delimiter row."""
    s = line.strip()
    if not s.startswith("|"):
        return False
    cells = split_md_row(s)
    return bool(cells) and all(re.match(r"^:?-+:?$", c) for c in cells)


def _iter_tables(section: str):
    """Yield (header_cells, rows, header_offset) for every Markdown table
    in ``section``."""
    lines = section.split("\n")
    pos = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        start = pos
        pos += len(line) + 1
        if not line.strip().startswith("|") or i + 1 >= len(lines) \
                or not is_separator(lines[i + 1]):
            i += 1
            continue
        header = [c.strip().lower() for c in split_md_row(line)]
        rows = []
        j = i + 2
        while j < len(lines) and lines[j].strip().startswith("|"):
            rows.append([c.strip() for c in split_md_row(lines[j])])
            pos += len(lines[j]) + 1
            j += 1
        pos += len(lines[i + 1]) + 1
        i = j
        yield header, rows, start


def parse_boundary_counts(section: str) -> dict:
    """Extract every boundary count a reader could compare in a
    ``### Trust-boundary Assessment`` body.

    Returns::

        {
          "stated":       {class: n},   # prose counts outside table lines
          "stated_total": int | None,   # "N distinct boundaries"
          "count_table":  {class: n} | None,  # "| Class | Count | ..." table
          "row_table":    {class: n} | None,  # per-boundary table w/ Class col
        }

    ``stated_total`` is the sum of the class counts the prose states; the
    separately stated "distinct boundaries" number is ``stated["distinct"]``
    when present — kept under its own key so both reconciliations run.
    """
    count_table = None
    row_table = None
    prose_lines: list[str] = []
    for header, rows, _start in _iter_tables(section):
        if "class" in header and "count" in header:
            if count_table is None:
                ci, ni = header.index("class"), header.index("count")
                counts: dict[str, int] = {}
                for row in rows:
                    if len(row) <= max(ci, ni):
                        continue
                    m = _CLASS_WORD_RE.search(row[ci])
                    n = re.search(r"\d+", row[ni])
                    if m and n:
                        cls = m.group(1).lower()
                        counts[cls] = counts.get(cls, 0) + int(n.group())
                count_table = counts
            continue
        if "class" in header:
            if row_table is None:
                ci = header.index("class")
                counts = {}
                for row in rows:
                    if len(row) <= ci:
                        continue
                    m = _CLASS_WORD_RE.search(row[ci])
                    if m:
                        cls = m.group(1).lower()
                        counts[cls] = counts.get(cls, 0) + 1
                row_table = counts
            continue
    # Stated counts live in prose lines — table lines are masked so a
    # numeric cell never reads as a claim.
    for line in section.split("\n"):
        if not line.strip().startswith("|"):
            prose_lines.append(line)
    prose = "\n".join(prose_lines)
    stated: dict[str, int] = {}
    for m in _CLASS_FIRST_RE.finditer(prose):
        stated[m.group(1).lower()] = int(m.group(2))
    for m in _COUNT_FIRST_RE.finditer(prose):
        stated[m.group(2).lower()] = int(m.group(1))
    stated_total = None
    dm = _DISTINCT_RE.search(prose)
    if dm:
        stated_total = int(dm.group(1))
    return {
        "stated": stated,
        "stated_total": stated_total,
        "count_table": count_table,
        "row_table": row_table,
    }


def rewrite_stated_counts(text: str, counts: dict, total: int) -> tuple[str, int]:
    """Regenerate stated class counts and the "distinct boundaries" total
    in ``text`` from authoritative ``counts``/``total``.

    Only digits sitting adjacent to a class word or the "distinct"
    qualifier are rewritten — prose around them is preserved verbatim.
    Returns ``(new_text, replacements)``; a count the table does not carry
    resolves to 0.
    """
    changed = 0

    def text_prefix(m: re.Match) -> str:
        return m.string[m.start(0):m.start(2)]

    def _cf(m: re.Match) -> str:
        nonlocal changed
        cls = m.group(2).lower()
        new = counts.get(cls, 0)
        if int(m.group(1)) != new:
            changed += 1
            return f"{new} {m.group(2)}"
        return m.group(0)

    def _cl(m: re.Match) -> str:
        nonlocal changed
        cls = m.group(1).lower()
        new = counts.get(cls, 0)
        if int(m.group(2)) != new:
            changed += 1
            # The class word and any separator before the number stay
            # verbatim; only the digit span is regenerated.
            return text_prefix(m) + str(new)
        return m.group(0)

    def _dt(m: re.Match) -> str:
        nonlocal changed
        if int(m.group(1)) != total:
            changed += 1
            return str(total) + m.string[m.end(1):m.end(0)]
        return m.group(0)

    out = _COUNT_FIRST_RE.sub(_cf, text)
    out = _CLASS_FIRST_RE.sub(_cl, out)
    out = _DISTINCT_RE.sub(_dt, out)
    return out, changed


# =====================================================================
# Flow inventory + flow-count statements
# =====================================================================

# A rendered or manifest flow ID: ``F3`` or ``F-3``. The capture group is
# the numeric suffix ``normalize_flow_id`` canonicalizes on.
FLOW_ID_RE = re.compile(r"\bF-?(\d+)\b", re.IGNORECASE)

# "N security-category flow(s)" — the generated flow-checklist claim.
FLOW_COUNT_STMT_RE = re.compile(
    r"\b(\d+)\s+security[- ]category\s+flow", re.IGNORECASE)
# "N property rows" — the flow_checks[] row total inside the same claim.
PROPERTY_ROWS_RE = re.compile(
    r"\b(\d+)\s+propert\w+\s+rows?\b", re.IGNORECASE)


def normalize_flow_id(fid: str) -> str:
    """``F-3``/``F3`` -> ``F3`` so rendered and manifest IDs compare."""
    m = FLOW_ID_RE.search(str(fid or ""))
    return f"F{m.group(1)}" if m else str(fid or "")


def flow_inventory_rows(section_text: str) -> list[tuple[str, str]]:
    """Read the rendered ``### Flow Inventory by Category`` table.

    Returns ``[(flow_id, category), ...]`` — flow IDs normalized through
    ``normalize_flow_id`` — or ``[]`` when the subsection/table is absent.
    """
    m = re.search(
        r"^###\s+Flow\s+Inventory\s+by\s+Category\s*$",
        section_text, re.MULTILINE | re.IGNORECASE)
    if not m:
        return []
    start = m.end()
    nxt = re.search(r"^#{2,3}\s", section_text[start:], re.MULTILINE)
    body = section_text[start:start + nxt.start()] if nxt else \
        section_text[start:]
    lines = body.split("\n")
    for i, line in enumerate(lines):
        if not line.strip().startswith("|") or i + 1 >= len(lines) \
                or not is_separator(lines[i + 1]):
            continue
        rows: list[tuple[str, str]] = []
        j = i + 2
        while j < len(lines) and lines[j].strip().startswith("|"):
            cells = [c.strip() for c in split_md_row(lines[j])]
            if cells:
                fid = FLOW_ID_RE.search(cells[0])
                cat = cells[1] if len(cells) > 1 else ""
                if fid:
                    rows.append((normalize_flow_id(fid.group(0)), cat))
            j += 1
        return rows
    return []


# =====================================================================
# Executive Summary "Delta since last review" bullet
# =====================================================================
#
# The bullet format is pinned by references/report-template.md:
#
#   New: n · Persisting: n · Resolved: n (retired r · superseded s ·
#   accepted-risk a · false-positive f) · Not observed: m · Accepted: a
#
# Every number is a verbatim quote of findings-delta.json's delta_summary;
# validate_report.py reconciles them mechanically so an authored count
# cannot drift from the register.

_DELTA_LINE_RE = re.compile(
    r"delta\s+since\s+last\s+review|findings\s+delta", re.IGNORECASE)
# One "Label: n" / "label n" pair. Multi-word labels precede their prefixes
# so 'accepted-risk 1' never reads as 'accepted 1'; optional colon and bold
# markers are tolerated on both sides of the count.
_DELTA_PAIR_RE = re.compile(
    r"\b(not[-\s]observed|accepted[-\s]risk|false[-\s]positive|persisting"
    r"|superseded|resolved|retired|accepted|new)\s*:?\s*\**\s*(\d+)\s*\**",
    re.IGNORECASE)
# Rendered label (lowercased, '-' normalized to ' ') -> delta_summary key.
DELTA_BULLET_KEYS = {
    "new": "new",
    "persisting": "persisting",
    "resolved": "resolved",
    "not observed": "not_observed",
    "accepted": "accepted",
    "retired": "retired",
    "superseded": "superseded",
    "accepted risk": "accepted_risk",
    "false positive": "false_positive",
}
# The decomposition labels inside Resolved's parenthetical.
DELTA_DECOMP_KEYS = ("retired", "superseded", "accepted_risk",
                     "false_positive")


def delta_bullet_counts(text: str) -> "dict | None":
    """Parse the Executive Summary's delta bullet into
    ``{delta_summary_key: stated_count}``.

    Returns ``None`` when the report carries no delta bullet — a first-run
    report legitimately omits it, so absence is a verdict the caller makes,
    not the parser. The scan is confined to the ``## Executive Summary``
    section (or the whole text when that section is absent, so the defect
    is still caught where the section itself is missing) and a line must
    state at least two delta counts to qualify — an incidental
    ``Resolved: 3`` elsewhere in the summary is not the bullet.
    """
    m = re.search(r"^##\s+Executive\s+Summary\s*$", text,
                  re.MULTILINE | re.IGNORECASE)
    scope = text
    if m:
        start = m.end()
        nxt = re.search(r"^##\s", text[start:], re.MULTILINE)
        scope = text[start:start + nxt.start()] if nxt else text[start:]
    lines = scope.splitlines()
    # Prefer the labelled bullet; fall back to any line stating two or
    # more delta counts (an unlabelled but correctly formatted bullet).
    for labelled_only in (True, False):
        for line in lines:
            if labelled_only and not _DELTA_LINE_RE.search(line):
                continue
            stated: dict[str, int] = {}
            for label, num in _DELTA_PAIR_RE.findall(line):
                key = DELTA_BULLET_KEYS.get(label.lower().replace("-", " "))
                if key:
                    stated[key] = int(num)
            if len(stated) >= 2:
                return stated
    return None


# =====================================================================
# Attack-path default-deployment signal (spec #88 item 4 / ticket #102)
# =====================================================================
#
# ``attack_paths[].default_deployed`` answers "is this chain's
# destination live in a default deployment". It is populated
# mechanically -- never agent-judged -- wherever the deployable-unit
# signal exists: ``derive_units.py`` flags compose services that are off
# by default (``replicas: 0`` / ``profiles:``) and ``scout_repo.py``
# carries that flag onto ``kind: "deployable"`` graph nodes as
# ``default_deployed``. The chain reaches its destination through
# ``terminal_asset_id`` -> the asset's ``stored_in[]`` nodes, and a
# stored-in node "is" a deployable either directly (kind "deployable")
# or via its ``deployable_unit`` pointer.


def deployable_signals_for_asset(asset: dict, nodes_by_id: dict) -> list:
    """Collect ``default_deployed`` signals of deployables holding ``asset``.

    ``asset`` is an ``arch-graph.json`` ``assets[]`` record and
    ``nodes_by_id`` the graph's nodes keyed by id. Each ``stored_in[]``
    entry resolves to a deployable node directly (``kind: "deployable"``)
    or through a non-deployable node's ``deployable_unit`` pointer; only
    nodes carrying a boolean ``default_deployed`` contribute -- absent
    means "no deployment signal" (a unit with no compose deployment
    declaration), never "deployed". Returns the collected booleans,
    possibly empty.
    """
    signals: list = []
    if not isinstance(asset, dict):
        return signals
    for node_id in asset.get("stored_in") or []:
        node = nodes_by_id.get(node_id)
        if not isinstance(node, dict):
            continue
        target = node
        if node.get("kind") != "deployable":
            target = nodes_by_id.get(node.get("deployable_unit") or "")
        if not isinstance(target, dict) or target.get("kind") != "deployable":
            continue
        flag = target.get("default_deployed")
        if isinstance(flag, bool):
            signals.append(flag)
    return signals


def attack_path_default_deployed(attack_path: dict, graph: dict):
    """Mechanical ``default_deployed`` value for an ``attack_paths[]`` entry.

    Resolves the chain's ``terminal_asset_id`` through the arch-graph
    asset's ``stored_in[]`` to the deployable nodes holding it:

    - ``True``  -- at least one resolved deployable runs by default, so
      the destination is live on a plain deploy.
    - ``False`` -- every resolved deployable is off by default
      (``replicas: 0`` / ``profiles:``), so the path's destination is
      absent from a default deployment.
    - ``None`` -- no signal exists: a null or dangling
      ``terminal_asset_id``, or an asset stored only in nodes no
      deployable signal covers. ``None`` is the honest "unknown" --
      callers must never substitute a guessed default.

    ``qa_consolidate_findings.py`` is the write site; the same function
    backs ``validate_report.py``'s cross-check so the rule cannot drift
    between producer and gate.
    """
    if not isinstance(attack_path, dict) or not isinstance(graph, dict):
        return None
    terminal = attack_path.get("terminal_asset_id")
    if not terminal:
        return None
    nodes_by_id = {
        n.get("id"): n for n in (graph.get("nodes") or [])
        if isinstance(n, dict) and n.get("id")
    }
    asset = None
    for a in graph.get("assets") or []:
        if isinstance(a, dict) and a.get("id") == terminal:
            asset = a
            break
    if not isinstance(asset, dict):
        return None
    signals = deployable_signals_for_asset(asset, nodes_by_id)
    if not signals:
        return None
    return any(signals)
