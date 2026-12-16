#!/usr/bin/env python3
"""Findings state and delta tracking for the security architecture review.

Assigns stable content-hash IDs, applies user-owned baseline decisions, and
computes delta status against the previous run.

Usage
-----
    findings_state.py --findings <path> [--baseline <path>] [--previous <path>]
                      --out <path> [--review-date YYYY-MM-DD]
                      [--update-baseline] [--diff-scope <path>]
                      [--deployable-units <path>]

Exit codes
----------
0   success
1   input error (unreadable or malformed findings file)

Design notes
------------
IDs are content hashes, not counters. A positional `SR-001` shifts whenever the
register is reordered or a finding is inserted, which makes cross-run tracking
and baseline suppression impossible. The hash is taken over
`defect_class|evidence-anchor` (schema 3.0). `component` was dropped from the
basis because component naming drifts run to run ('Orders API' -> 'Orders
router') while the defect class and the file-level anchor stay stable --
evaluation measured ID stability at ~7% (5/72) under the v2 basis. Free-text
`title` and the re-derivable `categories[]` (STRIDE/OWASP/MITRE mappings) are
deliberately excluded too: the QA subagent rewrites `title` for clarity, and
framework mappings are expected to be refined across runs, so hashing either
would move the ID under the same underlying defect and orphan a baseline
decision keyed to the old one. `defect_class` -- a closed vocabulary from
`references/defect-classes.md` -- is the deliberately stable identity field; a
finding without a valid one cannot be given a stable ID at all, so that is a
hard failure rather than a silent fallback.

The baseline is USER-OWNED. This script reads it, and only appends when asked
with --update-baseline. It never rewrites or deletes a human decision: a triage
decision represents accountability that a tool has no standing to overwrite.

Absent prior findings are dispositioned honestly, never assumed fixed. The
disposition precedence is: an explicit QA `supersedes` hint first, then a
human baseline decision, then a conservative deterministic successor match
(requiring BOTH a shared evidence anchor/component AND a shared STRIDE
letter or defect family), else `not-observed` (the default -- an explicit
uncertainty state, not a fix claim). The resulting `resolution_kind` is
`superseded` (a current finding is linked as its successor), `retired`
(the baseline decision was `resolved` -- a fix claim), `accepted-risk` or
`false-positive` (the baseline decision's own words -- an accepted risk is
still live, a false positive was never a defect; neither is "fixed"), or
`not-observed`. `not-observed` entries carry forward across runs with
`not_observed_since` and `unobserved_runs` until superseded or
human-dispositioned.

Accepted findings are never dropped from the output. Suppression changes how a
finding is presented, not whether it appears -- hiding triaged risk from a reader
who did not make the triage decision would be misleading.

After finding IDs are finalized, a second, separate pass assigns stable `AP-`
IDs for any top-level `attack_paths[]` entries, using the same
salt-and-rehash collision discipline. An attack path's hash basis is the
ordered list of its steps' finding IDs (resolved to their FINAL `SR-` value,
never the `SR-PENDING-*` placeholder they arrive with) plus `actor` plus
`terminal_asset_id`. An absent or empty `attack_paths` is a legitimate outcome,
not an error, and skips the pass entirely. `pending-to-stable-id.json` gains a
new `attack_path_id_map` top-level key alongside the existing flat finding-ID
map, so `remap_pending_ids.py` can rewrite both placeholder families from the
one file.

The register's top-level `derived_units[]` is a mechanical field, not an
authored one: when `deployable-units.json` (derive_units.py's output, already
in the work dir from step 0c) is present, this script rewrites the field from
`units[].id` so the evaluation harness can score unit coverage. An authored
value never survives the mechanical signal -- the same determinism
discipline as finding IDs -- and a present-but-empty units file drops the
field entirely, matching the schema's "absent means derivation did not run
or produced nothing" reading. When the file is absent or unreadable the
register is left untouched: no signal confers no authority either way.
`--deployable-units` overrides the default `<out-dir>/deployable-units.json`
lookup (same convention as `scout_repo.py`).

Standard library only. No third-party dependencies.
"""

import argparse
import datetime as _dt
import hashlib
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^SR-[0-9a-f]{10}$")
PENDING_RE = re.compile(r"^SR-PENDING", re.IGNORECASE)
AP_ID_RE = re.compile(r"^AP-[0-9a-f]{10}$")
AP_PENDING_RE = re.compile(r"^AP-PENDING", re.IGNORECASE)
DEFECT_CLASS_ROW_RE = re.compile(r"^\| `([a-z0-9-]+)`", re.MULTILINE)
DEFECT_FAMILY_HEADING_RE = re.compile(r"^## Family (\d+)\b")
DEFECT_CLASSES_PATH = Path(__file__).parent.parent / "references" / "defect-classes.md"

VALID_DECISIONS = ("accepted-risk", "false-positive", "resolved")

# Lifecycle kinds for prior findings absent from the current register. The
# `resolved_findings[]` array keeps its name and `status: "Resolved"` for
# consumer compatibility (SARIF `baselineState: absent` is literally true for
# every entry -- it was absent this run), but `resolution_kind` distinguishes
# WHY the entry left the active register:
#
#   retired         a human baseline decision of `resolved` dispositioned
#                   the finding -- the only "fixed" claim in the vocabulary
#   accepted-risk   a human baseline decision accepted the risk -- the
#                   defect is still live; the risk is borne knowingly
#   false-positive  a human baseline decision found the finding was never a
#                   real defect
#   superseded      the defect was re-derived under a new stable ID; the prior
#                   entry's `superseded_by` names the successor
#   not-observed    the finding simply was not derived this run -- an explicit
#                   uncertainty state, never presented as evidence of a fix
#
# Absence alone is never a resolution: only a successor link (explicit QA
# hint or a conservative deterministic match) or a human baseline decision
# moves a prior finding out of `not-observed`. The `accepted-risk` and
# `false-positive` kinds deliberately reuse the baseline decision's own
# vocabulary -- folding them into `retired` presented a still-live accepted
# risk as remediated.
RESOLUTION_RETIRED = "retired"
RESOLUTION_SUPERSEDED = "superseded"
RESOLUTION_NOT_OBSERVED = "not-observed"
RESOLUTION_ACCEPTED_RISK = "accepted-risk"
RESOLUTION_FALSE_POSITIVE = "false-positive"

# Baseline decision -> resolution kind for an absent prior. `resolved` is
# the fix claim; the other two decisions keep their own names so the delta
# accounting cannot present them as fixes. An unlisted decision value falls
# back to `retired` -- index_baseline has already validated it against
# VALID_DECISIONS, so this is unreachable in practice.
_DECISION_RESOLUTION = {
    "resolved": RESOLUTION_RETIRED,
    "accepted-risk": RESOLUTION_ACCEPTED_RISK,
    "false-positive": RESOLUTION_FALSE_POSITIVE,
}

_defect_classes_cache = None
_defect_families_cache = None


def _load_defect_classes() -> set:
    """Parse the closed vocabulary of defect_class values from the reference doc.

    This is deliberately not hardcoded here: the schema's enum is already one copy
    of the vocabulary, and a third copy in this script would be a third place to
    keep in sync every time a class is added or deprecated. Reading the reference
    file at runtime keeps the doc and the schema as the only two sources of truth.
    """
    global _defect_classes_cache
    if _defect_classes_cache is not None:
        return _defect_classes_cache
    if not DEFECT_CLASSES_PATH.is_file():
        die(
            f"defect class vocabulary not found: {DEFECT_CLASSES_PATH} -- cannot "
            "validate defect_class, and an unvalidated defect_class would defeat "
            "the whole point of a closed vocabulary (stable IDs across runs)."
        )
    text = DEFECT_CLASSES_PATH.read_text(encoding="utf-8")
    classes = set(DEFECT_CLASS_ROW_RE.findall(text))
    if not classes:
        die(
            f"defect class vocabulary at {DEFECT_CLASSES_PATH} parsed to zero "
            "entries -- the table format may have changed. Refusing to validate "
            "against an empty vocabulary rather than silently accepting anything."
        )
    _defect_classes_cache = classes
    return classes


def _load_defect_families() -> dict:
    """Map defect_class -> family number from defect-classes.md's
    `## Family N` sections.

    The family is the coarser grouping a renamed/re-derived finding keeps
    when its defect_class changes: a `sql-injection-sink` rewritten as a
    `command-injection-sink` is plausibly the same defect re-classified,
    while a `committed-live-credential` at the same file is not. Same
    source of truth as _load_defect_classes -- a class absent from the
    file simply maps to no family (never a fabricated match).
    """
    global _defect_families_cache
    if _defect_families_cache is not None:
        return _defect_families_cache
    families = {}
    current = None
    for line in DEFECT_CLASSES_PATH.read_text(encoding="utf-8").splitlines():
        m = DEFECT_FAMILY_HEADING_RE.match(line)
        if m:
            current = m.group(1)
            continue
        if line.startswith("## "):
            current = None
            continue
        row = re.match(r"^\| `([a-z0-9-]+)`", line)
        if row and current is not None:
            families[row.group(1)] = current
    _defect_families_cache = families
    return families


def _stride_letters(finding: dict) -> set:
    """STRIDE category letters a finding claims (e.g. {'S', 'T'})."""
    out = set()
    for cat in finding.get("categories") or []:
        if not isinstance(cat, dict):
            continue
        if str(cat.get("framework") or "").strip().upper() != "STRIDE":
            continue
        letter = str(cat.get("id") or "").strip().upper()
        if letter:
            out.add(letter)
    return out


def _component_names(finding: dict) -> set:
    """Normalized component name set: `component` plus `components[]`."""
    names = {_normalise(finding.get("component", ""))}
    for c in finding.get("components") or []:
        names.add(_normalise(c))
    names.discard("")
    return names


def _successor_candidate_score(prev: dict, cur: dict, families: dict):
    """Deterministic successor matching, the conservative backstop for
    explicit QA supersession hints.

    A current finding may succeed a prior one only when BOTH evidence
    dimensions agree:

    * anchor/component -- they share at least one normalized evidence
      anchor, or the same component name (`component`/`components[]`)
    * family           -- they share a STRIDE category letter, or their
      defect classes sit in the same `## Family N` section of
      defect-classes.md

    Agreement on only one dimension is the prose/naming-drift case, not a
    rename: two findings at the same component are often unrelated defects,
    and two findings in one defect family at unrelated anchors are too.
    Returns a sort key when `cur` qualifies, else None; the caller picks
    the minimum key so ties resolve deterministically.
    """
    shared_anchors = len(
        set(evidence_paths(prev)) & set(evidence_paths(cur)))
    shared_component = bool(
        _component_names(prev) & _component_names(cur))
    if not (shared_anchors or shared_component):
        return None
    shared_stride = bool(_stride_letters(prev) & _stride_letters(cur))
    prev_family = families.get(_normalise(prev.get("defect_class", "")))
    cur_family = families.get(_normalise(cur.get("defect_class", "")))
    same_family = prev_family is not None and prev_family == cur_family
    if not (shared_stride or same_family):
        return None
    same_class = (_normalise(prev.get("defect_class", ""))
                  == _normalise(cur.get("defect_class", "")))
    # Prefer: a shared concrete anchor over component-only agreement, then
    # same defect class, then more shared anchors; final tie-break on ID.
    return (
        -shared_anchors,
        0 if same_class else 1,
        str(cur.get("id") or ""),
    )


def die(msg: str) -> "None":
    print(f"[findings_state] ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def warn(msg: str) -> None:
    print(f"[findings_state] WARNING: {msg}", file=sys.stderr)


def load_json(path: Path, what: str, required: bool):
    if not path or not path.is_file():
        if required:
            die(f"{what} not found: {path}")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        if required:
            die(f"{what} could not be parsed ({path}): {exc}")
        warn(f"{what} could not be parsed ({path}): {exc} -- treating as absent")
        return None


# ---------------------------------------------------------------------------
# Shared path/reference normalization
#
# These helpers are the single implementation of "citation reference ->
# repo-relative file path" for the whole repository: this script's diff-scope
# membership test, tools/evaluate.py's corpus-anchor and diff checks, and
# tools/prepare_diff_basis.py's anchor->tracked-file mapping all delegate
# here so a path spelled './src/x.py', 'src\\x.py' or 'src/x.py:10' resolves
# identically everywhere. They are public (no underscore) because dev tools
# import them — findings_state.py remains the sole authority for diff-scope
# and ID-basis semantics.
# ---------------------------------------------------------------------------

_LINE_TAIL_RE = re.compile(r":\d+(-\d+)?$")


def normalise_repo_path(path) -> str:
    """Canonical repo-relative form of a *bare* path — forward slashes, no
    surrounding whitespace, no leading './' segments or '/' separators.

    Only literal prefixes are stripped, one segment/character at a time, so
    dot-directories like '.github/' and '.devcontainer/' are never eaten —
    the corruption a bare ``lstrip("./")`` causes (see the warning in
    validate_citations.py). '..' parent segments are preserved: they can
    never name a repo-relative file. A '#'/':line' suffix is NOT stripped
    here — bare paths (changed_files entries, tracked files) may legitimately
    contain those characters; use normalise_ref_path for citation refs.
    """
    p = str(path or "").strip().replace("\\", "/")
    while True:
        if p.startswith("./"):
            p = p[2:]
        elif p.startswith("/"):
            p = p[1:]
        else:
            return p


def normalise_ref_path(ref) -> str:
    """Normalize an evidence/citation reference to a repo-relative file path.

    Drops a trailing '#...' fragment and a ':<line>[-<line>]' tail, then
    applies normalise_repo_path. This is the file-level comparison form:
    config-key fragments ('appsettings.json#Conn.Default') deliberately do
    NOT survive here — they matter only to the ID basis, which keeps them
    via _first_evidence.
    """
    p = str(ref or "").split("#", 1)[0].strip().replace("\\", "/")
    p = _LINE_TAIL_RE.sub("", p).strip()
    return normalise_repo_path(p)


def normalise_changed_files(changed) -> set:
    """Canonical changed-file set from a diff-scope.json ``changed_files``
    list — the same normalization the evidence side gets, so membership
    comparisons are symmetric."""
    out = set()
    for x in changed or []:
        p = normalise_repo_path(x)
        if p:
            out.add(p)
    return out


def evidence_paths(finding: dict) -> list:
    """Normalized repo-relative file paths for every evidence[] entry that
    names one. Entries may be {'reference': ...} objects or bare strings."""
    paths = []
    for ev in finding.get("evidence") or []:
        ref = ev.get("reference") if isinstance(ev, dict) else ev
        path = normalise_ref_path(ref)
        if path:
            paths.append(path)
    return paths


def in_diff_scope(
    finding: dict,
    changed: "set | None",
    changed_components: "set | None" = None,
) -> bool:
    """True unless every evidence anchor resolves to a file outside the
    changed-file set recorded in diff-scope.json — or, when the run's
    grouping proved component-level membership, the finding's component is
    itself in the changed set.

    Component membership widens the anchor rule deliberately: a change can
    newly expose a latent defect anchored in an unchanged file (a changed
    caller reaching a pre-existing unsafe sink), and dropping that finding
    would under-report new risk. Membership is matched on the normalized
    component name; an absent/empty component set falls back to the
    anchor-only rule, and a missing or unlocatable anchor stays
    conservatively in scope.
    """
    if changed is None:
        return True
    comp = _normalise(finding.get("component", ""))
    if changed_components and comp and comp in changed_components:
        return True
    refs = evidence_paths(finding)
    if not refs:
        return True
    return any(r in changed for r in refs)


def _first_evidence(finding: dict) -> str:
    """The primary evidence anchor, normalized for hashing.

    Line numbers are deliberately stripped: unrelated edits shift line numbers
    constantly, and an ID that changes when a file grows by one line would make
    every re-run report everything as New.
    """
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or not evidence:
        return ""
    first = evidence[0]
    ref = first.get("reference", "") if isinstance(first, dict) else str(first)
    ref = ref.strip().replace("\\", "/")
    # 'src/api/orders.ts:118' -> 'src/api/orders.ts'
    # 'appsettings.json#Conn.Default' is kept whole (config keys are stable)
    if "#" not in ref:
        ref = _LINE_TAIL_RE.sub("", ref)
    return ref


def _secondary_anchor(finding: dict) -> str:
    """A second normalized evidence anchor used as collision salt material.

    Preferring a content anchor over a positional index keeps a salted ID
    reproducible across re-runs: the same defect re-derived from the same
    evidence hashes identically, so a collision-salted finding can still
    match its own baseline entry instead of drifting with sort order.
    """
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or len(evidence) < 2:
        return ""
    for extra in evidence[1:]:
        ref = extra.get("reference", "") if isinstance(extra, dict) else str(extra)
        ref = ref.strip().replace("\\", "/")
        if "#" not in ref:
            ref = _LINE_TAIL_RE.sub("", ref)
        if ref:
            return _normalise(ref)
    return ""


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _risk_band(rating) -> str:
    """Normalized risk band, with emphasis markers stripped ('**High**' -> 'high')."""
    return re.sub(r"\*+", "", str(rating or "")).strip().lower()


# Public names for the ID-basis helpers. tools/measure_id_stability.py
# recomputes the v3 ID basis and must stay byte-identical to the plugin's
# hashing, so it imports these rather than reaching into underscore-private
# functions. The ID basis itself is unchanged — component is still excluded
# and '#key' fragments are still preserved for hashing.
normalise_text = _normalise
first_evidence_anchor = _first_evidence


def _fingerprint(finding: dict) -> str:
    """Stable, content-derived signature for change detection."""
    parts = [
        _normalise(finding.get("title", "")),
        _normalise(finding.get("component", "")),
        _normalise(finding.get("description", "")),
        _normalise(finding.get("risk_rating", "")),
        _normalise(finding.get("likelihood", "")),
        _normalise(finding.get("impact", "")),
        json.dumps(
            finding.get("evidence"), sort_keys=True, default=str, separators=(",", ":")
        ),
        json.dumps(
            finding.get("categories"), sort_keys=True, default=str, separators=(",", ":")
        ),
    ]
    return _normalise("|".join(parts))


def _id_basis(finding: dict) -> str:
    """The normalized `defect_class|file-anchor` string an ID hashes (v3 basis).

    `component` no longer participates: component naming drifts between runs
    while defect_class and the file-level anchor stay stable, and the drift was
    the dominant measured cause of ID churn. Distinct findings that share a
    defect class and anchor are disambiguated by deterministic salts in main().

    Exposed separately from compute_id() so the collision handler can re-salt this
    exact basis on collision, rather than mutating a digest's characters (see the
    ID-assignment loop in main()).

    `defect_class` must be present and drawn from the closed vocabulary. There is
    no fallback here: hashing a missing/empty/invented defect_class would produce
    an ID that looks stable but is not grounded in anything reviewable, which
    defeats the entire point of the stable-ID basis. A finding missing this field is a
    problem to surface immediately, not to paper over with an empty string.
    """
    defect_class = _normalise(finding.get("defect_class", ""))
    valid_classes = _load_defect_classes()
    if not defect_class or defect_class not in valid_classes:
        die(
            f"finding '{finding.get('title', '<untitled>')[:60]}' has "
            f"defect_class={finding.get('defect_class')!r}, which is not in the "
            f"closed vocabulary at {DEFECT_CLASSES_PATH}. IDs are derived from "
            "defect_class + evidence anchor; "
            "without a valid defect_class the ID cannot be stable, and a silent "
            "fallback would defeat the whole point of this identity scheme. Use "
            "the family's '-other' member if nothing else fits."
        )
    return "|".join(
        (
            defect_class,
            _normalise(_first_evidence(finding)),
        )
    )


def compute_id(finding: dict) -> str:
    basis = _id_basis(finding)
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:10]
    return f"SR-{digest}"


def _attack_path_id_basis(attack_path: dict, resolved_step_finding_ids: list) -> str:
    """The normalized basis string an attack-path `AP-` ID hashes.

    Composed from the ordered list of (already-remapped-to-final) step finding
    IDs joined with '|', plus `actor`, plus `terminal_asset_id`,
    plus `terminal_data_class`. The last is included because `terminal_asset_id`
    is null for a chain whose destination has no arch-graph.json `assets[]`
    entry (a data_store node with no confirmed asset record) -- without also
    hashing `terminal_data_class`, two distinct chains sharing the same actor
    and step finding IDs but different terminal data classes would collide on
    an identical basis (both normalize the null terminal_asset_id to the same
    empty string). Callers must resolve each step's `finding_id` to its FINAL
    `SR-` value (via the same pending-to-stable lookup built while assigning
    finding IDs) before calling this -- hashing a still-pending
    `SR-PENDING-*` placeholder would make the attack-path ID depend on a
    value that is about to change, which defeats the entire purpose of a
    stable, reproducible identity.
    """
    parts = [
        "|".join(_normalise(fid) for fid in resolved_step_finding_ids),
        _normalise(attack_path.get("actor", "")),
        _normalise(attack_path.get("terminal_asset_id", "")),
        _normalise(attack_path.get("terminal_data_class", "")),
    ]
    return "|".join(parts)


def compute_attack_path_id(attack_path: dict, resolved_step_finding_ids: list) -> str:
    basis = _attack_path_id_basis(attack_path, resolved_step_finding_ids)
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:10]
    return f"AP-{digest}"


def index_baseline(baseline) -> dict:
    """Map finding id -> decision record, ignoring malformed entries."""
    if not baseline:
        return {}
    entries = baseline.get("decisions") if isinstance(baseline, dict) else None
    if not isinstance(entries, list):
        warn("baseline has no 'decisions' array -- ignoring")
        return {}

    out = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        fid = entry.get("id")
        decision = entry.get("decision")
        if not fid:
            continue
        if decision not in VALID_DECISIONS:
            warn(
                f"baseline entry {fid} has unrecognised decision "
                f"'{decision}' -- ignoring it (valid: {', '.join(VALID_DECISIONS)})"
            )
            continue
        out[fid] = entry
        # aliases[] carries historical IDs for this same finding, e.g. after a
        # v1->v2 ID-basis migration or a manual merge of duplicate reports. Index
        # the same decision record under each alias too, so a finding whose
        # freshly-computed ID matches an alias (not the current primary `id`)
        # still finds its baseline decision instead of resurfacing as New.
        aliases = entry.get("aliases", [])
        if not isinstance(aliases, list):
            warn(f"baseline entry {fid} has non-list 'aliases' -- ignoring aliases")
            aliases = []
        for alias in aliases:
            if not isinstance(alias, str):
                warn(
                    f"baseline entry {fid} has a non-string alias {alias!r} -- "
                    "skipping that alias"
                )
                continue
            out[alias] = entry
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings", required=True, help="this run's findings.json")
    ap.add_argument("--baseline", help="user-owned baseline of triage decisions")
    ap.add_argument("--previous", help="previous run's findings.json")
    ap.add_argument("--out", required=True, help="output path for the delta file")
    ap.add_argument("--review-date", help="YYYY-MM-DD (default: today)")
    ap.add_argument(
        "--preflight",
        help="preflight JSON to source review metadata (plugin_version, commit_sha, repo_path, mode)",
    )
    ap.add_argument(
        "--diff-scope",
        help="diff-scope.json from a --since run; scopes New-finding "
             "derivation to the changed-file set and carries unassessed "
             "previous findings forward instead of resolving them",
    )
    ap.add_argument(
        "--update-baseline",
        action="store_true",
        help="append newly-seen IDs to the baseline as untriaged stubs. "
             "Never modifies or removes an existing decision.",
    )
    ap.add_argument(
        "--deployable-units",
        help="deployable-units.json (derive_units.py output); defaults to "
             "<out-dir>/deployable-units.json when present. Populates the "
             "register's top-level derived_units[] mechanically.",
    )
    ap.add_argument(
        "--lapsed-adjudications",
        help="lapsed-adjudications.json written by "
             "qa_consolidate_findings.py: QA's per-anchor disposition of "
             "lapsed baseline findings. 'fixed' resolves as retired; "
             "'not-observed' and 'still-present' follow the normal "
             "absent-prior paths.",
    )
    args = ap.parse_args()

    review_date = args.review_date or _dt.date.today().isoformat()

    findings_path = Path(args.findings)
    data = load_json(findings_path, "findings file", required=True)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        die("findings file must be an object with a 'findings' array")

    findings = data["findings"]
    baseline_path = Path(args.baseline) if args.baseline else None
    baseline = load_json(baseline_path, "baseline", required=False) if baseline_path else None
    decisions = index_baseline(baseline)

    preflight = (
        load_json(Path(args.preflight), "preflight", required=False)
        if args.preflight
        else None
    )

    diff_scope = (
        load_json(Path(args.diff_scope), "diff scope", required=False)
        if args.diff_scope
        else None
    )
    changed_files = None
    if isinstance(diff_scope, dict) and isinstance(
        diff_scope.get("changed_files"), list
    ):
        changed_files = normalise_changed_files(diff_scope["changed_files"])
    # Component-level widening (written back by group_components): the flat
    # union of components proven to intersect the diff. Normalized so the
    # match against a finding's `component` field survives naming drift.
    changed_components = None
    if isinstance(diff_scope, dict) and isinstance(
        diff_scope.get("changed_components"), list
    ):
        changed_components = {
            _normalise(c)
            for c in diff_scope["changed_components"]
            if _normalise(c)
        } or None

    # ---- populate review metadata from preflight (authoritative) ----------------
    if isinstance(preflight, dict):
        review = data.setdefault("review", {})
        if preflight.get("repo_path"):
            review["repo_path"] = preflight["repo_path"]
            review["repo_name"] = Path(preflight["repo_path"]).name
        if preflight.get("plugin_version"):
            review["plugin_version"] = preflight["plugin_version"]
        if preflight.get("head_sha"):
            review["commit_sha"] = preflight["head_sha"]
        if preflight.get("head_branch"):
            review["branch"] = preflight["head_branch"]
        if preflight.get("session_id"):
            review["session_id"] = preflight["session_id"]
        if preflight.get("mode"):
            review["mode"] = preflight["mode"]

    previous = None
    previous_missing = False
    if args.previous:
        previous_path = Path(args.previous).expanduser().resolve()
        if previous_path == findings_path.expanduser().resolve():
            warn("--previous is the same file as --findings; treating as first run")
        elif not previous_path.is_file():
            # Distinct from "no --previous was given at all" (a genuine first
            # run): here the caller believed a previous run existed and named
            # its path, but the file is not there. Silently falling through to
            # "first run" is exactly the failure mode that let a real run ship
            # 13 findings against a prior 68 with a clean "0 resolved, 0
            # persisting" delta -- indistinguishable from an intentional first
            # run unless this is surfaced. Warn now and carry the flag into
            # delta_summary so the report's Appendix can disclose it rather
            # than silently presenting an unqualified delta.
            previous_missing = True
            warn(
                f"--previous was given ({previous_path}) but the file does not exist -- "
                "treating this as a first run, but if a previous run's findings.json should "
                "have been there, every finding delta below (New/Persisting/Resolved) is "
                "unreliable, not just 'no comparison available'"
            )
        else:
            previous = load_json(previous_path, "previous findings", required=False)
    prev_by_id = {}
    if isinstance(previous, dict) and isinstance(previous.get("findings"), list):
        for f in previous["findings"]:
            if isinstance(f, dict) and f.get("id"):
                prev_by_id[f["id"]] = f
    # `not-observed` entries from the previous run's resolved_findings are
    # non-terminal: they stay tracked so a still-absent finding accumulates
    # `unobserved_runs` and a re-derived one returns to Persisting with its
    # original `first_seen`. `retired`/`superseded` entries (and legacy
    # pre-lifecycle Resolved entries, which carry no `resolution_kind`) are
    # terminal -- already accounted for -- and are never re-indexed.
    if isinstance(previous, dict) and isinstance(
        previous.get("resolved_findings"), list
    ):
        for f in previous["resolved_findings"]:
            if (
                isinstance(f, dict)
                and f.get("id")
                and f.get("resolution_kind") == RESOLUTION_NOT_OBSERVED
            ):
                prev_by_id[f["id"]] = f
    is_rerun = bool(prev_by_id)

    # ---- assign stable IDs ------------------------------------------------
    # This script is the SOLE authority for finding IDs. It always recomputes rather
    # than trusting a supplied one.
    #
    # The threat-model subagent has no `exec`, so it cannot compute SHA-256. Asking it
    # for a "stable content-hash ID" invited a plausible-looking but invented value --
    # `SR-` plus ten hex characters passes the schema pattern, was previously preserved
    # verbatim, and is not reproducible. That silently breaks delta tracking and
    # baseline matching: accepted risks resurface as New and resolved findings never
    # match. Recomputing is idempotent for a correct ID, so there is no cost to always
    # doing it, and it removes the whole class.
    assigned, collisions, overridden, seen = 0, 0, 0, {}
    pending_to_stable: dict[str, str] = {}
    bases = {}
    for finding in findings:
        if not isinstance(finding, dict):
            die("every entry in 'findings' must be an object")
        bases[id(finding)] = _id_basis(finding)
    basis_groups = {}
    for finding in findings:
        basis_groups.setdefault(bases[id(finding)], []).append(finding)
    salts = {}
    for basis, group in basis_groups.items():
        if len(group) < 2:
            continue
        group.sort(
            key=lambda f: (
                _normalise(f.get("component", "")),
                _normalise(f.get("title", "")),
            )
        )
        for index, member in enumerate(group):
            if index == 0:
                # The first member keeps the plain basis digest -- salting it
                # too would churn the ID every finding derived before this
                # change, and (worse) when all members share the secondary
                # anchor every salted digest would be identical anyway.
                continue
            # Salt material is content-derived, not positional: a secondary
            # evidence anchor reproduces the same salted ID when the same
            # finding is re-derived next run; an integer would flip whenever
            # ordering changed, making both colliders read as 'changed'.
            salts[id(member)] = _secondary_anchor(member) or str(index)
    for finding in findings:
        supplied = str(finding.get("id", "") or "")
        basis = bases[id(finding)]
        salt = salts.get(id(finding))
        if salt:
            digest = hashlib.sha256(
                f"{basis}|{salt}".encode("utf-8")
            ).hexdigest()[:10]
            fid = f"SR-{digest}"
            collisions += 1
            finding["id_reassigned"] = True
            warn(
                f"ID collision on "
                f"SR-{hashlib.sha256(basis.encode('utf-8')).hexdigest()[:10]} "
                f"('{finding.get('title', '')[:60]}') -- reassigned to {fid}"
            )
        else:
            fid = compute_id(finding)
        if supplied != fid:
            if PENDING_RE.match(supplied):
                pending_to_stable[supplied] = fid
            finding["id"] = fid
            assigned += 1
            # A well-formed but wrong ID means something upstream invented one.
            # Surface it: silence here is how an unreproducible ID would have shipped.
            if supplied and not PENDING_RE.match(supplied) and ID_RE.match(supplied):
                overridden += 1
                warn(
                    f"supplied id '{supplied}' is well-formed but does not match the "
                    f"content hash for '{finding.get('title', '')[:60]}' -- replaced "
                    f"with {fid}. The threat-model step must emit SR-PENDING-<n>, not "
                    f"a computed-looking id: it has no exec and cannot hash."
                )
        # Two findings hashing identically are the same issue by our definition;
        # disambiguate rather than silently dropping one.
        if fid in seen:
            collisions += 1
            base = fid
            # Re-hash a salted basis rather than mutating the digest's characters:
            # substituting a literal decimal suffix into the last hex position only
            # stays valid hex for suffix 1-9. A tenth collision on the same basis --
            # now more likely, since dropping title made the basis coarser -- would
            # splice in "10" and produce an 11-character id that fails the schema's
            # ^SR-[0-9a-f]{10}$ pattern. Salting the basis before re-hashing always
            # yields a valid 10-hex-character digest, however many collisions occur.
            # The first salt tried is the finding's secondary evidence anchor --
            # content-derived, so it reproduces across re-runs.
            secondary = _secondary_anchor(finding)
            suffix = 0
            while finding["id"] in seen:
                salt = secondary if suffix == 0 and secondary else str(max(suffix, 1))
                digest = hashlib.sha256(
                    f"{basis}|{salt}".encode("utf-8")
                ).hexdigest()[:10]
                finding["id"] = f"SR-{digest}"
                suffix += 1
            finding["id_reassigned"] = True
            warn(
                f"ID collision on {base} ('{finding.get('title', '')[:60]}') "
                f"-- reassigned to {finding['id']}"
            )
            # The map entry was written before collision resolution; without
            # this update the pending placeholder would remap to the ID the
            # *other* finding kept, producing a duplicate in the register.
            if supplied in pending_to_stable:
                pending_to_stable[supplied] = finding["id"]
        seen[finding["id"]] = True

    # ---- assign stable attack-path IDs -------------------------------------
    # A NEW, SEPARATE pass, run only after finding IDs above are fully final:
    # an attack path's ID basis includes its steps' finding IDs, which arrive
    # as SR-PENDING-* placeholders (mirroring top-level findings) and must be
    # resolved to their final SR- value before hashing. Missing/empty
    # attack_paths is a legitimate outcome, not an error -- skip
    # the whole pass rather than fabricating anything.
    attack_paths = data.get("attack_paths")
    attack_path_pending_to_stable: dict[str, str] = {}
    ap_assigned, ap_collisions, ap_seen = 0, 0, {}
    if isinstance(attack_paths, list) and attack_paths:
        for attack_path in attack_paths:
            if not isinstance(attack_path, dict):
                die("every entry in 'attack_paths' must be an object")
            steps = attack_path.get("steps")
            if not isinstance(steps, list):
                die(f"attack_path {attack_path.get('id', '<unknown>')} has no 'steps' array")
            resolved_step_finding_ids = []
            for step in steps:
                if not isinstance(step, dict):
                    die("every entry in an attack_path's 'steps' must be an object")
                step_fid = str(step.get("finding_id", "") or "")
                # Resolve a still-pending placeholder to the FINAL finding ID
                # assigned above; an already-final SR- id (e.g. on a re-run
                # that recomputes from a previously-finalized findings.json)
                # passes through unchanged.
                resolved = pending_to_stable.get(step_fid, step_fid)
                step["finding_id"] = resolved
                resolved_step_finding_ids.append(resolved)

            # cheapest_break.step_finding_id cites the same finding the step
            # does -- remap it through the same pending-to-stable lookup or the
            # report keeps a dangling SR-PENDING-* reference.
            cheapest = attack_path.get("cheapest_break")
            if isinstance(cheapest, dict):
                cb_fid = str(cheapest.get("step_finding_id", "") or "")
                if cb_fid:
                    cheapest["step_finding_id"] = pending_to_stable.get(cb_fid, cb_fid)

            # detection.at_step_finding_id is the same citation shape --
            # remap it through the same lookup (ticket #102 card fields).
            detection = attack_path.get("detection")
            if isinstance(detection, dict):
                det_fid = str(detection.get("at_step_finding_id", "") or "")
                if det_fid:
                    detection["at_step_finding_id"] = pending_to_stable.get(
                        det_fid, det_fid)

            supplied_ap_id = str(attack_path.get("id", "") or "")
            ap_id = compute_attack_path_id(attack_path, resolved_step_finding_ids)
            if supplied_ap_id != ap_id:
                if AP_PENDING_RE.match(supplied_ap_id):
                    attack_path_pending_to_stable[supplied_ap_id] = ap_id
                attack_path["id"] = ap_id
                ap_assigned += 1
                if supplied_ap_id and not AP_PENDING_RE.match(supplied_ap_id) and AP_ID_RE.match(supplied_ap_id):
                    warn(
                        f"supplied attack_path id '{supplied_ap_id}' is well-formed but "
                        f"does not match the content hash -- replaced with {ap_id}. The "
                        "threat-model QA subagent must emit AP-PENDING-*, not a "
                        "computed-looking id: it has no exec and cannot hash."
                    )

            if ap_id in ap_seen:
                ap_collisions += 1
                base_ap_id = ap_id
                basis = _attack_path_id_basis(attack_path, resolved_step_finding_ids)
                suffix = 1
                while attack_path["id"] in ap_seen:
                    digest = hashlib.sha256(f"{basis}|{suffix}".encode("utf-8")).hexdigest()[:10]
                    attack_path["id"] = f"AP-{digest}"
                    suffix += 1
                warn(
                    f"attack_path ID collision on {base_ap_id} -- reassigned to "
                    f"{attack_path['id']}"
                )
                if supplied_ap_id in attack_path_pending_to_stable:
                    attack_path_pending_to_stable[supplied_ap_id] = attack_path["id"]
            ap_seen[attack_path["id"]] = True

    # ---- apply baseline and compute delta status --------------------------
    counts = {"New": 0, "Persisting": 0, "Resolved": 0, "Accepted": 0}
    changed_findings = []
    rating_changes = []
    reassigned_ids = []
    for finding in findings:
        fid = finding["id"]
        prev = prev_by_id.get(fid)
        if not is_rerun or not prev or _fingerprint(finding) != _fingerprint(prev):
            changed_findings.append(fid)

        if prev:
            # Rating drift: a persisting finding whose band moved is a
            # visible signal, not silent churn.
            prev_band = _risk_band(prev.get("risk_rating", ""))
            cur_band = _risk_band(finding.get("risk_rating", ""))
            if prev_band != cur_band:
                rating_changes.append(
                    {"id": fid, "from": prev_band, "to": cur_band})
            # Reassignment: an incoming finding claimed an ID the baseline
            # attributed to a semantically different finding (title AND
            # description both diverge — the basis match is coincidental or
            # the defect at that anchor was re-reported as a different one).
            # The ID continuity is broken either way, so mark it rather
            # than letting it read as an ordinary "persisting" carry-over.
            if (
                _normalise(finding.get("title", ""))
                != _normalise(prev.get("title", ""))
                and _normalise(finding.get("description", ""))
                != _normalise(prev.get("description", ""))
            ):
                finding["id_reassigned"] = True
                reassigned_ids.append(fid)
                warn(
                    f"finding {fid} reuses a baseline ID but its title and "
                    f"description both diverge from the previous "
                    f"'{prev.get('title', '')[:60]}' -- flagged "
                    "id_reassigned; adjudicate whether this is the same "
                    "defect or a different one claiming the anchor"
                )

        decision = decisions.get(fid)
        if decision and decision.get("decision") in ("accepted-risk", "false-positive"):
            finding["status"] = "Accepted"
            finding["baseline"] = {
                "decision": decision.get("decision"),
                "owner": decision.get("owner"),
                "reason": decision.get("reason"),
                "date": decision.get("date"),
                "review_by": decision.get("review_by"),
            }
        elif prev:
            finding["status"] = "Persisting"
        else:
            finding["status"] = "New"

        finding["first_seen"] = (
            prev.get("first_seen") if prev and prev.get("first_seen") else review_date
        )
        finding["last_seen"] = review_date
        counts[finding["status"]] += 1

    # ---- diff scope (--since): New derivation is scoped to the diff --------
    # A candidate anchored entirely outside the changed-file set is not
    # emitted as New this run; Persisting/Accepted statuses from the
    # baseline and previous run are unaffected.
    excluded_outside_diff = []
    if changed_files is not None:
        kept = []
        for finding in findings:
            if finding["status"] == "New" and not in_diff_scope(
                finding, changed_files, changed_components
            ):
                excluded_outside_diff.append(finding)
                counts["New"] -= 1
            else:
                kept.append(finding)
        findings = kept
        if excluded_outside_diff:
            dropped_ids = {f["id"] for f in excluded_outside_diff}
            changed_findings = [
                fid for fid in changed_findings if fid not in dropped_ids
            ]
            warn(
                f"{len(excluded_outside_diff)} candidate finding(s) anchored "
                "entirely outside the diff scope were not emitted as New: "
                + ", ".join(f["id"] for f in excluded_outside_diff)
            )

    # ---- absent prior findings: lifecycle disposition ---------------------
    # A prior finding absent from the current register is not automatically
    # resolved: absence alone proves nothing about remediation. Every absent
    # prior gets a `resolution_kind` (superseded / retired / accepted-risk /
    # false-positive / not-observed) and every kind but not-observed counts
    # toward delta_summary.resolved -- "left the register with a recorded
    # disposition".
    current_ids = {f["id"] for f in findings}

    # Explicit QA supersession hints -- a current finding's `supersedes[]`
    # field, normally written from qa-decisions `supersessions[]` by
    # qa_consolidate_findings.py -- are honored BEFORE deterministic
    # matching: the adjudicated link outranks the conservative backstop.
    # Hints naming an id still active in the current register, or an id the
    # previous register never had, are contradictions -- warn and drop.
    # Dropped hints are stripped from the emitted field too, not just
    # ignored for disposition: a persisting finding remapped to the very
    # prior id it "supersedes" would otherwise ship a self-loop (or a
    # 2-cycle, when two findings name each other's prior ids).
    supersession_claims = {}  # prior_id -> successor finding
    for cur in findings:
        hints = cur.get("supersedes")
        if isinstance(hints, str):
            hints = [hints]
        if not isinstance(hints, list):
            continue
        kept_hints = []
        for hint in hints:
            prior_id = str(hint or "").strip()
            if not prior_id:
                continue
            if prior_id in current_ids:
                warn(
                    f"'{cur.get('id')}' supersedes {prior_id}, but that id is "
                    "still active in the current register -- ignoring the "
                    "contradictory supersession hint"
                )
                continue
            if prior_id not in prev_by_id:
                warn(
                    f"'{cur.get('id')}' supersedes {prior_id}, which was not "
                    "in the previous register -- ignoring the hint"
                )
                continue
            if prior_id in supersession_claims:
                warn(
                    f"prior finding {prior_id} claimed by two successors "
                    f"('{supersession_claims[prior_id].get('id')}' and "
                    f"'{cur.get('id')}') -- keeping the first claim"
                )
                continue
            supersession_claims[prior_id] = cur
            kept_hints.append(hint)
        if len(kept_hints) != len(hints):
            # The emitted field must carry only honored hints -- whatever the
            # guard dropped would contradict the register it ships in.
            if kept_hints:
                cur["supersedes"] = kept_hints
            else:
                cur.pop("supersedes", None)

    lapsed_adjudications = {}
    if args.lapsed_adjudications:
        la = load_json(Path(args.lapsed_adjudications),
                       "lapsed adjudications", required=False)
        if isinstance(la, dict) and isinstance(
                la.get("adjudications"), dict):
            lapsed_adjudications = la["adjudications"]

    resolved = []
    carried_forward = []
    kind_counts = {
        RESOLUTION_RETIRED: 0,
        RESOLUTION_SUPERSEDED: 0,
        RESOLUTION_ACCEPTED_RISK: 0,
        RESOLUTION_FALSE_POSITIVE: 0,
        RESOLUTION_NOT_OBSERVED: 0,
    }
    families = _load_defect_families()
    for fid, prev in prev_by_id.items():
        if fid in current_ids:
            continue
        if (
            prev.get("status") == "Resolved"
            and prev.get("resolution_kind") != RESOLUTION_NOT_OBSERVED
        ):
            continue  # terminal disposition recorded in an earlier run
        if changed_files is not None and not in_diff_scope(
            prev, changed_files, changed_components
        ):
            # Outside the diff the finding was not re-assessed this run, so
            # 'Resolved' would claim a verification that never happened --
            # carry it forward under its previous standing (baseline
            # decisions still apply).
            carried = dict(prev)
            # Lifecycle fields from a previous absence are stale the moment
            # the finding re-enters the active register -- drop them.
            for stale in (
                "resolution_kind",
                "resolved_on",
                "superseded_by",
                "supersession_basis",
                "not_observed_since",
                "unobserved_runs",
            ):
                carried.pop(stale, None)
            decision = decisions.get(fid)
            if decision and decision.get("decision") in (
                "accepted-risk",
                "false-positive",
            ):
                carried["status"] = "Accepted"
                carried["baseline"] = {
                    "decision": decision.get("decision"),
                    "owner": decision.get("owner"),
                    "reason": decision.get("reason"),
                    "date": decision.get("date"),
                    "review_by": decision.get("review_by"),
                }
            else:
                carried["status"] = "Persisting"
            carried["last_seen"] = review_date
            findings.append(carried)
            counts[carried["status"]] += 1
            carried_forward.append(fid)
            continue

        entry = dict(prev)
        # `status` stays Resolved for every absent prior -- the field means
        # "no longer in the active register" and downstream consumers key on
        # it (SARIF baselineState 'absent' is literally true for every
        # kind). `resolution_kind` is the honest accounting of WHY.
        entry["status"] = "Resolved"

        # Disposition precedence: the explicit QA `supersedes` hint, then
        # the human baseline decision, then the deterministic successor
        # match -- human triage always outranks the inferred link, and the
        # adjudicated hint outranks both.
        successor = supersession_claims.get(fid)
        supersession_basis = "qa-declared" if successor is not None else None
        decision = decisions.get(fid)
        inferred = None
        if successor is None:
            best = None
            for cur in findings:
                score = _successor_candidate_score(prev, cur, families)
                if score is not None and (best is None or score < best[0]):
                    best = (score, cur)
            if best is not None:
                if decision is None:
                    successor, supersession_basis = best[1], "deterministic"
                else:
                    inferred = best[1]

        if successor is not None:
            entry["resolution_kind"] = RESOLUTION_SUPERSEDED
            entry["resolved_on"] = review_date
            entry["superseded_by"] = successor["id"]
            entry["supersession_basis"] = supersession_basis
            # Record the reverse direction for auditability: the prior id is
            # part of the successor's provenance.
            supersedes = successor.setdefault("supersedes", [])
            if not isinstance(supersedes, list):
                supersedes = successor["supersedes"] = [supersedes]
            if fid not in supersedes:
                supersedes.append(fid)
        elif decision:
            # A human triage decision is the explicit way to disposition a
            # finding's absence. The decision's own vocabulary becomes the
            # resolution kind: `resolved` retires (the fix claim),
            # `accepted-risk`/`false-positive` carry their own names so an
            # accepted risk or a disproven finding never reads as fixed.
            entry["resolution_kind"] = _DECISION_RESOLUTION.get(
                decision.get("decision"), RESOLUTION_RETIRED
            )
            entry["resolved_on"] = review_date
            entry["baseline"] = {
                "decision": decision.get("decision"),
                "owner": decision.get("owner"),
                "reason": decision.get("reason"),
                "date": decision.get("date"),
                "review_by": decision.get("review_by"),
            }
            if inferred is not None:
                # The deterministic match suggested a successor, but the
                # human decision dispositions this absence -- record the
                # candidate for transparency without honoring the link (no
                # superseded_by, no supersedes back-write).
                entry["inferred_successor"] = inferred["id"]
        elif (lapsed_adjudications.get(fid) or {}).get("adjudication") == "fixed":
            # QA adjudicated this absence: the defect was verified fixed.
            # That is a `retired` resolution (the fix claim), with the QA
            # rationale preserved on the entry.
            entry["resolution_kind"] = RESOLUTION_RETIRED
            entry["resolved_on"] = review_date
            entry["lapsed_adjudication"] = {
                "adjudication": "fixed",
                "reason": lapsed_adjudications[fid].get("reason"),
            }
            if inferred is not None:
                entry["inferred_successor"] = inferred["id"]
        else:
            lapsed_adj = lapsed_adjudications.get(fid) or {}
            if lapsed_adj.get("adjudication") == "still-present":
                warn(
                    f"QA adjudicated {fid} 'still-present' but its carried "
                    "finding did not reproduce the basis -- recording "
                    "not-observed"
                )
            entry["resolution_kind"] = RESOLUTION_NOT_OBSERVED
            entry.pop("resolved_on", None)
            entry["not_observed_since"] = (
                prev.get("not_observed_since") or review_date
            )
            try:
                prior_unobserved = int(prev.get("unobserved_runs") or 0)
            except (TypeError, ValueError):
                prior_unobserved = 0
            entry["unobserved_runs"] = prior_unobserved + 1

        kind_counts[entry["resolution_kind"]] += 1
        resolved.append(entry)
    counts["Resolved"] += (
        kind_counts[RESOLUTION_RETIRED]
        + kind_counts[RESOLUTION_SUPERSEDED]
        + kind_counts[RESOLUTION_ACCEPTED_RISK]
        + kind_counts[RESOLUTION_FALSE_POSITIVE]
    )

    # ---- sort findings by risk, highest first -----------------------------
    RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Unrated": 4}

    def _risk_rank(f: dict) -> int:
        r = re.sub(r"\*+", "", str(f.get("risk_rating", "") or "")).strip()
        return RISK_ORDER.get(r, 99)

    findings.sort(key=_risk_rank)

    # ---- write output -----------------------------------------------------
    data["schema_version"] = data.get("schema_version", "3.0")
    review = data.get("review") if isinstance(data.get("review"), dict) else {}
    review["review_date"] = review_date
    data["review"] = review
    data["findings"] = findings
    data["resolved_findings"] = resolved
    data["changed_findings"] = changed_findings
    if isinstance(attack_paths, list):
        data["attack_paths"] = attack_paths
    data["delta_summary"] = {
        "is_rerun": is_rerun,
        "previous_missing": previous_missing,
        "new": counts["New"],
        "persisting": counts["Persisting"],
        # `resolved` counts every absence with a recorded disposition: a
        # linked successor (`superseded`) or a human baseline decision
        # (`retired` for a fix claim, `accepted_risk`/`false_positive` for
        # the dispositions named in the decision's own vocabulary).
        # `not_observed` priors are carried separately so "absent this run"
        # never reads as "fixed".
        "resolved": counts["Resolved"],
        "retired": kind_counts[RESOLUTION_RETIRED],
        "superseded": kind_counts[RESOLUTION_SUPERSEDED],
        "accepted_risk": kind_counts[RESOLUTION_ACCEPTED_RISK],
        "false_positive": kind_counts[RESOLUTION_FALSE_POSITIVE],
        "not_observed": kind_counts[RESOLUTION_NOT_OBSERVED],
        "accepted": counts["Accepted"],
        "changed": len(changed_findings),
        # Persisting findings whose risk band moved between runs -- each
        # entry is {id, from, to}.
        "rating_changed": rating_changes,
        # Findings that claimed a baseline ID while title AND description
        # diverged -- a different defect wearing a known ID, not a silent
        # carry-over. Entries carry id_reassigned=true in the register.
        "id_reassigned": reassigned_ids,
        "ids_assigned": assigned,
        "id_collisions": collisions,
        # Non-zero means something upstream invented a computed-looking ID. The
        # orchestrator must report it: it indicates the threat-model step is not
        # following the SR-PENDING contract, and IDs would not be reproducible.
        "ids_overridden": overridden,
        "baseline_decisions_applied": sum(
            1 for f in findings if f.get("status") == "Accepted"
        ),
        "attack_path_ids_assigned": ap_assigned,
        "attack_path_id_collisions": ap_collisions,
    }

    by_rating = {}
    for f in findings:
        if f.get("status") == "Accepted":
            continue
        by_rating[f.get("risk_rating", "Unrated")] = (
            by_rating.get(f.get("risk_rating", "Unrated"), 0) + 1
        )
    data["rating_summary"] = by_rating

    # ---- derived_units: mechanical register field ---------------------------
    # deployable-units.json is written by derive_units.py into the work dir at
    # step 0c -- long before this script runs. The register carries its unit
    # ids as derived_units[] so the evaluation harness can score unit coverage
    # (schema 3.0). The field is rewritten from the units file whenever that
    # file is readable: an authored value never survives the mechanical
    # signal, and a present-but-empty units file drops the field so the
    # register cannot claim a unit list that was not derived (the schema
    # reads absence as "did not run or produced nothing"). An absent or
    # unreadable file leaves the register untouched.
    units_path = (
        Path(args.deployable_units).expanduser()
        if args.deployable_units
        else Path(args.out).parent / "deployable-units.json"
    )
    units_doc = (
        load_json(units_path, "deployable units", required=False)
        if units_path.is_file()
        else None
    )
    if isinstance(units_doc, dict):
        unit_ids = sorted(
            {
                u["id"]
                for u in units_doc.get("units") or []
                if isinstance(u, dict) and u.get("id")
            }
        )
        if unit_ids:
            data["derived_units"] = unit_ids
        else:
            data.pop("derived_units", None)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    # ---- record diff-scope disclosures -------------------------------------
    # diff-scope.json is the diff run's disclosure artifact; the excluded
    # candidates and carried-forward IDs are recorded here rather than in
    # findings.json, which gains no fields.
    if changed_files is not None and args.diff_scope:
        diff_doc = dict(diff_scope)
        diff_doc["new_findings_excluded"] = [
            {"id": f["id"], "title": f.get("title")}
            for f in excluded_outside_diff
        ]
        diff_doc["carried_forward_ids"] = carried_forward
        try:
            Path(args.diff_scope).write_text(
                json.dumps(diff_doc, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            warn(f"could not record diff-scope disclosures in "
                 f"{args.diff_scope}: {exc}")

    # ---- write supporting artifacts ----------------------------------------
    work_dir = out_path.parent
    if pending_to_stable or attack_path_pending_to_stable:
        map_path = work_dir / "pending-to-stable-id.json"
        # Same file as always for the finding-ID map (flat, at the top level,
        # for backward compatibility with existing consumers); the attack-path
        # map is nested under a new top-level key rather than a second file,
        # per the "sole authority" contract -- remap_pending_ids.py
        # reads both from this one file.
        combined_map = dict(pending_to_stable)
        if attack_path_pending_to_stable:
            combined_map["attack_path_id_map"] = attack_path_pending_to_stable
        map_path.write_text(json.dumps(combined_map, indent=2) + "\n", encoding="utf-8")

    tm_manifest_path = work_dir / "threat-model-manifest.json"
    if tm_manifest_path.is_file() and pending_to_stable:
        try:
            tm_text = tm_manifest_path.read_text(encoding="utf-8")
            # Replace pending IDs longest-first so a shorter ID never partially
            # overwrites a longer one (e.g. SR-PENDING-abc inside SR-PENDING-abcdef).
            ordered = sorted(
                pending_to_stable.items(),
                key=lambda kv: len(kv[0]),
                reverse=True,
            )
            for pending, stable in ordered:
                tm_text = re.sub(
                    rf"\b{re.escape(pending)}\b", stable, tm_text, flags=re.IGNORECASE
                )
            tm_manifest = json.loads(tm_text)
            tm_manifest["findings_total"] = len(findings)
            tm_manifest["by_rating"] = " · ".join(
                f"{r} {by_rating.get(r, 0)}"
                for r in ("Critical", "High", "Medium", "Low")
                if by_rating.get(r, 0) > 0
            )
            tm_manifest_path.write_text(json.dumps(tm_manifest, indent=2) + "\n", encoding="utf-8")
        except (OSError, json.JSONDecodeError) as exc:
            warn(f"could not update threat-model-manifest.json: {exc}")

    # ---- optionally append untriaged stubs to the baseline ----------------
    if args.update_baseline and baseline_path:
        if not isinstance(baseline, dict):
            baseline = {
                "schema_version": "1.0",
                "note": (
                    "User-owned triage decisions for security review findings. "
                    "Set 'decision' to accepted-risk, false-positive, or resolved, "
                    "and fill in owner and reason. The plugin never overwrites or "
                    "deletes entries here."
                ),
                "decisions": [],
            }
        existing = {
            d.get("id") for d in baseline.get("decisions", []) if isinstance(d, dict)
        }
        added = 0
        for f in findings:
            if f["id"] in existing:
                continue
            baseline.setdefault("decisions", []).append(
                {
                    "id": f["id"],
                    "title": f.get("title"),
                    "risk_rating": f.get("risk_rating"),
                    "decision": None,
                    "owner": None,
                    "reason": None,
                    "date": None,
                    "review_by": None,
                    "first_seen": review_date,
                }
            )
            added += 1
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        baseline_path.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        print(f"baseline: {added} new untriaged entries appended")

    # ---- summary for the orchestrator -------------------------------------
    print(f"review date : {review_date}")
    print(f"findings    : {len(findings)} active, {len(resolved)} resolved")
    print(
        f"ids assigned: {assigned}"
        + (f" ({collisions} collisions)" if collisions else "")
        + (f" ({overridden} invented ids overridden)" if overridden else "")
    )
    if isinstance(attack_paths, list) and attack_paths:
        print(
            f"attack paths: {len(attack_paths)}, {ap_assigned} id(s) assigned"
            + (f" ({ap_collisions} collisions)" if ap_collisions else "")
        )
    if previous_missing:
        rerun_note = "   (--previous was given but the file is missing -- delta below is UNRELIABLE, not a genuine first run)"
    elif is_rerun:
        rerun_note = ""
    else:
        rerun_note = "   (first run -- no previous findings to compare)"
    print(
        "delta       : "
        f"New {counts['New']} | Persisting {counts['Persisting']} | "
        f"Resolved {counts['Resolved']} (retired {kind_counts[RESOLUTION_RETIRED]}, "
        f"superseded {kind_counts[RESOLUTION_SUPERSEDED]}, "
        f"accepted-risk {kind_counts[RESOLUTION_ACCEPTED_RISK]}, "
        f"false-positive {kind_counts[RESOLUTION_FALSE_POSITIVE]}) | "
        f"Not-observed {kind_counts[RESOLUTION_NOT_OBSERVED]} | "
        f"Accepted {counts['Accepted']}"
        + rerun_note
    )
    if by_rating:
        print(
            "ratings     : "
            + " | ".join(
                f"{k} {by_rating[k]}"
                for k in ("Critical", "High", "Medium", "Low", "Unrated")
                if k in by_rating
            )
        )
    unrated = by_rating.get("Unrated", 0)
    if unrated:
        warn(f"{unrated} finding(s) have no risk_rating -- the contract requires every finding be scored")
    if changed_files is not None:
        print(
            f"diff scope  : {len(changed_files)} changed file(s); "
            f"{len(excluded_outside_diff)} out-of-scope candidate(s) not "
            f"emitted as New; {len(carried_forward)} previous finding(s) "
            "carried forward (outside diff)"
        )
    print(f"written     : {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
