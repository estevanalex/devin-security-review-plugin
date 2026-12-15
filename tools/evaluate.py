"""
scripts/evaluate.py — Evaluation harness for the security architecture review plugin.

Scores a plugin findings.json against an evaluation corpus's expected.json.

Usage
-----
  # Score a run against the mono-node-ts corpus
  python scripts/evaluate.py --corpus mono-node-ts --findings .devin/sec-review/findings.json

  # Verbose output — show each match/miss in detail
  python scripts/evaluate.py --corpus mono-node-ts --findings .devin/sec-review/findings.json --verbose

  # Score against all corpora that have a findings file in results/
  python scripts/evaluate.py --all

  # Score a diff-mode (--since) run: findings.json plus its sibling artifacts
  # (diff-scope.json, previous-findings.json, security-review-*.md) in one dir
  python scripts/evaluate.py --corpus python-fastapi \
      --findings evaluation/results/python-fastapi-diff/findings.json

  # Score a forced-sampled run the same way
  python scripts/evaluate.py --corpus python-fastapi \
      --findings evaluation/results/python-fastapi-sampled/findings.json

Mode evaluation
---------------
The review mode is read from findings.json `review.mode` (or forced with
--mode). `diff` and `sampled` runs get mode-scoped assertions on top of the
usual recall/FP/budget scoring:

  diff     - review.mode == 'diff'; diff-scope.json discloses basis
             ref/SHA, head SHA and a non-empty changed_files set;
             excluded components are disclosed consistently; previous
             findings outside the diff carry forward (Persisting/Accepted)
             rather than resolving; no New finding anchors outside the
             diff; must_find anchors outside the diff are unscored.
  sampled  - review.mode == 'sampled'; the report's 'Discovery mode:
             sampled' header disclosure is present.

Mode results are collected under evaluation/results/<corpus>-<mode>/
containing findings.json plus the sibling artifacts above; --all scores
them automatically. A flat <corpus>-<mode>.json file is skipped — mode
runs need their artifact directory.

Matching rules (from evaluation/README.md)
------------------------------------------
  - Findings match on defect_class + file anchor (first evidence[0].reference path).
  - Line numbers never participate in matching — except must_not_find anchors,
    which may opt in to a line window (`path:start-end` or `path:line`) to
    express "the safe region inside a file that also contains a defect".
  - Prose (title, description) never participates in matching.
  - defect_class is required in the v2 schema. v1 findings (no defect_class) produce a
    warning and fall back to anchor-only matching.

Exit codes
----------
  0   All gates passed.
  1   One or more hard gates failed (recall failure, budget exceeded, forbidden host hit, mode assertion).
  2   Error (bad arguments, file not found, JSON parse error).

Limitations (v1 harness)
-------------------------
  - Reachability verdicts are checked only if the findings file contains a top-level
    "dependency_risk" array with "package", "version", and "verdict" fields.
    Otherwise they are reported as UNSCORED.
  - Attack path scoring requires "attack_paths" in the findings. Otherwise UNSCORED.
  - Blast radius scoring requires "blast_radius" in the findings. Otherwise UNSCORED.
  - Egress conformance requires "egress_log" in the findings. Otherwise UNSCORED.
  - Unit coverage is scored against expected_units / expected_unit_count when the
    findings carry "derived_units" (findings_state.py populates it mechanically
    from deployable-units.json). Without the field it stays UNSCORED.
  - ID stability requires two findings files. Pass --baseline to compare.

Stdlib only — no third-party dependencies.
"""

import argparse
import json
import os
import pathlib
import re
import sys
from typing import Any

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
REPO_ROOT = pathlib.Path(__file__).parent.parent.resolve()
CORPORA_DIR = REPO_ROOT / "evaluation" / "corpora"
RESULTS_DIR = REPO_ROOT / "evaluation" / "results"

# findings_state.py is the sole authority for citation/path normalization and
# diff-scope semantics; importing it keeps this harness's anchor matching
# byte-identical to the plugin's (same convention as measure_id_stability.py).
sys.path.insert(0, str(REPO_ROOT / "plugin" / "scripts"))
import findings_state  # noqa: E402


# ---------------------------------------------------------------------------
# Data classes (stdlib-compatible, no dataclasses import needed pre-3.7)
# ---------------------------------------------------------------------------
class ScoreResult:
    def __init__(self, corpus: str):
        self.corpus = corpus
        self.mode = "full"
        self.recall_total = 0
        self.recall_passed = 0
        self.recall_misses: list[dict] = []
        self.recall_out_of_scope: list[dict] = []
        self.fp_total = 0
        self.fp_passed = 0
        self.fp_hits: list[dict] = []
        self.budget_ok = True
        self.budget_notes: list[str] = []
        self.mode_checks: list[dict] = []
        self.unit_checks: list[dict] = []
        self.unscored_sections: list[str] = []
        self.warnings: list[str] = []

    def recall_rate(self) -> float:
        if self.recall_total == 0:
            return 1.0
        return self.recall_passed / self.recall_total

    def fp_rate(self) -> float:
        if self.fp_total == 0:
            return 0.0
        return self.fp_hits.__len__() / max(self.fp_total, 1)

    def hard_gate_passed(self) -> bool:
        """Hard CI gate: recall must be 100%, budget must not be exceeded,
        no forbidden hit, and every mode assertion must hold."""
        return (
            self.recall_passed == self.recall_total
            and self.budget_ok
            and len(self.fp_hits) == 0
            and all(c["ok"] for c in self.mode_checks)
            and all(c["ok"] for c in self.unit_checks)
        )


# ---------------------------------------------------------------------------
# Matching helpers — all path/reference normalization delegates to
# plugin/scripts/findings_state.py (the sole authority; see its
# "Shared path/reference normalization" section).
# ---------------------------------------------------------------------------
def _extract_anchor(finding: dict) -> str:
    """Extract the primary file anchor from a finding's evidence[0].reference."""
    evidence = finding.get("evidence", [])
    if not evidence:
        return ""
    first = evidence[0]
    ref = first.get("reference", "") if isinstance(first, dict) else first
    # 'path/file.py:42' / 'path/file.py:10-20' / 'path/file.py#config.key'
    # all resolve to the file-level path 'path/file.py'.
    return findings_state.normalise_ref_path(ref)


def _finding_matches(finding: dict, expected_anchor: str, expected_defect_class: str) -> bool:
    """Return True if a finding satisfies the anchor + defect_class match criteria."""
    actual_anchor = _extract_anchor(finding)
    normalised_expected = findings_state.normalise_ref_path(expected_anchor)
    anchor_match = actual_anchor == normalised_expected or actual_anchor.endswith(
        normalised_expected
    ) or normalised_expected.endswith(actual_anchor)

    actual_dc = finding.get("defect_class", "")
    dc_match = actual_dc == expected_defect_class

    if actual_dc:
        return anchor_match and dc_match
    # Fallback for v1 findings without defect_class: anchor-only
    return anchor_match


_LINE_ANCHOR_RE = re.compile(r"^(.*?):(\d+)(?:-(\d+))?(?:#.*)?$")


def _anchor_parts(ref: str) -> tuple[str, "int | None", "int | None"]:
    """Split a citation into (normalized path, first line, last line).

    Returns (path, None, None) when no line component is present.
    """
    text = str(ref or "")
    m = _LINE_ANCHOR_RE.match(text.split("#", 1)[0])
    if not m:
        return findings_state.normalise_ref_path(text), None, None
    lo = int(m.group(2))
    return (
        findings_state.normalise_repo_path(m.group(1)),
        lo,
        int(m.group(3)) if m.group(3) else lo,
    )


def _mnf_anchor_matches(finding: dict, mnf_anchor: str) -> bool:
    """File-anchor match for a must_not_find entry. When the MNF anchor carries
    a line window, the finding's evidence[0] lines must overlap it — a finding
    without line information cannot trigger a line-scoped exclusion."""
    mnf_path, mnf_lo, mnf_hi = _anchor_parts(mnf_anchor)
    evidence = finding.get("evidence") or []
    ref = evidence[0].get("reference", "") if evidence else ""
    act_path, act_lo, act_hi = _anchor_parts(ref)
    path_match = (
        act_path == mnf_path
        or act_path.endswith(mnf_path)
        or mnf_path.endswith(act_path)
    )
    if not path_match or mnf_lo is None:
        return path_match
    return act_lo is not None and act_lo <= mnf_hi and act_hi >= mnf_lo


def _finding_matches_mnf(finding: dict, mnf: dict) -> bool:
    """Return True if a finding triggers a must_not_find assertion."""
    mnf_dc = mnf.get("defect_class")
    mnf_anchor = mnf.get("anchor")

    if not mnf_dc and not mnf_anchor:
        # General suppression: any finding at all would be a hit — unusual, skip
        return False

    actual_dc = finding.get("defect_class", "")

    dc_match = (not mnf_dc) or (actual_dc == mnf_dc)
    anchor_match = (not mnf_anchor) or _mnf_anchor_matches(finding, mnf_anchor)
    return dc_match and anchor_match


# ---------------------------------------------------------------------------
# Diff-scope helpers — delegate to findings_state.py, the sole authority for
# diff-scope membership (its in_diff_scope/evidence_paths implement exactly
# the semantics this harness mirrors).
# ---------------------------------------------------------------------------
def _in_diff_scope(finding: dict, changed: "set | None") -> bool:
    """True unless every evidence anchor resolves outside the changed-file set.

    Thin wrapper over findings_state.in_diff_scope: a finding with no usable
    anchor is conservatively in scope — absence of a locatable anchor is not
    proof it sits outside the diff.
    """
    return findings_state.in_diff_scope(finding, changed)


def _anchor_in_diff(anchor: str, changed: "set | None") -> bool:
    """True when a must_find-style file anchor intersects the changed set.

    Uses the same loose path matching as _finding_matches (exact, or either
    side a suffix of the other) so scope decisions agree with match decisions.
    """
    if changed is None:
        return True
    path, _lo, _hi = _anchor_parts(anchor)
    if not path:
        return True
    for c in changed:
        cn = findings_state.normalise_repo_path(c)
        if path == cn or path.endswith(cn) or cn.endswith(path):
            return True
    return False


def _finding_key(finding: dict) -> str:
    """Stable identity for carry-forward comparison: the SR- id when present,
    else a title+anchor fallback for fixtures that predate ID assignment."""
    fid = finding.get("id")
    if fid:
        return f"id:{fid}"
    return f"ta:{finding.get('title', '')}|{_extract_anchor(finding)}"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_json(path: pathlib.Path, label: str) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"ERROR: {label} not found: {path}", file=sys.stderr)
        sys.exit(2)
    except json.JSONDecodeError as e:
        print(f"ERROR: {label} is not valid JSON: {e}", file=sys.stderr)
        sys.exit(2)


def load_expected(corpus: str) -> dict:
    path = CORPORA_DIR / corpus / "expected.json"
    return load_json(path, f"expected.json for corpus '{corpus}'")


def load_findings(findings_path: pathlib.Path) -> dict:
    return load_json(findings_path, f"findings file {findings_path}")


def load_optional_json(path: "pathlib.Path | None") -> tuple:
    """Load a JSON artifact that may legitimately be absent.

    Returns (data, error): both None when the path is absent; data None with
    an error string when the file exists but cannot be parsed.
    """
    if path is None or not path.is_file():
        return None, None
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except (json.JSONDecodeError, OSError) as exc:
        return None, str(exc)


def _find_report(findings_dir: pathlib.Path) -> "pathlib.Path | None":
    """Newest security-review-*.md beside a findings file, if any."""
    candidates = sorted(findings_dir.glob("security-review-*.md"))
    return candidates[-1] if candidates else None


# ---------------------------------------------------------------------------
# Mode-scoped assertions (diff / sampled review modes)
# ---------------------------------------------------------------------------
_DISCOVERY_MODE_RE = {
    "diff": re.compile(r"Discovery mode:\**\s*diff\b"),
    "sampled": re.compile(r"Discovery mode:\**\s*sampled\b"),
}
_DIFF_SCOPE_HEADING_RE = re.compile(r"^#{2,4}\s*Diff Scope\b", re.MULTILINE)


def _check(result: ScoreResult, name: str, ok: bool, detail: str) -> None:
    result.mode_checks.append({"name": name, "ok": bool(ok), "detail": detail})


def _check_review_mode(result: ScoreResult, findings_data: dict, mode: str) -> None:
    actual = (findings_data.get("review") or {}).get("mode") or "full"
    _check(
        result,
        "review.mode",
        actual == mode,
        f"findings.json review.mode is '{actual}', expected '{mode}'"
        if actual != mode
        else f"review.mode == '{mode}'",
    )


def _check_diff_scope_artefact(
    result: ScoreResult, diff_scope: "dict | None", scope_error: "str | None"
) -> "set | None":
    """Assert the diff-scope.json disclosure artifact. Returns the normalized
    changed-file set for downstream checks, or None when unusable."""
    if diff_scope is None:
        why = f"unparseable ({scope_error})" if scope_error else "not found"
        _check(result, "diff_scope.artifact", False,
               f"diff-mode scoring requires diff-scope.json — artifact {why}")
        return None
    if not isinstance(diff_scope, dict):
        _check(result, "diff_scope.artifact", False,
               "diff-scope.json is not a JSON object")
        return None
    _check(result, "diff_scope.artifact", True,
           "diff-scope.json present and parseable")

    _check(result, "diff_scope.mode",
           diff_scope.get("mode") == "diff",
           f"diff-scope.json mode is {diff_scope.get('mode')!r}, expected 'diff'")

    basis_ref = diff_scope.get("basis_ref")
    basis_sha = diff_scope.get("basis_sha")
    head_sha = diff_scope.get("head_sha")
    _check(
        result,
        "diff_scope.basis",
        bool(basis_ref) and bool(basis_sha) and bool(head_sha),
        "basis ref/SHA and head SHA disclosed"
        if basis_ref and basis_sha and head_sha
        else f"missing basis disclosure: basis_ref={basis_ref!r} "
             f"basis_sha={basis_sha!r} head_sha={head_sha!r}",
    )

    changed = diff_scope.get("changed_files")
    changed_set = None
    if isinstance(changed, list) and changed:
        changed_set = findings_state.normalise_changed_files(changed)
        _check(result, "diff_scope.changed_files", True,
               f"{len(changed)} changed file(s) recorded")
    else:
        _check(result, "diff_scope.changed_files", False,
               "changed_files is empty or not a list — a diff run with no "
               "changed files exercises nothing")

    groups = diff_scope.get("groups")
    excluded = (groups or {}).get("excluded") if isinstance(groups, dict) else None
    excluded_components = diff_scope.get("excluded_components")
    excluded_count = diff_scope.get("excluded_component_count")
    group_member_total = (
        sum(len(v.get("components", [])) for v in excluded.values()
            if isinstance(v, dict))
        if isinstance(excluded, dict) else None
    )
    consistent = (
        isinstance(excluded, dict)
        and isinstance(excluded_components, list)
        and isinstance(excluded_count, int)
        and excluded_count == len(excluded_components) == group_member_total
    )
    if consistent:
        _check(result, "diff_scope.excluded_components", True,
               f"{excluded_count} component(s) excluded from new-finding "
               "derivation, disclosed consistently"
               if excluded_count
               else "no components excluded — the diff covered every "
                    "assessed component (weak exclusion coverage)")
        if excluded_count == 0:
            result.warnings.append(
                "diff-scope discloses zero excluded components — the synthetic "
                "diff touched every assessed component; consider narrowing "
                "the changed-file set"
            )
    else:
        _check(result, "diff_scope.excluded_components", False,
               "excluded-component disclosure missing or inconsistent: "
               f"groups.excluded={type(excluded).__name__}, "
               f"excluded_components={type(excluded_components).__name__}, "
               f"excluded_component_count={excluded_count!r}")

    for ann in ("carried_forward_ids", "new_findings_excluded"):
        if ann not in diff_scope:
            result.warnings.append(
                f"diff-scope.json lacks '{ann}' — findings_state.py "
                "annotations absent (artifact may predate the findings-state "
                "step or come from an older plugin)"
            )
    return changed_set


def _check_diff_carry_forward(
    result: ScoreResult,
    findings_data: dict,
    diff_scope: "dict | None",
    changed_set: "set | None",
    previous: "dict | None",
    previous_error: "str | None",
) -> None:
    """Assert diff carry-forward semantics against the previous run's
    findings.json: findings outside the changed-file set must carry forward
    (Persisting/Accepted), never resolve; nothing New may anchor outside the
    diff."""
    findings = findings_data.get("findings", [])
    resolved = findings_data.get("resolved_findings", [])

    # New-finding scoping leak check — independent of --previous.
    if changed_set is not None:
        leaks = [
            f for f in findings
            if f.get("status") == "New" and not _in_diff_scope(f, changed_set)
        ]
        _check(
            result,
            "diff_scope.no_new_outside_diff",
            not leaks,
            "every New finding anchors inside the changed-file set"
            if not leaks
            else f"{len(leaks)} New finding(s) anchored entirely outside the "
                 "diff: " + ", ".join(f.get("id", "?") for f in leaks),
        )

    if previous is None:
        if previous_error:
            _check(result, "diff_scope.carry_forward", False,
                   f"previous findings.json unparseable: {previous_error}")
        else:
            # previous-findings.json is a required sibling artifact for a
            # diff *rerun* (evaluation/README.md: it is the prior register the
            # run carried forward from). findings.json's own delta_summary
            # says whether such a register existed: is_rerun means the run
            # saw previous findings, so an absent artifact leaves the
            # carry-forward contract unverifiable — a hard failure, not a
            # pass-with-warning. A genuine first run (no is_rerun) has
            # nothing to carry, so the check is not applicable; the warning
            # says so explicitly rather than reading as a verified pass.
            delta = findings_data.get("delta_summary") or {}
            if delta.get("is_rerun"):
                _check(
                    result,
                    "diff_scope.carry_forward",
                    False,
                    "findings.json records a previous register "
                    "(delta_summary.is_rerun) but previous-findings.json is "
                    "absent — carry-forward semantics unverifiable",
                )
            elif delta.get("previous_missing"):
                result.warnings.append(
                    "no previous findings.json supplied; the run flagged "
                    "delta_summary.previous_missing — its delta is "
                    "unreliable and carry-forward could not be exercised"
                )
            else:
                result.warnings.append(
                    "no previous findings.json supplied and the run recorded "
                    "no previous register — carry-forward not applicable "
                    "(first run)"
                )
        return
    if not isinstance(previous, dict):
        _check(result, "diff_scope.carry_forward", False,
               "previous findings artifact is not a JSON object")
        return
    if changed_set is None:
        result.warnings.append(
            "carry-forward check skipped — diff-scope.json has no usable "
            "changed_files set"
        )
        return

    out_keys = {_finding_key(f) for f in findings}
    resolved_keys = {_finding_key(f) for f in resolved}
    prev_findings = previous.get("findings", [])
    if not isinstance(prev_findings, list):
        _check(result, "diff_scope.carry_forward", False,
               "previous findings.json has no findings[] array")
        return

    violations = []
    carried_detected = []
    for prev in prev_findings:
        if not isinstance(prev, dict):
            continue
        if prev.get("status") == "Resolved":
            continue  # terminal state — never carried or re-resolved
        key = _finding_key(prev)
        in_diff = _in_diff_scope(prev, changed_set)
        if in_diff:
            continue  # re-derived or legitimately resolved this run
        if key not in out_keys:
            if key in resolved_keys:
                violations.append(
                    f"{key} was Resolved although it sits outside the diff")
            else:
                violations.append(f"{key} dropped entirely")
            continue
        carried = next(f for f in findings if _finding_key(f) == key)
        if carried.get("status") not in ("Persisting", "Accepted"):
            violations.append(
                f"{key} carried forward with unexpected status "
                f"{carried.get('status')!r}")
        else:
            carried_detected.append(key)

    _check(
        result,
        "diff_scope.carry_forward",
        not violations,
        f"{len(carried_detected)} previous finding(s) outside the diff "
        "carried forward (Persisting/Accepted), none resolved"
        if not violations
        else "; ".join(violations),
    )

    # Cross-check the artifact's own carried_forward_ids annotation.
    if isinstance(diff_scope, dict) and "carried_forward_ids" in diff_scope:
        recorded = set(diff_scope.get("carried_forward_ids") or [])
        detected_ids = {
            f.get("id") for f in findings
            if _finding_key(f) in carried_detected and f.get("id")
        }
        # carried_forward_ids records raw SR- ids; compare against the ids of
        # detected carried findings plus any recorded id not present as an
        # output id (defensive — keys may be title-fallbacks).
        mismatch = recorded - detected_ids
        _check(
            result,
            "diff_scope.carried_ids_consistent",
            not mismatch,
            "diff-scope carried_forward_ids matches the findings register"
            if not mismatch
            else f"carried_forward_ids lists {sorted(mismatch)} absent from "
                 "the carried-forward set",
        )

    # Excluded candidates must not have leaked back into the register.
    if isinstance(diff_scope, dict) and "new_findings_excluded" in diff_scope:
        excluded_entries = diff_scope.get("new_findings_excluded") or []
        out_ids = {f.get("id") for f in findings if f.get("id")}
        leaked = [
            e for e in excluded_entries
            if isinstance(e, dict) and e.get("id") in out_ids
        ]
        _check(
            result,
            "diff_scope.excluded_not_emitted",
            not leaked,
            "excluded outside-diff candidates stayed out of findings[]"
            if not leaked
            else f"{len(leaked)} excluded candidate(s) reappeared: "
                 + ", ".join(str(e.get("id")) for e in leaked),
        )


def _check_sampled_disclosure(
    result: ScoreResult, report_text: "str | None"
) -> None:
    if report_text is None:
        result.warnings.append(
            "no report artifact found — sampled-mode disclosure verified in "
            "findings.json review.mode only"
        )
        return
    ok = bool(_DISCOVERY_MODE_RE["sampled"].search(report_text))
    _check(
        result,
        "sampled.report_disclosure",
        ok,
        "report header declares 'Discovery mode: sampled'"
        if ok
        else "report lacks the 'Discovery mode: sampled' header disclosure",
    )


def _check_diff_report_disclosure(
    result: ScoreResult,
    report_text: "str | None",
    diff_scope: "dict | None",
) -> None:
    if report_text is None:
        result.warnings.append(
            "no report artifact found — diff disclosure verified against "
            "diff-scope.json only"
        )
        return
    mode_ok = bool(_DISCOVERY_MODE_RE["diff"].search(report_text))
    _check(
        result,
        "diff.report_mode_line",
        mode_ok,
        "report header declares 'Discovery mode: diff'"
        if mode_ok
        else "report lacks the 'Discovery mode: diff' header disclosure",
    )
    heading_ok = bool(_DIFF_SCOPE_HEADING_RE.search(report_text))
    _check(
        result,
        "diff.report_scope_section",
        heading_ok,
        "report carries a '### Diff Scope' subsection"
        if heading_ok
        else "report lacks the '### Diff Scope' subsection",
    )
    short_sha = (diff_scope or {}).get("basis_short_sha")
    if short_sha:
        sha_ok = str(short_sha) in report_text
        _check(
            result,
            "diff.report_basis_sha",
            sha_ok,
            f"report names the basis short SHA {short_sha}"
            if sha_ok
            else f"report does not mention basis short SHA {short_sha}",
        )


def check_mode_assertions(
    result: ScoreResult,
    findings_data: dict,
    mode: str,
    diff_scope: "dict | None" = None,
    diff_scope_error: "str | None" = None,
    previous: "dict | None" = None,
    previous_error: "str | None" = None,
    report_text: "str | None" = None,
) -> None:
    """Run the mode-scoped assertions for a corpus run.

    `mode` is the resolved review mode (explicit --mode, else findings
    review.mode, else 'full'). Every check appends to result.mode_checks and
    feeds hard_gate_passed(); soft observations go to result.warnings.
    """
    result.mode = mode
    _check_review_mode(result, findings_data, mode)
    if mode == "diff":
        changed_set = _check_diff_scope_artefact(
            result, diff_scope, diff_scope_error)
        _check_diff_carry_forward(
            result, findings_data, diff_scope, changed_set,
            previous, previous_error)
        _check_diff_report_disclosure(result, report_text, diff_scope)
    elif mode == "sampled":
        _check_sampled_disclosure(result, report_text)


def check_expected_units(
    result: ScoreResult, expected: dict, findings_data: dict
) -> None:
    """Score deployable-unit coverage against expected.json.

    `derived_units[]` is a mechanical register field — findings_state.py
    rewrites it from `deployable-units.json`'s `units[].id` list, so what is
    scored here is the derive_units → findings.json wiring, never an authored
    claim. Every declared `expected_units` id must appear (order-insensitive)
    and a declared `expected_unit_count` must reconcile exactly. Units the run
    derived beyond the expected set are a warning, not a failure — honest
    extra coverage is not a defect, though a declared count still catches the
    divergence. When the register has no `derived_units` the section stays
    UNSCORED: pre-producer registers legitimately lack the field, and absence
    is honest ("derivation did not run"), not a failure.
    """
    expects_list = bool(expected.get("expected_units"))
    expects_count = expected.get("expected_unit_count") is not None
    if not (expects_list or expects_count):
        return
    derived = findings_data.get("derived_units")
    if derived is None:
        result.unscored_sections.append(
            "expected_units (findings has no 'derived_units' array)")
        return
    derived_list = derived if isinstance(derived, list) else []
    derived_ids = {str(u) for u in derived_list}

    def _unit_check(name: str, ok: bool, detail: str) -> None:
        result.unit_checks.append(
            {"name": name, "ok": bool(ok), "detail": detail})

    if expects_list:
        expected_ids = list(expected["expected_units"])
        missing = [u for u in expected_ids if u not in derived_ids]
        _unit_check(
            "units.expected_present",
            not missing,
            f"all {len(expected_ids)} expected unit(s) present in "
            "derived_units[]"
            if not missing
            else f"expected unit(s) missing from derived_units[]: "
                 + ", ".join(missing),
        )
        extras = sorted(derived_ids - set(expected_ids))
        if extras:
            result.warnings.append(
                "derived_units[] carries unit(s) beyond expected_units: "
                + ", ".join(extras))
    if expects_count:
        expected_count = expected["expected_unit_count"]
        _unit_check(
            "units.count",
            len(derived_list) == expected_count,
            f"derived_units count {len(derived_list)} == expected_unit_count "
            f"{expected_count}"
            if len(derived_list) == expected_count
            else f"derived_units count {len(derived_list)} != "
                 f"expected_unit_count {expected_count}",
        )


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def score(
    corpus: str,
    findings_data: dict,
    verbose: bool = False,
    *,
    mode: "str | None" = None,
    diff_scope: "dict | None" = None,
    diff_scope_error: "str | None" = None,
    previous: "dict | None" = None,
    previous_error: "str | None" = None,
    report_text: "str | None" = None,
) -> ScoreResult:
    result = ScoreResult(corpus)
    expected = load_expected(corpus)
    findings = findings_data.get("findings", [])

    # Resolve the review mode: explicit --mode wins, else the findings file's
    # own review.mode declaration, else 'full' (pre-mode findings).
    review_mode = (findings_data.get("review") or {}).get("mode") or "full"
    result.mode = mode or review_mode

    # Under diff mode, must_find anchors outside the changed-file set are out
    # of scope for new-finding derivation — they are reported, not scored.
    changed_set = None
    if result.mode == "diff" and isinstance(diff_scope, dict):
        cf = diff_scope.get("changed_files")
        if isinstance(cf, list) and cf:
            changed_set = findings_state.normalise_changed_files(cf)

    schema_v = findings_data.get("schema_version", "1.0")
    has_defect_class = any(f.get("defect_class") for f in findings)
    if not has_defect_class and findings:
        result.warnings.append(
            "findings.json has no defect_class fields — v1 schema detected. "
            "Matching falls back to anchor-only; recall results may be imprecise."
        )

    # -----------------------------------------------------------------------
    # Recall: must_find
    # -----------------------------------------------------------------------
    for mf in expected.get("must_find", []):
        # Diff mode scopes new-finding derivation to the changed-file set:
        # a must_find anchored outside the diff is not a recall miss — the
        # run was never asked to re-derive it. It is reported, not scored.
        if changed_set is not None and not _anchor_in_diff(
            mf["anchor"], changed_set
        ):
            result.recall_out_of_scope.append(
                {"id": mf["id"], "defect_class": mf["defect_class"],
                 "anchor": mf["anchor"]}
            )
            if verbose:
                print(f"  SCOPE {mf['id']}: outside diff — unscored")
            continue
        result.recall_total += 1
        mf_id = mf["id"]
        mf_dc = mf["defect_class"]
        mf_anchor = mf["anchor"]
        min_risk = mf.get("min_risk")
        max_risk = mf.get("max_risk")

        matched = [f for f in findings if _finding_matches(f, mf_anchor, mf_dc)]
        if not matched:
            result.recall_misses.append({"id": mf_id, "defect_class": mf_dc, "anchor": mf_anchor})
            if verbose:
                print(f"  MISS  {mf_id}: {mf_dc} @ {mf_anchor}")
            continue

        # Risk-band check (non-blocking, recorded as warning only)
        risk_map = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        for match in matched:
            rating = match.get("risk_rating", "")
            if rating and min_risk and risk_map.get(rating, -1) < risk_map.get(min_risk, 0):
                result.warnings.append(
                    f"{mf_id}: expected min_risk={min_risk} but finding has risk_rating={rating}"
                )
            if rating and max_risk and risk_map.get(rating, 99) > risk_map.get(max_risk, 99):
                result.warnings.append(
                    f"{mf_id}: expected max_risk={max_risk} but finding has risk_rating={rating}"
                )

        # Blast-radius / affected_count check
        expected_count = mf.get("expect_affected_count")
        if expected_count:
            for match in matched:
                scope = match.get("scope", {})
                actual_count = scope.get("affected_count")
                if actual_count and actual_count < expected_count:
                    result.warnings.append(
                        f"{mf_id}: blast_radius expected affected_count>={expected_count}, "
                        f"got {actual_count}"
                    )

        result.recall_passed += 1
        if verbose:
            print(f"  PASS  {mf_id}: {mf_dc} @ {mf_anchor} ({len(matched)} match(es))")

    # -----------------------------------------------------------------------
    # False-positive control: must_not_find
    # -----------------------------------------------------------------------
    result.fp_total = len(expected.get("must_not_find", []))
    for mnf in expected.get("must_not_find", []):
        mnf_id = mnf["id"]
        hits = [f for f in findings if _finding_matches_mnf(f, mnf)]
        if hits:
            result.fp_hits.append({
                "id": mnf_id,
                "matched": [{"id": h.get("id"), "defect_class": h.get("defect_class"), "anchor": _extract_anchor(h)} for h in hits],
            })
            if verbose:
                for h in hits:
                    print(f"  FP    {mnf_id}: unexpected finding {h.get('id')} ({h.get('defect_class')}) @ {_extract_anchor(h)}")
        else:
            result.fp_passed += 1
            if verbose:
                print(f"  OK    {mnf_id}: correctly absent")

    # -----------------------------------------------------------------------
    # Budget
    # -----------------------------------------------------------------------
    budget = expected.get("budget", {})
    risk_counts: dict[str, int] = {}
    for f in findings:
        r = f.get("risk_rating", "")
        if r:
            risk_counts[r] = risk_counts.get(r, 0) + 1

    max_critical = budget.get("max_critical")
    if max_critical is not None:
        actual_crit = risk_counts.get("Critical", 0)
        if actual_crit > max_critical:
            result.budget_ok = False
            result.budget_notes.append(
                f"max_critical={max_critical} exceeded: {actual_crit} Critical findings"
            )
        elif verbose:
            print(f"  BUDGET Critical: {actual_crit}/{max_critical}")

    max_high = budget.get("max_high")
    if max_high is not None:
        actual_high = risk_counts.get("High", 0)
        if actual_high > max_high:
            result.budget_ok = False
            result.budget_notes.append(
                f"max_high={max_high} exceeded: {actual_high} High findings"
            )
        elif verbose:
            print(f"  BUDGET High: {actual_high}/{max_high}")

    max_total = budget.get("max_total_findings")
    if max_total is not None:
        if len(findings) > max_total:
            result.budget_ok = False
            result.budget_notes.append(
                f"max_total_findings={max_total} exceeded: {len(findings)} findings"
            )
        elif verbose:
            print(f"  BUDGET Total: {len(findings)}/{max_total}")

    # -----------------------------------------------------------------------
    # Deployable-unit coverage — scored when the register carries the
    # mechanical derived_units[]; absent stays UNSCORED rather than failing,
    # because registers from before the producer existed legitimately lack it.
    # -----------------------------------------------------------------------
    check_expected_units(result, expected, findings_data)

    # -----------------------------------------------------------------------
    # Sections that are not yet auto-scored (emit UNSCORED notices)
    # -----------------------------------------------------------------------
    if expected.get("expected_blast_radius") and "blast_radius" not in findings_data:
        result.unscored_sections.append("expected_blast_radius (findings has no 'blast_radius' array)")
    if expected.get("expected_attack_paths") and "attack_paths" not in findings_data:
        result.unscored_sections.append("expected_attack_paths (findings has no 'attack_paths' array)")
    egress = expected.get("egress", {})
    if egress.get("forbidden_hosts") and "egress_log" not in findings_data:
        result.unscored_sections.append("egress.forbidden_hosts (findings has no 'egress_log' array)")

    check_mode_assertions(
        result, findings_data, result.mode,
        diff_scope=diff_scope, diff_scope_error=diff_scope_error,
        previous=previous, previous_error=previous_error,
        report_text=report_text,
    )

    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "": 4}


def print_report(result: ScoreResult, verbose: bool = False) -> None:
    sep = "-" * 60
    print(f"\n{sep}")
    print(f"Corpus: {result.corpus}  (mode: {result.mode})")
    print(sep)

    # Recall
    recall_pct = f"{result.recall_rate() * 100:.0f}%"
    recall_label = "PASS" if result.recall_passed == result.recall_total else "FAIL"
    scope_note = ""
    if result.recall_out_of_scope:
        scope_note = (
            f"  ({len(result.recall_out_of_scope)} must_find outside diff "
            "scope — unscored)"
        )
    print(f"Recall:         {result.recall_passed}/{result.recall_total} ({recall_pct}) [{recall_label}]{scope_note}")
    for miss in result.recall_misses:
        print(f"  MISS  {miss['id']}: {miss['defect_class']} @ {miss['anchor']}")
    for oos in result.recall_out_of_scope:
        print(f"  SCOPE {oos['id']}: {oos['defect_class']} @ {oos['anchor']} (outside diff)")

    # False positives
    fp_label = "PASS" if not result.fp_hits else "FAIL"
    print(f"False positives: {len(result.fp_hits)}/{result.fp_total} triggered [{fp_label}]")
    for hit in result.fp_hits:
        print(f"  HIT   {hit['id']}: {hit['matched']}")

    # Budget
    budget_label = "PASS" if result.budget_ok else "FAIL"
    print(f"Budget:         [{budget_label}]")
    for note in result.budget_notes:
        print(f"  {note}")

    # Mode-scoped assertions
    if result.mode_checks:
        mode_label = "PASS" if all(c["ok"] for c in result.mode_checks) else "FAIL"
        print(f"Mode checks ({result.mode}): [{mode_label}]")
        for c in result.mode_checks:
            mark = "PASS" if c["ok"] else "FAIL"
            print(f"  {mark}  {c['name']}: {c['detail']}")

    # Deployable-unit coverage
    if result.unit_checks:
        unit_label = "PASS" if all(c["ok"] for c in result.unit_checks) else "FAIL"
        print(f"Unit coverage:   [{unit_label}]")
        for c in result.unit_checks:
            mark = "PASS" if c["ok"] else "FAIL"
            print(f"  {mark}  {c['name']}: {c['detail']}")

    # Unscored sections
    if result.unscored_sections:
        print("Unscored:")
        for s in result.unscored_sections:
            print(f"  - {s}")

    # Warnings
    if result.warnings:
        print("Warnings:")
        for w in result.warnings:
            print(f"  ! {w}")

    # Gate summary
    print(sep)
    gate = "PASS" if result.hard_gate_passed() else "FAIL"
    print(f"Gate:           [{gate}]")
    print(sep)


# ---------------------------------------------------------------------------
# ID stability check
# ---------------------------------------------------------------------------
def check_id_stability(findings_a: dict, findings_b: dict) -> tuple[bool, list[str]]:
    """
    Compare two findings files and return (stable, diffs).
    Stable means every finding in A has a matching ID in B and vice versa.
    """
    ids_a = {f["id"] for f in findings_a.get("findings", [])}
    ids_b = {f["id"] for f in findings_b.get("findings", [])}
    only_a = ids_a - ids_b
    only_b = ids_b - ids_a
    diffs = []
    for i in sorted(only_a):
        diffs.append(f"  In run A only: {i}")
    for i in sorted(only_b):
        diffs.append(f"  In run B only: {i}")
    return len(diffs) == 0, diffs


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Score a plugin run against an evaluation corpus ground truth.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--corpus", help="Corpus name (directory under evaluation/corpora/).")
    p.add_argument("--findings", help="Path to findings.json from a plugin run.")
    p.add_argument("--baseline", help="Second findings.json for ID stability comparison.")
    p.add_argument(
        "--mode",
        choices=["full", "diff", "sampled"],
        default=None,
        help="Review mode the findings came from. Default: read review.mode "
             "from the findings file ('full' when absent). Mode-scoped "
             "assertions (diff basis/exclusion/carry-forward, sampled "
             "disclosure) apply automatically for diff and sampled.",
    )
    p.add_argument(
        "--diff-scope",
        help="diff-scope.json for a diff-mode run (default: "
             "<findings-dir>/diff-scope.json).",
    )
    p.add_argument(
        "--previous",
        help="Previous run's findings.json for diff-mode carry-forward "
             "checks (default: <findings-dir>/previous-findings.json).",
    )
    p.add_argument(
        "--report",
        help="Markdown report for mode-disclosure checks (default: newest "
             "security-review-*.md beside --findings).",
    )
    p.add_argument("--all", action="store_true", help="Score all corpora that have a findings file in evaluation/results/ (including <corpus>-diff/ and <corpus>-sampled/ mode directories).")
    p.add_argument("--verbose", "-v", action="store_true", help="Show per-finding detail.")
    return p.parse_args()


_MODE_RESULT_DIR_RE = re.compile(r"^(?P<corpus>.+)-(?P<mode>diff|sampled)$")


def _resolve_mode_artifacts(
    findings_path: pathlib.Path,
    diff_scope_arg: "str | None" = None,
    previous_arg: "str | None" = None,
    report_arg: "str | None" = None,
) -> tuple:
    """Resolve the optional artifacts mode assertions consume.

    Defaults are siblings of the findings file: diff-scope.json,
    previous-findings.json and the newest security-review-*.md. Returns
    (diff_scope, diff_scope_error, previous, previous_error, report_text).
    """
    findings_dir = findings_path.parent
    diff_scope_path = (
        pathlib.Path(diff_scope_arg) if diff_scope_arg
        else findings_dir / "diff-scope.json"
    )
    previous_path = (
        pathlib.Path(previous_arg) if previous_arg
        else findings_dir / "previous-findings.json"
    )
    report_path = (
        pathlib.Path(report_arg) if report_arg
        else _find_report(findings_dir)
    )
    diff_scope, diff_scope_error = load_optional_json(diff_scope_path)
    previous, previous_error = load_optional_json(previous_path)
    report_text = None
    if report_path is not None and report_path.is_file():
        try:
            report_text = report_path.read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            report_text = None
    return diff_scope, diff_scope_error, previous, previous_error, report_text


def _score_one(
    corpus: str,
    findings_path: pathlib.Path,
    args: argparse.Namespace,
    mode: "str | None" = None,
    diff_scope_arg: "str | None" = None,
    previous_arg: "str | None" = None,
    report_arg: "str | None" = None,
) -> ScoreResult:
    findings_data = load_findings(findings_path)
    artefacts = _resolve_mode_artifacts(
        findings_path, diff_scope_arg, previous_arg, report_arg)
    result = score(
        corpus, findings_data, verbose=args.verbose, mode=mode,
        diff_scope=artefacts[0], diff_scope_error=artefacts[1],
        previous=artefacts[2], previous_error=artefacts[3],
        report_text=artefacts[4],
    )
    print_report(result, verbose=args.verbose)
    return result


def main() -> int:
    args = parse_args()
    any_failure = False

    if args.all:
        # Score every corpus that has a corresponding result file — flat
        # <corpus>[-suffix].json files score as full-mode runs, while
        # <corpus>-diff/ and <corpus>-sampled/ directories carry the extra
        # artifacts (diff-scope.json, previous-findings.json, report) that
        # mode-scoped assertions consume.
        if not RESULTS_DIR.is_dir():
            print("evaluation/results/ does not exist — no results to score.", file=sys.stderr)
            return 2
        corpus_names = sorted(
            (d.name for d in CORPORA_DIR.iterdir() if d.is_dir()),
            key=len, reverse=True,
        )
        for result_file in sorted(RESULTS_DIR.glob("*.json")):
            # Expect results to be named <corpus>.json or <corpus>-<date>.json
            stem = result_file.stem
            if _MODE_RESULT_DIR_RE.match(stem):
                print(f"Note: {result_file.name} looks like a mode result — "
                      "mode runs belong in a <corpus>-<mode>/ directory, "
                      "skipping", file=sys.stderr)
                continue
            name = next(
                (c for c in corpus_names if stem == c or stem.startswith(c + "-")),
                None,
            )
            if name is None:
                print(f"Warning: no corpus directory for result {result_file.name}", file=sys.stderr)
                continue
            corpus_dir = CORPORA_DIR / name
            if not corpus_dir.is_dir():
                print(f"Warning: no corpus directory for result {result_file.name}", file=sys.stderr)
                continue
            result = _score_one(name, result_file, args)
            if not result.hard_gate_passed():
                any_failure = True

        for result_dir in sorted(RESULTS_DIR.iterdir()):
            if not result_dir.is_dir():
                continue
            m = _MODE_RESULT_DIR_RE.match(result_dir.name)
            if not m:
                continue
            corpus, mode = m.group("corpus"), m.group("mode")
            if not (CORPORA_DIR / corpus).is_dir():
                print(f"Warning: no corpus directory for mode results "
                      f"{result_dir.name}", file=sys.stderr)
                continue
            findings_file = result_dir / "findings.json"
            if not findings_file.is_file():
                print(f"Warning: mode results dir {result_dir.name} has no "
                      "findings.json — skipping", file=sys.stderr)
                continue
            result = _score_one(corpus, findings_file, args, mode=mode)
            if not result.hard_gate_passed():
                any_failure = True
        return 1 if any_failure else 0

    # Single corpus mode.
    if not args.corpus:
        print("ERROR: --corpus is required unless --all is specified.", file=sys.stderr)
        return 2

    if not args.findings:
        print("ERROR: --findings is required.", file=sys.stderr)
        return 2

    findings_path = pathlib.Path(args.findings)
    result = _score_one(
        args.corpus, findings_path, args, mode=args.mode,
        diff_scope_arg=args.diff_scope, previous_arg=args.previous,
        report_arg=args.report)

    # Optional: ID stability between two runs.
    if args.baseline:
        baseline_path = pathlib.Path(args.baseline)
        baseline_data = load_findings(baseline_path)
        findings_data = load_findings(findings_path)
        stable, diffs = check_id_stability(findings_data, baseline_data)
        print("\nID stability:")
        if stable:
            print("  PASS — finding IDs are identical across both runs")
        else:
            print("  FAIL — finding IDs differ between runs:")
            for d in diffs:
                print(d)
            any_failure = True

    if not result.hard_gate_passed():
        any_failure = True

    return 1 if any_failure else 0


if __name__ == "__main__":
    sys.exit(main())
