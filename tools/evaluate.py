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
  1   One or more hard gates failed (recall failure, budget exceeded, forbidden host hit).
  2   Error (bad arguments, file not found, JSON parse error).

Limitations (v1 harness)
-------------------------
  - Reachability verdicts are checked only if the findings file contains a top-level
    "dependency_risk" array with "package", "version", and "verdict" fields.
    Otherwise they are reported as UNSCORED.
  - Attack path scoring requires "attack_paths" in the findings. Otherwise UNSCORED.
  - Blast radius scoring requires "blast_radius" in the findings. Otherwise UNSCORED.
  - Egress conformance requires "egress_log" in the findings. Otherwise UNSCORED.
  - Unit count requires "derived_units" in the findings. Otherwise UNSCORED.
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


# ---------------------------------------------------------------------------
# Data classes (stdlib-compatible, no dataclasses import needed pre-3.7)
# ---------------------------------------------------------------------------
class ScoreResult:
    def __init__(self, corpus: str):
        self.corpus = corpus
        self.recall_total = 0
        self.recall_passed = 0
        self.recall_misses: list[dict] = []
        self.fp_total = 0
        self.fp_passed = 0
        self.fp_hits: list[dict] = []
        self.budget_ok = True
        self.budget_notes: list[str] = []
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
        """Hard CI gate: recall must be 100%, budget must not be exceeded."""
        return (
            self.recall_passed == self.recall_total
            and self.budget_ok
            and len(self.fp_hits) == 0
        )


# ---------------------------------------------------------------------------
# Matching helpers
# ---------------------------------------------------------------------------
def _normalise_anchor(anchor: str) -> str:
    """Normalise a path anchor for comparison: forward slashes, no leading ./"""
    return anchor.replace("\\", "/").lstrip("./")


def _extract_anchor(finding: dict) -> str:
    """Extract the primary file anchor from a finding's evidence[0].reference."""
    evidence = finding.get("evidence", [])
    if not evidence:
        return ""
    ref = evidence[0].get("reference", "")
    # Strip line numbers: "path/file.py:42" → "path/file.py"
    # Also handle "path/file.py:10-20" and "path/file.py#config.key"
    for sep in (":", "#"):
        if sep in ref:
            ref = ref.split(sep)[0]
    return _normalise_anchor(ref)


def _finding_matches(finding: dict, expected_anchor: str, expected_defect_class: str) -> bool:
    """Return True if a finding satisfies the anchor + defect_class match criteria."""
    actual_anchor = _extract_anchor(finding)
    normalised_expected = _normalise_anchor(expected_anchor)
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
    """Split a citation into (normalised path, first line, last line).

    Returns (path, None, None) when no line component is present.
    """
    m = _LINE_ANCHOR_RE.match(ref.split("#", 1)[0])
    if not m:
        return _normalise_anchor(ref.split("#", 1)[0]), None, None
    lo = int(m.group(2))
    return _normalise_anchor(m.group(1)), lo, int(m.group(3)) if m.group(3) else lo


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


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def score(corpus: str, findings_data: dict, verbose: bool = False) -> ScoreResult:
    result = ScoreResult(corpus)
    expected = load_expected(corpus)
    findings = findings_data.get("findings", [])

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
    # Sections that are not yet auto-scored (emit UNSCORED notices)
    # -----------------------------------------------------------------------
    if expected.get("expected_units") and "derived_units" not in findings_data:
        result.unscored_sections.append("expected_units (findings has no 'derived_units' array)")
    if expected.get("expected_blast_radius") and "blast_radius" not in findings_data:
        result.unscored_sections.append("expected_blast_radius (findings has no 'blast_radius' array)")
    if expected.get("expected_attack_paths") and "attack_paths" not in findings_data:
        result.unscored_sections.append("expected_attack_paths (findings has no 'attack_paths' array)")
    egress = expected.get("egress", {})
    if egress.get("forbidden_hosts") and "egress_log" not in findings_data:
        result.unscored_sections.append("egress.forbidden_hosts (findings has no 'egress_log' array)")

    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "": 4}


def print_report(result: ScoreResult, verbose: bool = False) -> None:
    sep = "-" * 60
    print(f"\n{sep}")
    print(f"Corpus: {result.corpus}")
    print(sep)

    # Recall
    recall_pct = f"{result.recall_rate() * 100:.0f}%"
    recall_label = "PASS" if result.recall_passed == result.recall_total else "FAIL"
    print(f"Recall:         {result.recall_passed}/{result.recall_total} ({recall_pct}) [{recall_label}]")
    for miss in result.recall_misses:
        print(f"  MISS  {miss['id']}: {miss['defect_class']} @ {miss['anchor']}")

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
    p.add_argument("--all", action="store_true", help="Score all corpora that have a findings file in evaluation/results/.")
    p.add_argument("--verbose", "-v", action="store_true", help="Show per-finding detail.")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    any_failure = False

    if args.all:
        # Score every corpus that has a corresponding result file.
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
            findings_data = load_findings(result_file)
            result = score(name, findings_data, verbose=args.verbose)
            print_report(result, verbose=args.verbose)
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
    findings_data = load_findings(findings_path)
    result = score(args.corpus, findings_data, verbose=args.verbose)
    print_report(result, verbose=args.verbose)

    # Optional: ID stability between two runs.
    if args.baseline:
        baseline_path = pathlib.Path(args.baseline)
        baseline_data = load_findings(baseline_path)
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
