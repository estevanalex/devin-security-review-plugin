#!/usr/bin/env python3
"""Deterministic threat-model QA consolidation.

Usage
-----
    qa_consolidate_findings.py \
      --findings-aggregated <findings-aggregated|anchored.json> \
      --arch-graph <arch-graph.json> \
      --work-dir <path> \
      [--qa-decisions <qa-decisions.json>] \
      [--review-date YYYY-MM-DD] \
      [--frameworks-applied <json-array>] \
      [--frameworks-not-applicable <json-array>] \
      --out-findings <findings.json> \
      [--out-summary <threat-model-summary.md>] \
      [--out-manifest <threat-model-manifest.json>] \
      [--repo <repo-path>]

When `--repo` is given, the freshly written findings register is run through
`validate_citations.py` before this script exits. Citation failures are
reported in the JSON summary as `citation_errors` and the exit code is 1 —
the QA subagent should fix the offending references via `qa-decisions.json`
rewrites and re-run. The findings file itself is still written; downstream
`repair_citations.py` and the report gate remain the backstop for anything
the subagent cannot fix.

Why this exists
---------------
The `threat-model-qa-subagent` was producing an ad-hoc `write_outputs.py` helper
that hardcoded finding drops, rewrites, and IDs. This script replaces that
ad-hoc curation with a deterministic, testable consolidation step. The QA
subagent is still responsible for the judgment calls (rejections, correlations,
rewrites, attack-path confirmation), but it expresses them as a JSON
`qa-decisions` file and this script applies them mechanically.

Input contracts
---------------
`--findings-aggregated` is the `findings-anchored.json` produced by
`anchor_findings.py` (or `findings-aggregated.json` if anchoring was skipped).

`--qa-decisions` is optional. When present, it is a JSON object with:

  {
    "rejected_findings": [{"title": "...", "reason": "..."}, ...],
    "rejected_ids": ["SR-PENDING-..."],
    "rewrites": {
      "SR-PENDING-...": {
        "title": "...",
        "description": "...",
        "risk_rating": "...",
        "likelihood": "...",
        "impact": "...",
        "rationale": {"likelihood": "...", "impact": "...", "asset_id": "..."},
        "categories": [...],
        "reachable_by": [...]
      }
    },
    "correlated_findings": [{"from": "SR-PENDING-...", "to": "SR-PENDING-...", "reason": "..."}],
    "supersessions": [{"prior_id": "SR-<10-hex>", "finding_id": "SR-PENDING-..."}],
    "attack_paths": [
      {
        "id": "AP-PENDING-abcde",
        "actor": "tenant_user",
        "steps": [{"finding_id": "SR-PENDING-...", "description": "...",
                   "risk_rating": "Medium", "evidence": []}],
        "terminal_asset_id": "asset:...",
        "terminal_data_class": null,
        "blast_radius": {"description": "...", "affected_deployable_units": []},
        "cheapest_break": {"step_finding_id": "SR-PENDING-...", "recommendation": "..."},
        "preconditions": ["what must hold for the chain to be viable"],
        "attack_technique": {"framework": "MITRE-ATTACK", "id": "T1552.001"},
        "risk_rating": "High",
        "detection": {"description": "...", "at_step_finding_id": "SR-PENDING-..."},
        "default_deployed": true,
        "confirmed": true
      }
    ],
    "attack_paths_rejected": [
      {
        "summary": "actor -> ... -> asset",
        "reason": "why the hand-off fails",
        "constituent_defects": [
          {"summary": "what the step-level defect was",
           "disposition": "finding" | "not_a_defect",
           "finding_id": "SR-PENDING-..." (required when disposition is "finding"),
           "reason": "..." (required when disposition is "not_a_defect")}
        ]
      }
    ]
  }

The attack-path card fields (`preconditions`, `attack_technique`, per-step
and chain `risk_rating`, `detection`) are optional authored judgment;
`default_deployed` is the exception -- wherever the terminal asset
resolves to deployable node(s) carrying the flag, this script writes it
mechanically from the graph and the signal wins over any authored value.
`detection.at_step_finding_id` is remapped like
`cheapest_break.step_finding_id`.

When `--qa-decisions` is absent, no findings are dropped or rewritten; the
script only normalizes pending IDs and ensures required fields are present.

Output contracts
----------------
- `findings.json`: a findings register with `SR-PENDING-QA*` IDs and a
  top-level `attack_paths[]` array, ready for `findings_state.py` to assign
  stable content-hash IDs.
- Optional `threat-model-summary.md` and `threat-model-manifest.json`: only
  written when requested. On multi-group runs the manifest additionally
  carries the merged `flow_checks[]`/`sweep_disposition[]`/
  `signal_disposition[]` records from
  every `threat-groups/*/threat-model-manifest.json` (with `flow_id`
  canonicalized); the QA subagent completes the manifest's remaining
  fields and must keep the merged rows verbatim.
- The script prints a JSON summary to stdout with counts the subagent can use
  in its handoff manifest.

Exit codes
----------
0   success
1   outputs written, but `--repo` citation validation found broken references
2   hard failure: missing/unreadable inputs, invalid decisions, or cannot write output
"""

import argparse
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_integrity  # noqa: E402


CANONICAL_ACTOR_IDS = {
    "anon_internet",
    "tenant_user",
    "other_tenant",
    "low_priv_employee",
    "ci_principal",
    "compromised_dependency",
    "compromised_model",
    "network_adjacent",
}


# Manifest list fields the consolidated manifest carries upward from the
# per-group manifests. Multi-group runs merge every
# ``threat-groups/*/threat-model-manifest.json`` (defects D2/D10/D13 — the
# QA subagent's authored merge kept not happening); the single-group
# ``--group-manifest`` fast path inherits the same keys. This set is the
# single place the merge is defined.
MERGED_GROUP_LIST_KEYS = ("flow_checks", "sweep_disposition", "signal_disposition")

# Scalar/record fields the single-group fast path additionally inherits
# verbatim — on multi-group runs the QA subagent carries the same fields
# into the manifest itself (summed candidates_*, largest flows_used, etc.).
_GROUP_INHERIT_KEYS = (
    "candidates_processed", "candidates_confirmed",
    "candidates_rejected", "candidates_unverified", "flows_used",
    "rejected_candidates", "coverage_gaps", "controls_observed_count",
    "blast_radius_shared_components",
)

# sweep_disposition precedence for one family across groups: a checked
# outcome outranks an unchecked one — a family some group actually swept
# is not 'not-swept' just because another group skipped it.
_SWEEP_CHECKED = {"hits", "none"}

# signal_disposition precedence for one {signal_class, signal_key} across
# groups: a row asserting a defect or an open candidate outranks a bare
# clearance, and any adjudicated outcome outranks 'deferred' (signal not
# assessed). Non-partitioned repo-facts categories (iac_exposure_keys,
# runtime_security_settings) reach every group, so the same signal can be
# dispositioned more than once — keep the strongest claim so the
# consolidated manifest stays one row per signal.
_SIGNAL_DISPOSITION_RANK = {
    "finding": 3,
    "candidate": 2,
    "cleared": 1,
    "deferred": 0,
}


_TITLE_STOP = {
    "the", "a", "an", "of", "in", "on", "for", "and", "or", "to", "is",
    "are", "not", "no", "be", "can", "by", "at", "with", "without", "via",
}


def _title_tokens(title) -> set:
    """Normalized title word set -- mirrors aggregate_threat_groups.py."""
    return {
        w for w in re.split(r"[^a-z0-9]+", str(title or "").lower())
        if w and w not in _TITLE_STOP
    }


def _evidence_paths(finding: dict) -> set:
    """Evidence file paths -- mirrors aggregate_threat_groups.py."""
    out = set()
    for ev in finding.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        ref = str(ev.get("reference") or "").split("#", 1)[0]
        out.add(ref.split(":", 1)[0] if ":" in ref else ref)
    out.discard("")
    return out


def _err(msg: str) -> None:
    print(f"[qa_consolidate_findings] {msg}", file=sys.stderr)


def _die(msg: str) -> int:
    _err(msg)
    return 2


def _load_json(path: Path, what: str, required: bool = True) -> dict | None:
    if not path.is_file():
        if required:
            return _die(f"{what} not found: {path}")
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        if required:
            return _die(f"cannot read {what} {path}: {exc}")
        _err(f"cannot read {what} {path}: {exc}")
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        if required:
            return _die(f"{what} is not valid JSON ({path}): {exc}")
        _err(f"{what} is not valid JSON ({path}): {exc}")
        return None


def _path_from_reference(ref: str) -> str:
    if not isinstance(ref, str):
        return ""
    return ref.split(":")[0].strip()


def _build_file_index(graph: dict) -> dict:
    index: dict[str, set[str]] = {}
    for node in graph.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("id") or "")
        if not node_id:
            continue
        if "/" in node_id or "\\" in node_id:
            index.setdefault(node_id.replace("\\", "/").lower(), set()).add(node_id)
        for ev in node.get("evidence") or []:
            ev_path = _path_from_reference(ev).replace("\\", "/").lower()
            if ev_path:
                index.setdefault(ev_path, set()).add(node_id)
                while "/" in ev_path:
                    ev_path = ev_path.rsplit("/", 1)[0]
                    if ev_path:
                        index.setdefault(ev_path, set()).add(node_id)
    return {k: sorted(v) for k, v in index.items()}


def _node_for_file(ref: str, file_index: dict) -> str | None:
    if not isinstance(ref, str):
        return None
    ref = ref.replace("\\", "/").lower()
    if not ref:
        return None
    if ref in file_index:
        return file_index[ref][0]
    best = None
    best_len = -1
    for key, candidates in file_index.items():
        if ref.startswith(key + "/") or key.startswith(ref + "/"):
            if len(key) > best_len:
                best_len = len(key)
                best = candidates[0]
    return best


def _asset_for_node(graph: dict, node_id: str, preferred_classes: set) -> str | None:
    assets = [a for a in graph.get("assets") or [] if isinstance(a, dict)]
    if not assets:
        return None
    stored = [a for a in assets if node_id in (a.get("stored_in") or [])]
    # No fallback to the whole asset list: asset_id asserts the finding's
    # impact reaches that asset. A node that stores no asset has no honest
    # anchor -- leave it null rather than guessing by class overlap.
    if not stored:
        return None
    best = None
    best_score = -1
    for asset in stored:
        asset_classes = {c.lower() for c in asset.get("data_classes") or [] if isinstance(c, str)}
        overlap = len(asset_classes & preferred_classes)
        score = overlap * 10 + len(asset_classes)
        if score > best_score:
            best_score = score
            best = asset
    return best["id"] if best else None


def _data_classes_for_finding(finding: dict) -> set:
    classes = set()
    for ev in finding.get("evidence") or []:
        if isinstance(ev, dict):
            dc = ev.get("data_class")
            if dc:
                classes.add(dc.lower())
    dc = str(finding.get("defect_class") or "").lower()
    if "credential" in dc or "secret" in dc:
        classes.add("credentials")
    if "pii" in dc:
        classes.add("pii")
    if "financial" in dc:
        classes.add("financial")
    return classes


def _fill_rationale_asset_id(finding: dict, graph: dict, file_index: dict) -> None:
    rationale = finding.setdefault("rationale", {})
    if not isinstance(rationale, dict):
        finding["rationale"] = rationale = {}

    if rationale.get("asset_id"):
        return

    # Anchor to a graph node if needed.
    node_id = rationale.get("graph_node")
    if not node_id:
        for ev in finding.get("evidence") or []:
            ref = ev.get("reference") if isinstance(ev, dict) else ev
            matched = _node_for_file(ref, file_index)
            if matched:
                node_id = matched
                break

    if not node_id:
        component = finding.get("component")
        if component:
            node_id = _node_for_file(component, file_index)

    if not node_id:
        return

    if not rationale.get("graph_node"):
        rationale["graph_node"] = node_id

    preferred = _data_classes_for_finding(finding)
    asset_id = _asset_for_node(graph, node_id, preferred)
    if asset_id:
        rationale["asset_id"] = asset_id


def _rewrite_finding(finding: dict, rewrites: dict, decisions: dict) -> dict:
    fid = finding.get("id")
    rewrite = rewrites.get(fid)
    if not isinstance(rewrite, dict):
        rewrite = rewrites.get(finding.get("title") or "")
    if isinstance(rewrite, dict):
        for key in ("title", "description", "likelihood", "impact", "risk_rating",
                    "defect_class", "component", "components", "reachable_by", "categories"):
            if key in rewrite:
                finding[key] = rewrite[key]
        if isinstance(rewrite.get("rationale"), dict):
            rationale = finding.setdefault("rationale", {})
            for rkey, rval in rewrite["rationale"].items():
                rationale[rkey] = rval

    # Apply global decisions (e.g. add asset_id mapping table).
    asset_overrides = decisions.get("asset_id_overrides") or {}
    if fid in asset_overrides:
        finding.setdefault("rationale", {})["asset_id"] = asset_overrides[fid]

    return finding


def _normalise_finding(finding: dict, index: int) -> tuple[str | None, dict]:
    """Ensure the finding has the fields needed for downstream scripts.

    Returns (original_id, finding) so the caller can build an id-remap table.
    """
    original_id = finding.get("id")

    finding.setdefault("title", finding.get("title", "Untitled finding"))
    finding.setdefault("component", finding.get("component") or "unknown")
    finding.setdefault("components", [finding["component"]])
    finding.setdefault("categories", [])
    finding.setdefault("description", "")
    finding.setdefault("evidence", [])
    finding.setdefault("reachable_by", [])
    finding.setdefault("likelihood", "Medium")
    finding.setdefault("impact", "Medium")
    finding.setdefault("risk_rating", "Medium")
    finding.setdefault("rationale", {})
    finding.setdefault("mitigation", {"recommendation": ""})
    finding.setdefault("effort", "M")
    finding.setdefault("status", "New")
    finding.setdefault("inferred", False)
    # Normalize scope so a partially-written scope object cannot sneak through
    # with non-integer counts or a missing kind.
    scope = finding.get("scope") if isinstance(finding.get("scope"), dict) else {}
    if "kind" not in scope:
        scope["kind"] = "exhaustive"
    if "affected_count" not in scope:
        scope["affected_count"] = 1
    else:
        try:
            scope["affected_count"] = int(scope["affected_count"])
        except (TypeError, ValueError):
            scope["affected_count"] = 1
    if "worst_member" not in scope:
        scope["worst_member"] = ""
    finding["scope"] = scope

    # Assign a fresh pending QA id if it is missing or is not a pending id.
    fid = finding.get("id") or ""
    if not fid or not fid.startswith("SR-PENDING"):
        finding["id"] = f"SR-PENDING-QA{index:04d}"

    # Ensure required rationale fields exist.
    rationale = finding["rationale"]
    if not isinstance(rationale, dict):
        finding["rationale"] = rationale = {}
    rationale.setdefault("likelihood", f"Likelihood: {finding.get('likelihood', 'Medium')}")
    rationale.setdefault("impact", f"Impact: {finding.get('impact', 'Medium')}")
    if "asset_id" not in rationale:
        rationale["asset_id"] = None

    return original_id, finding


def _validate_finding(finding: dict) -> str | None:
    """Return an error message if the finding is structurally invalid.

    This is a deterministic gate so QA cannot emit findings that
    validate_report.py will reject in Step 6.
    """
    fid = finding.get("id", "<no id>")

    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        return f"{fid}: evidence must be a non-empty list"
    for i, ev in enumerate(evidence):
        if not isinstance(ev, dict):
            return f"{fid}: evidence[{i}] is not an object"
        if not ev.get("reference"):
            return f"{fid}: evidence[{i}] has no reference"

    reachable_by = finding.get("reachable_by")
    if not isinstance(reachable_by, list) or not reachable_by:
        return f"{fid}: reachable_by must be a non-empty list"
    for actor in reachable_by:
        if actor not in CANONICAL_ACTOR_IDS:
            return f"{fid}: reachable_by contains {actor!r}, which is not a canonical actor"

    scope = finding.get("scope") if isinstance(finding.get("scope"), dict) else {}
    kind = scope.get("kind")
    declared = scope.get("affected_count")
    if kind == "exhaustive" and isinstance(declared, int):
        affected = [
            e for e in evidence
            if isinstance(e, dict) and (e.get("role") or "affected") == "affected"
        ]
        if len(affected) < declared:
            return (
                f"{fid}: scope.affected_count={declared} but only "
                f"{len(affected)} affected evidence entries; exhaustive scope must name every member"
            )

    return None


def _remap_attack_paths(attack_paths: list, id_map: dict) -> list:
    """Rewrite finding ID references inside attack paths after consolidation."""
    out = []
    for ap in attack_paths:
        if not isinstance(ap, dict):
            continue
        ap = dict(ap)
        for step in ap.get("steps") or []:
            if isinstance(step, dict):
                old = step.get("finding_id")
                if old and old in id_map:
                    step["finding_id"] = id_map[old]
        cheapest = ap.get("cheapest_break")
        if isinstance(cheapest, dict):
            old = cheapest.get("step_finding_id")
            if old and old in id_map:
                cheapest["step_finding_id"] = id_map[old]
        # detection.at_step_finding_id cites a step finding the same way
        # cheapest_break.step_finding_id does -- same remap discipline.
        detection = ap.get("detection")
        if isinstance(detection, dict):
            old = detection.get("at_step_finding_id")
            if old and old in id_map:
                detection["at_step_finding_id"] = id_map[old]
        # Ensure confirmed is true for final output; the QA subagent should set this,
        # but make it deterministic if absent.
        ap.setdefault("confirmed", True)
        out.append(ap)
    return out


def _validate_rejected_attack_paths(rejected: list, id_map: dict, surviving_ids: set) -> str | None:
    """Every defect a rejected chain relied on must still be accounted for.

    Rejecting the *chain* (the hand-off does not compose) never deletes the
    constituent *defects* -- each one either survives in the register as a
    finding, or was adjudicated not-a-defect with a stated reason. A rejected
    path with defects in neither column is the G2 failure mode: the defect
    vanished because the chain did. Returns an error string, or None.
    """
    for i, r in enumerate(rejected):
        summary = r.get("summary", f"rejected-path[{i}]")
        defects = r.get("constituent_defects")
        if defects is None:
            return (f"attack_paths_rejected[{i}] ({summary!r}) has no "
                    "constituent_defects[] -- rejecting the chain must not "
                    "silently delete the defects it stood on; disposition each "
                    "one as 'finding' (survives in the register) or "
                    "'not_a_defect' (with a reason)")
        if not isinstance(defects, list):
            return f"attack_paths_rejected[{i}] ({summary!r}): constituent_defects is not a list"
        for j, d in enumerate(defects):
            if not isinstance(d, dict):
                return f"attack_paths_rejected[{i}].constituent_defects[{j}] is not an object"
            disposition = d.get("disposition")
            if disposition == "finding":
                ref = d.get("finding_id")
                if not ref:
                    return (f"attack_paths_rejected[{i}].constituent_defects[{j}] "
                            "claims disposition 'finding' but names no finding_id")
                resolved = id_map.get(ref, ref)
                if resolved not in surviving_ids:
                    return (f"attack_paths_rejected[{i}].constituent_defects[{j}] "
                            f"references finding_id {ref!r} which is not in the "
                            "surviving register -- either the defect was wrongly "
                            "dropped with the chain, or the id is wrong")
                d["finding_id"] = resolved
            elif disposition == "not_a_defect":
                if not d.get("reason"):
                    return (f"attack_paths_rejected[{i}].constituent_defects[{j}] "
                            "claims 'not_a_defect' without a reason")
            else:
                return (f"attack_paths_rejected[{i}].constituent_defects[{j}] has "
                        f"invalid disposition {disposition!r} -- expected "
                        "'finding' or 'not_a_defect'")
    return None


def _write_summary(findings: list, out_path: Path, frameworks_applied: list, frameworks_not_applicable: list,
                   review_date: str, rejected: list, attack_paths: list) -> None:
    ratings = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        if f.get("status") in ("Resolved", "Accepted"):
            continue
        ratings[f.get("risk_rating", "Low")] = ratings.get(f.get("risk_rating", "Low"), 0) + 1

    lines = ["# Threat Model", ""]
    lines.append("## Summary")
    lines.append(f"Reviewed on {review_date}. {len(findings)} active findings.")
    lines.append(f"- Critical: {ratings['Critical']} · High: {ratings['High']} · Medium: {ratings['Medium']} · Low: {ratings['Low']}")
    if frameworks_applied:
        lines.append(f"- Frameworks applied: {', '.join(frameworks_applied)}")
    if frameworks_not_applicable:
        lines.append(f"- Frameworks not applicable: {', '.join(frameworks_not_applicable)}")
    lines.append("")
    lines.append("## Findings Register")
    lines.append("")
    lines.append("### Active Findings")
    lines.append("")
    lines.append("| ID | Title | Component | Rating | Status |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        if f.get("status") in ("Resolved", "Accepted"):
            continue
        lines.append(
            f"| {f.get('id')} | {f.get('title')} | {f.get('component')} | {f.get('risk_rating')} | {f.get('status')} |"
        )
    lines.append("")
    if rejected:
        lines.append("### Rejected Findings")
        lines.append("")
        for r in rejected:
            title = r.get("title", r) if isinstance(r, dict) else r
            reason = r.get("reason", "") if isinstance(r, dict) else ""
            lines.append(f"- **{title}** — {reason}")
        lines.append("")
    if attack_paths:
        lines.append("### Attack Paths")
        lines.append("")
        for ap in attack_paths:
            if not isinstance(ap, dict):
                continue
            lines.append(f"- **{ap.get('id')}** ({ap.get('actor')}) → {ap.get('terminal_asset_id') or ap.get('terminal_data_class')}")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")


def _canonicalize_flow_ids(rows: list) -> list:
    """Copy ``rows``, rewriting any ``flow_id`` to the canonical ``F<n>``
    form. Group manifests emit descriptive aliases (``F1-password-login``)
    that diverge from discovery's canonical ids — normalizing at merge
    keeps the consolidated rows consistent with the rendered ``### Flow
    Inventory by Category`` table and the validator's normalized set
    (defect D3)."""
    out = []
    for row in rows:
        if isinstance(row, dict) and "flow_id" in row:
            row = dict(row)
            row["flow_id"] = report_integrity.normalize_flow_id(row["flow_id"])
        out.append(row)
    return out


def _merge_sweep_rows(rows: list) -> list:
    """Apply the per-family sweep precedence to already-deduped ``rows``:
    when any group checked a family (``hits``/``none``), unchecked records
    for that family (``not-swept``/``not-applicable``) drop out — a family
    some group actually swept is not 'not swept'. Families never checked
    anywhere keep their records verbatim, ``not-swept`` included, because
    that is the limitation the audit exists to disclose."""
    by_family: dict[str, list] = {}
    for row in rows:
        fam = (str(row.get("family")).strip().lower()
               if isinstance(row, dict) else "")
        by_family.setdefault(fam, []).append(row)
    out: list = []
    for fam_rows in by_family.values():
        checked = [r for r in fam_rows if isinstance(r, dict)
                   and r.get("disposition") in _SWEEP_CHECKED]
        out.extend(checked if checked else fam_rows)
    return out


def _merge_signal_rows(rows: list) -> list:
    """Apply the per-signal precedence to already-deduped ``rows``: for
    one ``{signal_class, signal_key}`` the strongest disposition survives
    (``finding`` > ``candidate`` > ``cleared`` > ``deferred``). The
    unpartitioned repo-facts categories are copied to every group's
    scoped file, so two groups can legitimately record the same signal —
    a defect another group confirmed is not 'cleared' just because this
    group dismissed it, and an unassessed 'deferred' never masks an
    adjudication. Rows without both key fields pass through verbatim so
    the downstream shape checks can see them."""
    by_key: dict[tuple, list] = {}
    passthrough: list = []
    for row in rows:
        if isinstance(row, dict) and row.get("signal_class") and row.get("signal_key"):
            by_key.setdefault(
                (str(row["signal_class"]), str(row["signal_key"])), []).append(row)
        else:
            passthrough.append(row)
    out: list = []
    for key_rows in by_key.values():
        best = max(
            key_rows,
            key=lambda r: _SIGNAL_DISPOSITION_RANK.get(
                str(r.get("disposition") or ""), -1))
        out.append(best)
    out.extend(passthrough)
    return out


def _merge_group_list_fields(work_dir: Path) -> dict:
    """Union MERGED_GROUP_LIST_KEYS across the per-group manifests.

    Reads ``<work_dir>/threat-groups/*/threat-model-manifest.json`` in
    sorted order so the merge is deterministic regardless of group count.
    Rows are copied, ``flow_id`` is canonicalized, identical rows
    deduplicate (two groups can legitimately check the same flow),
    ``sweep_disposition`` gets the checked-over-unchecked family
    precedence, and ``signal_disposition`` collapses to one row per
    ``{signal_class, signal_key}`` keeping the strongest disposition.
    Returns only keys with at least one merged row — an absent
    key stays absent so the validator's missing-key warning still means
    "the groups never emitted this".
    """
    merged: dict[str, list] = {k: [] for k in MERGED_GROUP_LIST_KEYS}
    seen: dict[str, set] = {k: set() for k in MERGED_GROUP_LIST_KEYS}
    groups_dir = work_dir / "threat-groups"
    if groups_dir.is_dir():
        for mpath in sorted(groups_dir.glob("*/threat-model-manifest.json")):
            data = _load_json(mpath, "group manifest", required=False)
            if not isinstance(data, dict):
                continue
            for key in MERGED_GROUP_LIST_KEYS:
                rows = data.get(key)
                if not isinstance(rows, list):
                    continue
                for row in _canonicalize_flow_ids(rows):
                    sig = json.dumps(row, sort_keys=True, default=str)
                    if sig in seen[key]:
                        continue
                    seen[key].add(sig)
                    merged[key].append(row)
    if merged.get("sweep_disposition"):
        merged["sweep_disposition"] = _merge_sweep_rows(
            merged["sweep_disposition"])
    if merged.get("signal_disposition"):
        merged["signal_disposition"] = _merge_signal_rows(
            merged["signal_disposition"])
    return {k: v for k, v in merged.items() if v}


def _write_manifest(out_path: Path, findings: list, frameworks_applied: list, frameworks_not_applicable: list,
                    rejected: list, section_file: str, findings_file: str, summary_file: str,
                    attack_paths: list, correlated: list, attack_paths_rejected: list | None = None,
                    group_manifest: dict | None = None,
                    merged_group_lists: dict | None = None,
                    deduplicated: int = 0) -> None:
    ap_rejected = attack_paths_rejected or []
    manifest = {
        "section_file": summary_file,
        "manifest_file": str(out_path),
        "findings_file": findings_file,
        "findings_total": len(findings),
        "findings_pre_dedup": len(findings) + deduplicated,
        "frameworks_applied": frameworks_applied,
        "frameworks_not_applicable": frameworks_not_applicable,
        "rejected_findings": rejected,
        "correlated_findings": len(correlated),
        "deduplicated_findings": deduplicated,
        "attack_paths_candidates": len(attack_paths) + len(ap_rejected),
        "attack_paths_confirmed": len(attack_paths),
        "attack_paths_rejected": ap_rejected,
    }
    # Single-group fast path: inherit the group's own adjudication counts so
    # the consolidated manifest keeps the candidates_* audit trail the QA
    # subagent would normally carry over. The merged list fields inherit
    # through the same path with flow_id canonicalized, matching what the
    # multi-group merge produces.
    if isinstance(group_manifest, dict):
        for key in _GROUP_INHERIT_KEYS:
            if key in group_manifest:
                manifest[key] = group_manifest[key]
        for key in MERGED_GROUP_LIST_KEYS:
            if isinstance(group_manifest.get(key), list):
                manifest[key] = _canonicalize_flow_ids(group_manifest[key])
    # Multi-group path: the deterministic merge of every per-group manifest
    # — the fields the QA subagent was instructed (and kept failing) to
    # carry over by hand.
    if isinstance(merged_group_lists, dict):
        for key in MERGED_GROUP_LIST_KEYS:
            if key not in manifest and merged_group_lists.get(key):
                manifest[key] = merged_group_lists[key]
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--findings-aggregated", required=True)
    ap.add_argument("--arch-graph", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--qa-decisions")
    ap.add_argument("--review-date", default=date.today().isoformat())
    ap.add_argument("--frameworks-applied", default=None,
                    help='JSON array of framework names, e.g. ["STRIDE"], or "auto" to read from aggregated doc')
    ap.add_argument("--frameworks-not-applicable", default=None)
    ap.add_argument("--out-findings", required=True)
    ap.add_argument("--out-summary", help="optional Markdown section file")
    ap.add_argument("--group-manifest",
                    help="optional per-group threat-model-manifest.json; its "
                         "candidates_*/flows_used counts are inherited into the "
                         "consolidated manifest (single-group fast path)")
    ap.add_argument("--out-manifest", help="optional handoff manifest file; "
                    "multi-group runs also merge flow_checks[]/"
                    "sweep_disposition[]/signal_disposition[] from "
                    "threat-groups/*/threat-model-manifest.json into it")
    ap.add_argument("--repo",
                    help="optional target repo path; when given, the written "
                         "findings register is citation-validated against it "
                         "and failures are reported as citation_errors")
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    findings_path = Path(args.findings_aggregated).expanduser()
    graph_path = Path(args.arch_graph).expanduser()

    aggregated = _load_json(findings_path, "findings aggregated", required=True)
    if aggregated is None:
        return 2

    graph = _load_json(graph_path, "arch-graph", required=True)
    if graph is None:
        return 2

    decisions = _load_json(Path(args.qa_decisions).expanduser(), "QA decisions", required=False) if args.qa_decisions else {}
    if decisions is None:
        decisions = {}

    raw_findings = aggregated.get("findings")
    if not isinstance(raw_findings, list):
        return _die(f"{findings_path} must contain a top-level 'findings' array")

    # Unwrap the aggregate provenance wrapper if present.
    findings = []
    for entry in raw_findings:
        if isinstance(entry, dict) and "finding" in entry:
            findings.append(entry["finding"])
        else:
            findings.append(entry)
    # Remove non-dicts.
    findings = [f for f in findings if isinstance(f, dict)]

    # Deterministic exact-duplicate merge: same normalized title tokens,
    # same defect_class AND the same evidence file set -- one defect that
    # two groups each reported. Anything less identical than that is a
    # judgment call and stays for the QA subagent, which receives
    # aggregate's duplicate_clusters for adjudication — model-side dedup
    # alone misses near-identical findings.
    merged_findings, merged_exact = [], 0
    seen: dict[tuple, int] = {}
    for f in findings:
        key = (
            " ".join(sorted(_title_tokens(f.get("title")))),
            str(f.get("defect_class") or ""),
            " ".join(sorted(_evidence_paths(f))),
        )
        if key[0] and key[2] and key in seen:
            keeper = merged_findings[seen[key]]
            member_components = (
                f.get("components") or [f.get("component")] or [])
            keeper_components = (
                keeper.get("components") or [keeper.get("component")] or [])
            keeper["components"] = sorted(
                {str(c) for c in keeper_components if c}
                | {str(c) for c in member_components if c})
            merged_exact += 1
            print(f"[qa_consolidate] merged exact duplicate "
                  f"{f.get('id')} into {keeper.get('id')}", file=sys.stderr)
            continue
        if key[0] and key[2]:
            seen[key] = len(merged_findings)
        merged_findings.append(f)
    findings = merged_findings

    file_index = _build_file_index(graph)

    rejected_titles = {r.get("title") for r in (decisions.get("rejected_findings") or []) if isinstance(r, dict)}
    rejected_ids = set(decisions.get("rejected_ids") or [])
    rewrites = decisions.get("rewrites") or {}
    if not isinstance(rewrites, dict):
        rewrites = {}

    valid_assets = {
        a.get("id") for a in (graph.get("assets") or [])
        if isinstance(a, dict) and a.get("id")
    }

    out_findings = []
    rejected_records = []
    id_map: dict[str, str] = {}
    for i, finding in enumerate(findings):
        fid = finding.get("id")
        title = finding.get("title", "")
        if fid in rejected_ids or title in rejected_titles:
            rejected_records.append({"title": title, "reason": "Rejected by QA decisions"})
            continue

        original_id, finding = _normalise_finding(finding, i)
        finding = _rewrite_finding(finding, rewrites, decisions)
        _fill_rationale_asset_id(finding, graph, file_index)

        # Ensure normalization again after rewrite.
        original_id, finding = _normalise_finding(finding, i)

        # Drop a rationale.asset_id that does not resolve to a graph asset --
        # the QA subagent occasionally writes ids the graph never minted, and
        # validate_report.py errors on each one. Null is the honest state.
        ra = finding.get("rationale", {}).get("asset_id")
        if ra is not None and ra not in valid_assets:
            print(f"[qa_consolidate] {finding.get('id')}: dropping "
                  f"rationale.asset_id={ra!r} (not in arch-graph assets[])",
                  file=sys.stderr)
            finding["rationale"]["asset_id"] = None

        error = _validate_finding(finding)
        if error:
            return _die(f"findings validation failed: {error}")

        out_findings.append(finding)

        if original_id:
            id_map[original_id] = finding["id"]
        # Also map by title if a rewrite changed the title but the id is the same.
        if fid and fid not in id_map:
            id_map[fid] = finding["id"]

    # Handle correlations (merge related findings).
    correlated = decisions.get("correlated_findings") or []

    attack_paths = _remap_attack_paths(decisions.get("attack_paths") or [], id_map)
    for ap in attack_paths:
        if not isinstance(ap, dict):
            continue
        terminal = ap.get("terminal_asset_id")
        if terminal is not None and terminal not in valid_assets:
            print(f"[qa_consolidate] attack path {ap.get('id')}: dropping "
                  f"terminal_asset_id={terminal!r} (not in arch-graph "
                  "assets[])", file=sys.stderr)
            ap["terminal_asset_id"] = None
        # `default_deployed` is a mechanical read of the deployable-unit
        # signal (spec #88 item 4), not an authored judgment: wherever the
        # terminal resolves to deployable node(s) carrying the flag, the
        # signal wins over whatever qa-decisions.json carried. No signal
        # means the field keeps its authored value or stays absent -- an
        # honest "unknown", never a guessed default.
        signal = report_integrity.attack_path_default_deployed(ap, graph)
        if signal is not None:
            ap["default_deployed"] = signal
    attack_paths_rejected = [
        r for r in (decisions.get("attack_paths_rejected") or []) if isinstance(r, dict)
    ]
    surviving_ids = {f.get("id") for f in out_findings if isinstance(f, dict)}
    ap_err = _validate_rejected_attack_paths(attack_paths_rejected, id_map, surviving_ids)
    if ap_err:
        return _die(ap_err)

    # QA-declared supersessions: an explicit adjudication that a prior-run
    # finding (a stable `SR-<10-hex>` id) was re-derived under a current
    # register entry. findings_state.py honors these hints ahead of its
    # deterministic successor matching. The target may be referenced by its
    # original SR-PENDING-* id or the normalized SR-PENDING-QA* id.
    by_id = {f.get("id"): f for f in out_findings if isinstance(f, dict)}
    applied_supersessions = 0
    for i, s in enumerate(decisions.get("supersessions") or []):
        if not isinstance(s, dict):
            return _die(f"supersessions[{i}] is not an object")
        prior_id = str(s.get("prior_id") or "").strip()
        ref = s.get("finding_id") or s.get("to")
        if not re.fullmatch(r"SR-[0-9a-f]{10}", prior_id):
            return _die(
                f"supersessions[{i}].prior_id {prior_id!r} is not a stable "
                "SR-<10-hex> id -- supersessions must name a finding from "
                "the previous run's register")
        target = by_id.get(id_map.get(ref, ref))
        if target is None:
            return _die(
                f"supersessions[{i}] targets {ref!r}, which is not a "
                "surviving finding id")
        supersedes = target.setdefault("supersedes", [])
        if not isinstance(supersedes, list):
            supersedes = target["supersedes"] = [supersedes]
        if prior_id not in supersedes:
            supersedes.append(prior_id)
        applied_supersessions += 1

    # Lapsed-findings adjudications: QA's mandatory per-anchor disposition
    # of baseline findings this run did not reproduce (lapsed_findings.json
    # emitted by aggregate_threat_groups.py). Each row is
    # {"prior_id": "SR-<10-hex>", "adjudication": "fixed" | "not-observed" |
    # "still-present", "reason": "...", "finding": {...}?}. `still-present`
    # re-adds the defect to the active register under a pending id;
    # `fixed`/`not-observed` carry no finding -- they are recorded to
    # lapsed-adjudications.json for findings_state.py, which turns `fixed`
    # into a `retired` resolution and leaves `not-observed` as the honest
    # default it already computes. Coverage of every lapsed entry is
    # enforced by check_lapsed_adjudication.py, not here.
    lapsed_adjudications: dict[str, dict] = {}
    readded = 0
    for i, a in enumerate(decisions.get("lapsed_adjudications") or []):
        if not isinstance(a, dict):
            return _die(f"lapsed_adjudications[{i}] is not an object")
        prior_id = str(a.get("prior_id") or "").strip()
        adj = str(a.get("adjudication") or "").strip()
        if not re.fullmatch(r"SR-[0-9a-f]{10}", prior_id):
            return _die(
                f"lapsed_adjudications[{i}].prior_id {prior_id!r} is not a "
                "stable SR-<10-hex> id")
        if adj not in ("fixed", "not-observed", "still-present"):
            return _die(
                f"lapsed_adjudications[{i}].adjudication {adj!r} must be "
                "'fixed', 'not-observed', or 'still-present'")
        if adj in ("fixed", "not-observed") and not str(
                a.get("reason") or "").strip():
            return _die(
                f"lapsed_adjudications[{i}] ({prior_id}) needs 'reason' for "
                f"'{adj}' -- the disposition is the record of why a prior "
                "finding left the register")
        lapsed_adjudications[prior_id] = a
        if adj == "still-present":
            carried = a.get("finding")
            if not isinstance(carried, dict):
                return _die(
                    f"lapsed_adjudications[{i}] ({prior_id}) is "
                    "'still-present' but carries no 'finding' object")
            carried = dict(carried)
            carried.setdefault("title", a.get("title") or prior_id)
            if not str(carried.get("id") or "").startswith("SR-PENDING"):
                carried["id"] = f"SR-PENDING-LAPSED-{prior_id[3:]}"
            _, carried = _normalise_finding(carried, len(out_findings) + i)
            error = _validate_finding(carried)
            if error:
                return _die(
                    f"lapsed_adjudications[{i}] carried finding invalid: "
                    f"{error}")
            out_findings.append(carried)
            readded += 1

    # Coverage warning -- the hard gate is check_lapsed_adjudication.py.
    lapsed_path = Path(args.work_dir).expanduser() / "lapsed_findings.json"
    if lapsed_path.is_file():
        lapsed_doc = _load_json(lapsed_path, "lapsed findings",
                                required=False) or {}
        unadjudicated = [
            e.get("prior_id")
            for e in (lapsed_doc.get("lapsed") or [])
            if isinstance(e, dict)
            and e.get("prior_id") not in lapsed_adjudications
        ]
        if unadjudicated:
            print(f"[qa_consolidate] {len(unadjudicated)} lapsed prior "
                  "finding(s) have no adjudication in qa-decisions.json: "
                  + ", ".join(str(u) for u in unadjudicated)
                  + " -- check_lapsed_adjudication.py gates on this",
                  file=sys.stderr)

    if lapsed_adjudications:
        adj_out = Path(args.work_dir).expanduser() / "lapsed-adjudications.json"
        try:
            adj_out.write_text(json.dumps({
                "schema_version": "1.0-lapsed-adjudications",
                "adjudications": lapsed_adjudications,
            }, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"[qa_consolidate] could not write "
                  f"lapsed-adjudications.json: {exc}", file=sys.stderr)

    frameworks_applied = args.frameworks_applied or aggregated.get("frameworks_applied") or []
    if frameworks_applied == "auto":
        frameworks_applied = aggregated.get("frameworks_applied") or []
    elif isinstance(frameworks_applied, str):
        try:
            frameworks_applied = json.loads(frameworks_applied)
        except json.JSONDecodeError:
            frameworks_applied = [frameworks_applied]
    if not isinstance(frameworks_applied, list):
        frameworks_applied = []

    frameworks_not_applicable = args.frameworks_not_applicable or aggregated.get("frameworks_not_applicable") or []
    if isinstance(frameworks_not_applicable, str):
        try:
            frameworks_not_applicable = json.loads(frameworks_not_applicable)
        except json.JSONDecodeError:
            frameworks_not_applicable = [frameworks_not_applicable]
    if not isinstance(frameworks_not_applicable, list):
        frameworks_not_applicable = []

    out_findings_path = Path(args.out_findings).expanduser()
    out_summary_path = Path(args.out_summary).expanduser() if args.out_summary else None
    out_manifest_path = Path(args.out_manifest).expanduser() if args.out_manifest else None

    try:
        for p in (out_findings_path, out_summary_path, out_manifest_path):
            if p is not None:
                p.parent.mkdir(parents=True, exist_ok=True)

        out_findings_path.write_text(json.dumps({
            "schema_version": "3.0",
            "findings": out_findings,
            "findings_total": len(out_findings),
            "attack_paths": attack_paths,
            "rejected": rejected_records,
        }, indent=2) + "\n", encoding="utf-8")

        if out_summary_path:
            _write_summary(out_findings, out_summary_path, frameworks_applied, frameworks_not_applicable,
                           args.review_date, rejected_records + (decisions.get("rejected_findings") or []),
                           attack_paths)

        if out_manifest_path:
            group_manifest = None
            if args.group_manifest:
                group_manifest = _load_json(
                    Path(args.group_manifest).expanduser(),
                    "group manifest", required=False)
            merged_lists = None
            if group_manifest is None:
                merged_lists = _merge_group_list_fields(work_dir)
            _write_manifest(out_manifest_path, out_findings, frameworks_applied, frameworks_not_applicable,
                            rejected_records + (decisions.get("rejected_findings") or []),
                            str(out_summary_path) if out_summary_path else "",
                            str(out_findings_path),
                            str(out_summary_path) if out_summary_path else "",
                            attack_paths, correlated, attack_paths_rejected,
                            group_manifest=group_manifest,
                            merged_group_lists=merged_lists,
                            deduplicated=merged_exact)
    except OSError as exc:
        return _die(f"cannot write outputs: {exc}")

    # Post-consolidation citation gate. Runs inside the QA subagent's own
    # step so it can still repair references through qa-decisions rewrites;
    # the driver's repair_citations/validate_citations steps remain the
    # backstop for anything left over.
    citation_errors: list[str] = []
    if args.repo:
        validator = Path(__file__).resolve().parent / "validate_citations.py"
        try:
            proc = subprocess.run(
                [sys.executable, str(validator),
                 "--findings", str(out_findings_path), "--repo", args.repo],
                capture_output=True, text=True)
        except OSError as exc:
            _err(f"could not run validate_citations.py: {exc}")
        else:
            if proc.returncode != 0:
                try:
                    payload = json.loads(proc.stdout)
                    errs = payload.get("errors") if isinstance(payload, dict) else None
                    citation_errors = [str(e) for e in errs] if errs else [
                        (proc.stdout or proc.stderr).strip()
                        or "citation validation failed"]
                except json.JSONDecodeError:
                    citation_errors = [
                        (proc.stdout or proc.stderr).strip()
                        or "citation validation failed"]
                for e in citation_errors[:20]:
                    _err(f"citation: {e}")

    summary = {
        "ok": not citation_errors,
        "findings_total": len(out_findings),
        "rejected_total": len(rejected_records),
        "correlated_total": len(correlated),
        "attack_paths_total": len(attack_paths),
        "supersessions_total": applied_supersessions,
        "exact_duplicates_merged": merged_exact,
    }
    if citation_errors:
        summary["citation_errors"] = citation_errors
    print(json.dumps(summary))
    return 1 if citation_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
