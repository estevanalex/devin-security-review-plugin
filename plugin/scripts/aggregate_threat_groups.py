#!/usr/bin/env python3
"""Mechanically aggregate per-component-group threat-model outputs for the QA subagent.

Usage
-----
    aggregate_threat_groups.py \
      --work-dir <work_dir> \
      --plugin-root <plugin_root> \
      --repo <repo_path> \
      --arch-graph <arch-graph.json> \
      [--component-groups <component-groups.json>] \
      [--discovery-manifest <path>] \
      [--repo-index <path>] [--repo-facts <path>] \
      [--baseline <path>] [--previous <path>] \
      [--review-date YYYY-MM-DD] \
      [--out-task <work_dir>/threat-qa-task.json] \
      [--out-findings <work_dir>/findings-aggregated.json]

The script:

1. Reads the per-group threat-model artifacts under
   ``<work_dir>/threat-groups/<name>/``.
2. Verifies each group produced ``findings.json``, ``threat-model-summary.md`` and
   ``threat-model-manifest.json``.
3. Writes ``findings-aggregated.json`` — a wrapper around all per-group findings
   that adds ``source_group`` metadata. This is an intermediate file: the schema's
   ``additionalProperties`` rule does not apply. A ``merge_stats`` block records
   ``groups_processed`` and ``findings_total`` as the raw sum of inputs so the
   no-dedup contract is observable.
4. Writes ``threat-qa-task.json`` — the input contract for the threat-model QA
   subagent, including the path to the aggregated findings, upstream manifests,
   and the architecture graph.

No deduplication, no ID assignment and no baseline/previous delta is applied here.
The script must preserve every per-group finding; any merging, correlation or
rewriting is performed by the threat-model QA subagent.

Retired: mechanical ``### Threat Narrative by Component`` extraction into
``threat-model-aggregated.md``. Each finding's ``description`` field is now its
narrative, rendered directly into the Findings Register (see decision in
``decisions.md``); a component's per-group findings already carry everything the
narrative extraction used to reproduce separately, so a second, narrative-only
aggregated document had no remaining reader and is not produced. The QA subagent
reads ``findings_aggregated_path`` alone.

By the time this runs, ``arch-graph.json`` has already been enriched with
DFD's flow-derived edges and trust-zone refinements (``scripts/merge_dfd_graph_edges.py``,
Step 2c). This script's only job with respect to attack paths is to make the
path to ``arch-graph.json`` available to the orchestrator (via
``arch_graph_path`` in ``threat-qa-task.json``); confirmed attack paths are
identified by the threat-model-qa-subagent while it correlates findings,
not by a deterministic candidate walk (retired -- the ranked-candidate
machinery produced ~1% yield; see ``decisions.md``).

Standard library only.
"""

import argparse
import datetime as _dt
import json
import re
import sys
from pathlib import Path


def die(msg: str) -> "None":
    print(f"[aggregate_threat_groups] ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def warn(msg: str) -> None:
    print(f"[aggregate_threat_groups] WARNING: {msg}", file=sys.stderr)


def load_json(path: Path, what: str, required: bool = True):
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


def _default_component_groups(work_dir: Path) -> Path:
    return work_dir / "component-groups.json"


_TITLE_STOP = {
    "the", "a", "an", "of", "in", "on", "for", "and", "or", "to", "is",
    "are", "not", "no", "be", "can", "by", "at", "with", "without", "via",
}


def _title_tokens(title) -> set:
    return {
        w for w in re.split(r"[^a-z0-9]+", str(title or "").lower())
        if w and w not in _TITLE_STOP
    }


def _evidence_paths(finding: dict) -> set:
    """Evidence file paths (no line ranges / fragment keys)."""
    out = set()
    for ev in finding.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        ref = str(ev.get("reference") or "").split("#", 1)[0]
        out.add(ref.split(":", 1)[0] if ":" in ref else ref)
    out.discard("")
    return out


_REF_RE = re.compile(r"^(?P<path>.+?)(?::(?P<a>\d+)(?:-(?P<b>\d+))?)?$")

# An enforced control's evidence and a finding's evidence citing the same code
# is the G7 contradiction: the same lines cannot simultaneously prove a control
# holds and contain the defect that breaks it. Ranges this close apart are one
# code unit for adjudication purposes.
_OVERLAP_GAP = 8


def _split_ref(ref: str) -> tuple[str, int | None, int | None]:
    """'a/b.py:10-20' -> ('a/b.py', 10, 20); 'a/b.py' -> ('a/b.py', None, None)."""
    if not isinstance(ref, str):
        return "", None, None
    ref = ref.split("#", 1)[0].strip().replace("\\", "/")
    m = _REF_RE.match(ref)
    if not m:
        return ref, None, None
    a = int(m.group("a")) if m.group("a") else None
    b = int(m.group("b")) if m.group("b") else a
    return m.group("path"), a, b


def _ranges_close(a1, a2, b1, b2, gap=_OVERLAP_GAP) -> bool:
    """True when [a1,a2] and [b1,b2] intersect or sit within `gap` lines; a
    missing range on either side counts as matching (path-level cite)."""
    if a1 is None or b1 is None:
        return True
    return a1 <= b2 + gap and b1 <= a2 + gap


def _control_finding_overlaps(graph: dict, findings: list) -> list:
    """Surface enforced/partial/unverified controls whose evidence range
    overlaps a finding's evidence range -- each is a mandatory adjudication
    item for the QA stage, never an automatic verdict on either side."""
    controls = [
        c for c in (graph.get("controls") or [])
        if isinstance(c, dict) and c.get("status") in ("enforced", "partial", "unverified")
    ]
    if not controls:
        return []

    finding_refs: list[tuple[dict, str, int | None, int | None]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        for ev in f.get("evidence") or []:
            if isinstance(ev, dict):
                p, a, b = _split_ref(ev.get("reference", ""))
                if p:
                    finding_refs.append((f, p, a, b))

    conflicts = []
    seen: set[tuple] = set()
    for c in controls:
        ctrl_refs = [_split_ref(e) for e in c.get("evidence") or []]
        for (cp, ca, cb) in ctrl_refs:
            if not cp:
                continue
            for f, fp, fa, fb in finding_refs:
                pair = (c.get("id"), f.get("id"))
                if pair in seen:
                    continue
                if fp != cp or not _ranges_close(ca, cb, fa, fb):
                    continue
                seen.add(pair)
                conflicts.append({
                    "control_id": c.get("id"),
                    "control_name": c.get("name"),
                    "control_status": c.get("status"),
                    "finding_id": f.get("id"),
                    "finding_title": f.get("title"),
                    "shared_reference": fp,
                    "reason": "enforced-claimed control evidence overlaps defect "
                              "evidence -- adjudicate: downgrade the control, "
                              "fix the finding, or record why both hold",
                })
    return conflicts


def _peer_groups(findings: list) -> list:
    """Cluster findings by (defect_class, reachable_by, primary data class) so
    the QA stage can run the severity-calibration pass: peers that diverge by
    more than one band without a stated differentiator are suspect."""
    groups: dict[tuple, list[dict]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        actors = tuple(sorted(f.get("reachable_by") or []))
        dc = ""
        for ev in f.get("evidence") or []:
            if isinstance(ev, dict) and ev.get("data_class"):
                dc = str(ev["data_class"]).lower()
                break
        key = (str(f.get("defect_class") or ""), actors, dc)
        groups.setdefault(key, []).append(f)

    out = []
    for (dc_cls, actors, dc), members in groups.items():
        if len(members) < 2:
            continue
        out.append({
            "defect_class": dc_cls,
            "reachable_by": list(actors),
            "data_class": dc,
            "members": [
                {
                    "id": m.get("id"),
                    "title": m.get("title"),
                    "likelihood": m.get("likelihood"),
                    "impact": m.get("impact"),
                    "risk_rating": m.get("risk_rating"),
                }
                for m in members
            ],
        })
    return out


def _duplicate_clusters(findings: list) -> list:
    """Cluster findings that look like the same defect reported from
    different groups: shared evidence file AND >=50% title-token overlap.

    These are *candidates* -- aggregation's no-dedup contract is untouched;
    the clusters are emitted for the QA subagent to adjudicate and for
    qa_consolidate_findings.py to auto-merge only the exact subset (same
    title tokens, same defect class, same evidence path set). Field
    evidence, not guesswork.
    """
    n = len(findings)
    tokens = [_title_tokens(f.get("title")) for f in findings]
    paths = [_evidence_paths(f) for f in findings]
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(n):
        if not paths[i] or not tokens[i]:
            continue
        for j in range(i + 1, n):
            if not (paths[i] & paths[j]) or not tokens[j]:
                continue
            union = len(tokens[i] | tokens[j])
            if union and len(tokens[i] & tokens[j]) / union >= 0.5:
                parent[find(i)] = find(j)

    by_root: dict[int, list[int]] = {}
    for i in range(n):
        by_root.setdefault(find(i), []).append(i)

    clusters = []
    for members in by_root.values():
        if len(members) < 2:
            continue
        clusters.append({
            "indexes": members,
            "members": [str(findings[m].get("id") or f"index-{m}")
                        for m in members],
            "titles": [str(findings[m].get("title") or "") for m in members],
            "evidence_files": sorted(
                set().union(*[paths[m] for m in members])),
            "reason": "shared evidence file + title-token overlap >= 0.5",
        })
    return clusters


_LAPSED_LINE_TAIL_RE = re.compile(r":\d+(-\d+)?$")


def _lapsed_norm(text) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def _lapsed_anchor(finding: dict) -> str:
    """first-evidence anchor, normalized the same way findings_state.py's
    v3 ID basis does (line numbers stripped, '#key' fragments kept)."""
    evidence = finding.get("evidence") or []
    if not isinstance(evidence, list) or not evidence:
        return ""
    first = evidence[0]
    ref = first.get("reference", "") if isinstance(first, dict) else str(first)
    ref = ref.strip().replace("\\", "/")
    if "#" not in ref:
        ref = _LAPSED_LINE_TAIL_RE.sub("", ref)
    return ref


def _lapsed_basis(finding: dict) -> str:
    """defect_class|anchor — the same string findings_state.py hashes into
    the SR- id (v3 basis, component excluded)."""
    return "|".join((
        _lapsed_norm(finding.get("defect_class", "")),
        _lapsed_anchor(finding),
    ))


def _lapsed_findings(previous_findings: list, current_findings: list) -> list:
    """Baseline findings whose defect_class|anchor basis is not reproduced
    by any current-run finding -- the 'what did we lose since last time'
    set. Matching on the ID basis rather than the ID itself keeps the check
    honest when the current run still carries SR-PENDING-* placeholders.

    Priors already terminally resolved (superseded / retired / accepted /
    false-positive -- i.e. Resolved with a kind other than not-observed)
    are excluded, mirroring findings_state.py's absent-prior rule.
    """
    current_bases = {
        _lapsed_basis(f) for f in current_findings if isinstance(f, dict)
    }
    lapsed = []
    for f in previous_findings:
        if not isinstance(f, dict):
            continue
        if (
            f.get("status") == "Resolved"
            and f.get("resolution_kind") not in (None, "not-observed")
        ):
            continue
        if _lapsed_basis(f) in current_bases:
            continue
        lapsed.append({
            "prior_id": f.get("id"),
            "title": f.get("title"),
            "defect_class": f.get("defect_class"),
            "risk_rating": f.get("risk_rating"),
            "anchor": _lapsed_anchor(f),
            "unobserved_runs": f.get("unobserved_runs"),
        })
    return lapsed


def _manifest_rows(manifest: dict, list_key: str) -> list[dict]:
    return [r for r in (manifest.get(list_key) or []) if isinstance(r, dict)]


def _collect_handoffs(group_manifests: dict) -> list:
    """Reconcile `handoff_to` delegations across per-group manifests.

    A group's `signal_disposition` / `sweep_disposition` / `flow_checks` row
    may carry `handoff_to: "<group>"` when the row's disposition defers
    adjudication to the group that owns the surface. For each such row,
    mechanically check that the named group produced a *covering* row of its
    own — same signal_key / family / (flow_id, property) — with a
    non-deferred disposition. A delegation that lands nowhere (or is
    re-deferred past one hop) is returned as a `dropped_handoffs` entry for
    QA to adjudicate; without this check the delegation is a silent drop.
    """
    # Index each group's rows by the key each contract uses.
    indexed: dict[str, dict[str, set]] = {}
    for name, manifest in group_manifests.items():
        sigs = {
            str(r.get("signal_key") or "")
            for r in _manifest_rows(manifest, "signal_disposition")
            if r.get("disposition") not in ("deferred",)
        }
        sweeps = {
            str(r.get("family") or "")
            for r in _manifest_rows(manifest, "sweep_disposition")
            if r.get("disposition") not in ("not-swept", "not-applicable")
        }
        flows = {
            (str(r.get("flow_id") or ""), str(r.get("property") or ""))
            for r in _manifest_rows(manifest, "flow_checks")
            if r.get("disposition") not in ("not-checked", "not-applicable")
        }
        indexed[name] = {"signal": sigs, "sweep": sweeps, "flow": flows}

    dropped: list[dict] = []
    for name, manifest in group_manifests.items():
        for r in _manifest_rows(manifest, "signal_disposition"):
            target = r.get("handoff_to")
            if not target:
                continue
            key = str(r.get("signal_key") or "")
            covered = key in indexed.get(str(target), {}).get("signal", set())
            if not covered:
                dropped.append({
                    "from_group": name, "to_group": str(target),
                    "kind": "signal_disposition", "key": key,
                    "disposition": r.get("disposition"),
                    "reason": (f"{name} deferred signal '{key}' to {target} "
                               f"('handoff_to') but {target} produced no "
                               "non-deferred signal_disposition row for it"),
                })
        for r in _manifest_rows(manifest, "sweep_disposition"):
            target = r.get("handoff_to")
            if not target:
                continue
            family = str(r.get("family") or "")
            covered = family in indexed.get(str(target), {}).get("sweep", set())
            if not covered:
                dropped.append({
                    "from_group": name, "to_group": str(target),
                    "kind": "sweep_disposition", "key": family,
                    "disposition": r.get("disposition"),
                    "reason": (f"{name} deferred family '{family}' to {target} "
                               "but that group produced no covering "
                               "sweep_disposition row"),
                })
        for r in _manifest_rows(manifest, "flow_checks"):
            target = r.get("handoff_to")
            if not target:
                continue
            key = (str(r.get("flow_id") or ""), str(r.get("property") or ""))
            covered = key in indexed.get(str(target), {}).get("flow", set())
            if not covered:
                dropped.append({
                    "from_group": name, "to_group": str(target),
                    "kind": "flow_checks",
                    "key": f"{key[0]}:{key[1]}",
                    "disposition": r.get("disposition"),
                    "reason": (f"{name} deferred flow check "
                               f"'{key[0]}:{key[1]}' to {target} but that "
                               "group produced no covering flow_checks row"),
                })
    return dropped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True, help="review work directory")
    ap.add_argument("--plugin-root", required=True, help="plugin root directory")
    ap.add_argument("--repo", required=True, help="absolute path to the target repository")
    ap.add_argument("--arch-graph", required=True, help="path to arch-graph.json")
    ap.add_argument("--component-groups", help="component-groups.json (default: <work_dir>/component-groups.json)")
    ap.add_argument("--discovery-manifest", help="discovery-manifest.json path")
    ap.add_argument("--repo-index", help="repo-index.json path")
    ap.add_argument("--repo-facts", help="repo-facts.json path")
    ap.add_argument("--baseline", help="baseline.json path (or null)")
    ap.add_argument("--previous", help="previous run findings.json path (or null)")
    ap.add_argument("--review-date", default=_dt.date.today().isoformat(), help="YYYY-MM-DD")
    ap.add_argument("--out-task", help="output task JSON path")
    ap.add_argument("--out-findings", help="output aggregated findings JSON path")
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    plugin_root = Path(args.plugin_root).expanduser().resolve()
    repo_path = Path(args.repo).expanduser().resolve()
    arch_graph_path = Path(args.arch_graph).expanduser().resolve()
    if not arch_graph_path.is_file():
        die(f"arch-graph not found: {arch_graph_path}")

    component_groups_path = Path(args.component_groups) if args.component_groups else _default_component_groups(work_dir)
    groups = load_json(component_groups_path, "component groups", required=True)
    if not isinstance(groups, dict):
        die("component-groups.json must be a JSON object")

    out_task = Path(args.out_task) if args.out_task else work_dir / "threat-qa-task.json"
    out_findings = Path(args.out_findings) if args.out_findings else work_dir / "findings-aggregated.json"
    # Predicted path for anchor_findings.py, which runs after this script. The
    # QA subagent will read the anchored file, not the raw aggregate.
    findings_anchored_path = work_dir / "findings-anchored.json"
    # The QA subagent writes its human judgments here; qa_consolidate_findings.py
    # reads it and produces the final findings.json.
    qa_decisions_path = work_dir / "qa-decisions.json"

    for p in (out_task, out_findings):
        p.parent.mkdir(parents=True, exist_ok=True)

    threat_groups_dir = work_dir / "threat-groups"
    aggregated_findings: list[dict] = []
    group_manifests: list[Path] = []
    group_manifest_data: dict[str, dict] = {}
    group_findings_paths: list[Path] = []
    group_annotations_paths: list[Path] = []
    missing: list[str] = []
    empty: list[str] = []

    for group_name, components in groups.items():
        group_dir = threat_groups_dir / group_name
        findings_path = group_dir / "findings.json"
        summary_path = group_dir / "threat-model-summary.md"
        manifest_path = group_dir / "threat-model-manifest.json"

        for path in (findings_path, summary_path, manifest_path):
            if not path.is_file():
                missing.append(str(path.relative_to(work_dir)))
            elif not path.stat().st_size:
                empty.append(str(path.relative_to(work_dir)))

        if findings_path.is_file() and findings_path.stat().st_size:
            data = load_json(findings_path, f"group {group_name} findings", required=False)
            if isinstance(data, dict) and isinstance(data.get("findings"), list):
                for finding in data["findings"]:
                    aggregated_findings.append({"source_group": group_name, "finding": finding})
            group_findings_paths.append(findings_path)

        if manifest_path.is_file() and manifest_path.stat().st_size:
            group_manifests.append(manifest_path)
            mdata = load_json(manifest_path, f"group {group_name} manifest",
                              required=False)
            if isinstance(mdata, dict):
                group_manifest_data[group_name] = mdata

        graph_annotations_path = group_dir / "graph-annotations.json"
        if graph_annotations_path.is_file() and graph_annotations_path.stat().st_size:
            group_annotations_paths.append(graph_annotations_path)

    if missing:
        die(f"missing per-group files: {', '.join(missing)}")
    if empty:
        die(f"empty per-group files: {', '.join(empty)}")

    # Read applicable_frameworks from discovery manifest if available.
    applicable_frameworks: list[str] = []
    discovery_manifest_path = args.discovery_manifest
    if discovery_manifest_path:
        discovery = load_json(Path(discovery_manifest_path), "discovery manifest", required=False)
        if isinstance(discovery, dict):
            af = discovery.get("applicable_frameworks")
            if isinstance(af, list):
                applicable_frameworks = [str(x) for x in af]

    # Near-duplicate pre-clustering (candidates only -- dedup itself is still
    # QA's job; see _duplicate_clusters docstring).
    plain_findings = [
        e["finding"] for e in aggregated_findings
        if isinstance(e, dict) and isinstance(e.get("finding"), dict)
    ]
    dup_clusters = _duplicate_clusters(plain_findings)

    # G7 detector + severity-calibration aid for the QA stage. arch-graph is
    # merged at this point (merge_threat_graph_annotations.py ran before us).
    graph_data = load_json(arch_graph_path, "arch-graph", required=False) or {}
    control_conflicts = _control_finding_overlaps(graph_data, plain_findings)
    peer_groups = _peer_groups(plain_findings)

    # Cross-group hand-off reconciliation: a row that says "deferred to
    # group X" must land in X's own ledger rows. Dropped hand-offs are
    # surfaced to QA as mandatory adjudications, never silently dropped.
    dropped_handoffs = _collect_handoffs(group_manifest_data)

    # Spillover findings (defects outside the reporting group's scope — QA
    # assigns ownership) and almost-filed near-misses QA adjudicates.
    spillover_findings: list[dict] = []
    almost_filed: list[dict] = []
    for name, manifest in group_manifest_data.items():
        for entry in _manifest_rows(manifest, "spillover_findings"):
            spillover_findings.append({"source_group": name, **entry})
        for entry in _manifest_rows(manifest, "almost_filed"):
            almost_filed.append({"source_group": name, **entry})

    # Lapsed-findings gate: with a previous register present, every baseline
    # anchor this run did not reproduce is a mandatory QA adjudication
    # (fixed / not-observed / still-present) -- a dropped finding can never
    # again be silent. check_lapsed_adjudication.py enforces coverage after
    # the QA step.
    lapsed: list[dict] = []
    lapsed_path = work_dir / "lapsed_findings.json"
    if args.previous:
        previous = load_json(Path(args.previous), "previous findings",
                             required=False)
        prev_list = (previous.get("findings")
                     if isinstance(previous, dict)
                     else previous if isinstance(previous, list) else None)
        if isinstance(prev_list, list):
            lapsed = _lapsed_findings(prev_list, plain_findings)
    lapsed_doc = {
        "schema_version": "1.0-lapsed",
        "previous_findings_path": args.previous,
        "adjudication": ("each entry needs one qa-decisions "
                         "lapsed_adjudications[] row: 'fixed', "
                         "'not-observed' (reason required), or "
                         "'still-present' (finding object required)"),
        "lapsed": lapsed,
    }
    lapsed_path.write_text(json.dumps(lapsed_doc, indent=2) + "\n",
                         encoding="utf-8")

    merge_stats = {
        "groups_processed": len(groups),
        "findings_total": len(aggregated_findings),
        "deduplicated_findings": 0,
        "duplicate_clusters": len(dup_clusters),
        "dropped_handoffs": len(dropped_handoffs),
        "spillover_findings": len(spillover_findings),
        "almost_filed": len(almost_filed),
        "lapsed_findings": len(lapsed),
    }

    task = {
        "repo_path": str(repo_path),
        "work_dir": str(work_dir),
        "plugin_root": str(plugin_root),
        "review_date": args.review_date,
        "component_groups": groups,
        "findings_aggregated_path": str(out_findings),
        "findings_anchored_path": str(findings_anchored_path),
        "group_findings_paths": [str(p) for p in group_findings_paths],
        "group_manifest_paths": [str(p) for p in group_manifests],
        "group_graph_annotations_paths": [str(p) for p in group_annotations_paths],
        "discovery_manifest_path": args.discovery_manifest,
        "dfd_summary_path": str(work_dir / "dfd-summary.md"),
        "repo_index_path": args.repo_index,
        "repo_facts_path": args.repo_facts,
        "baseline_path": args.baseline,
        "previous_findings_path": args.previous,
        "applicable_frameworks": applicable_frameworks,
        "arch_graph_path": str(arch_graph_path),
        "qa_decisions_path": str(qa_decisions_path),
        "duplicate_clusters": dup_clusters,
        "control_conflicts": control_conflicts,
        "peer_groups": peer_groups,
        "dropped_handoffs": dropped_handoffs,
        "spillover_findings": spillover_findings,
        "almost_filed": almost_filed,
        "lapsed_findings": lapsed,
        "lapsed_findings_path": str(lapsed_path),
        "merge_stats": merge_stats,
        "output": {
            "section_file": str(work_dir / "threat-model-summary.md"),
            "findings_file": str(work_dir / "findings.json"),
            "manifest_file": str(work_dir / "threat-model-manifest.json"),
            "recommendations_file": str(work_dir / "recommendations.md"),
        },
    }

    out_task.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
    out_findings.write_text(json.dumps({
        "schema_version": "1.0-aggregate",
        "aggregated_on": args.review_date,
        "source_component_groups_path": str(component_groups_path),
        "groups": list(groups.keys()),
        "merge_stats": merge_stats,
        "duplicate_clusters": dup_clusters,
        "dropped_handoffs": dropped_handoffs,
        "spillover_findings": spillover_findings,
        "almost_filed": almost_filed,
        "findings": aggregated_findings,
    }, indent=2) + "\n", encoding="utf-8")

    print(json.dumps({
        "ok": True,
        "groups": len(groups),
        "findings_aggregated": len(aggregated_findings),
        "merge_stats": merge_stats,
        "task": str(out_task),
        "findings_aggregated_file": str(out_findings),
        "findings_anchored_path": str(findings_anchored_path),
        "qa_decisions_path": str(qa_decisions_path),
        "arch_graph_path": str(arch_graph_path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
