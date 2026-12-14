#!/usr/bin/env python3
"""Regression tests for honest finding lifecycle deltas (issue #68).

`findings_state.py` used to mark every prior finding absent from the current
register `Resolved` -- absence alone was presented as proof of remediation.
These tests pin the additive lifecycle contract:

1. A prior finding absent with no successor evidence lands in
   `resolved_findings` with `resolution_kind: "not-observed"` (not folded into
   the `resolved` count), carrying `not_observed_since` and
   `unobserved_runs: 1`.
2. A prior finding whose defect reappears under a new stable ID is linked by
   deterministic successor matching -- but only when anchor/component AND
   STRIDE/defect-family evidence both agree. The prior entry records
   `resolution_kind: "superseded"` + `superseded_by`, and the successor records
   the prior ID in `supersedes` for auditability.
3. An explicit QA supersession hint (`supersedes` on the current finding,
   delivered via `qa-decisions.json`'s `supersessions[]`) is honored even when
   deterministic evidence does not agree.
4. A prose-only rewrite keeps the same stable ID (Persisting -- no rename),
   and a current finding that disagrees on BOTH matching dimensions cannot
   fabricate a successor link: the prior stays `not-observed`.
5. `not-observed` entries carry forward: a second consecutive absence
   increments `unobserved_runs` and preserves `not_observed_since`; a
   re-derived finding returns to `Persisting` with its original `first_seen`.
6. A prior finding retired by a human baseline decision lands in the `retired`
   bucket, not `not-observed`.
7. `qa_consolidate_findings.py` applies `supersessions[]` from qa-decisions to
   the target finding's `supersedes` field and rejects malformed hints.
8. Baseline decision kinds map to honest resolution kinds — `accepted-risk`
   and `false-positive` are their own dispositions, never rendered as
   `retired` (which reads as "fixed").
9. A human baseline decision outranks the deterministic successor match:
   the entry records the decision's kind and keeps the inferred link only
   as `inferred_successor` transparency — no supersession is recorded.
10. An explicit QA `supersedes` hint outranks the baseline decision too:
    the adjudicated link wins over `retired`.

Usage
-----
    python tests/test_lifecycle_deltas.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
FINDINGS_STATE = SCRIPTS_DIR / "findings_state.py"
QA_CONSOLIDATE = SCRIPTS_DIR / "qa_consolidate_findings.py"


def _finding(defect_class: str, anchor: str, *, fid: str = "SR-PENDING-x",
             component: str = "ExampleComponent", stride: str | None = None,
             title: str | None = None, description: str | None = None,
             extra: dict | None = None) -> dict:
    categories = [{"framework": "OWASP-WEB", "id": "A01:2025"}]
    if stride:
        categories.append({"framework": "STRIDE", "id": stride})
    f = {
        "id": fid,
        "title": title or f"Finding for {defect_class} at {anchor}",
        "component": component,
        "components": [component],
        "defect_class": defect_class,
        "categories": categories,
        "description": description
        or f"A finding exercising lifecycle accounting ({defect_class}).",
        "evidence": [{"reference": anchor}],
        "reachable_by": ["tenant_user"],
        "likelihood": "Medium",
        "impact": "Medium",
        "risk_rating": "Medium",
        "rationale": {
            "likelihood": "An authenticated tenant user can reach this path.",
            "impact": "Exposes tenant-scoped data to another tenant.",
            "asset_id": None,
        },
        "mitigation": {"recommendation": "Apply the documented fix."},
        "effort": "S",
        "status": "New",
    }
    if extra:
        f.update(extra)
    return f


def _run_state(findings: dict, tmp_path: Path, *, name: str = "findings.json",
               previous: dict | None = None, baseline: dict | None = None,
               review_date: str = "2026-01-01") -> tuple[int, dict, str]:
    findings_path = tmp_path / name
    findings_path.write_text(json.dumps(findings), encoding="utf-8")
    out_path = tmp_path / f"delta-{name}"
    args = [
        sys.executable, str(FINDINGS_STATE),
        "--findings", str(findings_path),
        "--out", str(out_path),
        "--review-date", review_date,
    ]
    if previous is not None:
        previous_path = tmp_path / f"previous-{name}"
        previous_path.write_text(json.dumps(previous), encoding="utf-8")
        args += ["--previous", str(previous_path)]
    if baseline is not None:
        baseline_path = tmp_path / "baseline.json"
        baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
        args += ["--baseline", str(baseline_path)]
    proc = subprocess.run(args, capture_output=True, text=True)
    data = json.loads(out_path.read_text(encoding="utf-8")) \
        if out_path.is_file() else {}
    return proc.returncode, data, proc.stderr


def _stable_id_of(data: dict, defect_class: str, anchor: str) -> str:
    for f in data.get("findings", []):
        if f.get("defect_class") == defect_class and any(
            str(ev.get("reference", "")).startswith(anchor.split(":")[0])
            for ev in f.get("evidence", [])
            if isinstance(ev, dict)
        ):
            return f["id"]
    raise AssertionError(
        f"no finding for {defect_class} at {anchor}: "
        f"{[f.get('id') for f in data.get('findings', [])]}")


def main() -> int:
    failures: list[str] = []

    # ------------------------------------------------------------------
    # Case 1: absent prior, no successor evidence -> not-observed bucket.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/app.yaml:4",
                         fid="SR-aaaa000001")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 1 setup: findings_state exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        current = _finding("missing-tenant-predicate", "src/api/orders.py:10",
                           fid="SR-PENDING-other")
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 1: findings_state exited {rc}: {err}")
        resolved = [f for f in data.get("resolved_findings", [])
                    if f.get("id") == prior_id]
        if len(resolved) != 1:
            failures.append(
                f"case 1: prior {prior_id} missing from resolved_findings")
        else:
            entry = resolved[0]
            if entry.get("resolution_kind") != "not-observed":
                failures.append(
                    f"case 1: expected resolution_kind 'not-observed', got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("not_observed_since") != "2026-01-02":
                failures.append(
                    f"case 1: expected not_observed_since '2026-01-02', got "
                    f"{entry.get('not_observed_since')!r}")
            if entry.get("unobserved_runs") != 1:
                failures.append(
                    f"case 1: expected unobserved_runs 1, got "
                    f"{entry.get('unobserved_runs')!r}")
            if "resolved_on" in entry:
                failures.append(
                    "case 1: a not-observed finding must not carry "
                    "resolved_on -- absence is not remediation evidence")
        delta = data.get("delta_summary", {})
        if delta.get("not_observed") != 1:
            failures.append(
                f"case 1: expected delta_summary.not_observed 1, got {delta}")
        if delta.get("resolved") != 0:
            failures.append(
                f"case 1: not-observed must not fold into resolved count: "
                f"{delta}")

    # ------------------------------------------------------------------
    # Case 2: deterministic successor -- same evidence anchor AND same
    # defect family (sql-injection-sink and command-injection-sink are
    # both Family 4, 'Input Validation & Type Safety'). The rename under a
    # new stable ID links instead of disappearing.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("sql-injection-sink", "src/db/query.py:12",
                         fid="SR-bbbb000002", stride="I")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 2 setup: findings_state exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        current = _finding("command-injection-sink", "src/db/query.py:40",
                           fid="SR-PENDING-new", stride="I",
                           component="Renamed Component")
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 2: findings_state exited {rc}: {err}")
        successor_id = _stable_id_of(
            data, "command-injection-sink", "src/db/query.py")
        if successor_id == prior_id:
            failures.append(
                "case 2: setup error -- successor must have a different "
                "stable ID (different defect_class)")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 2: prior {prior_id} not in resolved_findings")
        else:
            if entry.get("resolution_kind") != "superseded":
                failures.append(
                    f"case 2: expected resolution_kind 'superseded', got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("superseded_by") != successor_id:
                failures.append(
                    f"case 2: expected superseded_by {successor_id}, got "
                    f"{entry.get('superseded_by')!r}")
        cur = next((f for f in data.get("findings", [])
                    if f.get("id") == successor_id), None)
        if cur is None or prior_id not in (cur.get("supersedes") or []):
            failures.append(
                "case 2: successor finding must record the prior id in "
                "'supersedes' for auditability")
        delta = data.get("delta_summary", {})
        if delta.get("superseded") != 1 or delta.get("resolved") != 1:
            failures.append(
                f"case 2: expected superseded=1 resolved=1, got {delta}")
        if delta.get("not_observed") != 0:
            failures.append(
                f"case 2: a linked prior must not count as not-observed: "
                f"{delta}")

    # ------------------------------------------------------------------
    # Case 3: explicit QA supersession hint honored even when anchor,
    # component, STRIDE and defect family ALL disagree -- the human-
    # equivalent adjudication outranks the deterministic backstop.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "secrets/prod.env:1",
                         fid="SR-cccc000003")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 3 setup: findings_state exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        current = _finding("unbounded-upload", "src/api/upload.py:9",
                           fid="SR-PENDING-hint", stride="T",
                           component="Upload Service",
                           extra={"supersedes": [prior_id]})
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 3: findings_state exited {rc}: {err}")
        successor_id = _stable_id_of(
            data, "unbounded-upload", "src/api/upload.py")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 3: prior {prior_id} not in resolved_findings")
        else:
            if entry.get("resolution_kind") != "superseded":
                failures.append(
                    f"case 3: explicit hint must supersede even without "
                    f"deterministic evidence, got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("superseded_by") != successor_id:
                failures.append(
                    f"case 3: expected superseded_by {successor_id}, got "
                    f"{entry.get('superseded_by')!r}")

    # ------------------------------------------------------------------
    # Case 4a: prose-only rewrite -> same stable ID, Persisting, no
    # resolved entry at all (the rename detector is never consulted).
    # Case 4b: agreement on only ONE dimension (shared component, but
    # different anchor AND different family AND no shared STRIDE) must not
    # fabricate a link -- the prior stays not-observed.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/db.env:2",
                         fid="SR-dddd000004",
                         title="Live database password committed",
                         description="Original wording of the defect.")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 4 setup: findings_state exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        rewritten = _finding("committed-live-credential", "config/db.env:9",
                             fid="SR-PENDING-rewrite",
                             title="Credential material in tracked config "
                                   "(rewritten by QA)",
                             description="Completely reworded prose about "
                                         "the same defect.")
        rc, data, err = _run_state(
            {"findings": [rewritten]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 4a: findings_state exited {rc}: {err}")
        cur = data["findings"][0]
        if cur["id"] != prior_id or cur["status"] != "Persisting":
            failures.append(
                f"case 4a: prose-only rewrite must keep id {prior_id} as "
                f"Persisting, got {cur['id']} / {cur['status']}")
        if data.get("resolved_findings"):
            failures.append(
                "case 4a: a prose-only rewrite must not produce a resolved "
                "or superseded entry")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/db.env:2",
                         fid="SR-eeee000005", component="Shared Component")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 4b setup: exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        # Same component, but a different anchor AND a different defect
        # family AND no shared STRIDE: one matching dimension is not a
        # conservative link.
        unrelated = _finding("unbounded-upload", "src/api/files.py:3",
                             fid="SR-PENDING-unrelated", stride="T",
                             component="Shared Component")
        rc, data, err = _run_state(
            {"findings": [unrelated]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 4b: findings_state exited {rc}: {err}")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 4b: prior {prior_id} not in resolved_findings")
        elif entry.get("resolution_kind") != "not-observed":
            failures.append(
                f"case 4b: single-dimension agreement must not link -- "
                f"expected not-observed, got {entry.get('resolution_kind')!r}")

        # Mirror check: same defect family but neither anchor nor component.
        tmp_path2 = tmp_path
        prior2 = _finding("sql-injection-sink", "src/a/first.py:1",
                          fid="SR-eeee000006", component="First Component")
        rc, run_a, err = _run_state(
            {"findings": [prior2]}, tmp_path2, name="runA.json")
        if rc != 0:
            failures.append(f"case 4c setup: exited {rc}: {err}")
        prior2_id = run_a["findings"][0]["id"]
        other = _finding("path-traversal-sink", "src/z/other.py:7",
                         fid="SR-PENDING-familyonly", stride="T",
                         component="Other Component")
        rc, data2, err = _run_state(
            {"findings": [other]}, tmp_path2, name="runB.json",
            previous=run_a, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 4c: findings_state exited {rc}: {err}")
        entry2 = next((f for f in data2.get("resolved_findings", [])
                       if f.get("id") == prior2_id), None)
        if entry2 is None:
            failures.append(f"case 4c: prior {prior2_id} not in resolved_findings")
        elif entry2.get("resolution_kind") != "not-observed":
            failures.append(
                f"case 4c: family-only agreement must not link -- expected "
                f"not-observed, got {entry2.get('resolution_kind')!r}")

    # ------------------------------------------------------------------
    # Case 5: not-observed carry-forward across runs, then reappearance.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/api.env:1",
                         fid="SR-ffff000007")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json",
            review_date="2026-01-01")
        if rc != 0:
            failures.append(f"case 5 setup: exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        filler = _finding("missing-tenant-predicate", "src/api/x.py:1",
                          fid="SR-PENDING-filler")
        rc, run2, err = _run_state(
            {"findings": [filler]}, tmp_path, name="run2.json",
            previous=run1, review_date="2026-01-02")
        if rc != 0:
            failures.append(f"case 5 run2: exited {rc}: {err}")

        # Run 3: still absent -> consecutive count increments, first-
        # unobserved date preserved.
        filler2 = _finding("missing-tenant-predicate", "src/api/x.py:1",
                           fid="SR-PENDING-filler2")
        rc, run3, err = _run_state(
            {"findings": [filler2]}, tmp_path, name="run3.json",
            previous=run2, review_date="2026-01-03")
        if rc != 0:
            failures.append(f"case 5 run3: exited {rc}: {err}")
        entry = next((f for f in run3.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(
                f"case 5: carried-forward prior {prior_id} vanished")
        else:
            if entry.get("resolution_kind") != "not-observed":
                failures.append(
                    f"case 5: expected not-observed, got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("unobserved_runs") != 2:
                failures.append(
                    f"case 5: expected unobserved_runs 2, got "
                    f"{entry.get('unobserved_runs')!r}")
            if entry.get("not_observed_since") != "2026-01-02":
                failures.append(
                    f"case 5: not_observed_since must preserve the first "
                    f"absence, got {entry.get('not_observed_since')!r}")

        # Run 4: the defect is re-derived -> the carried-forward prior is
        # matched by ID and returns to Persisting with first_seen intact.
        back = _finding("committed-live-credential", "config/api.env:1",
                        fid="SR-PENDING-back")
        rc, run4, err = _run_state(
            {"findings": [back]}, tmp_path, name="run4.json",
            previous=run3, review_date="2026-01-04")
        if rc != 0:
            failures.append(f"case 5 run4: exited {rc}: {err}")
        cur = next((f for f in run4.get("findings", [])
                    if f.get("id") == prior_id), None)
        if cur is None or cur.get("status") != "Persisting":
            failures.append(
                f"case 5: re-derived finding must return to Persisting, got "
                f"{(cur or {}).get('status')!r}")
        elif cur.get("first_seen") != "2026-01-01":
            failures.append(
                f"case 5: first_seen must survive the not-observed window "
                f"(run1's date), got {cur.get('first_seen')!r}")
        leftover = [f for f in run4.get("resolved_findings", [])
                    if f.get("id") == prior_id]
        if leftover:
            failures.append(
                "case 5: a re-derived finding must not remain in "
                "resolved_findings")

    # ------------------------------------------------------------------
    # Case 6: a human baseline decision retires the prior finding.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/old.env:1",
                         fid="SR-aabb000008")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 6 setup: exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        baseline = {
            "schema_version": "1.0",
            "decisions": [{
                "id": prior_id,
                "decision": "resolved",
                "owner": "J. Smith",
                "reason": "Credential rotated and file removed.",
                "date": "2026-01-02",
                "review_by": None,
            }],
        }
        current = _finding("missing-tenant-predicate", "src/api/x.py:1",
                           fid="SR-PENDING-other")
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, baseline=baseline, review_date="2026-01-03")
        if rc != 0:
            failures.append(f"case 6: findings_state exited {rc}: {err}")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 6: prior {prior_id} not in resolved_findings")
        else:
            if entry.get("resolution_kind") != "retired":
                failures.append(
                    f"case 6: baseline-retired finding must be kind "
                    f"'retired', got {entry.get('resolution_kind')!r}")
            if (entry.get("baseline") or {}).get("decision") != "resolved":
                failures.append(
                    "case 6: retired entry must carry the baseline decision")
        delta = data.get("delta_summary", {})
        if delta.get("retired") != 1 or delta.get("resolved") != 1:
            failures.append(
                f"case 6: expected retired=1 resolved=1, got {delta}")
        if delta.get("not_observed") != 0:
            failures.append(
                f"case 6: a human-retired finding is not not-observed: {delta}")

    # ------------------------------------------------------------------
    # Case 8: baseline decision kinds map to distinct resolution kinds.
    # 'accepted-risk'/'false-positive' must not be folded into 'retired' —
    # an accepted risk is still live, a false positive was never real;
    # neither is "fixed".
    # ------------------------------------------------------------------
    for decision_kind, want_kind, delta_key in (
        ("accepted-risk", "accepted-risk", "accepted_risk"),
        ("false-positive", "false-positive", "false_positive"),
        ("resolved", "retired", "retired"),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prior = _finding("committed-live-credential",
                             f"config/case8-{decision_kind}.env:1",
                             fid=f"SR-d8{decision_kind[:2]}000")
            rc, run1, err = _run_state(
                {"findings": [prior]}, tmp_path, name="run1.json")
            if rc != 0:
                failures.append(
                    f"case 8 ({decision_kind}) setup: exited {rc}: {err}")
                continue
            prior_id = run1["findings"][0]["id"]
            baseline = {
                "schema_version": "1.0",
                "decisions": [{
                    "id": prior_id,
                    "decision": decision_kind,
                    "owner": "J. Smith",
                    "reason": "Triage call.",
                    "date": "2026-01-02",
                    "review_by": None,
                }],
            }
            current = _finding("missing-tenant-predicate", "src/api/x.py:1",
                               fid="SR-PENDING-other")
            rc, data, err = _run_state(
                {"findings": [current]}, tmp_path, name="run2.json",
                previous=run1, baseline=baseline, review_date="2026-01-03")
            if rc != 0:
                failures.append(
                    f"case 8 ({decision_kind}): exited {rc}: {err}")
                continue
            entry = next((f for f in data.get("resolved_findings", [])
                          if f.get("id") == prior_id), None)
            if entry is None:
                failures.append(
                    f"case 8 ({decision_kind}): prior not in resolved_findings")
            else:
                if entry.get("resolution_kind") != want_kind:
                    failures.append(
                        f"case 8 ({decision_kind}): expected resolution_kind "
                        f"{want_kind!r}, got {entry.get('resolution_kind')!r}")
                if (entry.get("baseline") or {}).get("decision") != decision_kind:
                    failures.append(
                        f"case 8 ({decision_kind}): entry must carry the "
                        "baseline decision")
            delta = data.get("delta_summary", {})
            if delta.get(delta_key) != 1:
                failures.append(
                    f"case 8 ({decision_kind}): expected "
                    f"delta_summary.{delta_key}=1, got {delta}")
            if delta.get("resolved") != 1:
                failures.append(
                    f"case 8 ({decision_kind}): a dispositioned exit must "
                    f"count toward resolved, got {delta}")
            if delta.get("not_observed") != 0:
                failures.append(
                    f"case 8 ({decision_kind}): a decided finding is not "
                    f"not-observed: {delta}")

    # ------------------------------------------------------------------
    # Case 9: a human baseline decision outranks the deterministic
    # successor match. The prior still has a qualifying candidate (same
    # anchor + same family), but the recorded kind is the decision's --
    # the inferred link survives only as `inferred_successor`
    # transparency, and no supersession back-link is written.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("sql-injection-sink", "src/db/query.py:12",
                         fid="SR-e999000009", stride="I")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 9 setup: exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        baseline = {
            "schema_version": "1.0",
            "decisions": [{
                "id": prior_id,
                "decision": "accepted-risk",
                "owner": "J. Smith",
                "reason": "Risk accepted pending redesign.",
                "date": "2026-01-02",
                "review_by": None,
            }],
        }
        current = _finding("command-injection-sink", "src/db/query.py:40",
                           fid="SR-PENDING-new", stride="I",
                           component="Renamed Component")
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, baseline=baseline, review_date="2026-01-03")
        if rc != 0:
            failures.append(f"case 9: findings_state exited {rc}: {err}")
        successor_id = _stable_id_of(
            data, "command-injection-sink", "src/db/query.py")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 9: prior {prior_id} not in resolved_findings")
        else:
            if entry.get("resolution_kind") != "accepted-risk":
                failures.append(
                    "case 9: the human decision must outrank the inferred "
                    f"match -- expected 'accepted-risk', got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("inferred_successor") != successor_id:
                failures.append(
                    f"case 9: inferred_successor should record {successor_id} "
                    f"for transparency, got {entry.get('inferred_successor')!r}")
            if "superseded_by" in entry:
                failures.append(
                    "case 9: a decision-dispositioned entry must not carry "
                    "superseded_by -- the link was not honored")
        cur = next((f for f in data.get("findings", [])
                    if f.get("id") == successor_id), None)
        if cur is not None and prior_id in (cur.get("supersedes") or []):
            failures.append(
                "case 9: no supersession back-link may be written when the "
                "human decision won")
        delta = data.get("delta_summary", {})
        if delta.get("accepted_risk") != 1 or delta.get("superseded") != 0:
            failures.append(
                f"case 9: expected accepted_risk=1 superseded=0, got {delta}")

    # ------------------------------------------------------------------
    # Case 10: the explicit QA supersedes hint still outranks a baseline
    # decision -- the adjudicated link is the strongest claim.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        prior = _finding("committed-live-credential", "config/c10.env:1",
                         fid="SR-faa0000010")
        rc, run1, err = _run_state(
            {"findings": [prior]}, tmp_path, name="run1.json")
        if rc != 0:
            failures.append(f"case 10 setup: exited {rc}: {err}")
        prior_id = run1["findings"][0]["id"]

        baseline = {
            "schema_version": "1.0",
            "decisions": [{
                "id": prior_id,
                "decision": "resolved",
                "owner": "J. Smith",
                "reason": "Believed fixed.",
                "date": "2026-01-02",
                "review_by": None,
            }],
        }
        current = _finding("missing-tenant-predicate", "src/api/x.py:1",
                           fid="SR-PENDING-hint",
                           extra={"supersedes": [prior_id]})
        rc, data, err = _run_state(
            {"findings": [current]}, tmp_path, name="run2.json",
            previous=run1, baseline=baseline, review_date="2026-01-03")
        if rc != 0:
            failures.append(f"case 10: findings_state exited {rc}: {err}")
        entry = next((f for f in data.get("resolved_findings", [])
                      if f.get("id") == prior_id), None)
        if entry is None:
            failures.append(f"case 10: prior {prior_id} not in resolved_findings")
        else:
            if entry.get("resolution_kind") != "superseded":
                failures.append(
                    "case 10: the explicit QA hint must outrank the baseline "
                    f"decision -- expected 'superseded', got "
                    f"{entry.get('resolution_kind')!r}")
            if entry.get("supersession_basis") != "qa-declared":
                failures.append(
                    f"case 10: expected supersession_basis 'qa-declared', got "
                    f"{entry.get('supersession_basis')!r}")

    # ------------------------------------------------------------------
    # Case 7: qa_consolidate_findings.py applies qa-decisions
    # 'supersessions' onto the surviving finding's `supersedes` field, and
    # rejects malformed hints.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        aggregated = tmp_path / "findings-aggregated.json"
        aggregated.write_text(json.dumps({
            "findings": [_finding("unbounded-upload", "src/api/upload.py:9",
                                  fid="SR-PENDING-1")],
        }), encoding="utf-8")
        graph = tmp_path / "arch-graph.json"
        graph.write_text(json.dumps({"nodes": [], "assets": []}),
                         encoding="utf-8")
        decisions = tmp_path / "qa-decisions.json"
        decisions.write_text(json.dumps({
            "supersessions": [
                {"prior_id": "SR-aaaa000001", "finding_id": "SR-PENDING-1"},
            ],
        }), encoding="utf-8")
        out_findings = tmp_path / "findings.json"
        proc = subprocess.run(
            [sys.executable, str(QA_CONSOLIDATE),
             "--findings-aggregated", str(aggregated),
             "--arch-graph", str(graph),
             "--work-dir", str(tmp_path),
             "--qa-decisions", str(decisions),
             "--out-findings", str(out_findings)],
            capture_output=True, text=True)
        if proc.returncode != 0:
            failures.append(
                f"case 7: qa_consolidate exited {proc.returncode}: "
                f"{proc.stderr}")
        else:
            doc = json.loads(out_findings.read_text(encoding="utf-8"))
            supersedes = doc["findings"][0].get("supersedes") or []
            if "SR-aaaa000001" not in supersedes:
                failures.append(
                    f"case 7: supersessions hint not applied to finding: "
                    f"{doc['findings'][0].get('id')} -> {supersedes}")

        bad_decisions = tmp_path / "qa-decisions-bad.json"
        bad_decisions.write_text(json.dumps({
            "supersessions": [
                {"prior_id": "not-an-id", "finding_id": "SR-PENDING-1"},
            ],
        }), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(QA_CONSOLIDATE),
             "--findings-aggregated", str(aggregated),
             "--arch-graph", str(graph),
             "--work-dir", str(tmp_path),
             "--qa-decisions", str(bad_decisions),
             "--out-findings", str(out_findings)],
            capture_output=True, text=True)
        if proc.returncode != 2:
            failures.append(
                f"case 7: malformed prior_id must exit 2, got "
                f"{proc.returncode}: {proc.stdout} {proc.stderr}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_lifecycle_deltas.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
