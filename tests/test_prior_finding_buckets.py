#!/usr/bin/env python3
"""Regression tests for prior-finding lifecycle bucket rendering (issue #69).

`findings_state.py` (issue #68) emits `resolution_kind` on every
`resolved_findings[]` entry and per-bucket counts in `delta_summary` —
but the report used to fold all of that into one hand-authored
`### Resolved Since Last Review` paragraph, which is exactly how "not
re-derived" findings ended up reading as fixed. These tests pin the
rendering contract:

1. `render_prior_findings.py` renders the lifecycle buckets
   separately — retired, accepted-risk, false-positive,
   superseded/renamed, and not-observed — each naming its member IDs
   and its kind-specific metadata
   (`superseded_by`/`supersession_basis`, the baseline decision,
   `not_observed_since`/`unobserved_runs`). The accounting line
   reconciles: `Resolved` claims every dispositioned kind —
   retired + accepted-risk + false-positive + superseded.
2. A resolved entry carrying no `resolution_kind` (a legacy or malformed
   record) lands in the not-observed bucket — uncertainty is the honest
   default, never "resolved".
3. The rendered counts are checked against `delta_summary`'s bucket
   keys when those exist: an internally inconsistent delta doc fails,
   it is never rendered into a report that does not reconcile.
4. First-run, re-run-with-no-exits, and `previous_missing` states each
   get an explicit statement, not an empty or absent subsection.
5. `finalize_report.py` owns the `### Resolved Since Last Review`
   subsection: an authored copy is replaced, a duplicate is removed,
   `####` subheadings inside it are not mistaken for section
   boundaries, and a missing subsection is appended at the end of the
   Findings Register. Re-assembly is idempotent.
6. `accepted-risk` and `false-positive` dispositions render as their own
   buckets with honest labels — an accepted risk is still live and a
   false positive was never a defect; neither may read as "fixed".

Usage
-----
    python tests/test_prior_finding_buckets.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
RENDER = SCRIPTS_DIR / "render_prior_findings.py"

sys.path.insert(0, str(SCRIPTS_DIR))
import finalize_report as fr  # noqa: E402


def _entry(fid: str, kind: str | None, **kw) -> dict:
    e = {
        "id": fid,
        "title": f"Finding title for {fid}",
        "component": "ExampleComponent",
        "risk_rating": "High",
        "status": "Resolved",
    }
    if kind is not None:
        e["resolution_kind"] = kind
    e.update(kw)
    return e


def _delta(resolved_entries: list, **summary) -> dict:
    base = {
        "is_rerun": True,
        "previous_missing": False,
        "new": 1,
        "persisting": 0,
        "resolved": 0,
        "accepted": 0,
    }
    base.update(summary)
    return {"findings": [], "resolved_findings": resolved_entries,
            "delta_summary": base}


def _render(doc: dict, tmp_path: Path, name: str = "delta.json"):
    delta_path = tmp_path / name
    delta_path.write_text(json.dumps(doc), encoding="utf-8")
    out_path = tmp_path / f"prior-{name}.md"
    proc = subprocess.run(
        [sys.executable, str(RENDER),
         "--findings", str(delta_path), "--out", str(out_path)],
        capture_output=True, text=True)
    text = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""
    return proc.returncode, text, proc.stdout, proc.stderr


def _bucket(text: str, heading: str) -> str:
    """Slice the `#### <heading>` block out of the fragment."""
    marker = f"#### {heading}"
    start = text.find(marker)
    if start < 0:
        return ""
    nxt = text.find("#### ", start + len(marker))
    return text[start:nxt if nxt >= 0 else len(text)]


def main() -> int:
    failures: list[str] = []

    # ------------------------------------------------------------------
    # Case 1: three buckets render separately with their metadata, and the
    # accounting line reconciles the dispositioned kinds vs not-observed.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        doc = _delta(
            [
                _entry("SR-aaaa000001", "retired",
                       baseline={"decision": "resolved",
                                 "owner": "J. Smith",
                                 "reason": "Confirmed fixed in abc123",
                                 "date": "2026-01-05"}),
                _entry("SR-bbbb000002", "superseded",
                       superseded_by="SR-cccc000003",
                       supersession_basis="deterministic"),
                _entry("SR-dddd000004", "not-observed",
                       not_observed_since="2026-01-02",
                       unobserved_runs=2),
            ],
            retired=1, superseded=1, not_observed=1, resolved=2,
        )
        rc, text, out, err = _render(doc, t)
        if rc != 0:
            failures.append(f"case 1: render_prior_findings exited {rc}: {err}")
        if "### Resolved Since Last Review" not in text:
            failures.append("case 1: missing '### Resolved Since Last Review' heading")
        for head in ("Retired by triage decision (1)",
                     "Superseded by a successor finding (1)",
                     "Not observed this run (1)"):
            if f"#### {head}" not in text:
                failures.append(f"case 1: missing '#### {head}' bucket heading")
        retired = _bucket(text, "Retired by triage decision")
        superseded = _bucket(text, "Superseded by a successor finding")
        unobserved = _bucket(text, "Not observed this run")
        if "SR-aaaa000001" not in retired:
            failures.append("case 1: retired bucket missing its finding id")
        if "resolved" not in retired or "J. Smith" not in retired:
            failures.append("case 1: retired bucket must show the baseline decision")
        if "SR-bbbb000002" not in superseded or "SR-cccc000003" not in superseded:
            failures.append("case 1: superseded bucket must name prior and successor ids")
        if "deterministic" not in superseded:
            failures.append("case 1: superseded bucket must show the link basis")
        if "SR-dddd000004" not in unobserved:
            failures.append("case 1: not-observed bucket missing its finding id")
        if "2026-01-02" not in unobserved or "2" not in unobserved:
            failures.append(
                "case 1: not-observed bucket must carry not_observed_since "
                "and unobserved_runs")
        # Bucket isolation: no id leaks into a bucket it does not belong to.
        if "SR-dddd000004" in retired or "SR-dddd000004" in superseded:
            failures.append("case 1: not-observed id leaked into a resolved bucket")
        if "SR-aaaa000001" in unobserved or "SR-bbbb000002" in unobserved:
            failures.append("case 1: resolved ids leaked into the not-observed bucket")
        # The accounting line must say what Resolved actually claims.
        head = text.split("#### ")[0]
        if "3" not in head or "not observed" not in head.lower():
            failures.append(
                "case 1: accounting line must state total and not-observed count")
        if "retired" not in head.lower() or "superseded" not in head.lower():
            failures.append(
                "case 1: accounting line must decompose Resolved into "
                "the dispositioned kinds")
        # stdout summary exposes the same bucket counts the report shows.
        try:
            summary = json.loads(out)
        except json.JSONDecodeError:
            summary = {}
        for key, want in (("retired", 1), ("superseded", 1),
                          ("not_observed", 1)):
            if summary.get(key) != want:
                failures.append(
                    f"case 1: stdout summary {key} expected {want}, got "
                    f"{summary.get(key)!r}")

    # ------------------------------------------------------------------
    # Case 2: an entry without resolution_kind is bucketed not-observed --
    # never silently claimed as fixed.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        doc = _delta([_entry("SR-eeee000005", None)])
        rc, text, out, err = _render(doc, t)
        if rc != 0:
            failures.append(f"case 2: exited {rc}: {err}")
        unobserved = _bucket(text, "Not observed this run")
        if "SR-eeee000005" not in unobserved:
            failures.append(
                "case 2: kindless resolved entry must land in not-observed")
        if "SR-eeee000005" in _bucket(text, "Retired by triage decision"):
            failures.append("case 2: kindless entry must not read as retired")

    # ------------------------------------------------------------------
    # Case 3: bucket counts that disagree with delta_summary's keys are a
    # hard failure -- a report that does not reconcile must not render.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        doc = _delta(
            [_entry("SR-ffff000006", "not-observed")],
            retired=1, superseded=0, not_observed=0, resolved=1,
        )
        rc, text, out, err = _render(doc, t)
        if rc == 0:
            failures.append(
                "case 3: inconsistent delta_summary must fail, not render")
        # A delta doc WITHOUT the bucket keys (pre-lifecycle file) still
        # renders -- the check only applies when the keys exist.
        doc2 = _delta([_entry("SR-ffff000007", "not-observed")])
        doc2["delta_summary"].pop("retired", None)
        doc2["delta_summary"].pop("superseded", None)
        doc2["delta_summary"].pop("not_observed", None)
        rc2, text2, out2, err2 = _render(doc2, t, name="legacy.json")
        if rc2 != 0 or "SR-ffff000007" not in text2:
            failures.append(
                f"case 3: legacy delta doc without bucket keys must still "
                f"render, rc={rc2}: {err2}")

    # ------------------------------------------------------------------
    # Case 4: empty states -- first run, re-run with no exits, and a
    # previous_missing delta each get an explicit statement.
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        rc, text, out, err = _render(
            _delta([], is_rerun=False, new=5), t, name="first.json")
        if rc != 0 or "first run" not in text.lower():
            failures.append(
                f"case 4a: first run must say so, rc={rc}: {text[:120]!r}")
        if "#### " in text:
            failures.append("case 4a: first run must not render bucket tables")

        rc, text, out, err = _render(_delta([]), t, name="empty.json")
        if rc != 0 or "#### " in text:
            failures.append(
                f"case 4b: clean re-run must state 'none' explicitly, "
                f"rc={rc}: {text[:120]!r}")
        if not text.strip():
            failures.append("case 4b: clean re-run rendered an empty section")

        rc, text, out, err = _render(
            _delta([], is_rerun=False, previous_missing=True), t,
            name="missing.json")
        if rc != 0 or "not found" not in text.lower():
            failures.append(
                f"case 4c: previous_missing must disclose the absent file, "
                f"rc={rc}: {text[:160]!r}")

    # ------------------------------------------------------------------
    # Case 5: finalize_report owns the subsection -- replace, dedupe,
    # ####-boundary safety, append-when-absent, idempotent re-assembly.
    # ------------------------------------------------------------------
    fragment = (
        "### Resolved Since Last Review\n\n"
        "**1** prior finding left the active register.\n\n"
        "#### Not observed this run (1)\n\n"
        "| ID | Component | Finding | Risk | Not observed since | Unobserved runs |\n"
        "|---|---|---|---|---|---|\n"
        "| `SR-dddd000004` | ExampleComponent | T | High | 2026-01-02 | 1 |\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        frag_path = t / "prior-findings.md"
        frag_path.write_text(fragment, encoding="utf-8")

        tm = t / "threat-model-summary.md"
        tm.write_text(
            "## Threat Model\n\nProse.\n\n"
            "## Findings Register\n\n"
            "### Active Findings\n\n| ID | Risk |\n|---|---|\n\n"
            "### Resolved Since Last Review\n\n"
            "Old authored paragraph claiming 4 findings resolved.\n\n"
            "## So What? — Recommendations\n\nText.\n",
            encoding="utf-8")
        if not fr._insert_prior_findings(t, frag_path):
            failures.append("case 5a: insert returned False")
        out = tm.read_text(encoding="utf-8")
        if "Old authored paragraph" in out:
            failures.append("case 5a: authored Resolved text was not replaced")
        if "#### Not observed this run (1)" not in out:
            failures.append("case 5a: rendered buckets not inserted")
        if "## So What? — Recommendations" not in out:
            failures.append("case 5a: following section was clobbered")
        if out.count("### Resolved Since Last Review") != 1:
            failures.append("case 5a: heading must appear exactly once")

    # Duplicate authored copies across the register files collapse to one.
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        frag_path = t / "prior-findings.md"
        frag_path.write_text(fragment, encoding="utf-8")
        tm = t / "threat-model-summary.md"
        tm.write_text(
            "## Findings Register\n\n"
            "### Resolved Since Last Review\n\nFirst copy.\n",
            encoding="utf-8")
        extra = t / "register-extra.md"
        extra.write_text(
            "### Accepted and Suppressed Findings\n\nNone.\n\n"
            "### Resolved Since Last Review\n\nSecond copy.\n",
            encoding="utf-8")
        fr._insert_prior_findings(t, frag_path)
        joined = (tm.read_text(encoding="utf-8")
                  + extra.read_text(encoding="utf-8"))
        if joined.count("### Resolved Since Last Review") != 1:
            failures.append(
                f"case 5b: duplicate headings survived: "
                f"{joined.count('### Resolved Since Last Review')}")
        if "#### Not observed this run (1)" not in joined:
            failures.append("case 5b: rendered buckets missing after dedupe")
        if "Accepted and Suppressed Findings" not in joined:
            failures.append("case 5b: unrelated subsection was removed")

    # A subsection already carrying #### buckets is replaced whole --
    # the #### headings are its body, not section boundaries.
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        frag_path = t / "prior-findings.md"
        frag_path.write_text(fragment, encoding="utf-8")
        tm = t / "threat-model-summary.md"
        tm.write_text(
            "## Findings Register\n\n"
            "### Resolved Since Last Review\n\n"
            "#### Old bucket (2)\n\n| stale | row |\n|---|---|\n\n"
            "### Accepted and Suppressed Findings\n\nNone.\n",
            encoding="utf-8")
        fr._insert_prior_findings(t, frag_path)
        out = tm.read_text(encoding="utf-8")
        if "#### Old bucket" in out:
            failures.append(
                "case 5c: #### heading inside the subsection was treated "
                "as a boundary")
        if "### Accepted and Suppressed Findings" not in out:
            failures.append("case 5c: next ### subsection was eaten")

    # Absent everywhere -> appended to register-extra.md (created), which
    # assembles at the end of the Findings Register.
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        frag_path = t / "prior-findings.md"
        frag_path.write_text(fragment, encoding="utf-8")
        tm = t / "threat-model-summary.md"
        tm.write_text("## Findings Register\n\n### Active Findings\n\n",
                      encoding="utf-8")
        fr._insert_prior_findings(t, frag_path)
        extra = t / "register-extra.md"
        if not extra.is_file():
            failures.append("case 5d: register-extra.md was not created")
        elif "### Resolved Since Last Review" not in extra.read_text(encoding="utf-8"):
            failures.append("case 5d: fragment not appended to register-extra.md")
        if "Resolved Since" in tm.read_text(encoding="utf-8"):
            failures.append("case 5d: fragment wrongly added mid-file")

    # Idempotent: two insertions produce identical text.
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        frag_path = t / "prior-findings.md"
        frag_path.write_text(fragment, encoding="utf-8")
        tm = t / "threat-model-summary.md"
        tm.write_text(
            "## Findings Register\n\n### Resolved Since Last Review\n\nOld.\n",
            encoding="utf-8")
        fr._insert_prior_findings(t, frag_path)
        once = tm.read_text(encoding="utf-8")
        fr._insert_prior_findings(t, frag_path)
        twice = tm.read_text(encoding="utf-8")
        if once != twice:
            failures.append("case 5e: re-assembly is not idempotent")

    # ------------------------------------------------------------------
    # Case 6: accepted-risk and false-positive dispositions render in
    # their own buckets -- an accepted risk is still live and a false
    # positive was never a defect; neither may be labelled "retired".
    # ------------------------------------------------------------------
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        doc = _delta(
            [
                _entry("SR-aaaa000011", "accepted-risk",
                       baseline={"decision": "accepted-risk",
                                 "owner": "Sec Lead",
                                 "reason": "Compensating control in place",
                                 "date": "2026-01-05",
                                 "review_by": "2026-06-01"}),
                _entry("SR-bbbb000012", "false-positive",
                       baseline={"decision": "false-positive",
                                 "owner": "Sec Lead",
                                 "reason": "Test fixture, not shipped",
                                 "date": "2026-01-05"}),
                _entry("SR-cccc000013", "retired",
                       baseline={"decision": "resolved",
                                 "owner": "J. Smith",
                                 "reason": "Confirmed fixed",
                                 "date": "2026-01-05"}),
            ],
            retired=1, superseded=0, not_observed=0,
            accepted_risk=1, false_positive=1, resolved=3,
        )
        rc, text, out, err = _render(doc, t)
        if rc != 0:
            failures.append(f"case 6: render_prior_findings exited {rc}: {err}")
        for head in ("Retired by triage decision (1)",
                     "Accepted as residual risk (1)",
                     "Dispositioned as false positive (1)"):
            if f"#### {head}" not in text:
                failures.append(f"case 6: missing '#### {head}' bucket heading")
        accepted = _bucket(text, "Accepted as residual risk")
        false_pos = _bucket(text, "Dispositioned as false positive")
        retired = _bucket(text, "Retired by triage decision")
        if "SR-aaaa000011" not in accepted:
            failures.append("case 6: accepted-risk bucket missing its id")
        if "accepted-risk" not in accepted or "2026-06-01" not in accepted:
            failures.append(
                "case 6: accepted-risk bucket must show the decision and "
                "review_by date")
        if "SR-bbbb000012" not in false_pos:
            failures.append("case 6: false-positive bucket missing its id")
        if "SR-cccc000013" not in retired:
            failures.append("case 6: retired bucket missing its id")
        # Bucket isolation: an accepted risk must not read as retired/fixed.
        if "SR-aaaa000011" in retired or "SR-bbbb000012" in retired:
            failures.append(
                "case 6: accepted/false-positive ids leaked into retired")
        head_text = text.split("#### ")[0].lower()
        if "accepted" not in head_text or "false positive" not in head_text:
            failures.append(
                "case 6: accounting line must name the accepted-risk and "
                "false-positive dispositions")
        try:
            summary = json.loads(out)
        except json.JSONDecodeError:
            summary = {}
        for key, want in (("retired", 1), ("accepted_risk", 1),
                          ("false_positive", 1)):
            if summary.get(key) != want:
                failures.append(
                    f"case 6: stdout summary {key} expected {want}, got "
                    f"{summary.get(key)!r}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_prior_finding_buckets.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
