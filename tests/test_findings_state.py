#!/usr/bin/env python3
"""Regression test for findings_state.py's previous-run detection.

Asserts:

1. `--previous` omitted entirely -> genuine first run: `is_rerun: false`,
   `previous_missing: false`.
2. `--previous` given and the file exists with a matching finding ->
   `is_rerun: true`, `previous_missing: false`, the finding is `Persisting`.
3. `--previous` given but the file does not exist -> `is_rerun: false`,
   `previous_missing: true`, and a warning is printed to stderr. This is the
   real-run failure mode the flag exists to surface: a rerun silently
   collapsing to a "first run"-shaped delta because the previous findings
   file was not where it was expected, rather than because this genuinely
   was the first run.
4. `--preflight`'s `session_id` is carried into `review.session_id`, the same
   way `commit_sha`/`plugin_version` already are -- so `findings.json` is
   traceable back to the exact run that produced it without opening the
   Markdown report.
5. A persisting finding whose `supersedes` names ids still active in the
   current register (the pending->stable remap collapsing the edge into a
   self-loop) or absent from the previous register emits a clean
   `supersedes` -- the dropped hints are stripped from the field itself,
   not just ignored for disposition, while honored hints survive.
6. A mutual supersession pair (two persisting findings each naming the
   other's prior id) emits neither edge -- a 2-cycle dies the same way a
   self-loop does. (Defect D4 of the b768cb84 report.)

Usage
-----
    python scripts/test_findings_state.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
FINDINGS_STATE = SCRIPTS_DIR / "findings_state.py"


def _finding(fid: str, *, anchor: str = "src/example.cs:10",
             defect_class: str = "missing-tenant-predicate",
             extra: dict | None = None) -> dict:
    finding = {
        "id": fid,
        "title": "Example finding for state tracking",
        "component": "ExampleComponent",
        "defect_class": defect_class,
        "categories": [{"framework": "OWASP-WEB", "id": "A01:2025"}],
        "description": "An example finding used only to exercise findings_state.py's delta logic.",
        "evidence": [{"reference": anchor}],
        "reachable_by": ["tenant_user"],
        "likelihood": "Medium",
        "impact": "Medium",
        "risk_rating": "Medium",
        "rationale": {
            "likelihood": "An authenticated tenant user can reach this path directly.",
            "impact": "Exposes tenant-scoped data to another tenant.",
            "asset_id": None,
        },
        "mitigation": {"recommendation": "Add the missing tenant predicate to the query."},
        "effort": "S",
        "status": "New",
    }
    if extra:
        finding.update(extra)
    return finding


def _run(findings: dict, tmp_path: Path, extra_args: list[str]) -> tuple[int, dict, str]:
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(json.dumps(findings), encoding="utf-8")
    out_path = tmp_path / "findings-delta.json"

    args = [
        sys.executable, str(FINDINGS_STATE),
        "--findings", str(findings_path),
        "--out", str(out_path),
        "--review-date", "2026-01-01",
    ]
    args.extend(extra_args)

    proc = subprocess.run(args, capture_output=True, text=True)
    data = json.loads(out_path.read_text(encoding="utf-8")) if out_path.is_file() else {}
    return proc.returncode, data, proc.stderr


def main() -> int:
    failures = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        findings = {"findings": [_finding("SR-PENDING-abc-1")]}

        # --- 1. no --previous at all: genuine first run ---
        rc, data, stderr = _run(findings, tmp_path, [])
        if rc != 0:
            failures.append(f"case 1: findings_state.py exited {rc}: {stderr}")
        delta = data.get("delta_summary", {})
        if delta.get("is_rerun") is not False or delta.get("previous_missing") is not False:
            failures.append(f"case 1: expected is_rerun=False, previous_missing=False, got {delta}")

    # --- 2. --previous points at a real file with a matching finding ---
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        stable_id = None
        # First pass: compute the stable ID for our finding by running once with no previous.
        findings = {"findings": [_finding("SR-PENDING-abc-1")]}
        findings_path = tmp_path / "findings.json"
        findings_path.write_text(json.dumps(findings), encoding="utf-8")
        out_path = tmp_path / "delta1.json"
        subprocess.run(
            [sys.executable, str(FINDINGS_STATE), "--findings", str(findings_path), "--out", str(out_path), "--review-date", "2026-01-01"],
            capture_output=True, text=True,
        )
        first_run_data = json.loads(out_path.read_text(encoding="utf-8"))
        stable_id = first_run_data["findings"][0]["id"]

        previous_path = tmp_path / "previous-findings.json"
        previous_path.write_text(json.dumps(first_run_data), encoding="utf-8")

        # Second pass: same finding, now with --previous pointing at the real prior output.
        findings2 = {"findings": [_finding("SR-PENDING-xyz-2")]}
        findings2_path = tmp_path / "findings2.json"
        findings2_path.write_text(json.dumps(findings2), encoding="utf-8")
        out2_path = tmp_path / "delta2.json"
        proc = subprocess.run(
            [
                sys.executable, str(FINDINGS_STATE),
                "--findings", str(findings2_path),
                "--previous", str(previous_path),
                "--out", str(out2_path),
                "--review-date", "2026-01-02",
            ],
            capture_output=True, text=True,
        )
        data2 = json.loads(out2_path.read_text(encoding="utf-8"))
        delta2 = data2.get("delta_summary", {})
        if delta2.get("is_rerun") is not True or delta2.get("previous_missing") is not False:
            failures.append(f"case 2: expected is_rerun=True, previous_missing=False, got {delta2}")
        if data2["findings"][0]["id"] != stable_id:
            failures.append("case 2: the finding's stable ID did not reproduce across runs -- test setup is unreliable")
        elif data2["findings"][0]["status"] != "Persisting":
            failures.append(f"case 2: expected status Persisting, got {data2['findings'][0]['status']}")

    # --- 3. --previous given but the file does not exist ---
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        findings = {"findings": [_finding("SR-PENDING-abc-3")]}
        findings_path = tmp_path / "findings.json"
        findings_path.write_text(json.dumps(findings), encoding="utf-8")
        out_path = tmp_path / "delta3.json"
        missing_previous = tmp_path / "does-not-exist.json"
        proc = subprocess.run(
            [
                sys.executable, str(FINDINGS_STATE),
                "--findings", str(findings_path),
                "--previous", str(missing_previous),
                "--out", str(out_path),
                "--review-date", "2026-01-01",
            ],
            capture_output=True, text=True,
        )
        data3 = json.loads(out_path.read_text(encoding="utf-8"))
        delta3 = data3.get("delta_summary", {})
        if delta3.get("is_rerun") is not False or delta3.get("previous_missing") is not True:
            failures.append(f"case 3: expected is_rerun=False, previous_missing=True, got {delta3}")
        if "does not exist" not in proc.stderr:
            failures.append(f"case 3: expected a warning about the missing --previous file on stderr, got: {proc.stderr!r}")

    # --- 4. --preflight's session_id is carried into review.session_id ---
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        findings = {"findings": [_finding("SR-PENDING-abc-4")]}
        findings_path = tmp_path / "findings.json"
        findings_path.write_text(json.dumps(findings), encoding="utf-8")
        preflight_path = tmp_path / "preflight.json"
        preflight_path.write_text(json.dumps({
            "repo_path": str(tmp_path),
            "plugin_version": "9.9.9",
            "head_sha": "deadbeef",
            "head_branch": "main",
            "session_id": "abcd1234",
            "mode": "full",
        }), encoding="utf-8")
        out_path = tmp_path / "delta4.json"
        proc = subprocess.run(
            [
                sys.executable, str(FINDINGS_STATE),
                "--findings", str(findings_path),
                "--preflight", str(preflight_path),
                "--out", str(out_path),
                "--review-date", "2026-01-01",
            ],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            failures.append(f"case 4: findings_state.py exited {proc.returncode}: {proc.stderr}")
        data4 = json.loads(out_path.read_text(encoding="utf-8"))
        review4 = data4.get("review", {})
        if review4.get("session_id") != "abcd1234":
            failures.append(f"case 4: expected review.session_id 'abcd1234', got {review4.get('session_id')!r}")

    # --- 5. persisting finding: contradictory supersedes hints are stripped ---
    # A group finding can carry `supersedes` naming a prior-run stable id that
    # the pending->stable remap then assigns to the finding itself (self-loop),
    # plus ids the previous register never had. The guard already refuses those
    # hints for disposition; the emitted `supersedes` field must not keep them.
    # An honored hint (a prior id absent from the current register) survives.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        findings = {
            "findings": [
                _finding("SR-PENDING-loop-1", anchor="src/example.cs:10"),
                _finding("SR-PENDING-gone-1", anchor="src/other.cs:20"),
            ]
        }
        findings_path = tmp_path / "findings.json"
        findings_path.write_text(json.dumps(findings), encoding="utf-8")
        out_path = tmp_path / "delta5a.json"
        proc = subprocess.run(
            [sys.executable, str(FINDINGS_STATE), "--findings", str(findings_path), "--out", str(out_path), "--review-date", "2026-01-01"],
            capture_output=True, text=True,
        )
        run1 = json.loads(out_path.read_text(encoding="utf-8"))
        by_anchor = {
            f["evidence"][0]["reference"]: f["id"] for f in run1["findings"]
        }
        self_id = by_anchor["src/example.cs:10"]
        absent_prior_id = by_anchor["src/other.cs:20"]

        previous_path = tmp_path / "previous-findings.json"
        previous_path.write_text(json.dumps(run1), encoding="utf-8")

        # Same defect_class + anchor as run 1 -> the same stable id comes back,
        # so `supersedes: [self_id]` is the self-loop D4 reported. A bogus id
        # exercises the second drop path; `absent_prior_id` is a live claim.
        persisting = _finding(
            "SR-PENDING-loop-2",
            anchor="src/example.cs:10",
            extra={
                "supersedes": [self_id, "SR-0000000000", absent_prior_id],
            },
        )
        findings2_path = tmp_path / "findings2.json"
        findings2_path.write_text(json.dumps({"findings": [persisting]}), encoding="utf-8")
        out2_path = tmp_path / "delta5b.json"
        proc = subprocess.run(
            [
                sys.executable, str(FINDINGS_STATE),
                "--findings", str(findings2_path),
                "--previous", str(previous_path),
                "--out", str(out2_path),
                "--review-date", "2026-01-02",
            ],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            failures.append(f"case 5: findings_state.py exited {proc.returncode}: {proc.stderr}")
        data2 = json.loads(out2_path.read_text(encoding="utf-8"))
        emitted = next(
            (f for f in data2.get("findings", []) if f.get("id") == self_id), None
        )
        if emitted is None:
            failures.append(f"case 5: persisting finding {self_id} missing from output")
        else:
            supersedes = emitted.get("supersedes")
            if supersedes != [absent_prior_id]:
                failures.append(
                    "case 5: emitted supersedes must keep only the honored hint "
                    f"[{absent_prior_id!r}], got {supersedes!r} -- dropped hints "
                    "(self-loop, unknown id) must be stripped from the field, "
                    "not just ignored for disposition"
                )
            if emitted.get("status") != "Persisting":
                failures.append(f"case 5: expected status Persisting, got {emitted.get('status')}")
        if "still active in the current register" not in proc.stderr:
            failures.append(f"case 5: expected the contradictory-hint warning on stderr, got: {proc.stderr!r}")
        entry = next(
            (f for f in data2.get("resolved_findings", []) if f.get("id") == absent_prior_id),
            None,
        )
        if entry is None or entry.get("resolution_kind") != "superseded" or entry.get("superseded_by") != self_id:
            failures.append(
                f"case 5: honored hint must still supersede {absent_prior_id} "
                f"(qa-declared), got resolved entry {entry!r}"
            )

    # --- 6. mutual supersession pair emits neither edge ---
    # Two persisting findings each name the other's prior-run stable id; both
    # targets are live current ids, so both edges are contradictions and the
    # emitted register must carry neither -- a 2-cycle dies like a self-loop.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        findings = {
            "findings": [
                _finding("SR-PENDING-a-1", anchor="src/alpha.cs:10"),
                _finding("SR-PENDING-b-1", anchor="src/beta.cs:20"),
            ]
        }
        findings_path = tmp_path / "findings.json"
        findings_path.write_text(json.dumps(findings), encoding="utf-8")
        out_path = tmp_path / "delta6a.json"
        subprocess.run(
            [sys.executable, str(FINDINGS_STATE), "--findings", str(findings_path), "--out", str(out_path), "--review-date", "2026-01-01"],
            capture_output=True, text=True,
        )
        run1 = json.loads(out_path.read_text(encoding="utf-8"))
        by_anchor = {
            f["evidence"][0]["reference"]: f["id"] for f in run1["findings"]
        }
        id_a = by_anchor["src/alpha.cs:10"]
        id_b = by_anchor["src/beta.cs:20"]

        previous_path = tmp_path / "previous-findings.json"
        previous_path.write_text(json.dumps(run1), encoding="utf-8")

        findings2 = {
            "findings": [
                _finding("SR-PENDING-a-2", anchor="src/alpha.cs:10",
                         extra={"supersedes": [id_b]}),
                _finding("SR-PENDING-b-2", anchor="src/beta.cs:20",
                         extra={"supersedes": [id_a]}),
            ]
        }
        findings2_path = tmp_path / "findings2.json"
        findings2_path.write_text(json.dumps(findings2), encoding="utf-8")
        out2_path = tmp_path / "delta6b.json"
        proc = subprocess.run(
            [
                sys.executable, str(FINDINGS_STATE),
                "--findings", str(findings2_path),
                "--previous", str(previous_path),
                "--out", str(out2_path),
                "--review-date", "2026-01-02",
            ],
            capture_output=True, text=True,
        )
        if proc.returncode != 0:
            failures.append(f"case 6: findings_state.py exited {proc.returncode}: {proc.stderr}")
        data2 = json.loads(out2_path.read_text(encoding="utf-8"))
        emitted = {f.get("id"): f for f in data2.get("findings", [])}
        for fid in (id_a, id_b):
            cur = emitted.get(fid)
            if cur is None:
                failures.append(f"case 6: persisting finding {fid} missing from output")
            elif cur.get("supersedes"):
                failures.append(
                    f"case 6: {fid} must not emit a supersedes edge into the live "
                    f"register (mutual pair -> neither edge), got {cur.get('supersedes')!r}"
                )
        if proc.stderr.count("still active in the current register") != 2:
            failures.append(
                f"case 6: expected two contradictory-hint warnings on stderr, "
                f"got: {proc.stderr!r}"
            )

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_findings_state.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
