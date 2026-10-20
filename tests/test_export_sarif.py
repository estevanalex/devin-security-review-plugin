#!/usr/bin/env python3
"""Regression test for export_sarif.py (WP-D, roadmap Q15).

Builds a synthetic `findings.json` and asserts:

1. The output is a valid SARIF skeleton: `version`/`$schema`, a single run,
   `tool.driver` named `security-architecture-review` carrying the
   findings' `review.plugin_version`, and `rules[]` derived from the
   defect classes present.
2. Stable SR- ids land in `partialFingerprints["sec-review/v3"]` and the
   risk_rating -> level mapping holds (Critical/High -> error, Medium ->
   warning, Low -> note).
3. Evidence anchors parse: `path:line` -> region.startLine,
   `path:start-end` -> startLine/endLine, `path#key` degrades to an
   artifact-only location; non-'affected' roles go to relatedLocations.
4. Delta status maps to `baselineState` (New->new, Persisting->unchanged,
   Resolved->absent) and `Accepted` carries an external `accepted`
   suppression; `resolved_findings[]` are exported too.
5. `cwe[]` becomes tags plus taxa/relationships into the run's CWE
   taxonomy; `attack_paths[]` is deliberately not exported.
6. `--repo` declares `originalUriBaseIds.SRCROOT` and tags locations with
   `uriBaseId`; unreadable input exits 2.

Usage
-----
    python tests/test_export_sarif.py

Exit codes
----------
0   all assertions passed
1   an assertion or subprocess invocation failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
SCRIPT = SCRIPTS_DIR / "export_sarif.py"


def _finding(**overrides) -> dict:
    finding = {
        "id": "SR-0000000000",
        "title": "Placeholder finding title",
        "component": "Component",
        "defect_class": "missing-rate-limit",
        "categories": [{"framework": "OWASP-API", "id": "API4:2023"}],
        "description": "A placeholder description long enough to be a finding.",
        "evidence": [{"reference": "src/app.py:10"}],
        "likelihood": "Medium",
        "impact": "Low",
        "risk_rating": "Medium",
        "mitigation": {"recommendation": "Apply the smallest fix that closes the gap."},
        "effort": "S",
        "status": "New",
        "first_seen": "2026-10-01",
        "last_seen": "2026-10-06",
    }
    finding.update(overrides)
    return finding


def _doc() -> dict:
    return {
        "schema_version": "3.0",
        "review": {
            "repo_path": "C:/repos/target",
            "repo_name": "target",
            "review_date": "2026-10-06",
            "mode": "full",
            "plugin_version": "1.1.0",
            "session_id": "abc12345",
            "commit_sha": "deadbeef",
        },
        "findings": [
            _finding(
                id="SR-aaaa000001",
                title="Caller-controlled tenant header",
                defect_class="caller-controlled-entitlement",
                risk_rating="Critical",
                cwe=["CWE-639"],
                evidence=[
                    {"reference": "app/auth.py:61", "note": "header trusted"},
                    {"reference": "app/auth.py:52-54", "role": "context",
                     "note": "token carries no tid claim"},
                    {"reference": "config/app.json#auth.key", "role": "context"},
                ],
            ),
            _finding(id="SR-bbbb000002", status="Persisting"),
            _finding(
                id="SR-cccc000003",
                status="Accepted",
                risk_rating="High",
                baseline={"decision": "accepted-risk", "owner": "J. Smith"},
            ),
            _finding(id="SR-dddd000004", risk_rating="Low"),
        ],
        "resolved_findings": [
            _finding(
                id="SR-eeee000005",
                status="Resolved",
                risk_rating="High",
                defect_class="plaintext-transport",
                resolved_on="2026-10-06",
                evidence=[{"reference": "net/tls.py:10"}],
            ),
        ],
        "attack_paths": [{"id": "AP-0000000001", "actor": "anon_internet"}],
        "delta_summary": {"is_rerun": True, "previous_missing": False},
    }


def _run(doc: dict, tmp: Path, extra: list[str] | None = None) -> tuple:
    findings = tmp / "findings.json"
    out = tmp / "out.sarif"
    findings.write_text(json.dumps(doc), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--findings", str(findings),
         "--out", str(out), *(extra or [])],
        capture_output=True, text=True,
    )
    return proc, out


def main() -> int:
    failures = []
    results_by_id = {}
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        proc, out = _run(_doc(), tmp, ["--repo", str(tmp)])
        if proc.returncode != 0:
            failures.append(f"export_sarif.py failed: {proc.stderr}")
            return _report(failures)
        summary = json.loads(proc.stdout)
        sarif = json.loads(out.read_text(encoding="utf-8"))

        # --- skeleton ---
        if sarif.get("version") != "2.1.0":
            failures.append("missing version '2.1.0'")
        if "sarif-2.1.0" not in str(sarif.get("$schema", "")):
            failures.append("missing SARIF $schema")
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        if driver.get("name") != "security-architecture-review":
            failures.append(f"driver name wrong: {driver.get('name')}")
        if driver.get("version") != "1.1.0":
            failures.append("driver version not taken from review.plugin_version")
        rules = {r["id"]: r for r in driver.get("rules", [])}
        if set(rules) != {
            "caller-controlled-entitlement", "missing-rate-limit",
            "plaintext-transport",
        }:
            failures.append(f"rules not derived from defect classes: {sorted(rules)}")
        if run.get("columnKind") != "utf16CodeUnits":
            failures.append("columnKind not declared")

        results_by_id = {
            r.get("partialFingerprints", {}).get("sec-review/v3"): r
            for r in run["results"]
        }
        expected_ids = {
            "SR-aaaa000001", "SR-bbbb000002", "SR-cccc000003",
            "SR-dddd000004", "SR-eeee000005",
        }
        if set(results_by_id) != expected_ids:
            failures.append(f"result ids mismatch: {sorted(results_by_id)}")
        if summary.get("attack_paths_not_exported") != 1:
            failures.append("attack_paths skip count not reported")

        # --- level + baselineState mapping ---
        if results_by_id["SR-aaaa000001"]["level"] != "error":
            failures.append("Critical did not map to error")
        if results_by_id["SR-cccc000003"]["level"] != "error":
            failures.append("High did not map to error")
        if results_by_id["SR-bbbb000002"]["level"] != "warning":
            failures.append("Medium did not map to warning")
        if results_by_id["SR-dddd000004"]["level"] != "note":
            failures.append("Low did not map to note")
        if results_by_id["SR-aaaa000001"].get("baselineState") != "new":
            failures.append("New did not map to baselineState 'new'")
        if results_by_id["SR-bbbb000002"].get("baselineState") != "unchanged":
            failures.append("Persisting did not map to baselineState 'unchanged'")
        resolved = results_by_id["SR-eeee000005"]
        if resolved.get("baselineState") != "absent":
            failures.append("Resolved did not map to baselineState 'absent'")
        if resolved["properties"].get("resolved_on") != "2026-10-06":
            failures.append("resolved_on not carried into properties")
        accepted = results_by_id["SR-cccc000003"]
        if accepted.get("baselineState") != "unchanged":
            failures.append("Accepted did not map to baselineState 'unchanged'")
        if accepted.get("suppressions") != [
            {"kind": "external", "status": "accepted"}
        ]:
            failures.append("Accepted did not carry an external accepted suppression")
        if accepted["properties"].get("status") != "Accepted":
            failures.append("status not preserved in properties")

        # --- locations ---
        first = results_by_id["SR-aaaa000001"]
        loc = first["locations"][0]["physicalLocation"]
        if loc["artifactLocation"]["uri"] != "app/auth.py":
            failures.append(f"uri wrong: {loc['artifactLocation']}")
        if loc["region"]["startLine"] != 61:
            failures.append("path:line did not produce startLine")
        if loc["artifactLocation"].get("uriBaseId") != "SRCROOT":
            failures.append("--repo did not tag locations with uriBaseId")
        base = run["originalUriBaseIds"]["SRCROOT"]["uri"]
        if not base.startswith("file:///"):
            failures.append(f"SRCROOT is not a file URI: {base}")
        related = first.get("relatedLocations", [])
        if len(related) != 2:
            failures.append(f"expected 2 relatedLocations, got {len(related)}")
        else:
            ranged = related[0]["physicalLocation"].get("region", {})
            if ranged.get("startLine") != 52 or ranged.get("endLine") != 54:
                failures.append("path:start-end did not produce a line range")
            keyed = related[1]["physicalLocation"]
            if keyed["artifactLocation"]["uri"] != "config/app.json":
                failures.append("path#key did not strip the key anchor")
            if "region" in keyed:
                failures.append("path#key should degrade to artifact-only")

        # --- CWE taxa ---
        taxonomies = run.get("taxonomies", [])
        if not taxonomies or taxonomies[0]["name"] != "CWE":
            failures.append("CWE taxonomy not declared on the run")
        elif [t["id"] for t in taxonomies[0]["taxa"]] != ["CWE-639"]:
            failures.append("CWE taxa wrong")
        rule = rules["caller-controlled-entitlement"]
        if "external/cwe/cwe-639" not in rule["properties"]["tags"]:
            failures.append("rule missing external/cwe tag")
        if not rule.get("relationships"):
            failures.append("rule missing CWE relationships")
        if first.get("taxa", [{}])[0].get("id") != "CWE-639":
            failures.append("result missing CWE taxa reference")

    # --- error paths ---
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--findings", str(tmp / "nope.json"),
             "--out", str(tmp / "o.sarif")],
            capture_output=True, text=True,
        )
        if proc.returncode != 2:
            failures.append(f"missing findings.json should exit 2, got {proc.returncode}")
        bad = tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--findings", str(bad),
             "--out", str(tmp / "o.sarif")],
            capture_output=True, text=True,
        )
        if proc.returncode != 2:
            failures.append(f"malformed findings.json should exit 2, got {proc.returncode}")

    return _report(failures)


def _report(failures: list) -> int:
    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_export_sarif.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
