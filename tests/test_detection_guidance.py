#!/usr/bin/env python3
"""Regression test for the detection-guidance floor in the Findings Register.

Ticket: detection-signal guidance is prose-level only -- no findings-schema
field. The mechanical seam that exists is the register table's cell presence:
a finding whose `Mitigation` cell is empty cannot carry the required detection
clause (a concrete detection signal, or an explicit "no detection surface
applies" with justification -- see references/evidence-rules.md "Detection
guidance"). Whether the clause that *is* present names a real, grounded signal
is judgment work for report-qa-subagent, not a regex -- the same split
Phase 9 drew for every other prose-quality rule.

Asserts:

1. A register row with an empty `Mitigation` cell produces a warning that
   names the cell and the detection-guidance rule.
2. A register row with a populated `Mitigation` cell produces no such
   warning -- presence is all this check polices; content is the QA audit's.

Usage
-----
    python tests/test_detection_guidance.py
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import finalize_report as fr
import validate_report as vr


HEADER = "| " + " | ".join(vr.EXPECTED_COLUMNS) + " |"
SEPARATOR = "|" + "---|" * len(vr.EXPECTED_COLUMNS)


def _row(mitigation_cell: str) -> str:
    return (
        "| SR-a3f81b2c04 | New | Order API | API1:2023 | missing-tenant-predicate | "
        "other_tenant | **Order lookup accepts caller-supplied ID with no tenant predicate.** | "
        "The order detail route selects by id alone with no tenant or ownership check. | "
        "`src/api/orders.ts:118` | High | High | **Critical** | "
        f"{mitigation_cell} | S |"
    )


def _warnings_for(row: str) -> list[str]:
    rep = vr.Report("\n".join([HEADER, SEPARATOR, row]))
    rep.check_findings_table()
    return rep.warnings


def main() -> int:
    failures = []

    # --- 1. empty Mitigation cell is flagged with the detection-guidance rule ---
    warnings = _warnings_for(_row(""))
    mitigation_warnings = [w for w in warnings if "Mitigation" in w]
    if not mitigation_warnings:
        failures.append(
            "case 1: expected a warning for an empty 'Mitigation' cell, got "
            f"{warnings}"
        )
    elif not any("detection" in w.lower() for w in mitigation_warnings):
        failures.append(
            "case 1: 'Mitigation' warning does not reference the detection-"
            f"guidance rule, got {mitigation_warnings}"
        )

    # --- 2. populated Mitigation cell: no presence warning ---
    warnings = _warnings_for(
        _row("Add the tenant predicate; the audit log alerts on cross-tenant reads")
    )
    mitigation_warnings = [w for w in warnings if "Mitigation" in w]
    if mitigation_warnings:
        failures.append(
            "case 2: expected no 'Mitigation' warning for a populated cell, "
            f"got {mitigation_warnings}"
        )

    # --- 3. schema detection field wins over prose; roll-up splits provenance ---
    import json

    def _finding(detection=None, mitigation_text="Add the tenant predicate"):
        f = {"id": "SR-x", "mitigation": {"recommendation": mitigation_text}}
        if detection is not None:
            f["detection"] = detection
        return f

    findings_doc = {"findings": [
        # schema-declared signal (prose would classify silent)
        _finding({"status": "names-signal", "signal": "audit.ts:88 tenant_mismatch"},
                 mitigation_text="Add the predicate"),
        # schema-declared none (prose would classify names-signal)
        _finding({"status": "declares-none-applicable",
                  "justification": "build-time pin, no runtime observable"},
                 mitigation_text="alert on the audit log when it fires"),
        # no field: prose fallback -> names-signal
        _finding(mitigation_text="The audit log alerts on cross-tenant reads"),
        # no field: prose fallback -> declares-none
        _finding(mitigation_text="No detection surface applies — build-time only"),
        # no field: prose fallback -> silent
        _finding(mitigation_text="Add the tenant predicate to the query"),
    ]}
    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / "findings.json"
        fp.write_text(json.dumps(findings_doc), encoding="utf-8")
        rollup = fr._detection_rollup(fp)

    expected = {
        "total": 5, "schema_total": 2,
        "schema_names_signal": 1, "schema_declares_none": 1,
        "heur_total": 3,
        "heur_names_signal": 1, "heur_declares_none": 1, "heur_silent": 1,
    }
    for key, want in expected.items():
        if rollup.get(key) != want:
            failures.append(f"case 3: rollup[{key}]={rollup.get(key)!r}, expected {want!r} (rollup={rollup})")
            break

    # --- 4. findings-schema.json declares the optional detection object ---
    schema = json.loads(
        (Path(__file__).resolve().parents[1] / "plugin" / "references" /
         "findings-schema.json").read_text(encoding="utf-8"))
    det = schema["properties"]["findings"]["items"]["properties"].get("detection")
    if not isinstance(det, dict):
        failures.append("case 4: findings-schema.json has no 'detection' property")
    else:
        statuses = det.get("properties", {}).get("status", {}).get("enum", [])
        if sorted(statuses) != ["declares-none-applicable", "names-signal"]:
            failures.append(f"case 4: detection.status enum wrong: {statuses}")
        if "status" not in det.get("required", []):
            failures.append("case 4: detection.status must be required inside the object")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_detection_guidance.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
