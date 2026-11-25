#!/usr/bin/env python3
"""Regression tests for the OUT-22 quality gates (plugin-qa-improvement CR).

Covers the mechanical layer added for the seven gap archetypes:

1. validate_report.py recomputes the *whole* 3x3 risk matrix -- a
   Medium x Medium rated High is an error now, not only the Critical corner.
2. check_control_assurance: 'enforced' without a verified falsification
   record is an error; control/finding evidence overlap is a warning.
3. check_flow_checklists: a security-category flow missing any of the eight
   property dispositions is an error; 'not-checked' without a reason is an
   error; a fully dispositioned flow passes.
4. check_sweep_disposition: absent sweep records warn, 'not-swept' without a
   reason warns.
5. check_actor_consistency.check: external actor across an enforced
   boundary is flagged; a tenant defect class missing 'other_tenant' is
   flagged; a consistent finding is clean.
6. extract_citation_quotes.extract: resolved, unresolved, and repo-escaping
   references are distinguished.
7. qa_consolidate_findings._validate_rejected_attack_paths: a rejected chain
   without constituent_defects accounting fails; a fully dispositioned one
   passes; a 'finding' disposition must resolve to a surviving ID.

Usage
-----
    python tests/test_quality_gates.py
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import check_actor_consistency as cac
import extract_citation_quotes as ecq
import qa_consolidate_findings as qcf
import seed_controls_actors as sca
import validate_report as vr

HEADER = "| " + " | ".join(vr.EXPECTED_COLUMNS) + " |"
SEPARATOR = "|" + "---|" * len(vr.EXPECTED_COLUMNS)


def _register_row(fid: str, lik: str, imp: str, risk: str) -> str:
    return (
        f"| {fid} | New | svc | A01:2025 | missing-tenant-predicate | "
        f"other_tenant | **A title.** | Some narrative text that is not the "
        f"title. | `src/x.py:1` | {lik} | {imp} | **{risk}** | Fix it | S |"
    )


def _rep_with_row(row: str) -> vr.Report:
    return vr.Report("\n".join([HEADER, SEPARATOR, row]))


def main() -> int:
    failures = []

    # ---- 1. full matrix recompute ----
    rep = _rep_with_row(_register_row("SR-aaaa1111", "Medium", "Medium", "High"))
    rep.check_findings_table()
    if not any("matrix" in e for e in rep.errors):
        failures.append(
            f"case 1a: Medium x Medium rated High should error, got {rep.errors}")

    rep = _rep_with_row(_register_row("SR-aaaa1111", "Medium", "Medium", "Medium"))
    rep.check_findings_table()
    if any("matrix" in e for e in rep.errors):
        failures.append(
            f"case 1b: Medium x Medium rated Medium should not error, got {rep.errors}")

    rep = _rep_with_row(_register_row("SR-aaaa1111", "Low", "High", "Critical"))
    rep.check_findings_table()
    if not any("matrix" in e for e in rep.errors):
        failures.append(
            f"case 1c: Low x High rated Critical should error (expected Medium), "
            f"got {rep.errors}")

    # ---- 2. control assurance ----
    graph_no_fals = {
        "controls": [{
            "id": "ctl-1", "name": "JWT validation", "kind": "authn",
            "status": "enforced", "evidence": ["src/auth.py:10"],
            "enforces_edges": [],
        }],
    }
    rep = vr.Report("x")
    vr.check_control_assurance(graph_no_fals, {"findings": []}, rep)
    if not any("enforced" in e and "falsification" in e for e in rep.errors):
        failures.append(
            f"case 2a: enforced without falsification should error, got {rep.errors}")

    graph_ok = {
        "controls": [{
            "id": "ctl-1", "name": "JWT validation", "kind": "authn",
            "status": "enforced", "evidence": ["src/auth.py:10"],
            "enforces_edges": [],
            "falsification": {
                "attempt": "forged signature", "result": "verified",
                "evidence": ["src/auth.py:14"],
            },
        }],
    }
    rep = vr.Report("x")
    vr.check_control_assurance(graph_ok, {"findings": []}, rep)
    if rep.errors:
        failures.append(
            f"case 2b: enforced with verified falsification should pass, got {rep.errors}")

    # Control/finding evidence overlap -> warning (G7)
    graph_overlap = {
        "controls": [{
            "id": "ctl-1", "name": "JWT validation", "kind": "authn",
            "status": "enforced", "evidence": ["src/auth.py:10"],
            "enforces_edges": [],
            "falsification": {
                "attempt": "forged signature", "result": "verified",
                "evidence": ["src/auth.py:14"],
            },
        }],
    }
    findings_overlap = {"findings": [{
        "id": "SR-x", "evidence": [{"reference": "src/auth.py:10"}],
    }]}
    rep = vr.Report("x")
    vr.check_control_assurance(graph_overlap, findings_overlap, rep)
    if not any("overlap" in w for w in rep.warnings):
        failures.append(
            f"case 2c: control/finding evidence overlap should warn, got {rep.warnings}")

    # ---- 3. flow checklist completeness ----
    discovery = {"flows": [{
        "flow_id": "F1", "category": "Authentication",
        "source": "a", "destination": "b", "protocol": "https",
        "data_class": "credentials", "boundaries": [],
    }]}
    rep = vr.Report("x")
    vr.check_flow_checklists(discovery, {"flow_checks": []}, rep)
    if not any("flow_checks" in e and "F1" in e for e in rep.errors):
        failures.append(
            f"case 3a: security flow with no check rows should error, got {rep.errors}")

    all_rows = [
        {"flow_id": "F1", "property": p, "disposition": "verified",
         "evidence": "src/x.py:1"}
        for p in vr.FLOW_CHECK_PROPERTIES
    ]
    rep = vr.Report("x")
    vr.check_flow_checklists(discovery, {"flow_checks": all_rows}, rep)
    if rep.errors:
        failures.append(
            f"case 3b: fully dispositioned flow should pass, got {rep.errors}")

    bad_rows = all_rows[:-1] + [{
        "flow_id": "F1", "property": vr.FLOW_CHECK_PROPERTIES[-1],
        "disposition": "not-checked",
    }]
    rep = vr.Report("x")
    vr.check_flow_checklists(discovery, {"flow_checks": bad_rows}, rep)
    if not any("reason" in e for e in rep.errors):
        failures.append(
            f"case 3c: 'not-checked' without reason should error, got {rep.errors}")

    # Non-security category needs no rows.
    discovery_calm = {"flows": [{
        "flow_id": "F9", "category": "internal-batch",
        "source": "a", "destination": "b",
    }]}
    rep = vr.Report("x")
    vr.check_flow_checklists(discovery_calm, {"flow_checks": []}, rep)
    if rep.errors:
        failures.append(
            f"case 3d: non-security flow needs no rows, got {rep.errors}")

    # ---- 4. sweep disposition ----
    rep = vr.Report("x")
    vr.check_sweep_disposition({"sweep_disposition": []}, {"findings": []}, rep)
    if not any("sweep_disposition" in w for w in rep.warnings):
        failures.append(
            f"case 4a: absent sweep_disposition should warn, got {rep.warnings}")

    rep = vr.Report("x")
    vr.check_sweep_disposition(
        {"sweep_disposition": [{"family": "toctou", "disposition": "not-swept"}]},
        {"findings": []}, rep)
    if not any("not-swept" in w and "reason" in w for w in rep.warnings):
        failures.append(
            f"case 4b: 'not-swept' without reason should warn, got {rep.warnings}")

    rep = vr.Report("x")
    vr.check_sweep_disposition(
        {"sweep_disposition": [{"family": "toctou", "disposition": "none"}]},
        {"findings": []}, rep)
    if rep.warnings or rep.errors:
        failures.append(
            f"case 4c: honest 'none' record should be clean, got "
            f"{rep.warnings + rep.errors}")

    # ---- 5. actor consistency ----
    graph = {"edges": [{
        "from": "public", "to": "api", "kind": "https",
        "crosses_boundary": True, "boundary_class": "enforced",
    }]}
    findings = {"findings": [{
        "id": "SR-1", "reachable_by": ["anon_internet"],
        "rationale": {"graph_edge": "public->api:https"},
        "defect_class": "missing-input-validation",
    }]}
    conflicts = cac.check(findings, graph)
    kinds = {c["kind"] for c in conflicts}
    if "actor-across-enforced-boundary" not in kinds:
        failures.append(
            f"case 5a: anon_internet across enforced boundary should flag, got {conflicts}")

    findings2 = {"findings": [{
        "id": "SR-2", "reachable_by": ["tenant_user"],
        "defect_class": "cross-tenant-access",
        "rationale": {},
    }]}
    conflicts = cac.check(findings2, {"edges": []})
    if not any(c["kind"] == "tenant-defect-missing-other_tenant" for c in conflicts):
        failures.append(
            f"case 5b: tenant defect missing other_tenant should flag, got {conflicts}")

    findings3 = {"findings": [{
        "id": "SR-3", "reachable_by": ["anon_internet"],
        "rationale": {"graph_edge": "public->api:https"},
        "defect_class": "missing-input-validation",
    }]}
    clean_graph = {"edges": [{
        "from": "public", "to": "api", "kind": "https",
        "crosses_boundary": True, "boundary_class": "absent",
    }]}
    conflicts = cac.check(findings3, clean_graph)
    if conflicts:
        failures.append(
            f"case 5c: absent-boundary + external actor is consistent, got {conflicts}")

    # ---- 6. citation quotes ----
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "src").mkdir()
        (repo / "src" / "a.py").write_text(
            "\n".join(f"line {n}" for n in range(1, 60)) + "\n")
        findings_doc = {"findings": [{
            "id": "SR-1",
            "evidence": [
                {"reference": "src/a.py:5-8"},
                {"reference": "src/missing.py:1"},
                {"reference": "../outside.py:1"},
            ],
        }]}
        quotes = ecq.extract(findings_doc, repo, max_lines=40)
        by_ref = {q["reference"]: q for q in quotes}
        q_ok = by_ref.get("src/a.py:5-8")
        if not (q_ok and q_ok["resolved"] and "5: line 5" in q_ok["quote"]):
            failures.append(f"case 6a: resolvable ref should carry its quote, got {q_ok}")
        if by_ref.get("src/missing.py:1", {}).get("resolved"):
            failures.append("case 6b: missing file must be recorded unresolved")
        esc = by_ref.get("../outside.py:1", {})
        if esc.get("resolved") or "escapes" not in str(esc.get("quote")):
            failures.append(f"case 6c: escaping path must not resolve, got {esc}")

    # ---- 7. rejected attack-path constituent accounting ----
    err = qcf._validate_rejected_attack_paths(
        [{"summary": "a -> b -> c"}], {}, {"SR-1"})
    if err is None:
        failures.append("case 7a: rejected path without constituent_defects must fail")

    err = qcf._validate_rejected_attack_paths(
        [{"summary": "a -> b", "constituent_defects": [
            {"disposition": "finding", "finding_id": "SR-PENDING-x"},
            {"disposition": "not_a_defect", "reason": "test fixture only"},
        ]}],
        {"SR-PENDING-x": "SR-1"}, {"SR-1"})
    if err is not None:
        failures.append(f"case 7b: fully dispositioned path should pass, got {err}")

    err = qcf._validate_rejected_attack_paths(
        [{"summary": "a -> b", "constituent_defects": [
            {"disposition": "finding", "finding_id": "SR-PENDING-ghost"},
        ]}],
        {}, {"SR-1"})
    if err is None or "surviving register" not in err:
        failures.append(
            f"case 7c: 'finding' disposition must resolve to a surviving id, got {err}")

    err = qcf._validate_rejected_attack_paths(
        [{"summary": "a -> b", "constituent_defects": [
            {"disposition": "not_a_defect"},
        ]}],
        {}, {"SR-1"})
    if err is None or "reason" not in err:
        failures.append(
            f"case 7d: 'not_a_defect' without reason must fail, got {err}")

    # ---- 8. seeder applies the same falsification cap ----
    # An 'enforced' boundary class must not seed an 'enforced' control
    # without a verified falsification record -- presence is 'unverified'.
    dfd = {"flows": [{
        "source": "api", "destination": "db", "category": "api-consumption-crud",
        "boundaries": [{
            "class": "enforced",
            "control": {"name": "row-level security"},
            "evidence": ["db/rls.sql:1"],
        }],
    }]}
    seeded = sca._seed_controls_from_dfd(
        {"nodes": [{"id": "api"}, {"id": "db"}], "edges": []}, dfd)
    if not seeded or seeded[0]["status"] != "unverified":
        failures.append(
            f"case 8a: enforced boundary without falsification must seed "
            f"'unverified', got {[c.get('status') for c in seeded]}")

    dfd["flows"][0]["boundaries"][0]["control"] = {
        "name": "row-level security",
        "guarantee": "cross-tenant rows are invisible",
        "falsification": {
            "attempt": "queried other tenant's rows",
            "result": "verified",
            "evidence": ["db/rls.sql:4"],
        },
    }
    seeded = sca._seed_controls_from_dfd(
        {"nodes": [{"id": "api"}, {"id": "db"}], "edges": []}, dfd)
    if not seeded or seeded[0]["status"] != "enforced":
        failures.append(
            f"case 8b: verified falsification keeps 'enforced', got "
            f"{[c.get('status') for c in seeded]}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("test_quality_gates.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
