#!/usr/bin/env python3
"""Regression tests for the ticket-#102 attack_paths[] card-fields contract.

Spec #88 item 4 (P5) extends the attack-path record with five card fields:

- ``preconditions[]`` -- what must hold for the chain to be viable.
- ``attack_technique`` -- ``{framework, id, name?}`` technique reference
  drawn from the bundled ATT&CK/ATLAS corpus (never an invented id).
- ``risk_rating`` -- on the path AND on each ``steps[]`` entry (the
  step-4 rule-8 judgment now has a home in the register).
- ``detection`` -- ``{description, at_step_finding_id?}`` detection point.
- ``default_deployed`` -- populated MECHANICALLY from the
  deployable-unit signal (ticket #98's ``default_deployed`` on
  arch-graph deployable nodes) where the chain's terminal asset resolves
  to a deployable; never agent-judged where the signal exists.

Asserts:

1. ``findings-schema.json`` declares every new field under
   ``additionalProperties: false``.
2. ``report_integrity.attack_path_default_deployed`` resolves the
   terminal asset's ``stored_in[]`` to deployable-node signals: direct
   deployable, via ``deployable_unit``, any-holder semantics, and the
   no-signal cases (null/dangling terminal, non-deployable holders).
3. ``qa_consolidate_findings.py`` fills ``default_deployed`` from the
   signal (overwriting an agent-authored value) and preserves an
   agent-authored value only where no signal resolves; it also remaps
   ``detection.at_step_finding_id`` through the pending-id map.
4. ``findings_state.py`` remaps ``detection.at_step_finding_id`` from
   the pending placeholder to the final ``SR-`` id, same as
   ``cheapest_break.step_finding_id``.
5. ``validate_report.py::check_attack_paths_integrity`` rejects
   malformed values (non-list preconditions, bad rating, technique id
   outside the bundled corpus, malformed detection, non-boolean
   ``default_deployed``) and errors when ``default_deployed``
   contradicts or omits a resolvable deployable signal.

Usage
-----
    python tests/test_attack_path_card_fields.py
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import qa_consolidate_findings as qc  # noqa: E402
import report_integrity  # noqa: E402
import validate_report as vr  # noqa: E402

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
FINDINGS_STATE = SCRIPTS_DIR / "findings_state.py"
FINDINGS_SCHEMA = (
    Path(__file__).resolve().parents[1]
    / "plugin" / "references" / "findings-schema.json"
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

def _finding(fid: str = "SR-PENDING-aaaa1111") -> dict:
    return {
        "id": fid,
        "title": "Example finding used by the card-fields tests",
        "component": "ExampleComponent",
        "defect_class": "missing-tenant-predicate",
        "categories": [{"framework": "OWASP-WEB", "id": "A01:2025"}],
        "description": "An example finding used only to exercise attack-path "
                       "card-field mechanics.",
        "evidence": [{"reference": "src/app.py:10"}],
        "reachable_by": ["tenant_user"],
        "likelihood": "Medium",
        "impact": "Medium",
        "risk_rating": "Medium",
        "rationale": {
            "likelihood": "A tenant user reaches this path directly.",
            "impact": "Exposes tenant-scoped data to another tenant.",
            "asset_id": None,
        },
        "mitigation": {"recommendation": "Add the missing tenant predicate."},
        "effort": "S",
        "status": "New",
    }


def _attack_path(**overrides) -> dict:
    ap = {
        "id": "AP-PENDING-test01",
        "actor": "tenant_user",
        "steps": [
            {"finding_id": "SR-PENDING-aaaa1111",
             "description": "Reaches the unscoped query path."},
        ],
        "terminal_asset_id": "asset:data",
        "terminal_data_class": None,
        "blast_radius": {"description": "Every tenant's records are exposed."},
        "cheapest_break": {
            "step_finding_id": "SR-PENDING-aaaa1111",
            "recommendation": "Adding the predicate breaks the whole chain.",
        },
        "confirmed": True,
    }
    ap.update(overrides)
    return ap


def _graph() -> dict:
    """arch-graph with an asset stored in two deployables (one off by
    default) plus a non-deployable holder."""
    return {
        "nodes": [
            {"id": "svc/api", "kind": "deployable", "name": "api",
             "evidence": ["compose.yml:5"], "confidence": "confirmed",
             "default_deployed": True},
            {"id": "svc/debug", "kind": "deployable", "name": "debug",
             "evidence": ["compose.yml:20"], "confidence": "confirmed",
             "default_deployed": False},
            {"id": "svc/api/app", "kind": "component", "name": "app",
             "evidence": ["svc/api/app.py:1"], "confidence": "confirmed",
             "deployable_unit": "svc/api"},
            {"id": "svc/debug/app", "kind": "component", "name": "dbg",
             "evidence": ["svc/debug/app.py:1"], "confidence": "confirmed",
             "deployable_unit": "svc/debug"},
            {"id": "datastore:compose:c.yml:pg", "kind": "data_store",
             "name": "pg", "evidence": ["c.yml:30"],
             "confidence": "confirmed"},
        ],
        "edges": [],
        "assets": [
            {"id": "asset:on", "name": "on-by-default data",
             "data_classes": ["pii"], "worst_case": "x",
             "stored_in": ["svc/api"], "source": "inferred"},
            {"id": "asset:off", "name": "off-by-default data",
             "data_classes": ["pii"], "worst_case": "x",
             "stored_in": ["svc/debug"], "source": "inferred"},
            {"id": "asset:via-component", "name": "component-held data",
             "data_classes": ["pii"], "worst_case": "x",
             "stored_in": ["svc/debug/app"], "source": "inferred"},
            {"id": "asset:mixed", "name": "mixed-holder data",
             "data_classes": ["pii"], "worst_case": "x",
             "stored_in": ["svc/api", "svc/debug"], "source": "inferred"},
            {"id": "asset:nosig", "name": "data-store-held data",
             "data_classes": ["pii"], "worst_case": "x",
             "stored_in": ["datastore:compose:c.yml:pg"],
             "source": "inferred"},
        ],
    }


# ---------------------------------------------------------------------------
# 1. schema contract
# ---------------------------------------------------------------------------

def test_schema_declares_card_fields() -> list[str]:
    failures = []
    schema = json.loads(FINDINGS_SCHEMA.read_text(encoding="utf-8"))
    ap_items = schema["properties"]["attack_paths"]["items"]
    if ap_items.get("additionalProperties") is not False:
        failures.append("attack_paths[] lost additionalProperties:false")
    props = ap_items["properties"]
    for field in ("preconditions", "attack_technique", "risk_rating",
                  "detection", "default_deployed"):
        if field not in props:
            failures.append(f"attack_paths[] schema missing '{field}'")
    if "preconditions" in props:
        pre = props["preconditions"]
        if pre.get("type") != "array" or \
                not isinstance(pre.get("items"), dict):
            failures.append("preconditions must be an array of strings")
    if "attack_technique" in props:
        tech = props["attack_technique"]
        req = tech.get("required") or []
        tprops = tech.get("properties") or {}
        if tech.get("type") != "object" or "framework" not in req \
                or "id" not in req:
            failures.append(
                "attack_technique must be an object requiring "
                "framework + id")
        if tprops.get("framework", {}).get("enum") != [
                "MITRE-ATTACK", "MITRE-ATLAS"]:
            failures.append(
                "attack_technique.framework must be the two technique "
                "frameworks")
    if "risk_rating" in props:
        if props["risk_rating"].get("enum") != [
                "Low", "Medium", "High", "Critical"]:
            failures.append("path risk_rating must use the findings enum")
    step_props = props["steps"]["items"]["properties"]
    if step_props.get("risk_rating", {}).get("enum") != [
            "Low", "Medium", "High", "Critical"]:
        failures.append("steps[].risk_rating must use the findings enum")
    if "detection" in props:
        det = props["detection"]
        if det.get("type") != "object" or "description" not in \
                (det.get("required") or []):
            failures.append(
                "detection must be an object requiring description")
        if "at_step_finding_id" not in (det.get("properties") or {}):
            failures.append("detection.at_step_finding_id missing")
    if "default_deployed" in props:
        if props["default_deployed"].get("type") != ["boolean", "null"]:
            failures.append("default_deployed must be boolean|null")
    return failures


# ---------------------------------------------------------------------------
# 2. report_integrity.attack_path_default_deployed
# ---------------------------------------------------------------------------

def test_default_deployed_signal_resolution() -> list[str]:
    failures = []
    graph = _graph()
    cases = [
        ("asset:on", True, "deployable holder, on by default"),
        ("asset:off", False, "deployable holder, off by default"),
        ("asset:via-component", False,
         "component holder folds to its off-by-default unit"),
        ("asset:mixed", True,
         "any holder on by default means the destination is live"),
        ("asset:nosig", None, "data-store holder carries no signal"),
        (None, None, "null terminal carries no signal"),
        ("asset:ghost", None, "dangling terminal carries no signal"),
    ]
    for terminal, expected, label in cases:
        ap = _attack_path(terminal_asset_id=terminal,
                          terminal_data_class="PII" if terminal is None
                          else None)
        got = report_integrity.attack_path_default_deployed(ap, graph)
        if got != expected:
            failures.append(f"{label}: expected {expected}, got {got}")
    # No graph at all -> no signal, never a crash or a guessed default.
    if report_integrity.attack_path_default_deployed(
            _attack_path(), None) is not None:
        failures.append("None graph must yield no signal")
    return failures


# ---------------------------------------------------------------------------
# 3. qa_consolidate_findings -- mechanical fill + detection remap
# ---------------------------------------------------------------------------

def _run_consolidate(tmp: Path, decisions: dict, graph: dict) -> dict:
    agg = tmp / "agg.json"
    agg.write_text(json.dumps({"findings": [_finding()]}), encoding="utf-8")
    graph_path = tmp / "graph.json"
    graph_path.write_text(json.dumps(graph), encoding="utf-8")
    dec = tmp / "decisions.json"
    dec.write_text(json.dumps(decisions), encoding="utf-8")
    out = tmp / "out.json"
    rc = qc.main(["--findings-aggregated", str(agg),
                  "--arch-graph", str(graph_path),
                  "--work-dir", str(tmp),
                  "--qa-decisions", str(dec),
                  "--out-findings", str(out)])
    assert rc == 0, f"qa_consolidate_findings exited {rc}"
    return json.loads(out.read_text(encoding="utf-8"))


def test_consolidate_populates_default_deployed() -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        # Signal exists and QA authored the wrong value -> mechanical wins.
        data = _run_consolidate(Path(td), {
            "attack_paths": [_attack_path(
                terminal_asset_id="asset:off", default_deployed=True)],
        }, _graph())
        ap = data["attack_paths"][0]
        if ap.get("default_deployed") is not False:
            failures.append(
                f"off-by-default terminal must overwrite the authored "
                f"value: {ap.get('default_deployed')!r}")
    with tempfile.TemporaryDirectory() as td:
        # No signal -> agent-judged value is preserved.
        data = _run_consolidate(Path(td), {
            "attack_paths": [_attack_path(
                terminal_asset_id="asset:nosig", default_deployed=True)],
        }, _graph())
        ap = data["attack_paths"][0]
        if ap.get("default_deployed") is not True:
            failures.append(
                f"no-signal terminal must keep the authored value: "
                f"{ap.get('default_deployed')!r}")
    with tempfile.TemporaryDirectory() as td:
        # No signal and no authored value -> field stays absent, never
        # fabricated.
        data = _run_consolidate(Path(td), {
            "attack_paths": [_attack_path(terminal_asset_id="asset:nosig")],
        }, _graph())
        if "default_deployed" in data["attack_paths"][0]:
            failures.append("absent signal must not fabricate the field")
    return failures


def test_consolidate_remaps_detection_step_ref() -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        data = _run_consolidate(tmp, {
            "attack_paths": [_attack_path(detection={
                "description": "Alert on unscoped reads at the query layer.",
                "at_step_finding_id": "SR-PENDING-aaaa1111",
            })],
        }, _graph())
        det = data["attack_paths"][0].get("detection") or {}
        final_id = data["findings"][0]["id"]
        if det.get("at_step_finding_id") != final_id:
            failures.append(
                f"detection.at_step_finding_id not remapped to the "
                f"surviving id: {det.get('at_step_finding_id')!r} "
                f"!= {final_id!r}")
    return failures


# ---------------------------------------------------------------------------
# 4. findings_state -- detection.at_step_finding_id pending -> final remap
# ---------------------------------------------------------------------------

def test_findings_state_remaps_detection_step_ref() -> list[str]:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        findings_path = tmp / "findings.json"
        findings_path.write_text(json.dumps({
            "schema_version": "3.0",
            "findings": [_finding()],
            "attack_paths": [_attack_path(detection={
                "description": "Alert on unscoped reads at the query layer.",
                "at_step_finding_id": "SR-PENDING-aaaa1111",
            })],
        }), encoding="utf-8")
        out = tmp / "final.json"
        proc = subprocess.run(
            [sys.executable, str(FINDINGS_STATE),
             "--findings", str(findings_path),
             "--out", str(out),
             "--review-date", "2026-01-01"],
            capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        data = json.loads(out.read_text(encoding="utf-8"))
        final_id = data["findings"][0]["id"]
        det = data["attack_paths"][0].get("detection") or {}
        if det.get("at_step_finding_id") != final_id:
            failures.append(
                f"detection.at_step_finding_id stayed pending: "
                f"{det.get('at_step_finding_id')!r} != {final_id!r}")
        cb = data["attack_paths"][0]["cheapest_break"]["step_finding_id"]
        if cb != final_id:
            failures.append(
                f"cheapest_break remap regressed: {cb!r} != {final_id!r}")
    return failures


# ---------------------------------------------------------------------------
# 5. check_attack_paths_integrity -- malformed-value rejection
# ---------------------------------------------------------------------------

def _check(ap: dict, graph: dict | None = None) -> list[str]:
    rep = vr.Report("x")
    vr.check_attack_paths_integrity(
        {"findings": [{"id": "SR-aaaa111111"}],
         "attack_paths": [ap]},
        graph, rep)
    return rep.errors


def _valid_path(**overrides) -> dict:
    ap = _attack_path(id="AP-972e20b686")
    for step in ap["steps"]:
        step["finding_id"] = "SR-aaaa111111"
    ap["cheapest_break"]["step_finding_id"] = "SR-aaaa111111"
    ap.update(overrides)
    return ap


def test_validator_rejects_malformed_card_fields() -> list[str]:
    failures = []
    base = _valid_path()

    # -- valid fully populated record stays clean -----------------------
    full = _valid_path(
        preconditions=["the debug profile is enabled"],
        attack_technique={"framework": "MITRE-ATTACK", "id": "T1190",
                          "name": "Exploit Public-Facing Application"},
        risk_rating="High",
        detection={"description": "Alert on unscoped reads at the query.",
                   "at_step_finding_id": "SR-aaaa111111"},
        default_deployed=None,
    )
    full["steps"][0]["risk_rating"] = "Medium"
    errors = _check(full)
    if errors:
        failures.append(f"fully populated valid path errored: {errors}")

    # -- preconditions ----------------------------------------------------
    errors = _check(_valid_path(preconditions="not a list"))
    if not any("preconditions" in e for e in errors):
        failures.append(f"non-list preconditions not flagged: {errors}")
    errors = _check(_valid_path(preconditions=["ok condition", 42]))
    if not any("preconditions" in e for e in errors):
        failures.append(f"non-string precondition item not flagged: {errors}")
    errors = _check(_valid_path(preconditions=["cond A", "cond B"]))
    if errors:
        failures.append(f"valid preconditions errored: {errors}")

    # -- attack_technique -------------------------------------------------
    errors = _check(_valid_path(attack_technique="T1190"))
    if not any("attack_technique" in e for e in errors):
        failures.append(f"non-object attack_technique not flagged: {errors}")
    errors = _check(_valid_path(
        attack_technique={"framework": "OWASP-WEB", "id": "T1190"}))
    if not any("attack_technique" in e for e in errors):
        failures.append(f"non-technique framework not flagged: {errors}")
    errors = _check(_valid_path(
        attack_technique={"framework": "MITRE-ATTACK", "id": "TA0006"}))
    if not any("attack_technique" in e for e in errors):
        failures.append(f"tactic id as technique not flagged: {errors}")
    errors = _check(_valid_path(
        attack_technique={"framework": "MITRE-ATTACK", "id": "T9999"}))
    if not any("T9999" in e for e in errors):
        failures.append(f"invented technique id not flagged: {errors}")
    errors = _check(_valid_path(
        attack_technique={"framework": "MITRE-ATLAS", "id": "AML.T0051"}))
    if errors:
        failures.append(f"valid ATLAS technique errored: {errors}")

    # -- ratings ------------------------------------------------------------
    errors = _check(_valid_path(risk_rating="Severe"))
    if not any("risk_rating" in e for e in errors):
        failures.append(f"bad path rating not flagged: {errors}")
    bad_step = _valid_path()
    bad_step["steps"][0]["risk_rating"] = "Severe"
    errors = _check(bad_step)
    if not any("risk_rating" in e for e in errors):
        failures.append(f"bad step rating not flagged: {errors}")

    # -- detection -----------------------------------------------------------
    errors = _check(_valid_path(detection="alert on reads"))
    if not any("detection" in e for e in errors):
        failures.append(f"non-object detection not flagged: {errors}")
    errors = _check(_valid_path(detection={"at_step_finding_id":
                                         "SR-aaaa111111"}))
    if not any("detection" in e for e in errors):
        failures.append(f"description-less detection not flagged: {errors}")
    errors = _check(_valid_path(detection={
        "description": "Alert on unscoped reads at the query layer.",
        "at_step_finding_id": "SR-ghost99999"}))
    if not any("at_step_finding_id" in e for e in errors):
        failures.append(
            f"dangling detection step ref not flagged: {errors}")
    errors = _check(_valid_path(detection={
        "description": "Alert on unscoped reads at the query layer."}))
    if errors:
        failures.append(f"valid detection errored: {errors}")

    # -- default_deployed -----------------------------------------------------
    errors = _check(_valid_path(default_deployed="yes"))
    if not any("default_deployed" in e for e in errors):
        failures.append(f"non-boolean default_deployed not flagged: {errors}")
    errors = _check(_valid_path(default_deployed=None))
    if errors:
        failures.append(f"null default_deployed errored: {errors}")
    return failures


def test_validator_cross_checks_default_deployed_signal() -> list[str]:
    failures = []
    graph = _graph()

    def run(ap):
        rep = vr.Report("x")
        vr.check_attack_paths_integrity(
            {"findings": [{"id": "SR-aaaa111111"}], "attack_paths": [ap]},
            graph, rep)
        return rep.errors

    # field agrees with the off-by-default signal -> clean
    errors = run(_valid_path(terminal_asset_id="asset:off",
                             default_deployed=False))
    if errors:
        failures.append(f"agreeing default_deployed errored: {errors}")
    # field contradicts the signal -> error
    errors = run(_valid_path(terminal_asset_id="asset:off",
                             default_deployed=True))
    if not any("default_deployed" in e for e in errors):
        failures.append(f"contradicting default_deployed not flagged: {errors}")
    # field absent where a signal resolves -> error (the mechanical fill
    # is the contract; an absent field means the pipeline was bypassed)
    errors = run(_valid_path(terminal_asset_id="asset:off"))
    if not any("default_deployed" in e for e in errors):
        failures.append(f"missing default_deployed not flagged: {errors}")
    # null where a signal resolves -> same defect
    errors = run(_valid_path(terminal_asset_id="asset:off",
                             default_deployed=None))
    if not any("default_deployed" in e for e in errors):
        failures.append(f"null-over-signal not flagged: {errors}")
    # no signal -> authored value stands unchallenged
    errors = run(_valid_path(terminal_asset_id="asset:nosig",
                             default_deployed=True))
    if errors:
        failures.append(f"no-signal authored value errored: {errors}")
    # no signal -> absent field is legal
    errors = run(_valid_path(terminal_asset_id="asset:nosig"))
    if errors:
        failures.append(f"no-signal absent field errored: {errors}")
    return failures


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------

def main() -> int:
    tests = [
        test_schema_declares_card_fields,
        test_default_deployed_signal_resolution,
        test_consolidate_populates_default_deployed,
        test_consolidate_remaps_detection_step_ref,
        test_findings_state_remaps_detection_step_ref,
        test_validator_rejects_malformed_card_fields,
        test_validator_cross_checks_default_deployed_signal,
    ]
    failures: list[str] = []
    for test in tests:
        try:
            failures.extend(test())
        except Exception as exc:  # noqa: BLE001 -- test harness reports, not crashes
            failures.append(f"{test.__name__} raised: {exc!r}")
    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1
    print("test_attack_path_card_fields: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
