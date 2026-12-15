#!/usr/bin/env python3
"""Regression tests for deterministic report validation and generated-count
reconciliation (ticket #71 / spec #67).

Asserts:

1. ``report_integrity.repair_text`` normalizes recoverable
   utf-8-misread-as-cp1252 mojibake (``â€``-family sequences) in place while
   leaving legitimate non-ASCII prose — accented Latin, typographic
   punctuation, CJK — byte-for-byte unchanged.
2. ``persist_subagent_output`` repairs mojibake and masks secret-shaped
   spans when persisting recovered prose ``<file>`` blocks (``.md``) —
   the subagent-output persistence boundary — while JSON ``<file>``
   artifacts stay verbatim for citation-quote fidelity.
3. ``assemble_report.normalise`` repairs mojibake at report assembly and
   ``finalize_report._repair_workdir_prose`` repairs .work prose files and
   manifest string fields before coverage fragments render — while
   ``findings-state.json`` evidence strings stay verbatim (citation-quote
   fidelity).
4. ``verify_manifest --repair`` still normalizes manifest mojibake through
   the shared helper, including sequences the old narrow signature missed.
5. ``validate_report`` fails the gate on residual mojibake anywhere in the
   report, on a duplicated canonical disclosure paragraph, on a
   trust-boundary header whose class counts / "distinct boundaries" total
   disagree with the rendered boundary table, and on a flow-count statement
   that disagrees with the rendered F<n> inventory or the manifests.
6. ``finalize_report._reconcile_trust_boundary_header`` regenerates the
   header's stated counts from the rendered boundary table deterministically.

Usage
-----
    python tests/test_report_validation_counts.py

Exit codes
----------
0   all assertions passed
1   an assertion failed
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "plugin" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import assemble_report  # noqa: E402
import finalize_report as fr  # noqa: E402
import persist_subagent_output as pso  # noqa: E402
import report_integrity as ri  # noqa: E402
import validate_report as vr  # noqa: E402


def _run(script: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / script), *args],
        capture_output=True, text=True,
    )


# ---------------------------------------------------------------------------
# Contract-conformant discovery section pair — verify_manifest.py's
# post-discovery contract checks (spec #87) require these headings/tables.
# ---------------------------------------------------------------------------

_DISCOVERY_SECTION = """## Architecture Discovery

### Component and Technology Inventory

| Component | Surface | Type and Technology | Evidence |
|---|---|---|---|
| API | public HTTP API | FastAPI | `src/main.py:1` |

### Secrets and Credentials
### Deployment and Configuration Plane
### High-level Component and Trust-boundary Diagram
### Layered Technology and Dependency Architecture
### Tenancy Model

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| db | tenant_id | none found | — |

### Data Classification and Handling
### Evidence Log — Architecture Discovery
"""

_DFD_SECTION = """## Data Flow Diagrams

### Flow Inventory by Category
### Trust-boundary Assessment
### Evidence Log — Data Flow Diagrams
"""


# ---------------------------------------------------------------------------
# 1. repair_text / MOJIBAKE_RE
# ---------------------------------------------------------------------------

def test_mojibake_repair_roundtrip(tmp: Path) -> list[str]:
    failures = []

    cases = [
        # (input, expected_output)
        ("Evidence Log â€” Architecture Discovery",
         "Evidence Log — Architecture Discovery"),
        ("Itâ€™s a boundary", "It’s a boundary"),
        ("paddedÂ cell", "padded cell"),
        ("faÃ§ade", "façade"),
        ("coÃ¶perate", "coöperate"),
        ("Ã‰tat of the surface", "État of the surface"),
        ("Â© 2026", "© 2026"),
        ("mixed â€™cleanâ€™ prose", "mixed ’clean’ prose"),
        ("two â€“part â€” dash", "two –part — dash"),
        # Latin-1 misread: the 0x9D byte surfaces as a raw C1 char — strict
        # cp1252 cannot re-encode it, but the byte mapping still recovers ”.
        ("said â€œyesâ€\x9d", "said “yes”"),
    ]

    for src, expected in cases:
        fixed, n = ri.repair_text(src)
        if fixed != expected:
            failures.append(f"repair_text({src!r}) -> {fixed!r}, want {expected!r}")
        if fixed != src and n == 0:
            failures.append(f"repair_text({src!r}) changed text but reported 0 repairs")
        if fixed == src and n != 0:
            failures.append(f"repair_text({src!r}) reported repairs but text unchanged")

    # The classic mixed-content case: a clean em dash must survive while the
    # adjacent mojibake is repaired — whole-string cp1252 decode cannot do
    # this, the repair must be segment-scoped.
    mixed = "clean — text and â€™quotedâ€™ end"
    fixed, n = ri.repair_text(mixed)
    if fixed != "clean — text and ’quoted’ end":
        failures.append(f"mixed repair -> {fixed!r}")
    if n != 2:
        failures.append(f"mixed repair reported {n} repairs, want 2")

    # Legitimate non-ASCII text must be byte-identical afterwards.
    clean_samples = [
        "café naïve déjà vu",
        "£100 — a dash, not mojibake",
        "smart “quotes” and ‘apostrophes’",
        "CJK  and emoji 🚀 pass through",
        "… ellipsis • bullet § section ¶ pilcrow ° degree",
        "Ünïcödé heading — component ß",
    ]
    for src in clean_samples:
        fixed, n = ri.repair_text(src)
        if fixed != src:
            failures.append(f"legit text corrupted: {src!r} -> {fixed!r}")
        if n != 0:
            failures.append(f"legit text reported {n} repairs: {src!r}")

    # The detection signature is quiet on the same clean samples but fires on
    # every corrupted input above.
    for src in clean_samples:
        if ri.MOJIBAKE_RE.search(src):
            failures.append(f"MOJIBAKE_RE fires on clean text: {src!r}")
    for src, _ in cases:
        if not ri.MOJIBAKE_RE.search(src):
            failures.append(f"MOJIBAKE_RE misses corruption: {src!r}")

    return failures


# ---------------------------------------------------------------------------
# 2. persist_subagent_output boundary
# ---------------------------------------------------------------------------

def test_persist_repairs_mojibake(tmp: Path) -> list[str]:
    failures = []
    work = tmp / "work"
    work.mkdir()
    section = work / "register-fragment.md"
    source = tmp / "raw.txt"
    source.write_text(
        '<file path="' + str(section) + '">\n'
        "## Findings Register â€” fragment\n\n"
        "The boundary is unpinned â€” caller reaches it.\n"
        "</file>\n"
        "## QA MANIFEST\n"
        "- model_used: test-model\n"
        "- coverage_gaps:\n"
        "  - couldnâ€™t reach the queue\n",
        encoding="utf-8")
    manifest_out = work / "fragment-manifest.json"
    rc = pso.main([
        "--work-dir", str(work),
        "--source", str(source),
        "--manifest-out", str(manifest_out),
    ])
    if rc != 0:
        failures.append(f"persist_subagent_output rc={rc}")
        return failures
    text = section.read_text(encoding="utf-8")
    if "â€" in text:
        failures.append(f"persisted file still carries mojibake: {text!r}")
    if "—" not in text:
        failures.append(f"persisted file lost repaired text: {text!r}")
    manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
    if "â€" in json.dumps(manifest, ensure_ascii=False):
        failures.append(f"persisted manifest still carries mojibake: {manifest!r}")
    return failures


def test_persist_masks_md_secrets(tmp: Path) -> list[str]:
    """D18/D1: secret-shaped spans are masked at the prose `.md` write
    boundary; JSON artifacts stay verbatim for citation-quote fidelity."""
    failures = []
    work = tmp / "work"
    work.mkdir()
    section = work / "discovery-summary.md"
    sidecar = work / "evidence.json"
    source = tmp / "raw.txt"
    secret_row = ("| 4 | `.env.example:57` | `BOOTSTRAP_ADMIN_PASSWORD="
                  "ChangeMe123!` | live |")
    source.write_text(
        '<file path="' + str(section) + '">\n'
        "## Secrets\n\n"
        "| # | Location | Value | Note |\n|---|---|---|---|\n"
        + secret_row + "\n"
        "</file>\n"
        '<file path="' + str(sidecar) + '">\n'
        '{"quote": "BOOTSTRAP_ADMIN_PASSWORD=ChangeMe123!"}\n'
        "</file>\n",
        encoding="utf-8")
    rc = pso.main(["--work-dir", str(work), "--source", str(source)])
    if rc != 0:
        failures.append(f"persist_subagent_output rc={rc}")
        return failures

    text = section.read_text(encoding="utf-8")
    if "ChangeMe123!" in text:
        failures.append(f"persisted .md still carries the raw secret: {text!r}")
    if "<redacted:ado_password>" not in text:
        failures.append(f"persisted .md not masked: {text!r}")
    masked_row = next(l for l in text.splitlines()
                      if l.startswith("| 4 |"))
    if masked_row.count("|") != secret_row.count("|"):
        failures.append(
            f"masking broke the table row: {masked_row!r} "
            f"(want {secret_row.count('|')} pipes)")

    # JSON is citation-verified — its strings must stay byte-for-byte.
    json_text = sidecar.read_text(encoding="utf-8")
    if "ChangeMe123!" not in json_text:
        failures.append(f"persisted JSON was masked: {json_text!r}")

    # Re-persisting already-masked prose is a no-op (mask_text idempotence).
    source2 = tmp / "raw2.txt"
    source2.write_text(
        '<file path="' + str(section) + '">\n' + text + "\n</file>\n",
        encoding="utf-8")
    rc = pso.main(["--work-dir", str(work), "--source", str(source2)])
    if rc != 0:
        failures.append(f"persist_subagent_output rc={rc} (second pass)")
    elif section.read_text(encoding="utf-8") != text:
        failures.append("re-persisting masked prose changed the file")
    return failures


# ---------------------------------------------------------------------------
# 3. assemble + finalize boundaries; findings-state untouched
# ---------------------------------------------------------------------------

def test_assembly_and_workdir_repair(tmp: Path) -> list[str]:
    failures = []

    # assemble_report.normalise is the report-assembly boundary.
    fixed = assemble_report.normalise("## Head â€” x\n")
    if "â€" in fixed or "—" not in fixed:
        failures.append(f"normalise did not repair mojibake: {fixed!r}")
    clean = "## Café — déjà\n"
    if assemble_report.normalise(clean) != clean:
        failures.append("normalise altered legitimate non-ASCII text")

    # finalize_report work-dir pass: prose .md + manifest string fields are
    # repaired; findings-state.json strings stay verbatim.
    work = tmp
    (work / "register-fragment.md").write_text(
        "## Findings Register â€” fragment\n", encoding="utf-8")
    (work / "threat-model-summary.md").write_text(
        "## Threat Model â€” ok\n", encoding="utf-8")
    manifest = {
        "coverage_gaps": ["couldnâ€™t reach the queue"],
        "findings_total": 0,
    }
    (work / "threat-model-manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8")
    findings_doc = {
        "findings": [{"id": "SR-abc",
                      "evidence": [{"quote": "literal â€™ from source"}]}],
    }
    (work / "findings-state.json").write_text(
        json.dumps(findings_doc), encoding="utf-8")

    fr._repair_workdir_prose(work)

    frag = (work / "register-fragment.md").read_text(encoding="utf-8")
    if "â€" in frag or "—" not in frag:
        failures.append(f"register-fragment not repaired: {frag!r}")
    tmm = json.loads((work / "threat-model-manifest.json")
                     .read_text(encoding="utf-8"))
    if tmm["coverage_gaps"] != ["couldn’t reach the queue"]:
        failures.append(f"manifest coverage_gaps not repaired: {tmm!r}")
    untouched = json.loads((work / "findings-state.json")
                           .read_text(encoding="utf-8"))
    if untouched != findings_doc:
        failures.append(
            "findings-state.json evidence strings were modified — citation "
            "quote fidelity must be preserved")
    return failures


# ---------------------------------------------------------------------------
# 4. verify_manifest delegation
# ---------------------------------------------------------------------------

def test_verify_manifest_shared_repair(tmp: Path) -> list[str]:
    failures = []
    section = tmp / "discovery-summary.md"
    section.write_text(_DISCOVERY_SECTION, encoding="utf-8")
    (tmp / "dfd-summary.md").write_text(_DFD_SECTION, encoding="utf-8")
    manifest_path = tmp / "discovery-manifest.json"
    manifest_path.write_text(json.dumps({
        "section_file": str(section),
        "manifest_file": str(manifest_path),
        "model_used": "test-model",
        "summary_pointers": [
            "### Evidence Log â€” Architecture Discovery",
            "### Components Assessed",
        ],
        # Ã‰ (double-encoded É) was missed by the old narrow signature.
        "coverage_note": "Ã‰tat of the surface",
    }), encoding="utf-8")

    r = _run("verify_manifest.py", [
        "--section", str(section), "--manifest", str(manifest_path),
        "--repair",
    ])
    if r.returncode != 0:
        failures.append(f"verify_manifest --repair rc={r.returncode}: {r.stdout}{r.stderr}")
        return failures
    repaired = json.loads(manifest_path.read_text(encoding="utf-8"))
    if repaired["summary_pointers"][0] != \
            "### Evidence Log — Architecture Discovery":
        failures.append(f"pointer not repaired: {repaired['summary_pointers']!r}")
    if repaired["coverage_note"] != "État of the surface":
        failures.append(f"Ã‰ sequence not repaired: {repaired['coverage_note']!r}")
    if repaired["summary_pointers"][1] != "### Components Assessed":
        failures.append("clean string was modified")
    return failures


# ---------------------------------------------------------------------------
# 5. validator checks
# ---------------------------------------------------------------------------

def test_validator_mojibake_error(tmp: Path) -> list[str]:
    failures = []
    dirty = (
        "# Report\n\n## Threat Model\n\nThe boundary is unpinned â€” a "
        "caller reaches it.\n\n## Appendix\n\nSee Â§4.\n"
    )
    rep = vr.Report(dirty)
    rep.check_mojibake()
    if not rep.errors:
        failures.append("residual mojibake produced no validation error")
    joined = "\n".join(rep.errors)
    for token in ("line", "mojibake"):
        if token not in joined.lower():
            failures.append(f"mojibake error message missing {token}: {joined}")

    clean = (
        "# Report\n\n## Threat Model\n\nThe café façade — naïve déjà vu.\n\n"
        "## Appendix\n\n§4 and £100.\n"
    )
    rep = vr.Report(clean)
    rep.check_mojibake()
    if rep.errors:
        failures.append(f"clean report flagged for mojibake: {rep.errors}")
    return failures


def test_validator_duplicate_disclosures(tmp: Path) -> list[str]:
    failures = []
    duplicated = (
        "# Report\n\n## Appendix\n\n### Coverage and Limitations\n\n"
        "**Detection coverage (heuristic).** Of **2** findings, **1** names "
        "a signal.\n\n"
        "Other prose.\n\n"
        "**Detection coverage (heuristic).** Of **2** findings, **1** names "
        "a signal.\n"
    )
    rep = vr.Report(duplicated)
    rep.check_canonical_disclosure_uniqueness()
    if not rep.errors:
        failures.append("duplicated disclosure produced no validation error")
    elif "Detection coverage" not in "\n".join(rep.errors):
        failures.append(f"error does not name the anchor: {rep.errors}")

    clean = (
        "# Report\n\n## Appendix\n\n### Coverage and Limitations\n\n"
        "**Detection coverage (heuristic).** One.\n\n"
        "**Exec-call telemetry.** Two.\n\n"
        "**Control assurance.** Three.\n\n"
        "**Defect-family sweep.** Four.\n\n"
        "**Flow property checklist.** Five.\n"
    )
    rep = vr.Report(clean)
    rep.check_canonical_disclosure_uniqueness()
    if rep.errors:
        failures.append(f"single disclosures flagged: {rep.errors}")
    return failures


def test_validator_trust_boundary_counts(tmp: Path) -> list[str]:
    failures = []

    def _report(header_line: str, table: str) -> str:
        return (
            "# Report\n\n## Data Flow Diagrams\n\n"
            "### Authentication Flows\n\n**F1 — login.**\n\n"
            "### Trust-boundary Assessment\n\n"
            + header_line + "\n\n" + table + "\n\n"
            "### Evidence Log — Data Flow Diagrams\n\n- `x.ts:1`\n"
        )

    # Mismatch: header states 9 distinct boundaries and 2 absent; the table
    # sums to 8 with 3 absent — both disagreements must be errors.
    bad = _report(
        "**Boundary counts by class** (across all flows): **9** distinct "
        "boundaries — 4 enforced, 3 unpinned, 2 absent.",
        "| Class | Count | Boundaries |\n|---|---|---|\n"
        "| Enforced | 4 | a; b; c; d |\n"
        "| Unpinned | 3 | e; f; g |\n"
        "| Absent | 3 | h; i; j |")
    rep = vr.Report(bad)
    rep.check_trust_boundary_counts()
    if not rep.errors:
        failures.append("boundary header/table mismatch produced no error")
    else:
        joined = "\n".join(rep.errors)
        if "absent" not in joined.lower():
            failures.append(f"mismatch error silent on class count: {joined}")
        if "9" not in joined and "distinct" not in joined:
            failures.append(f"mismatch error silent on distinct total: {joined}")

    # Consistent header + table: no error.
    good = _report(
        "**Boundary counts by class** (across all flows): **10** distinct "
        "boundaries — 4 enforced, 3 unpinned, 3 absent.",
        "| Class | Count | Boundaries |\n|---|---|---|\n"
        "| Enforced | 4 | a; b; c; d |\n"
        "| Unpinned | 3 | e; f; g |\n"
        "| Absent | 3 | h; i; j |")
    rep = vr.Report(good)
    rep.check_trust_boundary_counts()
    if rep.errors:
        failures.append(f"consistent boundary counts flagged: {rep.errors}")

    # Per-boundary row table (no count column): stated class counts reconcile
    # against counted rows.
    rows = _report(
        "Counts: 2 absent.",
        "| Boundary | Class | Evidence |\n|---|---|---|\n"
        "| caller → api | Absent | `x.ts:1` |\n"
        "| api → db | Absent | `x.ts:2` |")
    rep = vr.Report(rows)
    rep.check_trust_boundary_counts()
    if rep.errors:
        failures.append(f"row-table agreement flagged: {rep.errors}")

    rows_bad = _report(
        "Counts: 1 absent.",
        "| Boundary | Class | Evidence |\n|---|---|---|\n"
        "| caller → api | Absent | `x.ts:1` |\n"
        "| api → db | Absent | `x.ts:2` |")
    rep = vr.Report(rows_bad)
    rep.check_trust_boundary_counts()
    if not rep.errors:
        failures.append("row-table mismatch produced no error")

    # Internal inconsistency with no table at all.
    no_table = _report(
        "Counts: 5 distinct boundaries — 2 enforced, 2 absent.", "")
    rep = vr.Report(no_table)
    rep.check_trust_boundary_counts()
    if not rep.errors:
        failures.append("stated total != stated class sum produced no error")

    # No assessment section: nothing to reconcile, never a failure.
    rep = vr.Report("# Report\n\n## Data Flow Diagrams\n\nNo assessment.\n")
    rep.check_trust_boundary_counts()
    if rep.errors:
        failures.append(f"missing section flagged: {rep.errors}")
    return failures


def test_finalize_regenerates_boundary_header(tmp: Path) -> list[str]:
    failures = []
    dfd = tmp / "dfd-summary.md"
    dfd.write_text(
        "## Data Flow Diagrams\n\n"
        "### Trust-boundary Assessment\n\n"
        "**Boundary counts by class** (across all flows): **9** distinct "
        "boundaries — 4 enforced, 3 unpinned, 2 absent.\n\n"
        "| Class | Count | Boundaries |\n|---|---|---|\n"
        "| Enforced | 4 | a; b; c; d |\n"
        "| Unpinned | 3 | e; f; g |\n"
        "| Absent | 3 | h; i; j |\n\n"
        "**Boundaries without an identified control:** none.\n",
        encoding="utf-8")
    n = fr._reconcile_trust_boundary_header(dfd)
    if n == 0:
        failures.append("header regeneration reported 0 rewrites")
    text = dfd.read_text(encoding="utf-8")
    if "**10** distinct" not in text:
        failures.append(f"distinct total not regenerated: {text!r}")
    if "3 absent" not in text:
        failures.append(f"absent count not regenerated: {text!r}")
    if "| Absent | 3 |" not in text:
        failures.append("the boundary table itself was rewritten")

    # Already-consistent header: zero rewrites, file untouched.
    before = dfd.read_text(encoding="utf-8")
    n = fr._reconcile_trust_boundary_header(dfd)
    if n != 0 or dfd.read_text(encoding="utf-8") != before:
        failures.append("consistent header was rewritten")
    return failures


def test_validator_flow_counts(tmp: Path) -> list[str]:
    failures = []

    report = (
        "# Report\n\n## Data Flow Diagrams\n\n"
        "### Flow Inventory by Category\n\n"
        "| Flow | Category | Source | Destination | Verified | Candidates |\n"
        "|---|---|---|---|---|---|\n"
        "| F1 — Bearer token auth | Authentication | client | api | yes | DC-1 |\n"
        "| F2 — Tenant resolution | Authorisation | caller | auth | yes | DC-1 |\n"
        "| F3 — CRUD | API consumption / CRUD | tenant | store | yes | DC-2 |\n"
        "| F4 — Deploy | Operational / pipeline | tree | image | yes | DC-3 |\n\n"
        "### Authentication Flows\n\n**F1 — login.**\n\n"
        "## Appendix\n\n### Coverage and Limitations\n\n"
        "**Flow property checklist.** 2 security-category flow(s) "
        "dispositioned (16 property rows).\n"
    )
    discovery = {
        "flows": [
            {"flow_id": "F1", "category": "Authentication"},
            {"flow_id": "F2", "category": "Authorization"},
            {"flow_id": "F3", "category": "API consumption / CRUD"},
            {"flow_id": "F4", "category": "Operational / pipeline"},
        ],
    }
    threat = {
        "flows_used": 3,
        "flow_checks": [
            {"flow_id": f, "property": p, "disposition": "verified"}
            for f in ("F1", "F2") for p in vr.FLOW_CHECK_PROPERTIES
        ],
    }

    rep = vr.Report(report)
    vr.check_flow_count_statements(report, discovery, threat, rep)
    if rep.errors:
        failures.append(f"consistent flow counts flagged: {rep.errors}")

    # Stated security-category count disagrees with the inventory/manifest.
    bad_statement = report.replace(
        "2 security-category flow(s)", "3 security-category flow(s)")
    rep = vr.Report(bad_statement)
    vr.check_flow_count_statements(bad_statement, discovery, threat, rep)
    if not rep.errors:
        failures.append("stated flow-count disagreement produced no error")

    # Property-rows total disagrees with flow_checks[].
    bad_rows = report.replace("(16 property rows)", "(15 property rows)")
    rep = vr.Report(bad_rows)
    vr.check_flow_count_statements(bad_rows, discovery, threat, rep)
    if not rep.errors:
        failures.append("property-rows disagreement produced no error")

    # flows_used exceeds the rendered inventory.
    over_used = dict(threat, flows_used=5)
    rep = vr.Report(report)
    vr.check_flow_count_statements(report, discovery, over_used, rep)
    if not rep.errors:
        failures.append("flows_used > rendered inventory produced no error")

    # Rendered inventory omits a manifest flow.
    short_inventory = report.replace(
        "| F4 — Deploy | Operational / pipeline | tree | image | yes | DC-3 |\n",
        "")
    rep = vr.Report(short_inventory)
    vr.check_flow_count_statements(short_inventory, discovery, threat, rep)
    if not any("F4" in e for e in rep.errors):
        failures.append(
            f"manifest flow missing from rendered inventory produced no "
            f"error naming F4: {rep.errors}")
    return failures


def test_validator_delta_counts(tmp: Path) -> list[str]:
    """The exec-summary delta bullet must quote delta_summary verbatim."""
    failures = []

    report = (
        "# Report\n\n## Executive Summary\n\n"
        "- **Scope.** full repository.\n"
        "- **Delta since last review.** New: 3 · Persisting: 5 · "
        "Resolved: 2 (retired 1 · superseded 1) · Not observed: 1 · "
        "Accepted: 2\n\n## Appendix\n\nText.\n"
    )
    delta = {
        "is_rerun": True, "new": 3, "persisting": 5, "resolved": 2,
        "retired": 1, "superseded": 1, "accepted_risk": 0,
        "false_positive": 0, "not_observed": 1, "accepted": 2,
    }

    # Consistent bullet: no error.
    rep = vr.Report(report)
    rep.check_delta_summary_counts(delta)
    if rep.errors:
        failures.append(f"consistent delta bullet flagged: {rep.errors}")

    # A drifted count is an error -- the bullet must quote delta_summary.
    drifted = report.replace("New: 3", "New: 4")
    rep = vr.Report(drifted)
    rep.check_delta_summary_counts(delta)
    if not any("new" in e.lower() for e in rep.errors):
        failures.append(f"drifted New count produced no error: {rep.errors}")

    # A decomposition that does not sum to the stated Resolved is an error.
    short_parens = report.replace(
        "(retired 1 · superseded 1)", "(retired 1)")
    rep = vr.Report(short_parens)
    rep.check_delta_summary_counts(delta)
    if not rep.errors:
        failures.append("incomplete Resolved decomposition produced no error")

    # A dispositioned kind the bullet does not decompose is caught too:
    # delta says one exit was risk-accepted, the parens only name retired.
    delta_acc = dict(delta, resolved=2, retired=1, superseded=0,
                     accepted_risk=1)
    rep = vr.Report(report)
    rep.check_delta_summary_counts(delta_acc)
    if not rep.errors:
        failures.append(
            "unstated accepted_risk decomposition produced no error")

    # Missing bullet on a re-run is an error; a first run may omit it.
    no_bullet = (
        "# Report\n\n## Executive Summary\n\n- **Scope.** full.\n\n"
        "## Appendix\n\nText.\n"
    )
    rep = vr.Report(no_bullet)
    rep.check_delta_summary_counts(delta)
    if not rep.errors:
        failures.append("re-run report without a delta bullet produced no error")
    first_run = dict(delta, is_rerun=False)
    rep = vr.Report(no_bullet)
    rep.check_delta_summary_counts(first_run)
    if rep.errors:
        failures.append(f"first-run report without a bullet flagged: {rep.errors}")

    # Bolded numbers and a 'Not observed' variant spelling still reconcile.
    styled = (
        "# Report\n\n## Executive Summary\n\n"
        "- **Delta since last review.** New: **3** · Persisting: **5** · "
        "Resolved: **2** (retired 1 · superseded 1) · "
        "Not-observed: **1** · Accepted: **2**\n\n## Appendix\n\nText.\n"
    )
    rep = vr.Report(styled)
    rep.check_delta_summary_counts(delta)
    if rep.errors:
        failures.append(f"styled delta bullet flagged: {rep.errors}")

    return failures


def main() -> int:
    failures = []
    with tempfile.TemporaryDirectory() as td:
        failures += test_mojibake_repair_roundtrip(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_persist_repairs_mojibake(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_persist_masks_md_secrets(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_assembly_and_workdir_repair(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_verify_manifest_shared_repair(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_mojibake_error(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_duplicate_disclosures(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_trust_boundary_counts(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_finalize_regenerates_boundary_header(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_flow_counts(Path(td))
    with tempfile.TemporaryDirectory() as td:
        failures += test_validator_delta_counts(Path(td))

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_report_validation_counts.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
