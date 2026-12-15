#!/usr/bin/env python3
"""Regression tests for the ticket-#106 repo-facts claim gates.

Spec #88 item 10: Dockerfile-`USER` claims and proxy-header claims in the
report/findings are checked against the keyed repo-facts signals the
extractors emit -- ``dockerfiles_missing_user`` (keyed by ``file``) and
``proxy_header_signals`` (keyed by ``file:line``) -- with the full
container-file coverage derived from ``repo-index.json``'s
``categories.container_files`` (plus ``files`` when the category is
truncated).

Covered:

- A finding claiming a container runs as root / lacks a USER directive
  while the cited Dockerfile declares a final-stage USER -> error.
- A finding claiming non-root while the cited Dockerfile is in
  ``dockerfiles_missing_user`` -> error.
- A finding claiming forwarded/proxy headers are not handled while
  ``proxy_header_signals`` anchors markers in the cited file -> error.
- A proxy-presence claim citing a file (or file:line) with no signal ->
  warn (unverifiable, not proof -- the scan set is bounded).
- ``dockerfiles_missing_user`` keys outside ``container_files`` ->
  warn (facts/index disagreement).
- Missing ``--repo-index`` degrades coverage to a warning, never skips a
  contradiction already proven by the facts list.

Usage
-----
    python tests/test_fact_claim_gates.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import validate_report as vr


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

def _facts() -> dict:
    return {
        "dockerfiles_missing_user": [
            {"file": "web/Dockerfile", "stage_count": 1,
             "user_in_non_final_stage": False, "final_from_line": 1},
        ],
        "proxy_header_signals": [
            {"file": "deploy/nginx.conf", "line": 3,
             "signal": "x_forwarded_for",
             "context": "proxy_set_header X-Forwarded-For $remote_addr;"},
            {"file": "deploy/nginx.conf", "line": 7,
             "signal": "x_real_ip", "context": "set_real_ip_from 10.0.0.0/8;"},
        ],
    }


def _index() -> dict:
    return {
        "categories": {"container_files": ["web/Dockerfile", "api/Dockerfile"]},
        "truncated": {"container_files": False},
        "files": ["web/Dockerfile", "api/Dockerfile", "deploy/nginx.conf"],
    }


def _finding(title: str, evidence_refs: list[str], fid: str = "SR-aaaaaaaaaa",
             description: str = "") -> dict:
    return {
        "id": fid,
        "title": title,
        "description": description,
        "evidence": [{"reference": r} for r in evidence_refs],
    }


def _run(facts, findings, index, report_text=""):
    rep = vr.Report(report_text or "x")
    findings_data = {"findings": findings} if findings is not None else None
    vr.check_fact_claim_gates(facts, findings_data, index, rep)
    return rep


# ---------------------------------------------------------------------------
# tests
# ---------------------------------------------------------------------------

def test_root_claim_contradicted_by_user_directive() -> list[str]:
    f = _finding(
        "Container api runs as root",
        ["api/Dockerfile:4"],
        description="The image carries no USER directive and runs as root.",
    )
    rep = _run(_facts(), [f], _index())
    return ([] if any("api/Dockerfile" in e for e in rep.errors)
            else [f"root-claim contradiction not flagged: {rep.errors}"])


def test_nonroot_claim_contradicted_by_missing_user() -> list[str]:
    f = _finding(
        "web image runs as non-root",
        ["web/Dockerfile:9"],
        description="The final stage drops to a non-root user via USER app.",
    )
    rep = _run(_facts(), [f], _index())
    return ([] if any("web/Dockerfile" in e for e in rep.errors)
            else [f"non-root contradiction not flagged: {rep.errors}"])


def test_consistent_root_claim_passes() -> list[str]:
    f = _finding(
        "web image runs as root",
        ["web/Dockerfile:1"],
        description="The final stage has no USER directive; the image runs as root.",
    )
    rep = _run(_facts(), [f], _index())
    return ([f"consistent claim errored: {rep.errors}"] if rep.errors else [])


def test_root_claim_on_unknown_container_file_warns() -> list[str]:
    f = _finding(
        "builder image runs as root",
        ["builder/Dockerfile:2"],
        description="No USER directive anywhere in the Dockerfile.",
    )
    rep = _run(_facts(), [f], _index())
    failures = []
    if rep.errors:
        failures.append(f"unknown container file must not error: {rep.errors}")
    if not rep.warnings:
        failures.append("unverifiable root claim was not warned on")
    return failures


def test_proxy_absence_claim_contradicted() -> list[str]:
    f = _finding(
        "Ingress does not process forwarded headers",
        ["deploy/nginx.conf:1"],
        description="nginx does not process X-Forwarded-For headers.",
    )
    rep = _run(_facts(), [f], _index())
    return ([] if any("nginx.conf" in e for e in rep.errors)
            else [f"proxy-absence contradiction not flagged: {rep.errors}"])


def test_proxy_presence_claim_verified_by_signal() -> list[str]:
    f = _finding(
        "Ingress trusts X-Forwarded-For",
        ["deploy/nginx.conf:3"],
        description="nginx trusts X-Forwarded-For from upstream clients.",
    )
    rep = _run(_facts(), [f], _index())
    return ([f"verified proxy claim errored/warned: {rep.errors} {rep.warnings}"]
            if rep.errors or rep.warnings else [])


def test_proxy_presence_claim_wrong_line_warns() -> list[str]:
    f = _finding(
        "Ingress trusts X-Forwarded-For",
        ["deploy/nginx.conf:42"],
        description="nginx trusts X-Forwarded-For at line 42.",
    )
    rep = _run(_facts(), [f], _index())
    failures = []
    if rep.errors:
        failures.append(f"wrong-line anchor must warn, not error: {rep.errors}")
    if not rep.warnings:
        failures.append("wrong-line proxy anchor not warned")
    return failures


def test_proxy_presence_claim_no_signal_warns() -> list[str]:
    f = _finding(
        "Backend trusts X-Real-IP",
        ["app/server.py:12"],
        description="The app reads X-Real-IP for client identity.",
    )
    rep = _run(_facts(), [f], _index())
    failures = []
    if rep.errors:
        failures.append(f"unsignalled file must warn, not error: {rep.errors}")
    if not rep.warnings:
        failures.append("unsignalled proxy claim not warned")
    return failures


def test_phantom_missing_user_key_warns() -> list[str]:
    facts = _facts()
    facts["dockerfiles_missing_user"].append(
        {"file": "ghost/Dockerfile", "stage_count": 1,
         "user_in_non_final_stage": False, "final_from_line": 1})
    rep = _run(facts, [], _index())
    failures = []
    if not any("ghost/Dockerfile" in w for w in rep.warnings):
        failures.append(f"phantom missing_user key not flagged: {rep.warnings}")
    return failures


def test_missing_repo_index_degrades_to_warning() -> list[str]:
    rep = _run(_facts(), [], None)
    failures = []
    if rep.errors:
        failures.append(f"missing --repo-index must not error: {rep.errors}")
    if not rep.warnings:
        failures.append("missing --repo-index did not degrade to a warning")
    return failures


def test_truncated_category_recovers_from_files() -> list[str]:
    index = _index()
    index["categories"]["container_files"] = ["web/Dockerfile"]  # capped view
    index["truncated"]["container_files"] = True
    index["files"].append("builder/Dockerfile")
    f = _finding(
        "builder image runs as root",
        ["builder/Dockerfile:2"],
        description="The final stage runs as root with no USER directive.",
    )
    rep = _run(_facts(), [f], index)
    failures = []
    # builder/Dockerfile is a real container file recovered from files[] --
    # with no USER signal it has a final-stage USER, so the root claim is a
    # proven contradiction, not an "unknown file" warning.
    if not any("builder/Dockerfile" in e for e in rep.errors):
        failures.append(
            f"truncated-category recovery missed contradiction: "
            f"{rep.errors} {rep.warnings}")
    return failures


def test_no_findings_no_claims_is_quiet() -> list[str]:
    rep = _run(_facts(), [], _index())
    return ([f"unexpected output: {rep.errors} {rep.warnings}"]
            if rep.errors or rep.warnings else [])


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    failures = []
    for test in (
            test_root_claim_contradicted_by_user_directive,
            test_nonroot_claim_contradicted_by_missing_user,
            test_consistent_root_claim_passes,
            test_root_claim_on_unknown_container_file_warns,
            test_proxy_absence_claim_contradicted,
            test_proxy_presence_claim_verified_by_signal,
            test_proxy_presence_claim_wrong_line_warns,
            test_proxy_presence_claim_no_signal_warns,
            test_phantom_missing_user_key_warns,
            test_missing_repo_index_degrades_to_warning,
            test_truncated_category_recovers_from_files,
            test_no_findings_no_claims_is_quiet,
    ):
        for failure in test():
            failures.append(f"{test.__name__}: {failure}")

    if failures:
        print("FAILURES:")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("test_fact_claim_gates.py: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
