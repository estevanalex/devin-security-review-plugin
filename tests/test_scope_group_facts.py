#!/usr/bin/env python3
"""Regression test for scope_group_facts.py's per-group partitioning.

Builds a synthetic discovery-manifest.json / component-groups.json /
repo-facts.json trio and asserts:

1. A candidate under a group's own component root_path is scoped to that
   group only.
2. A candidate under no modeled component's root_path (an orphan) is
   duplicated into every group's "unassigned" bucket, never dropped.
3. A candidate whose owning component is not a member of any group (e.g.
   excluded as test-only by group_components.py) is treated the same way
   as an orphan -- duplicated to every group, never dropped.
4. The no-loss reconciliation in the script's own summary always accounts
   for every original candidate.
5. Categories not passed to --categories (or not partitioned at all) are
   copied through to every group unchanged.
6. A plain path-list category (e.g. sensitive_material_files -- items are
   bare strings, not {"file": ...} objects) partitions correctly when
   explicitly requested via --categories, exercising the extended,
   not-yet-defaulted category support.
7. An unknown/misspelled --categories value warns on stderr but does not
   fail the run, and produces an empty (not missing) partition.

Usage
-----
    python scripts/test_scope_group_facts.py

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
SCOPE_GROUP_FACTS = SCRIPTS_DIR / "scope_group_facts.py"


def build_fixture(tmp: Path) -> tuple[Path, Path, Path]:
    discovery = {
        "components": [
            {"name": "Order API", "service": "orders", "type": "web-api", "root_path": "src/api"},
            {"name": "Worker", "service": "orders", "type": "worker", "root_path": "src/worker"},
            {"name": "Shared Lib", "service": "shared", "type": "shared_library", "root_path": "src/shared"},
        ],
    }
    groups = {
        "orders__web-api": ["Order API"],
        "orders__worker": ["Worker"],
        # "Shared Lib" is deliberately not a member of any group here --
        # stands in for group_components.py excluding a test-only component.
    }
    facts = {
        "repo_path": str(tmp),
        "file_count": 4,
        "content_scan_coverage": {
            "mode": "full", "scanned_files": 4, "total_files": 4,
            "truncated": False, "selection_basis": "every tracked file scanned; no bound applied",
        },
        "secret_candidates": [
            {"file": "src/api/config.ts", "line": 1, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "a"},
            {"file": "src/api/__tests__/creds.test.ts", "line": 9, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "t1"},
            {"file": "src/worker/job.ts", "line": 2, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "b"},
            {"file": "scripts/deploy.sh", "line": 3, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "c"},
            {"file": "src/shared/util.ts", "line": 4, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "d"},
            {"file": "tests/fixtures/api-keys.json", "line": 1, "type": "generic_secret_assignment", "confidence": "medium", "likely_reference": False, "snippet": "t2"},
        ],
        "high_risk_code_patterns": [],
        "package_source_credentials": [
            {"file": "NuGet.config", "line": 1, "credential_kind": "password", "value_preview": "a...b"},
        ],
        "sensitive_material_files": [
            "src/api/.env",
            "src/worker/.env",
            "config/.htpasswd",
        ],
    }

    discovery_path = tmp / "discovery-manifest.json"
    groups_path = tmp / "component-groups.json"
    facts_path = tmp / "repo-facts.json"
    discovery_path.write_text(json.dumps(discovery), encoding="utf-8")
    groups_path.write_text(json.dumps(groups), encoding="utf-8")
    facts_path.write_text(json.dumps(facts), encoding="utf-8")
    return discovery_path, groups_path, facts_path


def run_scope_group_facts(
    discovery_path: Path, groups_path: Path, facts_path: Path, work_dir: Path,
    categories: str | None = None, expect_success: bool = True,
) -> tuple[dict | None, subprocess.CompletedProcess]:
    cmd = [
        sys.executable, str(SCOPE_GROUP_FACTS),
        "--repo-facts", str(facts_path),
        "--discovery-manifest", str(discovery_path),
        "--component-groups", str(groups_path),
        "--work-dir", str(work_dir),
    ]
    if categories is not None:
        cmd += ["--categories", categories]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if expect_success:
        assert proc.returncode == 0, f"scope_group_facts.py failed: {proc.stderr}"
        return json.loads(proc.stdout), proc
    return None, proc


def test_component_scoped_candidate_goes_to_its_own_group_only() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(discovery_path, groups_path, facts_path, tmp_path)

        api_scoped = json.loads((tmp_path / "threat-groups" / "orders__web-api" / "repo-facts-scoped.json").read_text())
        worker_scoped = json.loads((tmp_path / "threat-groups" / "orders__worker" / "repo-facts-scoped.json").read_text())

        api_files = {c["file"] for c in api_scoped["secret_candidates"]}
        worker_files = {c["file"] for c in worker_scoped["secret_candidates"]}

        assert "src/api/config.ts" in api_files, api_files
        assert "src/api/config.ts" not in worker_files, worker_files
        assert "src/worker/job.ts" in worker_files, worker_files
        assert "src/worker/job.ts" not in api_files, api_files


def test_orphan_and_ungrouped_component_candidates_go_to_every_group() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(discovery_path, groups_path, facts_path, tmp_path)

        for group in ("orders__web-api", "orders__worker"):
            scoped = json.loads((tmp_path / "threat-groups" / group / "repo-facts-scoped.json").read_text())
            files = {c["file"] for c in scoped["secret_candidates"]}
            assert "scripts/deploy.sh" in files, f"{group} missing the orphan candidate: {files}"
            assert "src/shared/util.ts" in files, f"{group} missing the ungrouped-component candidate: {files}"


def test_no_loss_reconciliation_accounts_for_every_candidate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        summary, _ = run_scope_group_facts(discovery_path, groups_path, facts_path, tmp_path)

        recon = summary["reconciliation"]["secret_candidates"]
        assert recon["ok"] is True, recon
        assert recon["original_total"] == 6, recon
        assert recon["assigned_total"] == 3, recon  # api x2 + worker x1
        assert recon["unassigned_total"] == 3, recon  # orphan + ungrouped + tests/ orphan


def test_test_scoped_candidates_are_flagged_and_counted() -> None:
    """Candidates under test-marker paths keep their place in the list (no
    loss) but are flagged test_scoped and counted in scoping_coverage so the
    threat-model subagent can bulk-reject the class."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(discovery_path, groups_path, facts_path, tmp_path)

        api_scoped = json.loads((tmp_path / "threat-groups" / "orders__web-api" / "repo-facts-scoped.json").read_text())
        worker_scoped = json.loads((tmp_path / "threat-groups" / "orders__worker" / "repo-facts-scoped.json").read_text())

        api_by_file = {c["file"]: c for c in api_scoped["secret_candidates"]}
        worker_by_file = {c["file"]: c for c in worker_scoped["secret_candidates"]}

        # In-scope test path flagged; unassigned test orphan flagged in both.
        assert api_by_file["src/api/__tests__/creds.test.ts"].get("test_scoped") is True
        assert api_by_file["tests/fixtures/api-keys.json"].get("test_scoped") is True
        assert api_by_file["src/api/config.ts"].get("test_scoped") is None
        assert worker_by_file["tests/fixtures/api-keys.json"].get("test_scoped") is True
        assert worker_by_file["src/worker/job.ts"].get("test_scoped") is None
        # The __tests__ candidate is in-scope for web-api only, not worker.
        assert "src/api/__tests__/creds.test.ts" not in worker_by_file

        assert api_scoped["scoping_coverage"]["secret_candidates"]["test_scoped"] == 2
        assert worker_scoped["scoping_coverage"]["secret_candidates"]["test_scoped"] == 1
        # Counts still reconcile: nothing was filtered out.
        assert len(api_scoped["secret_candidates"]) == 5
        assert len(worker_scoped["secret_candidates"]) == 4


def test_unpartitioned_categories_pass_through_unchanged() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(discovery_path, groups_path, facts_path, tmp_path)

        for group in ("orders__web-api", "orders__worker"):
            scoped = json.loads((tmp_path / "threat-groups" / group / "repo-facts-scoped.json").read_text())
            assert scoped["package_source_credentials"] == [
                {"file": "NuGet.config", "line": 1, "credential_kind": "password", "value_preview": "a...b"},
            ], scoped["package_source_credentials"]


def test_string_shaped_category_partitions_correctly() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(
            discovery_path, groups_path, facts_path, tmp_path,
            categories="secret_candidates,high_risk_code_patterns,sensitive_material_files",
        )

        api_scoped = json.loads((tmp_path / "threat-groups" / "orders__web-api" / "repo-facts-scoped.json").read_text())
        worker_scoped = json.loads((tmp_path / "threat-groups" / "orders__worker" / "repo-facts-scoped.json").read_text())

        # Each group gets its own file plus the orphan (config/.htpasswd matches
        # no modeled component's root_path -- see the dedicated orphan test below).
        assert "src/api/.env" in api_scoped["sensitive_material_files"], api_scoped["sensitive_material_files"]
        assert "src/worker/.env" not in api_scoped["sensitive_material_files"], api_scoped["sensitive_material_files"]
        assert "src/worker/.env" in worker_scoped["sensitive_material_files"], worker_scoped["sensitive_material_files"]
        assert "src/api/.env" not in worker_scoped["sensitive_material_files"], worker_scoped["sensitive_material_files"]


def test_string_shaped_category_orphan_goes_to_every_group() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        run_scope_group_facts(
            discovery_path, groups_path, facts_path, tmp_path,
            categories="sensitive_material_files",
        )

        for group in ("orders__web-api", "orders__worker"):
            scoped = json.loads((tmp_path / "threat-groups" / group / "repo-facts-scoped.json").read_text())
            assert "config/.htpasswd" in scoped["sensitive_material_files"], scoped["sensitive_material_files"]


def test_unknown_category_warns_but_does_not_fail() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        discovery_path, groups_path, facts_path = build_fixture(tmp_path)
        summary, proc = run_scope_group_facts(
            discovery_path, groups_path, facts_path, tmp_path,
            categories="secret_candidates,not_a_real_category",
        )

        assert "not a known partitionable category" in proc.stderr, proc.stderr
        assert summary["reconciliation"]["not_a_real_category"] == {
            "original_total": 0, "assigned_total": 0, "unassigned_total": 0, "ok": True,
        }, summary["reconciliation"]["not_a_real_category"]

        for group in ("orders__web-api", "orders__worker"):
            scoped = json.loads((tmp_path / "threat-groups" / group / "repo-facts-scoped.json").read_text())
            assert scoped["not_a_real_category"] == [], scoped["not_a_real_category"]


def main() -> int:
    tests = [
        test_component_scoped_candidate_goes_to_its_own_group_only,
        test_orphan_and_ungrouped_component_candidates_go_to_every_group,
        test_no_loss_reconciliation_accounts_for_every_candidate,
        test_test_scoped_candidates_are_flagged_and_counted,
        test_unpartitioned_categories_pass_through_unchanged,
        test_string_shaped_category_partitions_correctly,
        test_string_shaped_category_orphan_goes_to_every_group,
        test_unknown_category_warns_but_does_not_fail,
    ]
    for test in tests:
        try:
            test()
        except AssertionError as exc:
            print(f"FAILED: {test.__name__}: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # noqa: BLE001 - surface any unexpected failure as a test failure
            print(f"ERROR: {test.__name__}: {exc!r}", file=sys.stderr)
            return 1
        print(f"passed: {test.__name__}")
    print("OK: scope_group_facts smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
