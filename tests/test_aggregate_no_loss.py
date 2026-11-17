#!/usr/bin/env python3
"""Smoke test for non-destructive aggregation in aggregate_threat_groups.py.

Creates two per-group threat-model outputs, runs aggregate_threat_groups.py and
verify_threat_groups.py, and asserts that no finding is lost in the aggregated
output, and that verify_threat_groups.py's `--merged-section` phantom-component
check (the replacement for the retired `#### <Component>` heading search --
see decisions.md) flags a finding naming an unknown component.
"""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "scripts"))

import aggregate_threat_groups
import verify_threat_groups


def _write_group(work_dir: Path, group: str, components: list[str], finding_titles: list[str]) -> None:
    group_dir = work_dir / "threat-groups" / group
    group_dir.mkdir(parents=True)

    findings = {
        "findings": [
            {
                "id": f"SR-PENDING-{group}-{i:08d}",
                "title": title,
                "component": components[i % len(components)],
                "components": [components[i % len(components)]],
                "categories": [{"framework": "OWASP-WEB", "id": "A01:2025"}],
                "description": f"Architectural context for {title}, tied to {components[i % len(components)]}.",
                "evidence": [{"reference": f"src/{group}.cs:{i + 1}"}],
                "reachable_by": ["tenant_user"],
                "likelihood": "High",
                "impact": "High",
                "risk_rating": "Critical",
                "rationale": {"likelihood": "likely", "impact": "high"},
                "mitigation": {"recommendation": "fix"},
                "effort": "S",
                "status": "New",
            }
            for i, title in enumerate(finding_titles)
        ]
    }
    (group_dir / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")

    table_rows = "\n".join(
        f"| {finding['id']} | {finding['status']} | {finding['component']} | A01:2025 | some-defect | tenant_user | "
        f"**{finding['title']}** | {finding['description']} | evidence | High | High | Critical | fix | S |"
        for finding in findings["findings"]
    )
    summary = f"""## Threat Model

### Framework Application
### Pinned Reference Versions
### Scoring Rationale
### Evidence Log - Threat Model

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
{table_rows}
"""
    (group_dir / "threat-model-summary.md").write_text(summary, encoding="utf-8")

    manifest = {
        "section_file": str(group_dir / "threat-model-summary.md"),
        "manifest_file": str(group_dir / "threat-model-manifest.json"),
        "findings_file": str(group_dir / "findings.json"),
        "findings_total": len(finding_titles),
    }
    (group_dir / "threat-model-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(tmp) / ".work"
        work_dir.mkdir()
        repo_dir = Path(tmp) / "repo"
        repo_dir.mkdir()
        plugin_root = Path(__file__).resolve().parent.parent

        groups = {"auth": ["AuthService", "TokenValidator"], "api": ["OrdersController"]}
        (work_dir / "component-groups.json").write_text(json.dumps(groups), encoding="utf-8")

        arch_graph_path = work_dir / "arch-graph.json"
        arch_graph_path.write_text(json.dumps({"nodes": [], "assets": [], "edges": [], "actors": []}), encoding="utf-8")

        _write_group(work_dir, "auth", groups["auth"], ["Missing auth check", "Token expiry not validated"])
        _write_group(work_dir, "api", groups["api"], ["Input validation gap"])

        rc = aggregate_threat_groups.main([
            "--work-dir", str(work_dir),
            "--plugin-root", str(plugin_root),
            "--repo", str(repo_dir),
            "--arch-graph", str(arch_graph_path),
        ])
        if rc != 0:
            print("[test_aggregate_no_loss] aggregate_threat_groups.py failed", file=sys.stderr)
            return 1

        if (work_dir / "threat-model-aggregated.md").exists():
            print(
                "[test_aggregate_no_loss] threat-model-aggregated.md was written -- "
                "narrative aggregation was retired and should no longer produce this file",
                file=sys.stderr,
            )
            return 1

        agg = json.loads((work_dir / "findings-aggregated.json").read_text(encoding="utf-8"))
        merge_stats = agg.get("merge_stats", {})
        if merge_stats.get("deduplicated_findings") != 0:
            print(f"[test_aggregate_no_loss] expected deduplicated_findings 0, got {merge_stats}", file=sys.stderr)
            return 1
        if merge_stats.get("findings_total") != 3:
            print(f"[test_aggregate_no_loss] expected findings_total 3, got {merge_stats.get('findings_total')}", file=sys.stderr)
            return 1
        if len(agg.get("findings", [])) != 3:
            print(f"[test_aggregate_no_loss] expected 3 findings, got {len(agg.get('findings', []))}", file=sys.stderr)
            return 1

        # The QA task file must carry the deterministic dedup signals so the
        # QA subagent adjudicates supplied clusters instead of re-deriving them.
        task = json.loads((work_dir / "threat-qa-task.json").read_text(encoding="utf-8"))
        if "duplicate_clusters" not in task:
            print("[test_aggregate_no_loss] threat-qa-task.json missing duplicate_clusters", file=sys.stderr)
            return 1
        task_stats = task.get("merge_stats", {})
        if task_stats.get("findings_total") != 3 or "duplicate_clusters" not in task_stats:
            print(f"[test_aggregate_no_loss] threat-qa-task.json merge_stats wrong: {task_stats}", file=sys.stderr)
            return 1

        result = verify_threat_groups.verify(work_dir, None)
        if not result["ok"]:
            print(f"[test_aggregate_no_loss] verify failed: {result}", file=sys.stderr)
            return 1
        if result["aggregate_errors"]:
            print(f"[test_aggregate_no_loss] aggregate errors: {result['aggregate_errors']}", file=sys.stderr)
            return 1

        # --- --merged-section: a clean consolidated findings.json passes ---
        merged_section = work_dir / "threat-model-summary.md"
        merged_section.write_text("## Threat Model\n\n## Findings Register\n", encoding="utf-8")

        def _consolidated(fid: str, components: list) -> dict:
            """A field-complete consolidated finding (the shape
            qa_consolidate_findings.py emits -- merged mode field-checks it)."""
            return {
                "id": fid,
                "title": f"Finding {fid}",
                "component": components[0],
                "components": components,
                "risk_rating": "High",
                "likelihood": "High",
                "impact": "High",
                "evidence": [{"reference": f"src/{fid}.cs:1"}],
                "reachable_by": ["tenant_user"],
            }

        clean_findings = {
            "findings": [
                _consolidated("SR-0000000001", ["AuthService"]),
                _consolidated("SR-0000000002", ["OrdersController"]),
            ]
        }
        (work_dir / "findings.json").write_text(json.dumps(clean_findings), encoding="utf-8")
        (work_dir / "threat-model-manifest.json").write_text(json.dumps({"findings_total": 2}), encoding="utf-8")

        result = verify_threat_groups.verify(work_dir, merged_section)
        if not result["ok"]:
            print(f"[test_aggregate_no_loss] merged-section verify unexpectedly failed: {result}", file=sys.stderr)
            return 1

        # --- --merged-section: a phantom component name is caught ---
        phantom_findings = {
            "findings": [
                _consolidated("SR-0000000003", ["AuthService"]),
                _consolidated("SR-0000000004", ["NoSuchComponent"]),
            ]
        }
        (work_dir / "findings.json").write_text(json.dumps(phantom_findings), encoding="utf-8")

        result = verify_threat_groups.verify(work_dir, merged_section)
        if result["ok"]:
            print(
                "[test_aggregate_no_loss] merged-section verify did not catch a finding "
                "naming a component absent from component-groups.json",
                file=sys.stderr,
            )
            return 1
        if not any("NoSuchComponent" in e for e in result["findings_errors"]):
            print(f"[test_aggregate_no_loss] phantom-component error not reported: {result['findings_errors']}", file=sys.stderr)
            return 1

    print("[test_aggregate_no_loss] OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
