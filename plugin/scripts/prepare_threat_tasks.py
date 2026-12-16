#!/usr/bin/env python3
"""Write per-group threat-model-task.json files.

Usage
-----
    prepare_threat_tasks.py \
      --work-dir <path> \
      --repo <repo-path> \
      --plugin-root <plugin-root> \
      --arch-graph <arch-graph.json> \
      --component-groups <component-groups.json> \
      --discovery-manifest <discovery-manifest.json> \
      --repo-index <repo-index.json> \
      --repo-facts <repo-facts.json> \
      --output-dir <output-dir> \
      [--mode full|sampled] [--coverage bounded|exhaustive] \
      [--diff-scope <diff-scope.json>] \
      [--applicable-frameworks <json-array>] \
      [--use-scoped-graph]

This is the deterministic counterpart to the orchestrator's per-group loop in
`skills/review/SKILL.md` Step 3b. It writes one `threat-model-task.json` per
group and, if requested, verifies that the scoped graph file exists.

`arch_graph_path` in the task file always points to the scoped graph
`<work_dir>/threat-groups/<name>/arch-graph-scoped.json` when `--use-scoped-graph`
is given (the default). The orchestrator must run `scope_graph.py` first to
produce those files.

Every task file also carries `canonical_flow_ids` — the `flows[].flow_id`
list from `--discovery-manifest`, verbatim and de-duplicated in authored
order. The threat-model profile pins `flow_checks[].flow_id` to this list
so group-emitted rows cannot drift into descriptive aliases
(`F1-password-login`) that diverge from discovery's canonical `F<n>` ids
(defect D3, prompt-side half; `qa_consolidate_findings.py` canonicalizes
at merge as the mechanical half).

Exit codes
----------
0   success
2   hard failure: missing input or cannot write output
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path


def _err(msg: str) -> None:
    print(f"[prepare_threat_tasks] {msg}", file=sys.stderr)


def _die(msg: str) -> int:
    _err(msg)
    return 2


def _load_json(path: Path, what: str, required: bool = True) -> dict | None:
    if not path.is_file():
        if required:
            return _die(f"{what} not found: {path}")
        return None
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        if required:
            return _die(f"cannot read {what} {path}: {exc}")
        _err(f"cannot read {what} {path}: {exc}")
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        if required:
            return _die(f"{what} is not valid JSON ({path}): {exc}")
        _err(f"{what} is not valid JSON ({path}): {exc}")
        return None


def _frameworks(frameworks_arg: str | None, plugin_root: Path) -> list[str]:
    if frameworks_arg:
        try:
            parsed = json.loads(frameworks_arg)
            if isinstance(parsed, list):
                return parsed
        except json.JSONDecodeError:
            return frameworks_arg.split(",")
    # Default to the bundled framework filenames used by the review skill.
    return [
        "stride-per-element.md",
        "owasp-web-top10.md",
        "owasp-api-top10.md",
        "owasp-llm-top10.md",
        "owasp-agentic-top10.md",
        "mitre-attack-subset.md",
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--plugin-root", required=True)
    ap.add_argument("--arch-graph", required=True)
    ap.add_argument("--component-groups", required=True)
    ap.add_argument("--discovery-manifest", required=True)
    ap.add_argument("--repo-index", required=True)
    ap.add_argument("--repo-facts", required=True)
    ap.add_argument("--output-dir", required=True)
    ap.add_argument("--mode", default="full")
    ap.add_argument("--coverage", default="bounded",
                    choices=["bounded", "exhaustive"],
                    help="'exhaustive' when the run passed --full: tells the "
                         "threat-model subagent its read/adjudication budgets "
                         "are lifted and every candidate must be adjudicated")
    ap.add_argument("--diff-scope", default=None,
                    help="diff-scope.json from a --since run; embeds the "
                         "basis ref and per-group changed-component marks in "
                         "each task file")
    ap.add_argument("--applicable-frameworks", default=None)
    ap.add_argument("--use-scoped-graph", action="store_true", default=True,
                    help="point arch_graph_path at the per-group scoped graph (default True)")
    ap.add_argument("--no-use-scoped-graph", dest="use_scoped_graph", action="store_false",
                    help="point arch_graph_path at the full monolithic graph")
    ap.add_argument("--file-scope", default=None, help="JSON list of paths to scope the group to")
    ap.add_argument("--auto-scope", action="store_true",
                    help="call scope_graph.py for any missing scoped graph before writing task files")
    ap.add_argument("--challenge-sweep", action="store_true",
                    help="mark each task file challenge_sweep=true so the "
                         "threat-model subagent runs the optional second "
                         "adversarial 'what did this group miss?' pass")
    args = ap.parse_args(argv)

    work_dir = Path(args.work_dir).expanduser().resolve()
    repo = Path(args.repo).expanduser().resolve()
    plugin_root = Path(args.plugin_root).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    arch_graph = Path(args.arch_graph).expanduser().resolve()

    groups = _load_json(Path(args.component_groups).expanduser(), "component-groups", required=True)
    if groups is None:
        return 2
    if not isinstance(groups, dict):
        return _die("component-groups.json must be a JSON object")

    if args.use_scoped_graph and args.auto_scope:
        # Run scope_graph.py once for all groups.  This removes the need for an
        # ad-hoc wrapper like `run_scope_all.py`; the skill can now call a single
        # deterministic script.
        scope_script = plugin_root / "scripts" / "scope_graph.py"
        if scope_script.is_file():
            cmd = [
                sys.executable, str(scope_script),
                "--arch-graph", str(arch_graph),
                "--component-groups", str(Path(args.component_groups).expanduser()),
                "--all-groups",
                "--out", str(work_dir / "threat-groups"),
                "--max-hops", "3",
            ]
            disc_manifest = Path(args.discovery_manifest).expanduser()
            if disc_manifest.is_file():
                cmd += ["--discovery-manifest", str(disc_manifest)]
            _err(f"auto-scoping {len(groups)} groups")
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                _err(f"scope_graph.py failed: {result.stderr or result.stdout}")
                # fall through; missing scoped graphs will trigger per-group warnings

    frameworks = _frameworks(args.applicable_frameworks, plugin_root)

    file_scope = []
    if args.file_scope:
        try:
            parsed = json.loads(args.file_scope)
            if isinstance(parsed, list):
                file_scope = parsed
        except json.JSONDecodeError:
            _err(f"--file-scope is not valid JSON: {args.file_scope}; using []")

    diff_scope = None
    if args.diff_scope:
        diff_scope = _load_json(
            Path(args.diff_scope).expanduser(), "diff-scope", required=False)

    # The canonical flow-id list every group's flow_checks[].flow_id must be
    # drawn from verbatim (defect D3). Read `flow_id`, tolerating the legacy
    # `id` alias verify_manifest.py normalizes; de-duplicate preserving the
    # manifest's authored order. An absent flows[] yields [] — the pin is
    # vacuous, never missing.
    canonical_flow_ids: list[str] = []
    disc_manifest_data = _load_json(
        Path(args.discovery_manifest).expanduser(),
        "discovery manifest", required=False)
    if isinstance(disc_manifest_data, dict):
        for flow in disc_manifest_data.get("flows") or []:
            if not isinstance(flow, dict):
                continue
            fid = flow.get("flow_id") or flow.get("id")
            if fid and str(fid) not in canonical_flow_ids:
                canonical_flow_ids.append(str(fid))

    previous_findings_path = output_dir / "findings.json"
    previous_findings = str(previous_findings_path) if previous_findings_path.is_file() else None

    threat_groups_dir = work_dir / "threat-groups"
    threat_groups_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    for name, components in groups.items():
        if not isinstance(components, list):
            _err(f"group '{name}' has non-list components; skipping")
            continue

        group_dir = threat_groups_dir / name
        group_dir.mkdir(parents=True, exist_ok=True)

        scoped_graph = group_dir / "arch-graph-scoped.json"
        if args.use_scoped_graph:
            if not scoped_graph.is_file():
                _err(f"scoped graph not found for group '{name}': {scoped_graph} "
                     "(run scope_graph.py first, or pass --no-use-scoped-graph)")
                continue
            arch_graph_path = str(scoped_graph)
        else:
            arch_graph_path = str(arch_graph)

        repo_facts_scoped = group_dir / "repo-facts-scoped.json"
        repo_facts_scoped_path = str(repo_facts_scoped) if repo_facts_scoped.is_file() else None

        task = {
            "repo_path": str(repo),
            "work_dir": str(group_dir),
            "plugin_root": str(plugin_root),
            "repo_index_path": str(Path(args.repo_index).expanduser()),
            "repo_facts_path": str(Path(args.repo_facts).expanduser()),
            "repo_facts_scoped_path": repo_facts_scoped_path,
            "mode": args.mode,
            "coverage": args.coverage,
            "file_scope": file_scope,
            "previous_findings_path": previous_findings,
            "discovery_summary_path": str(work_dir / "discovery-summary.md"),
            "discovery_manifest_path": str(Path(args.discovery_manifest).expanduser()),
            "dfd_summary_path": str(work_dir / "dfd-summary.md"),
            "arch_graph_path": arch_graph_path,
            "full_arch_graph_path": str(arch_graph),
            "component_group": components,
            "applicable_frameworks": frameworks,
            "pending_id_suffix": name,
            "canonical_flow_ids": canonical_flow_ids,
            "challenge_sweep": bool(args.challenge_sweep),
        }

        if isinstance(diff_scope, dict):
            marks = (
                (diff_scope.get("groups") or {}).get("in_scope") or {}
            ).get(name) or {}
            task["diff_scope"] = {
                "basis_ref": diff_scope.get("basis_ref"),
                "basis_sha": diff_scope.get("basis_sha"),
                "basis_short_sha": diff_scope.get("basis_short_sha"),
                "changed_components": marks.get("changed_components") or [],
                "unscoped_components": marks.get("unscoped_components") or [],
                "changed_files": marks.get("changed_files") or [],
            }

        task_path = group_dir / "threat-model-task.json"
        try:
            task_path.write_text(json.dumps(task, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            return _die(f"cannot write {task_path}: {exc}")

        written += 1

    print(json.dumps({"ok": True, "groups": written}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
