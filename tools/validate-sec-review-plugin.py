#!/usr/bin/env python3
"""Validate the sec-review Devin CLI plugin structure, frontmatter, and docs.

Authoring/CI validator. Run from the repository root:

    python tools/validate-sec-review-plugin.py

This is a dev-repo-only tool -- it lives in tools/, not plugin/, precisely
because it validates the plugin from the outside and must never ship with
it (see decisions.md's "shippable plugin moved to /plugin" entry).

Checks
------
* plugin.json: required keys, manifest key validity, name matches directory
* version consistency across plugin.json, every SKILL.md, and README.md tables
* skill frontmatter: required keys, name matches directory, description <= 1024,
  allowed-tools are real Devin tool names, agent targets resolve
* agent frontmatter: required keys, model validity, fetch-access prohibition
* hooks.json: valid event names, matcher compiles, guard script referenced exists
* references/ and scripts/ presence, and no stale reference links in Markdown
* runtime scripts are syntactically valid and stdlib-only
* runtime scripts bind every name that resolves to global scope at module
  level or in builtins (the deleted-helper / NameError defect class)
* framework reference `review-by` currency (warning only, never an error)

Standard library only, so it runs in CI without a dependency install. PyYAML is
used when importable; otherwise a restricted fallback parser handles the subset of
YAML this repo uses.
"""

import ast
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugin"
PLUGIN_JSON = PLUGIN_DIR / ".devin-plugin" / "plugin.json"
HOOKS_JSON = PLUGIN_DIR / "hooks.json"
AGENTS_DIR = PLUGIN_DIR / "agents"
SKILLS_DIR = PLUGIN_DIR / "skills"
REFERENCES_DIR = PLUGIN_DIR / "references"
FRAMEWORKS_DIR = REFERENCES_DIR / "frameworks"
PLUGIN_SCRIPTS_DIR = PLUGIN_DIR / "scripts"
PLUGIN_README = PLUGIN_DIR / "README.md"
DEV_TESTS_DIR = REPO_ROOT / "tests"
REQUIREMENTS_DOC = REPO_ROOT / "security-architecture-review-plugin-requirements.md"

# tools/ is on sys.path[0] when this file runs as a script; make the sibling
# import robust to alternate invocations (importlib loaders, -m, harnesses).
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))
import unbound_names  # noqa: E402

EXPECTED_PLUGIN_NAME = "security-architecture-review"
DESCRIPTION_LIMIT = 1024

# Verified against the installed Devin CLI binary (SkillFrontmatter /
# AgentFrontmatter serde field lists and the tool registry).
VALID_TOOLS = {
    "read", "write", "edit", "exec", "grep", "glob", "find_file_by_name",
    "webfetch", "web_search", "run_subagent", "read_subagent",
    "ask_user_question", "todo_write", "get_output", "kill_shell",
    "notebook_read", "notebook_edit", "skill", "request_scope",
    "browser_preview", "close_browser_preview", "write_to_process",
    "mcp_call_tool", "mcp_list_tools", "mcp_list_servers", "mcp_read_resource",
}
VALID_MODELS = {"swe", "swe-1", "swe-2", "swe-2-high", "swe-2-medium", "swe-2-max",
                "swe-2-flash", "swe-2-flash-medium", "swe-2-flash-high", "swe-2-flash-max",
                "swe-2-1-high",
                "sonnet", "opus", "haiku", "gpt-5", "gpt-5.6-terra-medium", "gpt-5.6-luna-high"}
VALID_HOOK_EVENTS = {
    "PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart",
    "SessionEnd", "Stop", "SubagentStop", "Notification",
}
VALID_MANIFEST_KEYS = {
    "name", "version", "description", "displayName", "author", "homepage",
    "repository", "license", "keywords", "requiredPlugins", "optionalPlugins",
    "forbiddenPlugins", "mcpServers", "strict",
}
REQUIRED_PLUGIN_KEYS = {"name", "version", "description"}
REQUIRED_SKILL_KEYS = {"name", "description", "allowed-tools"}
REQUIRED_AGENT_KEYS = {"name", "description", "allowed-tools"}

results = {"errors": [], "warnings": [], "ok": 0}


def error(msg):
    results["errors"].append(msg)
    print(f"[ERROR] {msg}")


def warn(msg):
    results["warnings"].append(msg)
    print(f"[WARN]  {msg}")


def ok(msg):
    results["ok"] += 1
    print(f"[OK]    {msg}")


# --------------------------------------------------------------------------
# Frontmatter parsing
# --------------------------------------------------------------------------

def parse_frontmatter(path: Path):
    text = path.read_text(encoding="utf-8")
    match = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    if not match:
        return None, text
    block = match.group(1)
    try:
        import yaml  # type: ignore
        return yaml.safe_load(block) or {}, text
    except ImportError:
        return _fallback_yaml(block), text


def _fallback_yaml(block: str) -> dict:
    """Minimal parser for the subset of YAML used in this repo.

    Handles `key: value`, block scalars (`>` / `|`), inline lists, `- item`
    sequences, and one level of nested mapping.
    """
    data, lines = {}, block.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip() or raw.strip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^(\S[^:]*):\s*(.*)$", raw)
        if not m:
            i += 1
            continue
        key, value = m.group(1).strip(), m.group(2).strip()

        if value in (">", "|", ">-", "|-"):
            collected, i = [], i + 1
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith((" ", "\t"))):
                collected.append(lines[i].strip())
                i += 1
            data[key] = " ".join(c for c in collected if c)
            continue

        if value == "":
            items, nested, i = [], {}, i + 1
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith((" ", "\t"))):
                stripped = lines[i].strip()
                # Comments must not terminate a nested sequence. They used to: a `#`
                # line under `allow:` stopped the sub-collector, the following
                # `- Write(*)` was then read as a top-level item, and because `items`
                # was non-empty the whole mapping collapsed to a flat list -- silently
                # discarding the sibling `deny:` rules from every permission check.
                if stripped.startswith("#"):
                    i += 1
                    continue
                if stripped.startswith("- "):
                    items.append(stripped[2:].strip().strip("\"'"))
                elif ":" in stripped:
                    nk, _, nv = stripped.partition(":")
                    nv = nv.strip()
                    if nv:
                        nested[nk.strip()] = nv.strip("\"'")
                    else:
                        sub, i2 = [], i + 1
                        while i2 < len(lines):
                            s2 = lines[i2].strip()
                            if not s2 or s2.startswith("#"):
                                i2 += 1
                                continue
                            if not s2.startswith("- "):
                                break
                            sub.append(s2[2:].strip().strip("\"'"))
                            i2 += 1
                        nested[nk.strip()] = sub
                        i = i2 - 1
                i += 1
            data[key] = items if items else (nested if nested else "")
            continue

        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            data[key] = [x.strip().strip("\"'") for x in inner.split(",") if x.strip()]
        else:
            data[key] = value.strip().strip("\"'")
        i += 1
    return data


def collapsed_description(fm: dict) -> str:
    desc = fm.get("description", "")
    if isinstance(desc, list):
        desc = " ".join(str(d) for d in desc)
    return " ".join(str(desc).split())


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def validate_plugin_json():
    if not PLUGIN_JSON.exists():
        error(f"plugin manifest not found: {PLUGIN_JSON}")
        return None
    try:
        manifest = json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        error(f"invalid JSON in {PLUGIN_JSON}: {exc}")
        return None

    missing = REQUIRED_PLUGIN_KEYS - manifest.keys()
    if missing:
        error(f"plugin.json missing required keys: {sorted(missing)}")

    unknown = set(manifest.keys()) - VALID_MANIFEST_KEYS
    if unknown:
        warn(f"plugin.json has keys the CLI does not read: {sorted(unknown)}")

    if manifest.get("name") != EXPECTED_PLUGIN_NAME:
        warn(f"plugin name is '{manifest.get('name')}', expected '{EXPECTED_PLUGIN_NAME}'")

    if not isinstance(manifest.get("author"), (dict, str)):
        error("plugin.json 'author' must be an object with a 'name' key, or a string")
    if manifest.get("repository") is not None and not isinstance(manifest["repository"], str):
        error("plugin.json 'repository' must be a string URL")

    version = manifest.get("version")
    if not isinstance(version, str) or not re.match(r"^\d+\.\d+\.\d+$", version):
        error(f"plugin.json version '{version}' is not semver x.y.z")
    else:
        ok(f"plugin.json valid (v{version})")
    return manifest


def validate_skills(plugin_version):
    if not SKILLS_DIR.is_dir():
        error(f"skills directory missing: {SKILLS_DIR}")
        return {}

    agent_names = {p.stem for p in AGENTS_DIR.glob("*.md")} if AGENTS_DIR.is_dir() else set()
    versions = {}

    for skill_dir in sorted(p for p in SKILLS_DIR.iterdir() if p.is_dir()):
        skill_md = skill_dir / "SKILL.md"
        if not skill_md.is_file():
            error(f"skill directory has no SKILL.md: {skill_dir}")
            continue
        fm, _ = parse_frontmatter(skill_md)
        if fm is None:
            error(f"no YAML frontmatter in {skill_md}")
            continue

        rel = skill_md.relative_to(REPO_ROOT)
        missing = REQUIRED_SKILL_KEYS - fm.keys()
        if missing:
            error(f"{rel}: missing frontmatter keys {sorted(missing)}")

        if fm.get("name") != skill_dir.name:
            error(f"{rel}: name '{fm.get('name')}' does not match directory '{skill_dir.name}'")

        if not re.match(r"^[a-z0-9-]+$", str(fm.get("name", ""))):
            error(f"{rel}: name '{fm.get('name')}' is not kebab-case")

        desc = collapsed_description(fm)
        if len(desc) > DESCRIPTION_LIMIT:
            error(f"{rel}: description is {len(desc)}/{DESCRIPTION_LIMIT} chars")
        elif len(desc) < 40:
            warn(f"{rel}: description is only {len(desc)} chars -- needs triggers and negative triggers")
        else:
            ok(f"{rel}: description {len(desc)}/{DESCRIPTION_LIMIT}")

        tools = fm.get("allowed-tools") or []
        if isinstance(tools, str):
            tools = [t.strip() for t in tools.split(",") if t.strip()]
        bad_tools = [t for t in tools if t not in VALID_TOOLS]
        if bad_tools:
            error(f"{rel}: unknown tool name(s) in allowed-tools: {bad_tools}")

        model = fm.get("model")
        if model and model not in VALID_MODELS:
            error(f"{rel}: model '{model}' is not a recognized alias {sorted(VALID_MODELS)}")

        target = fm.get("agent") or fm.get("subagent")
        if target and target not in agent_names:
            error(f"{rel}: agent '{target}' has no profile in agents/ (found: {sorted(agent_names)})")

        version = fm.get("version")
        if not version:
            warn(f"{rel}: no version field")
        else:
            versions[skill_dir.name] = str(version)
            if plugin_version and str(version) != plugin_version:
                warn(
                    f"{rel}: version {version} differs from plugin.json {plugin_version} "
                    "-- intentional only if this skill did not change"
                )

    return versions


def validate_agents():
    if not AGENTS_DIR.is_dir():
        error(f"agents directory missing: {AGENTS_DIR}")
        return
    for agent_md in sorted(AGENTS_DIR.glob("*.md")):
        fm, _ = parse_frontmatter(agent_md)
        rel = agent_md.relative_to(REPO_ROOT)
        if fm is None:
            error(f"no YAML frontmatter in {rel}")
            continue

        missing = REQUIRED_AGENT_KEYS - fm.keys()
        if missing:
            error(f"{rel}: missing frontmatter keys {sorted(missing)}")

        if fm.get("name") != agent_md.stem:
            error(f"{rel}: name '{fm.get('name')}' does not match filename '{agent_md.stem}'")

        tools = fm.get("allowed-tools") or []
        if isinstance(tools, str):
            tools = [t.strip() for t in tools.split(",") if t.strip()]
        bad_tools = [t for t in tools if t not in VALID_TOOLS]
        if bad_tools:
            error(f"{rel}: unknown tool name(s): {bad_tools}")

        model = fm.get("model")
        if model and model not in VALID_MODELS:
            error(f"{rel}: model '{model}' is not a recognized alias")

        ok(f"{rel}: agent frontmatter valid")

    # 8.2.2 — No analysis profile is granted fetch access: no `webfetch`
    # tool grant. (Agent `permissions:` frontmatter was removed — Devin CLI
    # ignores the key, CFG005 — so exec/build/fetch restraint lives in
    # prose rules and allowed-tools only.)
    #
    # The plugin's only egress path (dependency advisories) was removed, so
    # every analysis profile must have zero fetch access. preflight.py's
    # check_no_fetch_profile_shape() re-checks this at runtime, so a
    # hand-edited profile cannot reopen egress silently.
    ANALYSIS_PROFILES = {
        "discovery-subagent",
        "discovery-subagent-medium",
        "discovery-subagent-auto",
        "threat-model-subagent", "threat-model-qa-subagent",
        "threat-model-subagent-medium",
        "threat-model-qa-subagent-medium",
        "threat-model-subagent-auto",
        "threat-model-qa-subagent-auto",
        "report-qa-subagent",
        "report-qa-subagent-medium",
        "report-qa-subagent-auto",
    }

    for agent_md in sorted(AGENTS_DIR.glob("*.md")):
        if agent_md.stem not in ANALYSIS_PROFILES:
            continue
        fm, _ = parse_frontmatter(agent_md)
        if fm is None:
            continue
        rel = agent_md.relative_to(REPO_ROOT)

        tools = fm.get("allowed-tools") or []
        if isinstance(tools, str):
            tools = [t.strip() for t in tools.split(",") if t.strip()]
        if "webfetch" in tools:
            error(f"{rel}: profile must not list 'webfetch' -- no analysis profile is granted fetch access (v5)")


def validate_hooks():
    if not HOOKS_JSON.exists():
        error(f"hooks file not found: {HOOKS_JSON}")
        return
    try:
        hooks = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        error(f"invalid JSON in {HOOKS_JSON}: {exc}")
        return

    for event, entries in hooks.items():
        if event not in VALID_HOOK_EVENTS:
            error(f"hooks.json: '{event}' is not a valid hook event {sorted(VALID_HOOK_EVENTS)}")
            continue
        for entry in entries:
            matcher = entry.get("matcher", "")
            try:
                re.compile(matcher)
            except re.error as exc:
                error(f"hooks.json: matcher '{matcher}' is not a valid regex: {exc}")
            for hook in entry.get("hooks", []):
                cmd = hook.get("command", "")
                if not cmd:
                    error(f"hooks.json: {event} entry has an empty command")
                    continue
                # The guard must fail closed; a `||` terminal collapses exit 2
                # to 1 under PowerShell, which silently disables blocking.
                if "||" in cmd or "&&" in cmd:
                    error(
                        f"hooks.json: command for matcher '{matcher}' uses shell "
                        "control flow. A '||' chain turns a guard's exit 2 into "
                        "exit 1 under PowerShell, which Devin treats as "
                        "non-blocking. Use a single invocation (decisions.md #13)."
                    )
                # Devin substitutes no plugin-root variable into hook commands.
                # ${CLAUDE_PLUGIN_ROOT} is honored only by the MCP config
                # importer, so a hook using it resolves to a non-existent path;
                # Python then exits 2, which Devin reads as "block", and EVERY
                # matching tool call is refused until the plugin is removed.
                # Verified empirically: a hook's environment carries only
                # DEVIN_PROJECT_DIR. See decisions.md decision 22.
                for bad in re.findall(r"\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}?", cmd):
                    error(
                        f"hooks.json command for matcher '{matcher}' uses "
                        f"${{{bad}}}, which Devin does NOT substitute into hook "
                        "commands. The path will not resolve, Python will exit 2, "
                        "and every matching tool call will be blocked. Resolve the "
                        "path inside the interpreter (pathlib.Path.home()) instead."
                    )
                # %VAR% is cmd.exe syntax and is not substituted either -- same
                # blocking failure, verified empirically.
                for bad in re.findall(r"%([A-Z_]{3,30})%", cmd):
                    error(
                        f"hooks.json command for matcher '{matcher}' uses %{bad}%, "
                        "which Devin does not substitute. Use ${VAR} or resolve the "
                        "path inside the interpreter."
                    )
                for ref in re.findall(r"\$\{DEVIN_PROJECT_DIR\}/([^\"\s]+)", cmd):
                    warn(
                        f"hooks.json resolves '{ref}' under ${{DEVIN_PROJECT_DIR}}, "
                        "i.e. inside the repository under review. This plugin must "
                        "not write to or execute code from the target repository."
                    )
    pre_matchers = {e.get("matcher", "") for e in hooks.get("PreToolUse", [])}
    if not any("write" in m for m in pre_matchers):
        error("hooks.json has no PreToolUse matcher covering 'write'")

    # webfetch is granted to no profile at all, so no webfetch hook matcher of
    # either kind is expected — a stale one implies a re-added fetch path.
    post_matchers = {e.get("matcher", "") for e in hooks.get("PostToolUse", [])}
    if any("webfetch" in m for m in pre_matchers | post_matchers):
        error("hooks.json has a webfetch matcher; the plugin has no fetch path")

    if not results["errors"]:
        ok("hooks.json valid (fail-closed, no unsupported variables, write audit covered)")


def validate_references_and_scripts():
    if not REFERENCES_DIR.is_dir():
        error(f"references directory missing: {REFERENCES_DIR}")
    else:
        expected = [
            "evidence-rules.md", "risk-matrix.md", "report-template.md",
            "findings-schema.json", "frameworks/README.md",
            "frameworks/stride-per-element.md", "frameworks/owasp-web-top10.md",
            "frameworks/owasp-api-top10.md", "frameworks/owasp-llm-top10.md",
            "frameworks/owasp-agentic-top10.md",
            "frameworks/mitre-atlas-techniques.md",
            "frameworks/mitre-attack-subset.md",
            "frameworks/csa-maestro-layers.md",
            "frameworks/iso-27001-annex-a.md",
            "frameworks/nist-csf-2.0.md",
            "frameworks/soc2-cc.md",
            "frameworks/owasp-asvs.md",
            "discovery/technology-fingerprints.md",
            "discovery/security-control-taxonomy.md",
            "discovery/secrets-patterns.md",
            "discovery/tenancy-isolation-patterns.md",
            "discovery/data-classification.md",
            "discovery/deployment-and-config-plane.md",
            "discovery/entitlement-and-identity.md",
            "dfd/flow-categories.md", "dfd/flow-extraction-patterns.md",
            "dfd/cicd-trust-boundary.md", "dfd/mermaid-conventions.md",
        ]
        for rel in expected:
            if not (REFERENCES_DIR / rel).is_file():
                error(f"missing reference file: references/{rel}")
        schema = REFERENCES_DIR / "findings-schema.json"
        if schema.is_file():
            try:
                json.loads(schema.read_text(encoding="utf-8"))
                ok("findings-schema.json is valid JSON")
            except json.JSONDecodeError as exc:
                error(f"findings-schema.json is not valid JSON: {exc}")

    if not PLUGIN_SCRIPTS_DIR.is_dir():
        error(f"plugin scripts directory missing: {PLUGIN_SCRIPTS_DIR}")
        return
    for name in (
        "hook_guard.py", "exec_telemetry.py", "findings_state.py", "validate_report.py",
        "preflight.py", "assemble_report.py", "scout_repo.py",
        "group_components.py", "scope_group_facts.py",
        "aggregate_threat_groups.py", "verify_manifest.py", "verify_threat_groups.py",
        "cleanup_review.py", "persist_subagent_output.py", "remap_pending_ids.py",
        "report_integrity.py",
        "validate_citations.py", "sort_findings.py",
        "validate_user_inputs.py",
        "render_dfd.py", "render_attack_paths.py", "render_attack_graph.py", "diff_graph.py", "identify_assets.py", "merge_threat_graph_annotations.py",
        "mermaid_grammar.py",
        "derive_units.py", "plan_review.py",
        "context_state.py", "migrate_baseline.py", "merge_dfd_graph_edges.py",
        "record_decision.py",
        "scan_history.py", "scan_hygiene.py", "link_tenancy_findings.py",
        "list_assessed_without_findings.py", "check_adjudication_coverage.py",
        "residual_risk_rollup.py", "render_prior_findings.py",
        "export_sarif.py", "export_sbom.py", "ci_gate.py", "export_workitems.py", "portfolio_rollup.py",
        "anchor_findings.py", "check_actor_consistency.py",
        "check_lapsed_adjudication.py",
        "extract_citation_quotes.py", "finalize_report.py",
        "normalize_manifest_counts.py", "plan_sections.py",
        "prepare_threat_tasks.py", "qa_consolidate_findings.py",
        "repair_citations.py", "scope_graph.py", "secret_mask.py",
        "seed_controls_actors.py", "set_subagent_model.py",
        "test_scope.py", "verify_graph.py",
        "sec_review.py",
        # evaluate.py, ci.py, and materialise_corpus.py are dev-only tooling
        # (tools/), not runtime pipeline scripts -- they never shipped with
        # a review run and do not belong in this list.
    ):
        script = PLUGIN_SCRIPTS_DIR / name
        if not script.is_file():
            error(f"missing runtime script: scripts/{name}")
            continue
        source = script.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            error(f"scripts/{name} has a syntax error: {exc}")
            continue
        # Runtime scripts must be stdlib-only so the plugin needs no install step.
        # Imports of other bundled plugin scripts in the same directory are
        # allowed because they are part of the plugin, not third-party deps.
        stdlib = set(sys.stdlib_module_names)
        allowed_local = {f.stem for f in PLUGIN_SCRIPTS_DIR.glob("*.py")}
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                mods = [node.module.split(".")[0]]
            for mod in mods:
                if mod not in stdlib and mod not in allowed_local:
                    error(f"scripts/{name} imports non-stdlib module '{mod}'")
        ok(f"scripts/{name} parses and is stdlib-only")

        # Unbound-global scan (ticket #80): a name that resolves to global
        # scope but is bound neither at module level nor in builtins is a
        # guaranteed NameError at first call -- the `_split_row` defect
        # class, which previously shipped green.
        try:
            unbound = unbound_names.find_unbound_globals(source, str(script))
        except SyntaxError as exc:
            error(f"scripts/{name} fails scope analysis: {exc}")
            continue
        for hit in unbound:
            line_hint = (
                f" (first read near line {hit.first_line})" if hit.first_line else ""
            )
            error(
                f"scripts/{name}: '{hit.name}'{line_hint} resolves to global "
                f"scope in {'; '.join(hit.scopes)} but is never bound at "
                "module level and is not a builtin -- NameError at first call"
            )
        if not unbound:
            ok(f"scripts/{name} binds every global-scope reference")

    # Smoke test for the new parallel threat-model helpers.
    for test_name in ("test_group_merge.py", "test_aggregate_no_loss.py", "test_scout_repo.py", "test_render_dfd.py", "test_scan_history.py", "test_scan_hygiene.py", "test_scope_group_facts.py", "test_materialise_corpus.py", "test_list_assessed_without_findings.py", "test_check_adjudication_coverage.py", "test_findings_state.py", "test_previous_missing_disclosure.py", "test_dependency_scope_disclosure.py", "test_detection_guidance.py", "test_findings_table_columns.py", "test_merge_dfd_graph_edges.py", "test_validate_citations.py", "test_merge_threat_graph_annotations.py", "test_identify_assets.py", "test_diff_graph.py", "test_graph_population.py", "test_pipeline_defects_baseline.py", "test_schema_3_id_basis.py", "test_residual_risk_rollup.py", "test_crosswalks.py", "test_diff_scope.py", "test_record_decision.py", "test_export_sarif.py", "test_export_sbom.py", "test_ci_gate.py", "test_export_workitems.py", "test_portfolio_rollup.py", "test_measure_id_stability.py", "test_validate_user_inputs.py", "test_guard_probe.py", "test_hook_probe_expectations.py", "test_exec_telemetry.py", "test_corpus_contract.py", "test_evaluate_modes.py", "test_run_tests.py", "test_build_release.py", "test_ref_normalization.py", "test_hardening_batch2.py", "test_dfd_diagrams.py", "test_recommendations.py", "test_full_coverage.py", "test_render_attack_paths.py", "test_render_attack_graph.py", "test_link_tenancy_findings.py", "test_p1_repairs.py", "test_p2_changes.py", "test_pipeline_defects_27gj.py", "test_pipeline_defects_41.py", "test_quality_gates.py", "test_sec_review_driver.py", "test_model_presets.py", "test_set_subagent_model.py", "test_prepare_release.py", "test_prior_finding_buckets.py", "test_report_validation_counts.py", "test_finalize_register_reconcile.py", "test_post_delta_citation_repair.py", "test_unbound_names.py", "test_repair_citations_resolution.py", "test_validator_gates_94.py", "test_pipeline_defects_b768cb84.py", "test_repo_facts_signals.py", "test_publication_guard.py", "test_derive_units.py", "test_deployable_graph_wiring.py", "test_attack_path_card_fields.py", "test_dfd_visual_grammar.py", "test_rendered_edge_consistency.py", "test_fact_claim_gates.py", "test_mermaid_lint.py", "test_mermaid_render.py", "test_compose_corpus.py", "test_pipeline_enhancements_p.py", "test_report_assembly_integrity.py", "test_recall_regressions.py"):
        # Tests live in tests/, not plugin/scripts/, so they never ship --
        # each imports its target module via a sys.path bootstrap pointing
        # back at plugin/scripts/.
        test = DEV_TESTS_DIR / test_name
        if not test.is_file():
            continue
        proc = subprocess.run(
            [sys.executable, str(test)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            out = ""
            if proc.stderr:
                out += f"[stderr]\n{proc.stderr}"
            if proc.stdout:
                out += f"[stdout]\n{proc.stdout}"
            error(f"{test_name} failed:\n{out or '(no output)'}")
        else:
            ok(f"{test_name} smoke test passed")

    validate_shell_discipline()


# Shell constructs that broke a real run. Each is platform-specific, and the
# orchestrator is instructed to use a bundled Python script instead. Keyed by the
# pattern to find, valued by why it is banned.
BANNED_SHELL = {
    r"<<'?[A-Z]{2,}'?": "heredoc -- PowerShell has no heredoc; this is a parse error",
    r"Measure-Object": "PowerShell-only; count in Python",
    r"Get-Content[^\n]*\|\s*Set-Content": "rewrites encoding and line endings on PS 5.1; corrupts the report",
    r"\bwc -l\b": "POSIX-only; count in Python",
    r"\bhead\b": "POSIX-only filter; use Python",
    r"\btail\b": "POSIX-only filter; use Python",
    r"\btee\b": "POSIX-only stream utility; use Python",
    r"[12]>&[12]": "shell stream redirection; not portable and hides failures",
    r"(?:^|\s)>+\s+[^\s]": "shell output redirect or append; use a script argument or Python instead",
    r"git config --global": "persistent change to the user's environment; use 'git -c safe.directory=' per invocation",
}


def validate_shell_discipline():
    """The orchestrator must not be told to use platform-specific shell logic.

    Every entry here corresponds to an observed failure in a real session. Prose
    in a SKILL.md is executable instruction, so a PowerShell-flavored example is
    a portability defect even though it is 'only documentation'.
    """
    review = SKILLS_DIR / "review" / "SKILL.md"
    if not review.is_file():
        return
    text = review.read_text(encoding="utf-8")
    marker = "## Shell discipline"

    # Scan only fenced code blocks. Prose that *warns against* a construct
    # necessarily names it -- "do not use Get-Content | Set-Content" must not be
    # flagged as an instruction to use it. Commands the orchestrator is meant to
    # run always appear in a fence, so that is the signal with no false positives.
    hits = 0
    in_fence = False
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            continue
        for pattern, why in BANNED_SHELL.items():
            m = re.search(pattern, line)
            if m:
                error(
                    f"skills/review/SKILL.md line {line_no}: runnable example uses "
                    f"'{m.group(0)}' -- {why}"
                )
                hits += 1
    if marker not in text:
        error(
            "skills/review/SKILL.md has no '## Shell discipline' section. The "
            "orchestrator needs the explicit ban, or shell logic creeps back in."
        )
    elif not hits:
        ok("skills/review/SKILL.md is free of platform-specific shell instructions")


def validate_framework_currency():
    """Warn when a bundled framework file's `review-by` date has passed.

    Review-by dates live in references/frameworks/README.md's Currency table
    (one row per file, the last column is the ISO review-by date); a file may
    also carry its own `**Review by:** YYYY-MM-DD` header line. Both forms are
    checked. This is a warn-only check -- an overdue refresh is maintenance
    debt, not a structural defect, and the plugin's own `reference_gap`
    mechanism already covers staleness at run time.
    """
    if not FRAMEWORKS_DIR.is_dir():
        return
    today = date.today().isoformat()
    stale = set()

    readme = FRAMEWORKS_DIR / "README.md"
    if readme.is_file():
        for line in readme.read_text(encoding="utf-8").splitlines():
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not cells or not (cells[0].startswith("`") and cells[0].endswith(".md`")):
                continue
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", cells[-1]) and cells[-1] < today:
                stale.add(f"{cells[0].strip('`')} (review-by {cells[-1]})")

    for md in sorted(FRAMEWORKS_DIR.glob("*.md")):
        text = md.read_text(encoding="utf-8")
        for m in re.finditer(
            r"review[ -]by:?\**:?\s*`?(\d{4}-\d{2}-\d{2})", text, re.IGNORECASE
        ):
            if m.group(1) < today:
                stale.add(f"{md.name} (review-by {m.group(1)})")

    if stale:
        warn("framework reference(s) past their review-by date -- refresh per "
             f"plugin/docs/extending.md: {sorted(stale)}")
    else:
        ok("all bundled framework references are within their review-by dates")


def validate_readme_versions(plugin_version):
    """Check plugin/README.md -- the shipped product readme -- not the repo
    root's README.md, which is a dev-repo landing page with no version table
    of its own since the shippable plugin moved to plugin/."""
    if not PLUGIN_README.is_file():
        error(f"README.md not found at {PLUGIN_README}")
        return
    text = PLUGIN_README.read_text(encoding="utf-8")
    if EXPECTED_PLUGIN_NAME not in text:
        error(f"plugin/README.md does not mention '{EXPECTED_PLUGIN_NAME}'")
        return
    stale = []
    for m in re.finditer(rf"{EXPECTED_PLUGIN_NAME}[^\n]*?\|\s*(\d+\.\d+\.\d+)", text):
        if m.group(1) != plugin_version:
            stale.append(m.group(1))
    for m in re.finditer(r"sec-review/[^\n]*?\(v(\d+\.\d+\.\d+)\)", text):
        if m.group(1) != plugin_version:
            stale.append(m.group(1))
    if stale:
        error(
            f"plugin/README.md shows version(s) {sorted(set(stale))} for the plugin but "
            f"plugin.json is {plugin_version} -- documentation parity violation"
        )
    else:
        ok(f"plugin/README.md version references match plugin.json ({plugin_version})")


def validate_no_stale_links():
    """Any references/... path mentioned in *shipped* plugin Markdown must exist.

    Scoped to PLUGIN_DIR only: the repository root and plugin/ are separate
    trees (see the directory-split decision in `decisions.md`), so
    development-only material (`evaluation/`, `tools/`, `tests/`, docs at the
    root) is never walked here.
    """
    for md in sorted(PLUGIN_DIR.rglob("*.md")):
        text = md.read_text(encoding="utf-8")
        for ref in set(re.findall(r"`(references/[A-Za-z0-9_./-]+\.(?:md|json))`", text)):
            if not (PLUGIN_DIR / ref).is_file():
                error(f"{md.relative_to(REPO_ROOT)} links to missing file: {ref}")
        for ref in set(re.findall(r"`(scripts/[A-Za-z0-9_./-]+\.py)`", text)):
            if not (PLUGIN_DIR / ref).is_file():
                error(f"{md.relative_to(REPO_ROOT)} links to missing file: {ref}")


def validate_requirements_doc_links():
    """`plugin/...`-prefixed paths in the requirements spec must exist.

    The requirements document is a living, continuously-edited source of
    truth (unlike decisions.md, an append-only historical log deliberately
    NOT re-pointed at plugin/ when the repository was restructured -- its
    citations are point-in-time and stay as originally written). This is
    the equivalent of validate_no_stale_links() for the one dev-root
    document actively kept accurate against the current layout.
    """
    if not REQUIREMENTS_DOC.is_file():
        return
    text = REQUIREMENTS_DOC.read_text(encoding="utf-8")
    for ref in set(re.findall(r"`(plugin/(?:references|scripts|agents|skills)/[A-Za-z0-9_./-]+\.(?:md|json|py))`", text)):
        if not (REPO_ROOT / ref).is_file():
            error(f"{REQUIREMENTS_DOC.name} links to missing file: {ref}")


def main() -> int:
    if not PLUGIN_DIR.exists():
        error(f"plugin directory not found: {PLUGIN_DIR}")
        return 1

    print(f"Validating {PLUGIN_DIR.relative_to(REPO_ROOT)}\n")
    manifest = validate_plugin_json()
    plugin_version = (manifest or {}).get("version")
    validate_skills(plugin_version)
    validate_agents()
    validate_hooks()
    validate_references_and_scripts()
    validate_framework_currency()
    validate_no_stale_links()
    validate_requirements_doc_links()
    if plugin_version:
        validate_readme_versions(plugin_version)

    print(
        f"\n{results['ok']} checks passed, "
        f"{len(results['warnings'])} warning(s), "
        f"{len(results['errors'])} error(s)"
    )
    if results["errors"]:
        print("\nVALIDATION FAILED")
        return 1
    print("\nVALIDATION PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
