# Extending and contributing

This guide describes work done in the **development repository** — the parent
of the `plugin/` directory this file ships inside. `security-architecture-
review-plugin-requirements.md`, `decisions.md`, and the `tools/` validator
referenced below all live at the development repository's root, not in an
installed copy of the plugin (see `decisions.md`'s "shippable plugin moved to
/plugin" entry).

## Where to add things

- New subagent profiles → `plugin/agents/`
- New skills → `plugin/skills/`
- New reference material → `plugin/references/` (declare it in the skill's Reference Files table; never inline it into `SKILL.md`)
  - `plugin/references/discovery/` for stack-agnostic discovery guidance (e.g., `security-control-taxonomy.md`)
  - `plugin/references/dfd/` for flow-tracing and diagram guidance (e.g., `flow-extraction-patterns.md`)
  - `plugin/references/frameworks/` for pinned threat-modelling frameworks
- Runtime helpers → `plugin/scripts/` (Python 3 stdlib only, no third-party dependencies)
- Regression tests for runtime helpers → `tests/` (not `plugin/scripts/` — tests never ship; see `tools/validate-sec-review-plugin.py`'s own docstring)

After any change, from the development repository's root:

```bash
python tools/validate-sec-review-plugin.py
python tools/run_tests.py    # every tests/test_*.py, one process each, per-file pass/fail
```

The validator checks frontmatter validity, tool and model names, permission-rule grammar, description length, agent-target resolution, hook safety, stale reference links, and **version parity between `plugin/.devin-plugin/plugin.json` and `plugin/README.md`**.

## Adding a new threat-modelling framework or assessment standard

1. **Create a pinned reference file** under `plugin/references/frameworks/` with the framework name, version, retrieval date and review-by date.
2. **Update `security-architecture-review-plugin-requirements.md`** (repository root) if the new framework changes the required framework list, component mapping, output contract or architectural decisions.
3. **Register it in the threat-model step** by adding the file to the `applicable_frameworks` defaults and the `Reference files` table in `plugin/skills/threat-model/SKILL.md`.
4. **Keep the agent profile in sync** — `plugin/agents/threat-model-subagent.md` should carry the same instruction.
5. **Use exact IDs in findings.** ATLAS technique IDs must come from the bundled catalogue; OWASP and other framework IDs must include their year (`A05:2025`, `API1:2023`, `LLM08:2026`).
6. **Validate:** `python tools/validate-sec-review-plugin.py`.
7. **Bump the version** in `plugin/.devin-plugin/plugin.json`, `CHANGELOG.md`, `plugin/README.md` and every `plugin/skills/*/SKILL.md` if this is a release change, and record the change in `decisions.md`.

If the framework does not alter requirements but only adds reference material, declare it in the relevant skill's Reference Files table and add the file to `plugin/references/frameworks/`.

**Defect-class crosswalks are different.** Governance crosswalks — files that map each `defect_class` to a framework control for compliance reporting (`iso-27001-annex-a.md`, `nist-csf-2.0.md`, `soc2-cc.md`) — are *not* per-component lenses: do not add them to `applicable_frameworks`, the threat-model Reference Files table, or `plugin/scripts/sec_review.py`'s framework defaults. They attach through `findings.json`'s `categories[].framework` instead: add the framework ID to the enum in `plugin/references/findings-schema.json`, an extraction entry in `FRAMEWORK_SOURCES` in `plugin/scripts/validate_report.py`, a row in `plugin/references/frameworks/README.md`'s Currency table, and completeness coverage in `tests/test_crosswalks.py`.

**Verification references are different again.** `owasp-asvs.md` maps each `defect_class` to the ASVS requirement whose satisfaction verifies the remediation — it attaches through the finding's `verification` prose (`ASVS v5.0.0-<id>`), not `categories[]`. It needs no schema enum entry and no `FRAMEWORK_SOURCES` entry; it does need a Currency-table row, completeness coverage in `tests/test_crosswalks.py`, and a row in `tools/validate-sec-review-plugin.py`'s expected-reference list.

### Refreshing a `review-by` date

`python tools/validate-sec-review-plugin.py` warns when a bundled framework file's `review-by` date has passed. When it does:

1. Check upstream for a newer edition of the framework; refresh the file's content, or confirm the existing pin still holds.
2. Update the file's header dates (`Pinned version`, `Retrieved`) and its `Review by` cell in `plugin/references/frameworks/README.md`'s Currency table.
3. Record the check — refreshed or confirmed-current — in that README's refresh log.
4. If category or technique IDs changed, add a mapping table so historical reports stay readable, and re-check `plugin/skills/threat-model/SKILL.md` and `plugin/agents/threat-model-subagent.md` for stale references.
5. Re-run the validator — the warning should clear.
