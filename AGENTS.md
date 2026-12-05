# AGENTS.md — Security Architecture Review Plugin

> Rules for editing this plugin. Everything an installed copy of the plugin needs
> at runtime lives under `plugin/`; no runtime instruction belongs in this file.

## Source-code maintenance

If you are editing this plugin rather than running it:

- **The shippable plugin lives in `plugin/`.** Everything an installed copy needs — `.devin-plugin/`, `hooks.json`, `skills/`, `agents/`, `scripts/`, `references/`, and user-facing `docs/` — is under `plugin/`. Everything else at the repository root (`AGENTS.md`, `decisions.md`, `security-architecture-review-plugin-requirements.md`, `CHANGELOG.md`, `evaluation/`, `research/`, `tools/`, `tests/`) is development-only and must never move into `plugin/`. See the directory-split decision in `decisions.md`.
- Runtime guardrails for reviews apply to the *target* repository and live in `plugin/`. Maintenance may touch `plugin/skills/`, `plugin/agents/`, `plugin/scripts/`, `plugin/references/`, `plugin/.devin-plugin/`, `plugin/docs/`, `plugin/README.md`, `research/`, `tests/`, `tools/`, and this file.
- **If a change alters an outcome contract (an `OUT-*` requirement — output artifacts, finding content, boundaries, disclosure, interface, or evaluation gates), update `security-architecture-review-plugin-requirements.md` as the source of truth.** Mechanism changes (pipeline topology, agent roster, scripts, model tiers) are recorded in `decisions.md`, not the requirements doc — see the plugin-directory decision in `decisions.md`.
- Keep `plugin/.devin-plugin/plugin.json`, `decisions.md`, `CHANGELOG.md`, `plugin/README.md`, `security-architecture-review-plugin-requirements.md` and the `version` field in every `plugin/skills/*/SKILL.md` in sync when bumping the version.
- Keep documentation in sync: when sections move between `plugin/README.md` and `plugin/docs/*.md`, or a new `plugin/docs/*.md` file is added, update `plugin/docs/index.md` and the `plugin/README.md` Further reading list. Ensure `plugin/README.md` version references remain consistent with `plugin/.devin-plugin/plugin.json`.
- Keep skill/agent pairs in sync: a guardrail, output contract, or reference instruction changed in a skill should be reflected in the matching `plugin/agents/*-subagent.md` profile.
- If you change the control families or framework mapping in `plugin/references/discovery/security-control-taxonomy.md`, keep the subject-family checklist in `plugin/agents/threat-model-subagent.md` and `plugin/skills/threat-model/SKILL.md` in sync. Treat the taxonomy as the source of truth for the subject families.
- A regression test for a script in `plugin/scripts/` lives in `tests/`, not alongside the script — tests never ship. See any existing `tests/test_*.py` for the `sys.path` bootstrap convention that imports the target module from `plugin/scripts/`.
- **Keep the script catalog in sync.** `plugin/docs/scripts.md` is the canonical catalog for every permanent script in `plugin/scripts/`: its purpose, its reads/writes (data flow), and the schema of its output, if any. When a new permanent script is added to `plugin/scripts/`, add a corresponding row to `plugin/docs/scripts.md` and, if the script emits a new machine-readable file, create or update a `plugin/references/*-schema.json` schema for it. When a script is removed or deprecated, remove its row from `plugin/docs/scripts.md` and any obsolete schema it exclusively produced. Treat `scripts.md` as a required deliverable for any script change.
- **Never use heredoc strings for git commands in PowerShell.** Shells like PowerShell treat `<<` as a redirection operator, so patterns like `git commit -m "$(cat <<'EOF' ... EOF )"` fail. For any git action that requires a multi-line message or body — commits, PRs, tags, etc. — write the text to a temporary file and pass that file as the action's parameter (e.g., `git commit -F .commitmsg.txt` or `gh pr create --body-file .prbody.txt`). Delete the temporary file once the action succeeds.
- Run `python tools/validate-sec-review-plugin.py` before committing.

## Where the runtime rules live

Do not add or duplicate runtime guardrails here. If you need to change how the plugin behaves when reviewing a target repository, edit the shipped files:

| Rule | Canonical home |
|---|---|
| Write containment / no source edits | `plugin/docs/guardrails.md`, `plugin/scripts/hook_guard.py` |
| No execution of target code / no live environment access | `plugin/docs/guardrails.md`, `plugin/agents/*-subagent.md` |
| No network access | `plugin/docs/guardrails.md`, `plugin/agents/threat-model-subagent.md`, `plugin/agents/threat-model-qa-subagent.md` |
| Prompt-injection / untrusted repository text | `plugin/agents/*-subagent.md` ("Untrusted content" sections) |
| Evidence and citation discipline | `plugin/references/evidence-rules.md` |
| Fail-closed / fail-soft distinction | `plugin/docs/guardrails.md` |
| Context economy / no full sections in context | `plugin/skills/review/SKILL.md` |
| Style (US English, register, banned words) | `plugin/agents/*-subagent.md`, `plugin/skills/*/SKILL.md` |
| Honesty about coverage | `plugin/agents/*-subagent.md`, `plugin/skills/*/SKILL.md`, `plugin/references/report-template.md` |
| Default to full coverage / when `sampled` is allowed | `plugin/skills/review/SKILL.md`, `plugin/scripts/preflight.py` |

For the user-facing description of what the plugin is, see `plugin/README.md`.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub issues for `estevanalex/devin-security-review-plugin`; use `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

Triage uses the default canonical label strings `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context domain docs: `GLOSSARY.md` at the repo root and ADRs under `docs/adr/`. See `docs/agents/domain.md`.
