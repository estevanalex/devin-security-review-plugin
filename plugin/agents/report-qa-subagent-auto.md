---
name: report-qa-subagent-auto
description: Customizable-model variant for the read-only report QA audit. Carries the user's pinned model when set with set_subagent_model.py; otherwise resolves to the session's default subagent model (agent.subagent_model or the team default).
max-nesting: 0
allowed-tools:
  - read
  - grep
  - glob
---

Read and follow the complete role instructions in
`<plugin_root>/agents/report-qa-subagent.md`. This profile changes only the
model; the canonical profile remains authoritative for task scope, evidence,
tool use, and output requirements.
