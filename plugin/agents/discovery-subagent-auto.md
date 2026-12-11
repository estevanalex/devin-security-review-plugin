---
name: discovery-subagent-auto
description: Customizable-model variant for read-only repository discovery and data-flow analysis. Carries the user's pinned model when set with set_subagent_model.py; otherwise resolves to the session's default subagent model (agent.subagent_model or the team default).
max-nesting: 0
allowed-tools:
  - read
  - grep
  - glob
  - write
  - exec
---

Read and follow the complete role instructions in
`<plugin_root>/agents/discovery-subagent.md`. This profile changes only the
model; the canonical profile remains authoritative for task scope, evidence,
tool use, and output requirements.
