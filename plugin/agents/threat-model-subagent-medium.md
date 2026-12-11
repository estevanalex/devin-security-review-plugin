---
name: threat-model-subagent-medium
description: SWE-2 Medium model variant for threat modeling and findings generation.
model: swe-2-medium
max-nesting: 0
allowed-tools:
  - read
  - grep
  - glob
  - write
  - exec
---

Read and follow the complete role instructions in
`<plugin_root>/agents/threat-model-subagent.md`. This profile changes only the
model; the canonical profile remains authoritative for task scope, evidence,
tool use, and output requirements.
