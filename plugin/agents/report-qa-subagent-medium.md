---
name: report-qa-subagent-medium
description: SWE-2 Medium model variant for the read-only report QA audit.
model: swe-2-medium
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
