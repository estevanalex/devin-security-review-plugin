# Frameworks applied

Frameworks are applied by component type — complementary, not interchangeable.

| Component type | Frameworks |
|---|---|
| Web / API / Infrastructure | STRIDE, OWASP Top 10:2025, OWASP API Security Top 10 2023, MITRE ATT&CK |
| AI/ML (models, RAG, embeddings) | STRIDE, OWASP GenAI LLM Top 10 2026, MITRE ATLAS v6 |
| Agentic (autonomous agents, tool use) | STRIDE, OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026 (ASI), MITRE ATLAS v6, CSA MAESTRO |

The corpus also carries `references/frameworks/iso-27001-annex-a.md`, a defect-class → ISO/IEC 27001:2022 Annex A control crosswalk for governance reporting — it maps defect classes, not component types, so it sits outside the per-component application table above.

Framework content is **bundled** under `references/frameworks/`, each file carrying a pinned version, retrieval date, and review-by date. This makes output reproducible between runs and removes the network from the framework-content critical path. `webfetch` is never used to source framework or standards content — it is granted to no profile at all (see `docs/guardrails.md`). Where a bundled file is insufficient or past its `review-by` date, the subagent reports a `reference_gap` rather than filling it from memory.

`applicable_frameworks` is decided by Discovery's own judgement of the component types present, informed by `scout_repo.py`'s deterministic `ai_agentic_detected` signal (from manifest dependencies, a bounded source-import sample, and MCP config files) — a positive signal is a strong prompt to apply the AI/ML and Agentic framework rows below, not a substitute for Discovery confirming it against the actual code.

## Version note

Two standards moved after the requirements were written. The current web list is **OWASP Top 10:2025** (not 2021 — `A03` is now Software Supply Chain Failures, and Injection moved to `A05`), and the LLM list is **OWASP GenAI LLM Top 10 2026**, in which System Prompt Leakage became **Hidden Context Exposure (LLM08:2026)** and Vector & Embedding Weaknesses became **LLM09:2026**. Always cite category IDs with their year.
