# OWASP GenAI / LLM Top 10 — 2026 (with 2025 v2.0 mapping)

**Pinned version:** OWASP GenAI LLM Top 10 **2026**
**Released:** August 2026. The 2025 (v2.0) edition is now archived upstream.
**Sources:** https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ and https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/
**Retrieved:** 2026-08-14

> **OUT-6 reconciliation.** The requirements pin "OWASP Top 10 for LLM
> Applications 2025 (v2.0)". That edition was superseded in August 2026. This
> corpus leads with 2026 and retains the full 2025 list plus a mapping table, so
> reports remain comparable against earlier reviews. State in the report which
> edition was applied.
>
> OUT-6 requires that System Prompt Leakage and Vector & Embedding Weaknesses
> be **explicitly** checked. Both still exist in 2026, renamed and renumbered —
> see the mapping table. Do not treat them as covered by an older category.

## 2026 list (apply this)

| ID | Category | Movement |
|---|---|---|
| LLM01:2026 | Prompt Injection | Unchanged at #1. Now explicitly covers cross-modal injection hidden in images or audio |
| LLM02:2026 | Sensitive Information Disclosure | Unchanged at #2 |
| LLM03:2026 | Excessive Agency | Up from #6 — agentic deployments are where observed damage concentrates |
| LLM04:2026 | Supply Chain | Down from #3 |
| LLM05:2026 | Data and Model Poisoning | Down from #4; now absorbs fine-tuning subversion |
| LLM06:2026 | Unbounded Consumption | Up from #10 |
| LLM07:2026 | Misinformation | Up from #9 |
| LLM08:2026 | Hidden Context Exposure | Renamed and broadened from System Prompt Leakage |
| LLM09:2026 | Vector and Embedding Weaknesses | Down one from #8 |
| LLM10:2026 | Improper Output Handling | Down from #5; broader scope |

The 2026 edition is explicit about its own boundary: it covers the model **as a
component inside an application**. Once the model becomes an actor — with tools
it can call, memory persisting across sessions, and downstream consequences —
the risk moves to the Agentic Top 10. Apply both where both are true.

## 2025 → 2026 mapping

| 2025 (v2.0) | 2026 | Note |
|---|---|---|
| LLM01:2025 Prompt Injection | LLM01:2026 Prompt Injection | Scope widened to cross-modal |
| LLM02:2025 Sensitive Information Disclosure | LLM02:2026 Sensitive Information Disclosure | — |
| LLM03:2025 Supply Chain | LLM04:2026 Supply Chain | Moved down |
| LLM04:2025 Data and Model Poisoning | LLM05:2026 Data and Model Poisoning | Absorbs fine-tuning subversion |
| LLM05:2025 Improper Output Handling | LLM10:2026 Improper Output Handling | Moved down five |
| LLM06:2025 Excessive Agency | LLM03:2026 Excessive Agency | Moved up three |
| **LLM07:2025 System Prompt Leakage** | **LLM08:2026 Hidden Context Exposure** | Renamed, broadened |
| **LLM08:2025 Vector and Embedding Weaknesses** | **LLM09:2026 Vector and Embedding Weaknesses** | Renumbered |
| LLM09:2025 Misinformation | LLM07:2026 Misinformation | Moved up two |
| LLM10:2025 Unbounded Consumption | LLM06:2026 Unbounded Consumption | Moved up four |

## What to check per category

**LLM01:2026 Prompt Injection** — Where does untrusted content enter a prompt? Direct (user input) and indirect (retrieved documents, web content, database fields, file contents, tool output, other agents' output). Check for: concatenation of untrusted text into a system prompt; absence of delimiting or provenance marking; no output-side validation; cross-modal vectors where images, audio, or PDFs are passed to a multimodal model. Map to `AML.T0051` and its sub-techniques.

**LLM02:2026 Sensitive Information Disclosure** — Secrets, PII, or other tenants' data reachable through the model: injected into context, present in training or fine-tuning data, retrievable from the vector store, or returned in a completion. Check what the retrieval layer is authorised to read — if RAG queries the corpus with a service identity rather than the caller's identity, retrieval bypasses application authorisation. Also check prompt/response logging destinations.

**LLM03:2026 Excessive Agency** — Enumerate every tool the model can invoke and ask three questions per tool: what is the maximum damage of one call, is there a human confirmation gate, and is the credential scoped to only what the tool needs. Look for destructive tools (delete, transfer, deploy, email/send) without confirmation, shell or code-execution tools, tools sharing a broad credential, and unbounded autonomous loops with no iteration cap or budget.

**LLM04:2026 Supply Chain** — Model provenance: pulled by mutable tag, from an unverified hub, without checksum. Unvetted fine-tunes, adapters, or LoRA weights. Third-party plugin/tool/MCP-server dependencies. Unpinned SDK versions. Also applies to prompt templates and agent configurations pulled from remote sources at runtime.

**LLM05:2026 Data and Model Poisoning** — Who can write to training data, fine-tuning sets, RAG corpora, or the vector store? If any user-supplied content is indexed without review, a poisoning path exists. Check ingestion authorisation, content validation, provenance retention, and whether corpus writes are attributable. Map to `AML.T0020`, `AML.T0070` (RAG Poisoning), `AML.T0059`.

**LLM06:2026 Unbounded Consumption** — No token cap per request or per principal. No spend budget or cost alerting. Unbounded context growth. Recursive or self-invoking agent loops with no depth limit. Expensive model calls reachable without authentication. Note this is both an availability and a direct financial exposure — cite the cost path explicitly. Map to `AML.T0034` (Cost Harvesting), `AML.T0029`.

**LLM07:2026 Misinformation** — Model output consumed as authoritative without verification: used in a business decision, rendered as fact to a user, or written to a system of record. Includes hallucinated package/dependency names acted on by a build process (`AML.T0060`, `AML.T0062`). Check for grounding, citation, confidence handling, and human review on consequential outputs.

**LLM08:2026 Hidden Context Exposure** *(OUT-6 mandatory check)* — Broader than the old System Prompt Leakage. Anything in the model's context the user is not meant to see: system prompt, tool definitions and schemas, retrieved documents from other tenants, injected user records, few-shot examples containing real data, and internal reasoning. Check whether the system prompt contains secrets or authorisation logic — **a system prompt is not a security boundary**; if it holds an API key or a "do not reveal" rule protecting real data, that is a finding regardless of extraction difficulty. Map to `AML.T0056`.

**LLM09:2026 Vector and Embedding Weaknesses** *(OUT-6 mandatory check)* — Vector store lacking tenant partitioning, so similarity search crosses tenants. Retrieval not filtered by the caller's entitlements. Embedding inversion risk where embeddings of sensitive text are stored with weaker protection than the source. Unauthenticated or over-permissioned vector database. Collection-level rather than row-level access control. Cross-reference the tenancy negative test — a vector store is a data store and is in scope for it.

**LLM10:2026 Improper Output Handling** — Model output reaching a sensitive sink without validation: rendered as HTML (XSS), used in SQL, passed to a shell, written to a file path, used as a URL for a request, or deserialised. The model must be treated as an untrusted input source to every downstream component. Map to `AML.T0077`, `AML.T0067`.

## Application rules

- Apply whenever the repository contains an LLM/GenAI integration — a model SDK, an inference endpoint call, a prompt template, an embedding or vector store, or a RAG pipeline.
- Apply **in addition to** the Agentic Top 10 when agentic behaviour is present; they are complementary, not substitutes (OUT-6).
- Cite with the year (`LLM08:2026`). An unqualified `LLM07` is ambiguous across editions.
- Pair every LLM finding with a MITRE ATLAS technique ID where one exists.
- If the repository contains no GenAI components, state that once in the Framework Application section and do not fabricate coverage.
