# Framework Reference Corpus

Pinned framework content used by the `threat-model` skill. These files are the
**authoritative source** for the review. Live `webfetch` is not available: the
bundled corpus is the sole authority, and any shortfall is reported as a
`reference_gap`.

## Currency

| File | Framework | Pinned version | Retrieved | Review by |
|---|---|---|---|---|
| `stride-per-element.md` | STRIDE | Microsoft STRIDE (stable) | 2026-08-14 | 2027-08-14 |
| `owasp-web-top10.md` | OWASP Top 10 (Web) | **2025** | 2026-08-14 | 2027-02-14 |
| `owasp-api-top10.md` | OWASP API Security Top 10 | **2023** | 2026-08-14 | 2027-02-14 |
| `owasp-llm-top10.md` | OWASP GenAI LLM Top 10 | **2026** (2025 v2.0 retained for mapping) | 2026-08-14 | 2027-02-14 |
| `owasp-agentic-top10.md` | OWASP Top 10 for Agentic Applications | **2026** | 2026-08-14 | 2027-02-14 |
| `mitre-attack-subset.md` | MITRE ATT&CK Enterprise | **v19.2** | 2026-08-29 | 2027-02-28 |
| `mitre-atlas-techniques.md` | MITRE ATLAS | **v6 / ATLAS-2026.08** | 2026-09-07 | 2027-03-07 |
| `csa-maestro-layers.md` | CSA MAESTRO | February 2025 (7-layer reference architecture) | 2026-08-14 | 2027-02-14 |
| `iso-27001-annex-a.md` | ISO/IEC 27001:2022 Annex A | 2022 (93 controls; defect-class crosswalk, not a per-component lens) | 2026-10-05 | 2027-04-05 |
| `nist-csf-2.0.md` | NIST Cybersecurity Framework (CSF) 2.0 | 2.0 (106 subcategories; defect-class crosswalk, not a per-component lens) | 2026-11-07 | 2027-05-07 |
| `soc2-cc.md` | SOC 2 Trust Services Criteria | 2017 TSC with 2022 points of focus (61 criteria; defect-class crosswalk, not a per-component lens) | 2026-11-07 | 2027-05-07 |
| `owasp-asvs.md` | OWASP Application Security Verification Standard (ASVS) | 5.0.0 (verification-requirement subset for `verification` citations; defect-class mapping, not a per-component lens or `categories[]` framework) | 2026-11-07 | 2027-05-07 |

`owasp-agentic-top10.md`'s own pin is unchanged at 2026 (still current — see the row above), but one of its ATLAS technique cross-references (`AML.T0104`, in the ASI04 entry) was stale after the ATLAS refresh below and has been corrected alongside it.

## Framework application by component type

The `threat-model` skill and the `threat-model-subagent` profile both apply this
table; it lives here so the two cannot drift:

| Component type | Required frameworks |
|---|---|
| Web / API / Infrastructure | STRIDE + OWASP Top 10:2025 (web) + OWASP API Security Top 10 2023 + MITRE ATT&CK where infrastructure-relevant |
| AI/ML (models, RAG, embeddings) | STRIDE + OWASP GenAI LLM Top 10 2026 + MITRE ATLAS |
| Agentic (autonomous agents, orchestration, tool use) | STRIDE + OWASP GenAI LLM Top 10 2026 + OWASP Agentic Top 10 2026 (ASI) + MITRE ATLAS + CSA MAESTRO |

Where a component spans rows, apply the union; where none applies, say so once in
`### Framework Application` rather than inventing a mapping.

## Upstream version drift notes

Two of the versions pinned had been superseded upstream by the time
the corpus was built. Both are recorded here rather than silently corrected,
because the contract explicitly forbids defaulting to "latest" without restating what
was used.

| Pinned version | Actual current | Action taken |
|---|---|---|
| OWASP Top 10 for Web — "current version at review time" | **Top 10:2025** (released Nov 2025, first revision since 2021) | Corpus uses 2025. Anyone assuming the 2021 list would map findings to superseded category IDs |
| OWASP Top 10 for LLM Applications 2025 (v2.0) | **GenAI LLM Top 10 2026** (released Aug 2026; 2025 now archived) | Corpus leads with 2026 and retains a 2025→2026 mapping table |

The two categories the contract insists must be explicitly checked still exist in the
2026 list, but renamed and renumbered:

- System Prompt Leakage (LLM07:2025) → **Hidden Context Exposure (LLM08:2026)**, broadened in scope
- Vector & Embedding Weaknesses (LLM08:2025) → **LLM09:2026**, same name

A reviewer citing `LLM07` without a year qualifier would now be ambiguous
between two different risks. Always cite with the year: `LLM08:2026`.

## Refresh log — 2026-08-29

Routine currency check against upstream. Two files had genuinely drifted; the
rest were confirmed still current and left untouched (OWASP Web/API/LLM/Agentic
Top 10s, STRIDE, CSA MAESTRO).

| File | Was | Now | What changed |
|---|---|---|---|
| `mitre-attack-subset.md` | v18-era | **v19.2** | ATT&CK v19 retired the "Defense Evasion" tactic, splitting it into **Stealth** (inherits `TA0005`) and the new **Defense Impairment** (`TA0112`). `T1562` (Impair Defenses) and `T1562.008` are revoked, superseded by `T1685` (Disable or Modify Tools) and `T1685.002`. Citations updated in this file, `agents/threat-model-subagent.md`'s control-family table, and `references/discovery/security-control-taxonomy.md`. Added `T1027.018` (Invisible Unicode), a new sub-technique directly evidenceable in source/config/prompt-template content. |
| `mitre-atlas-techniques.md` | ATLAS-2026.05 | **ATLAS-2026.07** | Three retired techniques — `AML.T0019` (Publish Poisoned Datasets), `AML.T0058` (Publish Poisoned Models), `AML.T0104` (Publish Poisoned AI Agent Tool) — were consolidated into a new parent, `AML.T0115` (Publish Poisoned AI Artifacts). ATLAS's own 2026.07 changelog does not clearly disambiguate the three variants' sub-technique suffixes (all three link to the same `.000` in the published changelog), so this corpus cites the parent ID rather than guessing — see the file's own "Usage rules". Also added: `AML.T0110.000/.001/.002` (AI Agent Tool Poisoning sub-techniques: Definition and Instructions, Implementation, Runtime Response) and `AML.T0018.003` (Manipulate AI Model: Modify Prompt Construction Logic). The stale `AML.T0104` cross-reference in `owasp-agentic-top10.md`'s ASI04 entry was corrected to `AML.T0115`. |

Confirmed unchanged (spot-checked against upstream, not merely assumed current):
OWASP Top 10 (Web) 2025 — category list matches exactly; OWASP API Security Top
10 2023 — no newer edition exists; OWASP GenAI LLM Top 10 2026 — matches the
Aug 4, 2026 release; OWASP Top 10 for Agentic Applications 2026 — ASI01–ASI10
category list matches exactly; CSA MAESTRO — still 7 layers, structurally
unchanged since Feb 2025 (now formally CSA-adopted, a status change only).

Mermaid syntax was reviewed separately and deliberately **not** refreshed:
recent releases (through mermaid.js 11.17) added new diagram types (Venn,
Ishikawa, Cynefin, Railroad — all still beta) and a new `@{shape: ...}` flowchart
shape syntax, but GitHub/GitLab/Azure DevOps's embedded renderers typically lag
the npm release by a wide margin, and `references/dfd/mermaid-conventions.md`'s
stated design goal is rendering natively with no external toolchain. Adopting
unverified new syntax risks the exact failure the file warns against — "a
diagram that fails to parse is worse than no diagram." Treat as a
verify-then-maybe-adopt item, not a refresh.

## Refresh log — 2026-09-07

Routine currency check against upstream. One file had genuinely drifted; no
changes were made to the other bundled frameworks.

| File | Was | Now | What changed |
|---|---|---|---|
| `mitre-atlas-techniques.md` | ATLAS-2026.07 | **ATLAS-2026.08** | Tactic `AML.TA0001` renamed from "AI Attack Staging" to **"AI Attack Adaptation"**. `AML.T0072` generalized from **"Reverse Shell"** to **"Cyber Communication Channel"**. Added the v2026.08 autonomous-agent techniques `AML.T0116`–`AML.T0128` (reconnaissance, attack-path adaptation, inter-agent communication, environment reconstruction, attack orchestration, exploitation of remote services, obfuscated files/information, account creation, automated collection, data staging, infrastructure compromise, and artifact-processing-pipeline abuse). Added `AI Artifact Repository` (`AML.T0120`) and `Exploit Automated Artifact Processing Pipeline` (`AML.T0119`). Added new sub-techniques: `AML.T0016.004` (Obtain Capabilities: AI Agent Tools), `AML.T0017.001` (Develop Capabilities: Autonomous Exploit Development), and `AML.T0017.002` (Develop Capabilities: AI Agent Tools). `plugin/skills/threat-model/SKILL.md` and `security-architecture-review-plugin-requirements.md` were updated to state the new ATLAS-2026.08 pin. |

All other bundled framework files remain at their previous pins and review-by dates.

## Maintenance

Each file carries its own pinned version and retrieval date in its header. When
a standard is revised upstream:

1. Refresh the file and update its header dates.
2. Update the table above.
3. Bump the plugin version and add a changelog entry.
4. If category IDs changed, add a mapping table so historical reports remain readable.
