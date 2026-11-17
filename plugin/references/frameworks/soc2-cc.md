# SOC 2 Trust Services Criteria — Defect-Class Criterion Crosswalk

**Framework:** AICPA SOC 2 Trust Services Criteria (TSC)
**Pinned version:** 2017 Trust Services Criteria with the revised points of
focus (2022) — 61 criteria: the 33 Common Criteria (`CC1`–`CC9`, mandatory for
every SOC 2 security examination) plus the category criteria for Availability
(`A1`), Confidentiality (`C1`), Processing Integrity (`PI1`) and Privacy
(`P1`–`P8`)
**Source:** AICPA Trust Services Criteria, as published for SOC 2 examinations.
Criterion text is © AICPA; this file cites criterion identifiers and short
paraphrases only — the identifier (`CC6.1`-style) is the stable citable key.
The 2022 revision changed points of focus, not criterion statements, so the
2017 identifiers remain current.
**Retrieved:** 2026-11-07
**Review by:** 2027-05-07

This file is the governance crosswalk, not a threat-modelling lens: it maps
each `defect_class` from `references/defect-classes.md` to the Trust Services
Criterion the defect defeats, so reports can speak to audit and compliance
consumers without re-deriving a mapping per finding.

## Usage rules

- **The mapping attaches at defect-class level and is deterministic.** A
  finding inherits the criterion of its `defect_class`; never pick a different
  criterion for the same class between findings.
- Where two criteria could apply, the one named here is canonical —
  consistency beats a marginally better per-finding choice.
- A family's `-other` catch-all maps to that family's umbrella criterion.
- Cite the criterion with its identifier on first use:
  `CC6.1 Logical access security over protected information assets`.
- Findings cite the crosswalk through `categories` (`framework` `SOC2-TSC`,
  `id` `CC6.1`) — admitted by `findings-schema.json`.
- **Scope caveat.** The `CC` series is mandatory in every SOC 2 security
  examination; `A1`, `C1`, `PI1` and `P*` apply only when that trust services
  category is in the engagement's scope. This crosswalk uses `A1.1` and
  `C1.1` where they are the precise criterion (availability, confidentiality)
  — a finding mapped to one of those still evidences a `CC`-series gap for
  the security criterion, which is the safe reading for an auditor.
- TSC has no AI/agentic-specific criteria; the Family 11 mappings are the
  closest existing criteria, stated plainly rather than stretched.
- A mapped finding evidences a gap against the named criterion — it is not a
  SOC 2 opinion, which requires a licensed CPA examination of operating
  effectiveness over a period.

## Family 1 — Identity & Trust Establishment

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `unvalidated-token-signature` | CC6.1 | Logical access security over protected information assets |
| `unvalidated-token-issuer-audience` | CC6.1 | Logical access security over protected information assets |
| `unvalidated-token-lifetime` | CC6.1 | Logical access security over protected information assets |
| `identity-check-disabled-by-config` | CC6.1 | Logical access security over protected information assets |
| `shared-service-credential` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `static-api-key-authentication` | CC6.1 | Logical access security over protected information assets |
| `trust-anchor-unpinned` | CC6.1 | Logical access security over protected information assets |
| `token-exchange-privilege-escalation` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `identity-other` | CC6.1 | Logical access security over protected information assets |

## Family 2 — Boundary Enforcement

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `unauthenticated-entry-point` | CC6.1 | Logical access security over protected information assets |
| `boundary-control-bypassable-by-path-shape` | CC6.1 | Logical access security over protected information assets |
| `middleware-ordering-defect` | CC6.1 | Logical access security over protected information assets |
| `debug-surface-exposed` | CC6.1 | Logical access security over protected information assets |
| `unverified-webhook` | CC6.1 | Logical access security over protected information assets |
| `unpinned-exposure-property` | CC6.6 | Logical access security against threats from outside system boundaries |
| `disabled-by-config-control` | CC5.2 | General control activities over technology |
| `boundary-other` | CC6.1 | Logical access security over protected information assets |

## Family 3 — Authorisation Decision

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `missing-tenant-predicate` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `caller-controlled-entitlement` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `missing-object-ownership-check` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `substring-scope-comparison` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `standing-over-grant` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `vertical-escalation-path` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `authorisation-other` | CC6.3 | Role-based access, least privilege and segregation of duties |

## Family 4 — Input Validation & Type Safety

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `sql-injection-sink` | CC5.2 | General control activities over technology |
| `command-injection-sink` | CC5.2 | General control activities over technology |
| `code-evaluation-sink` | CC5.2 | General control activities over technology |
| `unsafe-deserialisation` | CC5.2 | General control activities over technology |
| `type-resolution-from-input` | CC5.2 | General control activities over technology |
| `path-traversal-sink` | CC5.2 | General control activities over technology |
| `ssrf-sink` | CC5.2 | General control activities over technology |
| `unbounded-upload` | CC5.2 | General control activities over technology |
| `input-validation-other` | CC5.2 | General control activities over technology |

## Family 5 — Data Protection

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `committed-live-credential` | CC6.1 | Logical access security over protected information assets |
| `committed-dead-or-placeholder-credential` | CC6.1 | Logical access security over protected information assets |
| `secret-in-git-history` | CC6.1 | Logical access security over protected information assets |
| `plaintext-transport` | CC6.7 | Restricting and protecting information in transmission, movement and removal |
| `tls-verification-disabled` | CC6.7 | Restricting and protecting information in transmission, movement and removal |
| `weak-or-absent-encryption-at-rest` | C1.1 | Confidential information identified and maintained |
| `sensitive-data-in-logs` | C1.1 | Confidential information identified and maintained |
| `secret-indirection-defect` | CC6.1 | Logical access security over protected information assets |
| `data-protection-other` | C1.1 | Confidential information identified and maintained |

## Family 6 — Output & Error Handling

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `verbose-error-disclosure` | C1.1 | Confidential information identified and maintained |
| `over-returned-dto` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `unescaped-output-sink` | CC5.2 | General control activities over technology |
| `llm-output-used-unvalidated` | CC5.2 | General control activities over technology |
| `output-other` | CC5.2 | General control activities over technology |

## Family 7 — Availability & Resource Limits

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `missing-rate-limit` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `unbounded-pagination` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `missing-timeout` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `unbounded-recursion-or-fanout` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `unbounded-state-growth` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `unbounded-payload-size` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `availability-other` | A1.1 | Processing capacity maintained, monitored and evaluated |

## Family 8 — Audit & Non-Repudiation

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `missing-security-event-logging` | CC7.2 | Monitoring system components for anomalies |
| `audit-log-tamperable` | CC7.2 | Monitoring system components for anomalies |
| `missing-principal-in-logs` | CC7.2 | Monitoring system components for anomalies |
| `audit-other` | CC7.2 | Monitoring system components for anomalies |

## Family 9 — Pipeline & Build Integrity

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `pipeline-reaches-production-secret` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `unpinned-build-action` | CC8.1 | Change management over infrastructure, data, software and procedures |
| `unpinned-dependency-manifest` | CC8.1 | Change management over infrastructure, data, software and procedures |
| `package-source-credential-committed` | CC6.1 | Logical access security over protected information assets |
| `install-time-script-execution` | CC6.8 | Preventing or detecting introduction of unauthorized or malicious software |
| `pipeline-triggered-by-untrusted-input` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `pipeline-other` | CC8.1 | Change management over infrastructure, data, software and procedures |

## Family 10 — Dependency & Supply Chain

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `dependency-confusion-exposure` | CC6.8 | Preventing or detecting introduction of unauthorized or malicious software |
| `typosquat-adjacent-dependency` | CC6.8 | Preventing or detecting introduction of unauthorized or malicious software |
| `supply-chain-other` | CC9.2 | Vendor and business-partner risk assessment and management |

## Family 11 — AI/Agentic Behaviour

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `prompt-injection-surface` | CC5.2 | General control activities over technology |
| `unbounded-agent-loop` | A1.1 | Processing capacity maintained, monitored and evaluated |
| `overbroad-tool-grant` | CC6.3 | Role-based access, least privilege and segregation of duties |
| `unvalidated-tool-invocation` | CC5.2 | General control activities over technology |
| `agent-memory-poisoning` | CC5.2 | General control activities over technology |
| `untrusted-mcp-server` | CC9.2 | Vendor and business-partner risk assessment and management |
| `system-prompt-exposure` | C1.1 | Confidential information identified and maintained |
| `agentic-other` | CC5.2 | General control activities over technology |

## Family 12 — Architecture & Documentation Integrity

| Defect class | Criterion | Criterion summary |
|---|---|---|
| `architectural-drift` | CC8.1 | Change management over infrastructure, data, software and procedures |
| `platform-assumption-unstated` | CC5.1 | Control activities selected and developed to mitigate risk to objectives |
| `architecture-other` | CC8.1 | Change management over infrastructure, data, software and procedures |
