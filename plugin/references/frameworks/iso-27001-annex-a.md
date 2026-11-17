# ISO/IEC 27001:2022 Annex A — Defect-Class Control Crosswalk

**Framework:** ISO/IEC 27001:2022 — Annex A reference controls
**Pinned version:** ISO/IEC 27001:2022 (Annex A, 93 controls across four themes)
**Source:** ISO/IEC 27001:2022, Annex A. The standard is paywalled; the control
numbers and titles below are normative for the 2022 edition and stable across
its lifetime.
**Retrieved:** 2026-10-05
**Review by:** 2027-04-05

This file is the governance crosswalk, not a threat-modelling lens: it maps each
`defect_class` from `references/defect-classes.md` to the ISO/IEC 27001:2022
Annex A control the defect defeats, so reports can speak to compliance and
audit consumers without re-deriving a mapping per finding.

## Usage rules

- **The mapping attaches at defect-class level and is deterministic.** A finding
  inherits the Annex A control of its `defect_class`; never pick a different
  control for the same class between findings.
- Where two controls could apply, the one named here is canonical — consistency
  beats a marginally better per-finding choice.
- A family's `-other` catch-all maps to that family's umbrella control.
- Cite the control with its number and name on first use:
  `A.8.3 Information access restriction`.
- Findings cite the crosswalk through `categories` (`framework` `ISO-27001`,
  `id` `A.8.3`) — admitted by `findings-schema.json` from schema 3.0.
- ISO/IEC 27001:2022 predates the agentic categories; the Family 11 mappings are
  the closest existing controls, stated plainly rather than stretched.

## Family 1 — Identity & Trust Establishment

| Defect class | Control | Control name |
|---|---|---|
| `unvalidated-token-signature` | A.8.5 | Secure authentication |
| `unvalidated-token-issuer-audience` | A.8.5 | Secure authentication |
| `unvalidated-token-lifetime` | A.8.5 | Secure authentication |
| `identity-check-disabled-by-config` | A.8.5 | Secure authentication |
| `shared-service-credential` | A.5.16 | Identity management |
| `static-api-key-authentication` | A.8.5 | Secure authentication |
| `trust-anchor-unpinned` | A.8.5 | Secure authentication |
| `token-exchange-privilege-escalation` | A.5.18 | Access rights |
| `identity-other` | A.8.5 | Secure authentication |

## Family 2 — Boundary Enforcement

| Defect class | Control | Control name |
|---|---|---|
| `unauthenticated-entry-point` | A.8.3 | Information access restriction |
| `boundary-control-bypassable-by-path-shape` | A.8.3 | Information access restriction |
| `middleware-ordering-defect` | A.8.3 | Information access restriction |
| `debug-surface-exposed` | A.8.9 | Configuration management |
| `unverified-webhook` | A.8.5 | Secure authentication |
| `unpinned-exposure-property` | A.8.20 | Networks security |
| `disabled-by-config-control` | A.8.9 | Configuration management |
| `boundary-other` | A.8.3 | Information access restriction |

## Family 3 — Authorisation Decision

| Defect class | Control | Control name |
|---|---|---|
| `missing-tenant-predicate` | A.8.3 | Information access restriction |
| `caller-controlled-entitlement` | A.8.3 | Information access restriction |
| `missing-object-ownership-check` | A.8.3 | Information access restriction |
| `substring-scope-comparison` | A.8.3 | Information access restriction |
| `standing-over-grant` | A.5.18 | Access rights |
| `vertical-escalation-path` | A.8.2 | Privileged access rights |
| `authorisation-other` | A.8.3 | Information access restriction |

## Family 4 — Input Validation & Type Safety

| Defect class | Control | Control name |
|---|---|---|
| `sql-injection-sink` | A.8.28 | Secure coding |
| `command-injection-sink` | A.8.28 | Secure coding |
| `code-evaluation-sink` | A.8.28 | Secure coding |
| `unsafe-deserialisation` | A.8.28 | Secure coding |
| `type-resolution-from-input` | A.8.28 | Secure coding |
| `path-traversal-sink` | A.8.28 | Secure coding |
| `ssrf-sink` | A.8.28 | Secure coding |
| `unbounded-upload` | A.8.28 | Secure coding |
| `input-validation-other` | A.8.28 | Secure coding |

## Family 5 — Data Protection

| Defect class | Control | Control name |
|---|---|---|
| `committed-live-credential` | A.5.17 | Authentication information |
| `committed-dead-or-placeholder-credential` | A.5.17 | Authentication information |
| `secret-in-git-history` | A.5.17 | Authentication information |
| `plaintext-transport` | A.8.24 | Use of cryptography |
| `tls-verification-disabled` | A.8.24 | Use of cryptography |
| `weak-or-absent-encryption-at-rest` | A.8.24 | Use of cryptography |
| `sensitive-data-in-logs` | A.8.12 | Data leakage prevention |
| `secret-indirection-defect` | A.5.17 | Authentication information |
| `data-protection-other` | A.8.12 | Data leakage prevention |

## Family 6 — Output & Error Handling

| Defect class | Control | Control name |
|---|---|---|
| `verbose-error-disclosure` | A.8.12 | Data leakage prevention |
| `over-returned-dto` | A.8.3 | Information access restriction |
| `unescaped-output-sink` | A.8.28 | Secure coding |
| `llm-output-used-unvalidated` | A.8.28 | Secure coding |
| `output-other` | A.8.28 | Secure coding |

## Family 7 — Availability & Resource Limits

| Defect class | Control | Control name |
|---|---|---|
| `missing-rate-limit` | A.8.20 | Networks security |
| `unbounded-pagination` | A.8.6 | Capacity management |
| `missing-timeout` | A.8.6 | Capacity management |
| `unbounded-recursion-or-fanout` | A.8.6 | Capacity management |
| `unbounded-state-growth` | A.8.6 | Capacity management |
| `unbounded-payload-size` | A.8.6 | Capacity management |
| `availability-other` | A.8.6 | Capacity management |

## Family 8 — Audit & Non-Repudiation

| Defect class | Control | Control name |
|---|---|---|
| `missing-security-event-logging` | A.8.15 | Logging |
| `audit-log-tamperable` | A.8.15 | Logging |
| `missing-principal-in-logs` | A.8.15 | Logging |
| `audit-other` | A.8.15 | Logging |

## Family 9 — Pipeline & Build Integrity

| Defect class | Control | Control name |
|---|---|---|
| `pipeline-reaches-production-secret` | A.8.31 | Separation of development, test and production environments |
| `unpinned-build-action` | A.5.21 | Managing information security in the ICT supply chain |
| `unpinned-dependency-manifest` | A.5.21 | Managing information security in the ICT supply chain |
| `package-source-credential-committed` | A.5.17 | Authentication information |
| `install-time-script-execution` | A.5.21 | Managing information security in the ICT supply chain |
| `pipeline-triggered-by-untrusted-input` | A.5.21 | Managing information security in the ICT supply chain |
| `pipeline-other` | A.5.21 | Managing information security in the ICT supply chain |

## Family 10 — Dependency & Supply Chain

| Defect class | Control | Control name |
|---|---|---|
| `dependency-confusion-exposure` | A.5.21 | Managing information security in the ICT supply chain |
| `typosquat-adjacent-dependency` | A.5.21 | Managing information security in the ICT supply chain |
| `supply-chain-other` | A.5.21 | Managing information security in the ICT supply chain |

## Family 11 — AI/Agentic Behaviour

| Defect class | Control | Control name |
|---|---|---|
| `prompt-injection-surface` | A.8.28 | Secure coding |
| `unbounded-agent-loop` | A.8.6 | Capacity management |
| `overbroad-tool-grant` | A.8.2 | Privileged access rights |
| `unvalidated-tool-invocation` | A.8.28 | Secure coding |
| `agent-memory-poisoning` | A.8.28 | Secure coding |
| `untrusted-mcp-server` | A.5.21 | Managing information security in the ICT supply chain |
| `system-prompt-exposure` | A.8.12 | Data leakage prevention |
| `agentic-other` | A.8.28 | Secure coding |

## Family 12 — Architecture & Documentation Integrity

| Defect class | Control | Control name |
|---|---|---|
| `architectural-drift` | A.8.27 | Secure system architecture and engineering principles |
| `platform-assumption-unstated` | A.8.27 | Secure system architecture and engineering principles |
| `architecture-other` | A.8.27 | Secure system architecture and engineering principles |
