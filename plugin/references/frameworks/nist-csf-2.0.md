# NIST CSF 2.0 — Defect-Class Subcategory Crosswalk

**Framework:** NIST Cybersecurity Framework (CSF) 2.0
**Pinned version:** CSF 2.0 (February 2024; 106 subcategories across 22
categories and 6 functions — Govern, Identify, Protect, Detect, Respond,
Recover)
**Source:** NIST CSWP 29, *The NIST Cybersecurity Framework (CSF) 2.0*
(doi.org/10.6028/NIST.CSWP.29) and the CSF 2.0 Core as published in the NIST
Cybersecurity and Privacy Reference Tool. US Government work — public domain.
Subcategory identifiers (`PR.AA-05`-style) and outcome statements are normative
for the 2.0 edition and stable across its lifetime; gaps in numbering are
normative too — CSF 1.1 subcategories relocated into 2.0 were not renumbered,
so some category sequences skip numbers (the Asset Management and Data
Security categories are the visible examples).
**Retrieved:** 2026-11-07
**Review by:** 2027-05-07

This file is the governance crosswalk, not a threat-modelling lens: it maps
each `defect_class` from `references/defect-classes.md` to the CSF 2.0
subcategory outcome the defect defeats, so reports can speak to compliance
and audit consumers without re-deriving a mapping per finding.

CSF 2.0 subcategories are *outcomes*, not controls — NIST states the Core is
"not a checklist of actions to perform". The mapping therefore names the
outcome a finding's defect undermines; how the organisation achieves it is out
of scope for this file.

## Usage rules

- **The mapping attaches at defect-class level and is deterministic.** A
  finding inherits the subcategory of its `defect_class`; never pick a
  different subcategory for the same class between findings.
- Where two subcategories could apply, the one named here is canonical —
  consistency beats a marginally better per-finding choice.
- A family's `-other` catch-all maps to that family's umbrella subcategory.
- Cite the subcategory with its full identifier on first use:
  `PR.AA-05 Access permissions, entitlements, and authorizations …`. Cite the
  function and category alongside where space allows (`Protect / PR.AA`).
- Findings cite the crosswalk through `categories` (`framework` `NIST-CSF`,
  `id` `PR.AA-05`) — admitted by `findings-schema.json`.
- CSF 2.0 has no agentic-AI-specific outcomes; the Family 11 mappings are the
  closest existing subcategories, stated plainly rather than stretched.
- CSF 2.0 is a voluntary, outcome-based profile target — a mapped finding
  evidences a gap against the named outcome, not a failed audit criterion.

## Family 1 — Identity & Trust Establishment

| Defect class | Subcategory | Outcome |
|---|---|---|
| `unvalidated-token-signature` | PR.AA-04 | Identity assertions are protected, conveyed, and verified |
| `unvalidated-token-issuer-audience` | PR.AA-04 | Identity assertions are protected, conveyed, and verified |
| `unvalidated-token-lifetime` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `identity-check-disabled-by-config` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `shared-service-credential` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `static-api-key-authentication` | PR.AA-03 | Users, services, and hardware are authenticated |
| `trust-anchor-unpinned` | PR.AA-04 | Identity assertions are protected, conveyed, and verified |
| `token-exchange-privilege-escalation` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `identity-other` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |

## Family 2 — Boundary Enforcement

| Defect class | Subcategory | Outcome |
|---|---|---|
| `unauthenticated-entry-point` | PR.AA-03 | Users, services, and hardware are authenticated |
| `boundary-control-bypassable-by-path-shape` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `middleware-ordering-defect` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `debug-surface-exposed` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `unverified-webhook` | PR.AA-04 | Identity assertions are protected, conveyed, and verified |
| `unpinned-exposure-property` | PR.IR-01 | Networks and environments are protected from unauthorized logical access and usage |
| `disabled-by-config-control` | PR.PS-01 | Configuration management practices are established and applied |
| `boundary-other` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |

## Family 3 — Authorisation Decision

| Defect class | Subcategory | Outcome |
|---|---|---|
| `missing-tenant-predicate` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `caller-controlled-entitlement` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `missing-object-ownership-check` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `substring-scope-comparison` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `standing-over-grant` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `vertical-escalation-path` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `authorisation-other` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |

## Family 4 — Input Validation & Type Safety

| Defect class | Subcategory | Outcome |
|---|---|---|
| `sql-injection-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `command-injection-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `code-evaluation-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `unsafe-deserialisation` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `type-resolution-from-input` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `path-traversal-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `ssrf-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `unbounded-upload` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `input-validation-other` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |

## Family 5 — Data Protection

| Defect class | Subcategory | Outcome |
|---|---|---|
| `committed-live-credential` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `committed-dead-or-placeholder-credential` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `secret-in-git-history` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `plaintext-transport` | PR.DS-02 | The confidentiality, integrity, and availability of data-in-transit are protected |
| `tls-verification-disabled` | PR.DS-02 | The confidentiality, integrity, and availability of data-in-transit are protected |
| `weak-or-absent-encryption-at-rest` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| `sensitive-data-in-logs` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| `secret-indirection-defect` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `data-protection-other` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |

## Family 6 — Output & Error Handling

| Defect class | Subcategory | Outcome |
|---|---|---|
| `verbose-error-disclosure` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| `over-returned-dto` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `unescaped-output-sink` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `llm-output-used-unvalidated` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `output-other` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |

## Family 7 — Availability & Resource Limits

| Defect class | Subcategory | Outcome |
|---|---|---|
| `missing-rate-limit` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `unbounded-pagination` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `missing-timeout` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `unbounded-recursion-or-fanout` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `unbounded-state-growth` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `unbounded-payload-size` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `availability-other` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |

## Family 8 — Audit & Non-Repudiation

| Defect class | Subcategory | Outcome |
|---|---|---|
| `missing-security-event-logging` | PR.PS-04 | Log records are generated and made available for continuous monitoring |
| `audit-log-tamperable` | PR.PS-04 | Log records are generated and made available for continuous monitoring |
| `missing-principal-in-logs` | PR.PS-04 | Log records are generated and made available for continuous monitoring |
| `audit-other` | PR.PS-04 | Log records are generated and made available for continuous monitoring |

## Family 9 — Pipeline & Build Integrity

| Defect class | Subcategory | Outcome |
|---|---|---|
| `pipeline-reaches-production-secret` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `unpinned-build-action` | ID.RA-09 | The authenticity and integrity of hardware and software are assessed prior to acquisition and use |
| `unpinned-dependency-manifest` | ID.RA-09 | The authenticity and integrity of hardware and software are assessed prior to acquisition and use |
| `package-source-credential-committed` | PR.AA-01 | Identities and credentials for authorized users, services, and hardware are managed by the organization |
| `install-time-script-execution` | PR.PS-05 | Installation and execution of unauthorized software are prevented |
| `pipeline-triggered-by-untrusted-input` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `pipeline-other` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |

## Family 10 — Dependency & Supply Chain

| Defect class | Subcategory | Outcome |
|---|---|---|
| `dependency-confusion-exposure` | GV.SC-07 | The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship |
| `typosquat-adjacent-dependency` | GV.SC-07 | The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship |
| `supply-chain-other` | GV.SC-07 | The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship |

## Family 11 — AI/Agentic Behaviour

| Defect class | Subcategory | Outcome |
|---|---|---|
| `prompt-injection-surface` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `unbounded-agent-loop` | PR.IR-04 | Adequate resource capacity to ensure availability is maintained |
| `overbroad-tool-grant` | PR.AA-05 | Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties |
| `unvalidated-tool-invocation` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `agent-memory-poisoning` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| `untrusted-mcp-server` | GV.SC-07 | The risks posed by a supplier, their products and services, and other third parties are understood, recorded, prioritized, assessed, responded to, and monitored over the course of the relationship |
| `system-prompt-exposure` | PR.DS-01 | The confidentiality, integrity, and availability of data-at-rest are protected |
| `agentic-other` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |

## Family 12 — Architecture & Documentation Integrity

| Defect class | Subcategory | Outcome |
|---|---|---|
| `architectural-drift` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `platform-assumption-unstated` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
| `architecture-other` | PR.PS-06 | Secure software development practices are integrated, and their performance is monitored throughout the software development life cycle |
