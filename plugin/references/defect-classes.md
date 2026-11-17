# Defect Classes

**Vocabulary version:** 1.0
**Status:** closed vocabulary — extend deliberately, never ad hoc.

Every finding carries exactly one `defect_class`. It is the stable, machine-readable
name for *what kind of defect this is*, independent of how the finding is worded.

## Why this exists

`findings_state.py` derives a finding's stable ID from
`defect_class | primary_evidence_anchor` (the schema-3.0 basis; `component` was
dropped because component naming drifts run to run while the defect class and
the file-level anchor stay stable).

The previous basis used the finding's free-text `title`. The threat-model QA step is
explicitly instructed to refine narrative, so titles change between runs — and every
change silently moved the ID, orphaning the human triage decision attached to it and
resurfacing an accepted risk as `New`. Dropping the title instead caused collisions,
because two genuinely different defects can share a component, category and file.

A closed vocabulary resolves both: it discriminates like a title but does not drift
like prose.

## Rules

1. **One class per finding.** Where several could apply, pick the one that drives the
   risk and cite the additional framework IDs in `categories`.
2. **Never invent a class.** `findings_state.py` fails loudly on an unknown value
   rather than assigning an ID that would not be reproducible. If nothing fits,
   use the family's `-other` class and say so in `coverage_gaps`.
3. **Renaming a class is a breaking change.** It changes every ID derived from it.
   Add a new class and deprecate the old one; never redefine in place.
4. **A class is a defect, not a control.** `missing-tenant-predicate` is a class;
   "tenancy" is not.

## Machine-readable contract

`scripts/validate_report.py` and `scripts/findings_state.py` parse the `ID` column of
the tables below. An identifier is any value in a first column formatted as
`` `kebab-case` ``. Keep that formatting exact.

The `CWE` column pins the canonical CWE ID for each class — the basis for `cwe[]`
on findings, required-when-mapped from schema 3.0. `—` marks a class with no
sensible CWE; the per-finding disclosure for those classes is part of the
schema-3.0 contract, not this file. The governance crosswalks for compliance
reporting live in `references/frameworks/` — `iso-27001-annex-a.md`
(ISO/IEC 27001:2022 Annex A), `nist-csf-2.0.md` (NIST CSF 2.0) and `soc2-cc.md`
(SOC 2 Trust Services Criteria). `references/frameworks/owasp-asvs.md` is the
ASVS 5.0.0 verification subset — each class maps to the requirement a finding's
`verification` cites; it is not a governance crosswalk and takes no
`categories[].framework` value.

---

The `## Family N` headings below are a filing scheme for the `defect_class`
vocabulary — not the ten control families of
`references/discovery/security-control-taxonomy.md` that the threat-model
checklist walks. Names overlap by coincidence (for example, "Identity & Trust
Establishment" appears in both); a defect class is the machine-readable value,
a control family is an assessment lens.

## Family 1 — Identity & Trust Establishment

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `unvalidated-token-signature` | A token is parsed and its claims used without verifying the signature | A07:2025, API2:2023, T1078 | CWE-347 |
| `unvalidated-token-issuer-audience` | Signature checked but issuer or audience is not pinned | A07:2025, API2:2023 | CWE-345 |
| `unvalidated-token-lifetime` | Expiry or not-before is not enforced | A07:2025 | CWE-613 |
| `identity-check-disabled-by-config` | An identity control short-circuits on a configuration value whose effective value disables it | A02:2025, A07:2025 | CWE-693 |
| `shared-service-credential` | One credential used by many callers, destroying attribution | A09:2025, T1078 | CWE-287 |
| `static-api-key-authentication` | A long-lived static key is the sole proof of identity | A07:2025, API2:2023 | CWE-287 |
| `trust-anchor-unpinned` | The signing key or certificate trust anchor is not pinned or is fetched insecurely | A07:2025 | CWE-295 |
| `token-exchange-privilege-escalation` | An exchange endpoint returns a credential broader than the one presented | A01:2025, T1078 | CWE-266 |
| `identity-other` | An identity defect not covered above | — | — |

## Family 2 — Boundary Enforcement

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `unauthenticated-entry-point` | A reachable surface has no authentication control in path | A01:2025, API2:2023, T1190 | CWE-306 |
| `boundary-control-bypassable-by-path-shape` | The gate matches on substring, prefix or suffix and a different route slips through | A01:2025 | CWE-647 |
| `middleware-ordering-defect` | The control runs after the logic it is meant to protect | A01:2025 | CWE-696 |
| `debug-surface-exposed` | Profiler, swagger, health or developer endpoint reachable without authorization | A02:2025, API8:2023 | CWE-489 |
| `unverified-webhook` | Inbound webhook reaches handler logic before signature verification | API8:2023, A08:2025 | CWE-345 |
| `unpinned-exposure-property` | The repository configures a resource but never pins its exposure or isolation property | A02:2025 | CWE-668 |
| `disabled-by-config-control` | A boundary control is provably off because its configuration resolves empty or false | A02:2025 | CWE-693 |
| `boundary-other` | A boundary defect not covered above | — | — |

> **Disambiguation:** `unauthenticated-entry-point` is for a *surface* that lacks
> an authentication gate — a route, endpoint, or listener that should require
> credentials and does not. `unpinned-exposure-property` is for an absent or
> unconstrained *boundary property* — a resource whose exposure or isolation was
> never pinned (missing NetworkPolicy or segmentation, no TLS constraint,
> unconstrained egress). If the defect is "traffic can reach X because the
> network permits it," that is `unpinned-exposure-property`, not
> `unauthenticated-entry-point` — even though the effect (an attacker reaches
> the surface) is the same. Choose by what control is absent, not by what the
> attacker gains.

## Family 3 — Authorization Decision

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `missing-tenant-predicate` | A data access path does not scope by tenant or owner | A01:2025, API1:2023 | CWE-639 |
| `caller-controlled-entitlement` | Role, scope or tenant is read from a header, body or query rather than a validated token | A01:2025, API5:2023 | CWE-639 |
| `missing-object-ownership-check` | An object identifier from the caller is used without an ownership check | A01:2025, API1:2023 | CWE-639 |
| `substring-scope-comparison` | Scope or permission compared by substring or case-insensitively | A01:2025 | CWE-697 |
| `standing-over-grant` | An entitlement is granted that no code requires | A01:2025 | CWE-732 |
| `vertical-escalation-path` | A lower-privileged principal can reach an administrative function | A01:2025, T1548 | CWE-862 |
| `authorisation-other` | An authorization defect not covered above | — | — |

## Family 4 — Input Validation & Type Safety

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `sql-injection-sink` | Query text is constructed from caller-influenced input | A03:2025, API8:2023 | CWE-89 |
| `command-injection-sink` | A shell or process invocation includes caller-influenced input | A03:2025, T1059 | CWE-78 |
| `code-evaluation-sink` | `eval`, dynamic `Function`, or equivalent reached by caller-influenced input | A03:2025, T1059 | CWE-95 |
| `unsafe-deserialisation` | Untrusted bytes deserialised into arbitrary types | A08:2025, T1203 | CWE-502 |
| `type-resolution-from-input` | A type name is resolved from caller-influenced input | A08:2025 | CWE-470 |
| `path-traversal-sink` | A filesystem path is constructed from caller-influenced input | A01:2025 | CWE-22 |
| `ssrf-sink` | An outbound request destination is influenced by caller input | A01:2025, API7:2023 | CWE-918 |
| `unbounded-upload` | File upload without type, size or destination constraint | A04:2025, API4:2023 | CWE-434 |
| `input-validation-other` | An input-handling defect not covered above | — | — |

## Family 5 — Data Protection

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `committed-live-credential` | A live credential is present in tracked content or reachable git history | A02:2025, T1552 | CWE-798 |
| `committed-dead-or-placeholder-credential` | A credential is committed but evidenced as dead or a placeholder | A02:2025 | CWE-798 |
| `secret-in-git-history` | A credential was committed and later removed but remains in history | T1552 | CWE-798 |
| `plaintext-transport` | Sensitive data crosses a boundary without transport encryption | A02:2025 | CWE-319 |
| `tls-verification-disabled` | Certificate or hostname verification is switched off | A02:2025 | CWE-295 |
| `weak-or-absent-encryption-at-rest` | A store holding classified data has no evidenced encryption | A02:2025 | CWE-311 |
| `sensitive-data-in-logs` | Classified data or credentials are written to logs | A09:2025, A04:2025 | CWE-532 |
| `secret-indirection-defect` | Sibling inconsistency, override collision, or a key the substitution source does not cover | A02:2025 | CWE-522 |
| `data-protection-other` | A data-protection defect not covered above | — | — |

## Family 6 — Output & Error Handling

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `verbose-error-disclosure` | Errors return stack traces, queries or internal identifiers | A02:2025, API8:2023 | CWE-209 |
| `over-returned-dto` | A response returns more fields than the caller is entitled to | API3:2023 | CWE-200 |
| `unescaped-output-sink` | Caller-influenced data reaches a rendering context without encoding | A03:2025 | CWE-116 |
| `llm-output-used-unvalidated` | Model output is consumed downstream without validation | LLM05:2026 | CWE-20 |
| `output-other` | An output-handling defect not covered above | — | — |

## Family 7 — Availability & Resource Limits

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `missing-rate-limit` | A reachable surface has no rate or concurrency limit | API4:2023, T1499 | CWE-770 |
| `unbounded-pagination` | A query returns an unbounded result set | API4:2023 | CWE-770 |
| `missing-timeout` | An outbound call or job has no timeout | A06:2025 | CWE-400 |
| `unbounded-recursion-or-fanout` | Recursion or fan-out without a depth or breadth cap | A06:2025 | CWE-400 |
| `unbounded-state-growth` | Keyed in-memory state (Map/Set/cache/session store) accumulates entries reachable per request with no TTL, size cap, eviction or sweep — abandoned-flow state is the canonical case | A06:2025, API4:2023 | CWE-770 |
| `unbounded-payload-size` | A message/request/frame size limit is unset where the transport or framework default is large (websocket `maxPayload`, HTTP body limits, upload caps enforced only at handler level) | A06:2025 | CWE-770 |
| `availability-other` | An availability defect not covered above | — | — |

## Family 8 — Audit & Non-Repudiation

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `missing-security-event-logging` | Grants, denials, privilege changes or credential use are not recorded | A09:2025 | CWE-778 |
| `audit-log-tamperable` | The audit store can be written or cleared by the audited principal | A09:2025, T1070 | CWE-284 |
| `missing-principal-in-logs` | Security events are logged without an attributable principal | A09:2025 | CWE-778 |
| `audit-other` | An audit defect not covered above | — | — |

## Family 9 — Pipeline & Build Integrity

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `pipeline-reaches-production-secret` | A pipeline stage can read a production credential | A08:2025, T1195 | CWE-668 |
| `unpinned-build-action` | A build step references a mutable tag rather than a pinned digest | A08:2025, T1195 | CWE-494 |
| `unpinned-dependency-manifest` | A manifest has no lockfile and no hash pinning | A03:2025 | CWE-494 |
| `package-source-credential-committed` | Registry credentials are present in repository configuration | A02:2025 | CWE-798 |
| `install-time-script-execution` | A dependency executes code at install time | A08:2025, T1195 | CWE-829 |
| `pipeline-triggered-by-untrusted-input` | A workflow runs privileged steps on untrusted contributions | A08:2025 | CWE-829 |
| `pipeline-other` | A pipeline defect not covered above | — | — |

## Family 10 — Dependency & Supply Chain

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `dependency-confusion-exposure` | An internal package name is unclaimed or claimable on a public registry | A08:2025, T1195 | CWE-427 |
| `typosquat-adjacent-dependency` | A dependency name is edit-distance-adjacent to a widely used public package | A08:2025 | CWE-1357 |
| `supply-chain-other` | A dependency defect not covered above | — | — |

> The plugin has no advisory feed (the fetch path was removed), so no finding may
> assert that a dependency carries a specific CVE — there is no mechanism to
> verify the claim and the evidence rules forbid unverifiable assertions.
> Dependency findings must rest on locally-checkable properties: pinning,
> namespace/registry exposure, install-time execution, lockfile presence.

## Family 11 — AI/Agentic Behavior

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `prompt-injection-surface` | Untrusted content reaches a prompt without separation or sanitization | LLM01:2026, ASI01 | CWE-1427 |
| `unbounded-agent-loop` | An agent loop has no iteration, cost or wall-clock cap | LLM06:2026, ASI08 | CWE-400 |
| `overbroad-tool-grant` | An agent holds a tool whose authority exceeds its task | ASI02, LLM03:2026 | CWE-250 |
| `unvalidated-tool-invocation` | Tool arguments derived from model output are not validated before execution | ASI02, LLM03:2026 | CWE-20 |
| `agent-memory-poisoning` | Persistent memory or vector store accepts untrusted content without provenance | ASI06, LLM09:2026 | CWE-345 |
| `untrusted-mcp-server` | An MCP or plugin server is loaded from an unpinned or untrusted source | ASI04, LLM03:2026 | CWE-829 |
| `system-prompt-exposure` | System prompt or hidden context is retrievable by a caller | LLM08:2026 | CWE-200 |
| `agentic-other` | An AI/agentic defect not covered above | — | — |

## Family 12 — Architecture & Documentation Integrity

| ID | Definition | Typical framework IDs | CWE |
|---|---|---|---|
| `architectural-drift` | Code or IaC contradicts documented architecture; code is authoritative | — | — |
| `platform-assumption-unstated` | The system depends on a control the repository neither implements nor documents | — | — |
| `architecture-other` | An architecture-integrity defect not covered above | — | — |

---

## Deprecated

| Deprecated ID | Replacement | Version |
|---|---|---|
| `reachable-vulnerable-dependency` | none — requires an advisory feed, which the plugin does not perform | 0.1.0 |
| `known-exploited-dependency` | none — requires KEV data, which the plugin does not fetch | 0.1.0 |

Record deprecations here with the replacement class and the version in which
the change landed, so an ID migration can be reconstructed later.
