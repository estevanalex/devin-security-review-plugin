# OWASP ASVS 5.0.0 — Verification Requirement Crosswalk

**Framework:** OWASP Application Security Verification Standard (ASVS)
**Pinned version:** ASVS 5.0.0 (published 30 May 2025; 345 requirements
across 17 chapters — this file carries only the subset the defect vocabulary
maps to, not the standard itself)
**Source:** OWASP ASVS 5.0.0 as published at asvs.owasp.org and in the
OWASP/ASVS GitHub repository (tag `v5.0.0_release`, `5.0/en` chapter files).
Requirement identifiers (`<chapter>.<section>.<requirement>` — e.g. `8.2.2`)
are stable within the 5.0.0 edition; ASVS's own guidance is that
cross-version references carry the version tag, so citations use the
`v5.0.0-<id>` form. Requirement text is © OWASP Foundation under CC BY-SA
4.0 — this file cites requirement identifiers and short paraphrases only;
the identifier is the stable citable key.
**Retrieved:** 2026-11-07
**Review by:** 2027-05-07

This file is the verification reference, not a threat-modelling lens and not
a governance crosswalk: it maps each `defect_class` from
`references/defect-classes.md` to the ASVS 5.0.0 requirement whose satisfaction
verifies the remediation, so a finding's `verification` field can cite a
stable, published requirement ID instead of an improvised check.

Unlike `iso-27001-annex-a.md`, `nist-csf-2.0.md` and `soc2-cc.md`, the citation
does **not** attach through `categories[]` — `categories[].framework` does not
admit ASVS. The mapped requirement is named in the finding's `verification`
prose as `ASVS v5.0.0-<chapter>.<section>.<requirement>` (e.g.
`ASVS v5.0.0-8.2.2`).

## Usage rules

- **The mapping attaches at defect-class level and is deterministic.** A
  finding inherits the requirement of its `defect_class`; never pick a
  different requirement for the same class between findings.
- Where two requirements could apply, the one named here is canonical —
  consistency beats a marginally better per-finding choice.
- A family's `-other` catch-all maps to that family's umbrella requirement.
- Cite the requirement in `verification` with its version-qualified
  identifier: `ASVS v5.0.0-8.2.2`. Bare `V`-prefixed identifiers (`V8.2.2`)
  are the superseded 4.x scheme — never use them, and never cite an ASVS
  requirement that does not appear in this file.
- **Subset, not the standard.** ASVS 5.0.0 defines 345 requirements; this
  file carries only the ones the defect vocabulary maps to. The bundled
  corpus is the sole authority — do not recall requirement IDs from memory.
  Where verification genuinely needs a second check, describe it in prose;
  do not invent IDs.
- **Level note.** Every ASVS requirement carries a level (L1/L2/L3) in the
  standard; the mapped requirement is the canonical verification anchor
  regardless of level — a Level 2 or 3 requirement is still the right
  citation when it is the precise check (e.g. `13.1.3` for missing timeouts).
- ASVS verifies *application* security; several defect families (pipeline,
  dependency, agentic) have no direct ASVS coverage. Those rows map to the
  closest existing requirement, stated plainly rather than stretched —
  verification prose should say what the repository check actually is.

## Family 1 — Identity & Trust Establishment

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `unvalidated-token-signature` | 9.1.1 | Self-contained tokens are validated using their digital signature or MAC before the token's contents are accepted |
| `unvalidated-token-issuer-audience` | 9.2.3 | The service accepts a token only when it is intended for that service — the audience claim is validated against an allowlist |
| `unvalidated-token-lifetime` | 9.2.1 | The token's contents are accepted only inside its validity time span — `nbf`/`exp`-style claims are verified |
| `identity-check-disabled-by-config` | 8.3.1 | Access is restricted to consumers with explicit permissions and enforced at a trusted service layer — a check that short-circuits on configuration is not enforced |
| `shared-service-credential` | 13.2.1 | Backend components authenticate with individual service accounts, short-term tokens, or certificate-based authentication — not unchanging shared credentials |
| `static-api-key-authentication` | 7.2.2 | Session tokens are dynamically generated per session — not static API secrets and keys |
| `trust-anchor-unpinned` | 9.1.3 | Token key material comes from trusted pre-configured sources for the issuer; `jku`/`x5u`/`jwk` headers are validated against an allowlist of trusted sources |
| `token-exchange-privilege-escalation` | 8.3.3 | Access to an object is based on the originating subject's permissions, not on an intermediary or service acting on their behalf |
| `identity-other` | 6.3.1 | Controls defending against credential stuffing and password brute force are implemented according to the application's security documentation |

## Family 2 — Boundary Enforcement

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `unauthenticated-entry-point` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions |
| `boundary-control-bypassable-by-path-shape` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions — a gate a different route shape slips past is not a restriction |
| `middleware-ordering-defect` | 8.3.1 | Authorization rules are enforced at a trusted service layer — the control must run before, not after, the protected logic |
| `debug-surface-exposed` | 13.4.5 | Documentation and monitoring endpoints are not exposed unless explicitly intended |
| `unverified-webhook` | 6.8.2 | The presence and integrity of digital signatures on authentication assertions are always validated; unsigned or invalid assertions are rejected |
| `unpinned-exposure-property` | 12.3.1 | An encrypted protocol is used for all inbound and outbound connections with no fallback to insecure transport — the nearest ASVS anchor for an exposure property the repository never pins |
| `disabled-by-config-control` | 8.3.1 | Access is restricted to consumers with explicit permissions and enforced at a trusted service layer — a control that resolves off is not enforced |
| `boundary-other` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions |

## Family 3 — Authorisation Decision

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `missing-tenant-predicate` | 8.4.1 | Multi-tenant applications use cross-tenant controls so consumer operations never affect tenants they have no permission to interact with |
| `caller-controlled-entitlement` | 8.3.1 | Authorization is enforced at a trusted service layer and does not rely on controls an untrusted consumer could manipulate — an entitlement read from a header, body, or query is consumer-controlled |
| `missing-object-ownership-check` | 8.2.2 | Data-specific access is restricted to consumers with explicit permissions per data item, mitigating IDOR and BOLA |
| `substring-scope-comparison` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions — the permission comparison must actually evaluate them |
| `standing-over-grant` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions — an entitlement no code requires is not an explicit permission need |
| `vertical-escalation-path` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions — reaching an administrative function without them violates the restriction |
| `authorisation-other` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions |

## Family 4 — Input Validation & Type Safety

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `sql-injection-sink` | 1.2.4 | Data selection and database queries use parameterized queries, ORMs, or entity frameworks |
| `command-injection-sink` | 1.2.5 | The application protects against OS command injection; OS calls use parameterized queries or contextual output encoding |
| `code-evaluation-sink` | 1.3.2 | The application avoids `eval()` and other dynamic code execution features; any user input included is sanitized before execution |
| `unsafe-deserialisation` | 1.5.2 | Deserialization of untrusted data enforces safe input handling — an allowlist of object types or restricted client-defined types |
| `type-resolution-from-input` | 1.5.2 | Deserialization of untrusted data restricts client-defined object types — a type name resolved from input is a client-defined type |
| `path-traversal-sink` | 5.3.2 | File paths are built from internally generated or trusted data, or user-submitted names pass strict validation — protecting against path traversal, LFI/RFI, and SSRF |
| `ssrf-sink` | 1.3.6 | The application protects against SSRF by validating untrusted data against an allowlist of protocols, domains, paths, and ports |
| `unbounded-upload` | 5.2.2 | An uploaded file is accepted only when its extension matches an expected type and its contents correspond to that type (size bounded per 5.2.1, per-user quota per 5.2.4) |
| `input-validation-other` | 2.2.1 | Input is validated to enforce business or functional expectations — positive allowlist validation or comparison against an expected structure |

## Family 5 — Data Protection

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `committed-live-credential` | 13.3.1 | A secrets management solution is used and secrets are not included in application source code or build artifacts |
| `committed-dead-or-placeholder-credential` | 13.3.1 | A secrets management solution is used and secrets are not included in application source code or build artifacts |
| `secret-in-git-history` | 13.3.1 | A secrets management solution is used and secrets are not included in application source code or build artifacts |
| `plaintext-transport` | 12.3.1 | An encrypted protocol such as TLS is used for all inbound and outbound connections, with no fallback to insecure or unencrypted protocols |
| `tls-verification-disabled` | 12.3.2 | TLS clients validate certificates received before communicating with a TLS server |
| `weak-or-absent-encryption-at-rest` | 14.2.4 | Controls around sensitive data — including encryption — are implemented as defined for the data's protection level |
| `sensitive-data-in-logs` | 16.2.5 | When logging sensitive data, logging is enforced based on the data's protection level — credentials may not be logged, tokens only hashed or masked |
| `secret-indirection-defect` | 13.3.1 | Secrets resolve through the secrets management solution rather than scattered indirection that build artifacts or source can capture |
| `data-protection-other` | 14.1.1 | All sensitive data created and processed by the application is identified and classified into protection levels |

## Family 6 — Output & Error Handling

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `verbose-error-disclosure` | 16.5.1 | A generic message is returned on unexpected or security-sensitive errors — no stack traces, queries, keys, or tokens exposed |
| `over-returned-dto` | 15.3.1 | The application returns only the required subset of fields from a data object |
| `unescaped-output-sink` | 1.2.1 | Output encoding for the HTTP/HTML/XML response is relevant for the context — characters encoded for the element, attribute, comment, CSS, or header context |
| `llm-output-used-unvalidated` | 2.2.1 | Input is validated to enforce business or functional expectations — model output consumed downstream is untrusted input |
| `output-other` | 1.2.1 | Output encoding for the response is relevant for the context in which it is rendered |

## Family 7 — Availability & Resource Limits

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `missing-rate-limit` | 2.4.1 | Anti-automation controls protect against excessive calls that could lead to data exfiltration, quota exhaustion, rate-limit breaches, denial of service, or overuse of costly resources |
| `unbounded-pagination` | 15.2.2 | Defences exist against loss of availability from functionality that is time-consuming or resource-demanding — unbounded result sets are resource-demanding |
| `missing-timeout` | 13.1.3 | Resource-management strategies are defined for every external system — timeout settings, failure handling, and bounded retry logic |
| `unbounded-recursion-or-fanout` | 15.2.2 | Defences exist against loss of availability from functionality that is time-consuming or resource-demanding — uncapped recursion and fan-out are resource-demanding |
| `unbounded-state-growth` | 15.2.2 | Defences exist against loss of availability from functionality that is time-consuming or resource-demanding — unbounded in-memory state accumulation is resource-demanding |
| `unbounded-payload-size` | 15.2.2 | Defences exist against loss of availability from functionality that is time-consuming or resource-demanding — unbounded message/request sizes are resource-demanding |
| `availability-other` | 2.4.1 | Anti-automation controls protect application functions against excessive calls that could lead to denial of service |

## Family 8 — Audit & Non-Repudiation

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `missing-security-event-logging` | 16.3.3 | The application logs the security events defined in its documentation, including attempts to bypass security controls |
| `audit-log-tamperable` | 16.4.2 | Logs are protected from unauthorized access and cannot be modified |
| `missing-principal-in-logs` | 16.2.1 | Each log entry includes the metadata — when, where, who, what — needed for a detailed investigation of the event |
| `audit-other` | 16.3.3 | The application logs the security events defined in its documentation, including attempts to bypass security controls |

## Family 9 — Pipeline & Build Integrity

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `pipeline-reaches-production-secret` | 13.3.1 | Secrets are managed through a secrets management solution and are not included in build artifacts — a pipeline stage that can read a production credential puts the secret in the build context |
| `unpinned-build-action` | 15.2.4 | Third-party components and their transitive dependencies are included from the expected repository with no dependency-confusion risk — a mutable tag is not a pinned expected source |
| `unpinned-dependency-manifest` | 15.1.2 | An inventory (such as an SBOM) of all third-party libraries is maintained with components from pre-defined trusted repositories — a manifest without lockfile or hash pinning cannot evidence that inventory |
| `package-source-credential-committed` | 13.3.1 | Secrets are managed through a secrets management solution and are not included in application source code or build artifacts |
| `install-time-script-execution` | 15.2.5 | Additional protections — sandboxing, encapsulation, containerization, or network isolation — surround documented dangerous functionality and risky components; install-time code execution is dangerous functionality |
| `pipeline-triggered-by-untrusted-input` | 15.2.5 | Additional protections surround documented dangerous functionality — privileged pipeline steps driven by untrusted contributions need those protections |
| `pipeline-other` | 15.1.2 | An inventory of all third-party libraries in use is maintained, with components from pre-defined trusted and maintained repositories |

## Family 10 — Dependency & Supply Chain

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `dependency-confusion-exposure` | 15.2.4 | Third-party components and all of their transitive dependencies are included from the expected repository, with no risk of a dependency confusion attack |
| `typosquat-adjacent-dependency` | 15.1.2 | Third-party components come from pre-defined, trusted, and continually maintained repositories — a name-adjacent package is not a trusted repository member |
| `supply-chain-other` | 15.1.2 | An inventory of all third-party libraries in use is maintained, with components from pre-defined trusted and maintained repositories |

## Family 11 — AI/Agentic Behaviour

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `prompt-injection-surface` | 1.3.7 | Protection against template injection — templates are not built on untrusted input, and dynamically included untrusted input is sanitized or strictly validated (closest ASVS analogue for prompt injection) |
| `unbounded-agent-loop` | 2.4.1 | Anti-automation controls protect against excessive calls that could lead to overuse of costly resources — an uncapped agent loop is unbounded consumption |
| `overbroad-tool-grant` | 8.2.1 | Function-level access is restricted to consumers with explicit permissions — a tool grant broader than the task is not an explicit permission need |
| `unvalidated-tool-invocation` | 2.2.1 | Input is validated to enforce business or functional expectations — tool arguments derived from model output are untrusted input |
| `agent-memory-poisoning` | 2.2.1 | Input is validated to enforce business or functional expectations — untrusted content accepted into persistent memory is input that must be validated |
| `untrusted-mcp-server` | 15.2.4 | Third-party components are included from the expected repository with no dependency-confusion risk — an MCP or plugin server is a third-party component |
| `system-prompt-exposure` | 14.2.6 | The application returns only the minimum required data — hidden context is not required output |
| `agentic-other` | 2.2.1 | Input is validated to enforce business or functional expectations |

## Family 12 — Architecture & Documentation Integrity

| Defect class | Requirement | Requirement summary |
|---|---|---|
| `architectural-drift` | 15.1.5 | Application documentation highlights the parts of the application where dangerous functionality is used — drift is documentation that does not reflect the code |
| `platform-assumption-unstated` | 15.1.5 | Application documentation highlights dangerous functionality and risky components — an unstated platform assumption is undocumented security reliance |
| `architecture-other` | 15.1.5 | Application documentation highlights the parts of the application where dangerous functionality is used |
