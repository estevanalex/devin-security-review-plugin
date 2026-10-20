# STRIDE per Element

**Framework:** STRIDE (Microsoft)
**Pinned version:** stable — the six categories have not changed
**Retrieved:** 2026-08-14

STRIDE is applied **per element**, not per system. Walk every element in the DFD
and ask only the questions that apply to that element type. A single
undifferentiated pass over the whole application produces generic findings.

## Category reference

| Letter | Threat | Violates | Core question |
|---|---|---|---|
| S | Spoofing | Authentication | Can an actor claim an identity that is not theirs? |
| T | Tampering | Integrity | Can data or code be modified without detection? |
| R | Repudiation | Non-repudiation | Can an actor deny an action they performed? |
| I | Information Disclosure | Confidentiality | Can data reach a party not entitled to it? |
| D | Denial of Service | Availability | Can service be degraded or exhausted? |
| E | Elevation of Privilege | Authorisation | Can an actor gain rights they were not granted? |

## Applicability by element type

Only the ticked categories apply. Do not report an inapplicable category as
"not applicable" for every element — that is noise. Report only what applies.

| Element type | S | T | R | I | D | E |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| External entity (user, third-party system) | Y | | Y | | | |
| Process (service, function, container, job) | Y | Y | Y | Y | Y | Y |
| Data flow (request, message, event, replication) | | Y | | Y | Y | |
| Data store (database, bucket, cache, queue, vector store) | | Y | Y* | Y | Y | |

\* Repudiation applies to a data store when it is the audit log itself, or when
writes are not attributable to a principal.

## Per-element prompts

### External entity
- **S:** How is this entity authenticated? Which code path enforces it? Can the identity be asserted by the caller rather than verified (client-supplied `user_id`, trusted header, unverified JWT claim)?
- **R:** Are this entity's actions logged with an attributable principal, a timestamp, and enough context to reconstruct the action?

### Process
- **S:** How does the process authenticate to its dependencies? Are service identities shared between components? Is any credential a static secret rather than a workload identity?
- **T:** Can input alter control flow — injection, deserialisation, mass assignment, path traversal, template injection? Can the deployed artefact itself be modified?
- **R:** Does the process log security-relevant decisions (authorisation denials, privilege changes, credential use)?
- **I:** Does it emit sensitive data in logs, error responses, or stack traces? Does it over-return fields the caller is not entitled to?
- **D:** Are there unbounded loops, unpaginated queries, unbounded uploads, missing rate limits, or unbounded retry/fan-out?
- **E:** Is the authorisation check per-object, or only per-endpoint? Can a caller reach an admin path? Does the process run with more privilege than it needs?

### Data flow
- **T:** Is the channel integrity-protected (TLS, message signing)? Can an intermediary modify the payload? Is TLS verification ever disabled?
- **I:** Is the channel encrypted? Does the payload carry more sensitive data than the destination needs? Does it cross an organisational boundary?
- **D:** Can the flow be flooded, replayed, or starved? Is there a timeout and a circuit breaker?

### Data store
- **T:** Who can write? Are writes constrained by schema and referential integrity? Is there an append-only or tamper-evident requirement not being met?
- **I:** Encryption at rest? Who holds the key? Are backups and snapshots protected to the same standard as the primary? Is tenant scoping enforced on every read path?
- **D:** Connection pool exhaustion, unbounded growth, missing quotas, lock contention.
- **R:** If this is the audit store, can the audited principal modify or delete its own records?

## Trust boundary discipline

A STRIDE finding is materially stronger when it names the boundary being crossed
and the control that is supposed to enforce it.

For every boundary in the DFD, record:

1. What changes across it — network zone, tenant, privilege level, organisation, or all four.
2. The specific enforcing control, with a `path:line` citation.
3. What happens if that control fails open.

A boundary with no identified enforcing control is itself a finding — record it
as such rather than assuming an unstated control exists.

## Output requirements

- Cite the STRIDE letter for every conventional finding.
- One finding per distinct issue. Do not merge three unrelated injection points into one row, and do not split one issue into six rows because six letters could theoretically apply.
- Score every finding per `references/risk-matrix.md`.
- For AI/ML and agentic components, STRIDE is necessary but not sufficient — add ATLAS and, for agentic systems, MAESTRO and the Agentic Top 10.
