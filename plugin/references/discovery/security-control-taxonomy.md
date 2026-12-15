# Security Control Taxonomy

A stack-agnostic guide for the `discovery` subagent. It replaces exhaustive regex lists with a small set of control families and anti-patterns. The `swe` model uses `grep` to find candidates and `read` to confirm the actual mechanism in the repository. Discovery records evidence and hands candidates to the DFD and threat-model subagents; it does not score risk.

This taxonomy is a **lens, not a checklist**. The repository content determines what
is actually present. Do not stop once the listed examples are checked; use the families
to guide a broad sweep and record what the repository actually shows.

Use this file together with `references/discovery/technology-fingerprints.md`. The fingerprints help identify the stack; this taxonomy tells you what to look for once the stack is known.

## How to use this file

1. For each control family, identify the concrete implementation in the repository.
2. Read the code that enforces the control, not just the declaration.
3. Record every finding candidate with `path:line` evidence, a confidence, and the question the threat-model subagent should answer.
4. Hand the candidates to later steps via `discovery-manifest.json` `security_finding_candidates`.
5. Where a family is absent, state the search performed and the globs checked.

## Confidence levels

- **confirmed** — you `read` the code and the claim follows directly from it.
- **inferred** — the pattern is present but the controlling line is elsewhere, or the repository is silent on a key link. State what the inference rests on.
- **needs_verification** — a `grep` hit looks relevant but you could not confirm it with `read` (e.g., file too large, sampled mode, or context limits). Flag it for the threat model to verify or discard.

## Control families

### 1. Identity & Trust Establishment

**Question:** How does the system prove who the caller is?

Look for:

- Where tokens, sessions, certificates, or API keys are accepted and parsed.
- Whether the credential is validated or merely read.
- Any path that parses a credential without validating signature, issuer, audience, lifetime, or certificate chain.
- Environment- or mode-based switches that disable identity checks.

Evidence to capture:

- The entry point and the token-parsing code.
- Any `read` of the credential that never calls a validator.
- The source of the signing key or certificate trust anchor.
- For the exhaustive disabling-switch list (`ValidateIssuer`, `ValidateAudience`,
  `ValidateLifetime`, `RequireSignedTokens`, `InsecureSkipVerify`,
  `rejectUnauthorized`, `verify=False`, etc.) and the full per-property table
  (issuer, audience, signing-key source, signature, lifetime, clock skew),
  use `entitlement-and-identity.md`'s "Inbound trust: token validation"
  section rather than re-deriving the list here — this family's job is to
  flag that a token-accepting surface exists and route it to that check, not
  to duplicate the switch inventory.

Common anti-patterns:

- Manual claim extraction from an unvalidated token.
- `<Vendor>.Environment == "local"` or `NODE_ENV == "development"` disabling auth in production-shaped builds.
- Shared secrets or static API keys hard-coded in source or config.

### 2. Boundary Enforcement

**Question:** Where do trusted and untrusted zones meet, and what control enforces the boundary?

Look for:

- Public entry points, webhooks, file uploads, admin panels, realtime channels, message consumers, scheduled jobs, and outbound calls.
- Middleware, filters, guards, attributes, or router-level controls that gate each entry point.
- Whether the control can be bypassed by path shape, method, header, or query string.
- Debug, profiler, swagger, or health endpoints that are exposed without authorization.

Evidence to capture:

- The route, handler, or message contract and the exact middleware/attribute that protects it.
- Any bypass rule: `AllowAnonymous`, `permitAll`, `public`, `IsTestEndpoint`, `IsLocalDev`, `IsWebhook`, `Contains(...)` path matching.
- The order of middleware in the pipeline — a control placed after the protected logic does not protect it.

Common anti-patterns:

- Path-substring or suffix matching (`Contains("/test/")`, `EndsWith(".local")`) that lets a different route through.
- Debug middleware (`MiniProfiler`, `Swagger`, `UseDeveloperExceptionPage`) placed before or outside the auth gate.
- Webhooks that reach controller logic before signature verification.

### 3. Authorization Decision

**Question:** After identity is established, how is entitlement decided?

Look for:

- The code that maps a principal to a role, permission, scope, or resource claim.
- Whether authorization is per-object, per-endpoint, or only at the perimeter.
- How entitlements are compared (exact, prefix, substring, case-sensitive, list membership).
- Exception or default paths that return `Allow`.
- Authorization values read from the request rather than the validated principal.

Evidence to capture:

- The entitlement-grant artifact and the entitlement-check code.
- The comparison mechanism and any `catch (Exception)` in the authorization path.
- Any mode or config that disables enforcement (`Permissions.Mode == "Off"`, `Authorization: AuditOnly`).

Common anti-patterns:

- Fail-open: an exception in the authoriser returns `Allow`.
- Caller-controlled roles, scopes, or tenant IDs from header/body/query.
- Prefix or substring matching on scope strings.
- Empty allowlist treated as permit.

### 4. Input Validation & Type Safety

**Question:** How are incoming payloads validated and deserialised before use?

Look for:

- Deserialisation points that resolve types from user input.
- Dynamic SQL, NoSQL, or command construction from request values.
- File upload, download, import, and export paths.
- Schema validation, allow-lists, and sanitization.
- Use of `eval`, `exec`, `Function`, `JObject.ToObject`, `JsonConvert.DeserializeObject` with a runtime type, or `Type.GetType` from input.

Evidence to capture:

- The deserialisation call and the source of the type/schema.
- Any `TypeNameHandling`, `SerializationBinder`, or `TypeInfoHandling` setting.
- SQL / command builders that interpolate identifiers or values.
- File upload handlers and the path/validation they apply.

Common anti-patterns:

- User-controlled type resolution and deserialisation.
- String-interpolated SQL, JSON, or command names.
- Missing size or file-type limits on uploads.
- No schema validation for inbound webhooks or messages.
- Validation *presence* and validation *strictness* are separate axes — check both. A cast-only handler (`req.body as T`, `[FromBody]` with no validation attributes, `Deserialize<T>` with no validator call) has *no* validator and is a different defect from a present-but-permissive schema (one that strips unknown fields instead of rejecting them, accepts `any`/`object` shapes, or validates types but not ranges). Do not let a strictness-focused sweep walk past a boundary that has no validation at all.

### 5. Data Protection

**Question:** Where is sensitive data encrypted or masked, in transit and at rest?

Look for:

- Data stores, caches, queues, message payloads, search indices, vector stores, logs, backups, exports, and non-production copies.
- Encryption settings on each store and each hop.
- Key management: where keys come from, whether they are hard-coded, rotated, or scoped.
- Masking, redaction, or tokenisation of PII / financial / health / credentials.

Evidence to capture:

- The concrete store, the encryption setting, the key source, and the citation for each.
- Any `DELETE`, `UPDATE`, `SELECT` grant or policy wider than the application role needs.
- Secondary locations of sensitive data (logs, APM, telemetry, client-side storage).

Common anti-patterns:

- Plaintext secrets or keys in `app.config`, `.env`, `appsettings`, `settings.py`, `tfvars`.
- Connection strings with inline credentials or empty Uid/Pwd.
- TLS disabled or unverified (`sslmode=none`, `AllowLoadLocalInfile`, `verify=False`).
- Over-privileged database role (`GRANT ... ON ALL TABLES IN SCHEMA`).

### 6. Output & Error Handling

**Question:** What data and errors leave the system?

Look for:

- Error responses, stack traces, debug endpoints, OpenAPI documents, profiler pages, health checks, and logs.
- Whether error detail is gated by environment or by an admin permission.
- Over-returned fields in API responses (fields the caller is not entitled to).

Evidence to capture:

- The error handling middleware and what it returns to the client.
- Any `EnableDetailedErrors`, `IncludeExceptionDetailInFaults`, `ShowException`, or equivalent.
- Swagger / OpenAPI access controls.
- Log statements that serialize whole objects or payloads containing PII / credentials.

Common anti-patterns:

- Raw exception messages or stack traces in client responses.
- OpenAPI / Swagger / profiler reachable without admin entitlement.
- Structured logs carrying request bodies, tokens, or PII.

### 7. Availability & Resource Limits

**Question:** How are resources protected against exhaustion?

Look for:

- Rate limiting, request-size limits, timeout, retry, circuit-breaker, and pagination controls.
- Unbounded loops, fan-out, or queue growth.
- Page-size / limit parameters that are floored but not capped.
- Process-crash paths (e.g., startup validators that throw on malformed data).

Evidence to capture:

- The absence or presence of each control, with the search pattern used.
- Any `Math.Max(pageSize, 1)`-style logic without an upper bound.
- Retry / fan-out call sites and whether they have limits.

Common anti-patterns:

- No rate limiting on login, token, or public endpoints.
- No request-size cap on file or batch uploads.
- Uncapped page sizes in repository queries.
- Startup validation that throws and stops the service on malformed permission data.

### 8. Audit & Non-Repudiation

**Question:** Are security-relevant actions recorded in a tamper-evident way?

Look for:

- What is logged for grants, denials, tenant switches, privilege changes, credential use, and administrative actions.
- Whether the audit record is attributable to a principal or can be caller-controlled.
- Whether the audit store is tamper-evident and whether it is separate from the application logs.

Evidence to capture:

- The logging call and the values it records.
- Any fallback to `string.Empty`, `Unknown`, or an unvalidated claim for the acting principal.
- Retention and access control on the audit / log store.

Common anti-patterns:

- Audit columns set from an unvalidated claim.
- Denials not logged.
- No principal or correlation ID in the audit record.

### 9. Pipeline & Build Integrity

**Question:** How is software built, deployed, and what could tamper with it?

Look for:

- CI/CD pipeline files, container images, deploy scripts, IaC, and lockfiles.
- Mutable refs (`@main`, `latest`) for dependencies, reusable workflows, container tags, or agent installers.
- Secret inheritance and the trigger conditions for privileged jobs.
- Build steps that run over HTTP or with no integrity check.

Evidence to capture:

- The `uses:` ref, `FROM` tag, `npm install`/`pip install` command, and the digest or version pinning.
- Who or what can trigger a privileged job.
- Whether the pipeline can reach production secrets.

Common anti-patterns:

- `secrets: inherit` with reusable workflows at mutable refs.
- Floating container tags or SDK tags.
- Fetching build tools or agents over cleartext HTTP.
- Building and publishing on every branch push.

## Framework mapping

The `control_family` is a hint for the threat-model subagent. Map it to likely
framework categories, then use the bundled `references/frameworks/*.md` files to
pick the exact, year-pinned ID. Never invent a framework ID; the bundled corpus
is the sole authority.

| Control family | Likely STRIDE | Likely OWASP Web 2025 | Likely OWASP API 2023 | Likely MITRE ATT&CK/ATLAS |
|---|---|---|---|---|
| Identity & Trust Establishment | Spoofing | A07 | — | T1078, T1190 |
| Boundary Enforcement | — | A01, A05 | API1, API8 | T1190 |
| Authorization Decision | Elevation | A01 | API1, API5 | T1078, T1548 |
| Input Validation & Type Safety | Tampering | A03 | API8, API10 | T1550, T1213 |
| Data Protection | Information Disclosure | A02, A04 | API2, API3 | T1552, T1530 |
| Output & Error Handling | Information Disclosure | A05, A06 | API6, API8 | T1530 |
| Availability & Resource Limits | Denial of Service | A06 | API4, API7 | T1498, T1499 |
| Audit & Non-Repudiation | Repudiation | A09 | — | T1685 |
| Pipeline & Build Integrity | Tampering, Elevation | A05, A08 | — | T1195, T1078 |

A single finding may span multiple families. Pick the primary family that drives
the risk, and cite the additional framework IDs in the `Category` cell.

## Recording a candidate

For every finding, produce a JSON object in the `security_finding_candidates` array of `discovery-manifest.json`:

```json
{
  "candidate_id": "DC-1",
  "control_family": "Input Validation & Type Safety",
  "component": "CQRS dispatch",
  "title_hint": "Payload deserialised into a type resolved from the request",
  "evidence": [
    {
      "reference": "src/Controllers/CommandController.cs:42",
      "note": "Type looked up from payload.CommandType and passed to JsonConvert.DeserializeObject",
      "role": "affected",
      "data_class": "Unknown",
      "operation": "read"
    }
  ],
  "confidence": "confirmed",
  "question_to_verify": "Is there an allow-list of permitted types or a safe serialization binder?",
  "bypass_path": "Attacker supplies an arbitrary assembly-qualified type name"
}
```

- `control_family` is the taxonomy family above.
- `title_hint` is a concise, repo-state-aware description. It is a hint for the threat model, not the final register title.
- `evidence` follows the same shape as `findings.json` evidence entries.
- `confidence` is one of `confirmed`, `inferred`, `needs_verification` — and only those three. This manifest vocabulary is a different domain from the `confidence`/`polarity` labels on `repo-facts.json` and `hygiene-facts.json` signal entries (`high`, `medium`, `candidate`, `observed`): those are extraction/ranking labels, not candidate confidence, and must never be copied into a candidate's `confidence`. A serialized `None`/`"None"` is equally invalid — `verify_manifest.py` rejects any value outside the enum at the post-discovery gate.
- `question_to_verify` tells the threat-model subagent what would change the risk. It is required on every unpromoted candidate — an absent question fails `verify_manifest.py`'s candidate check.
- `bypass_path` is the most direct way a control can fail.

## Absence claims

A discovery step that finds nothing in a family is still valuable, but only if the reader knows what was searched. Always record:

- The glob or directory searched.
- The patterns or tool names you looked for (e.g., `AddRateLimiter`, `RateLimit`, `Throttle`, `UseRateLimiting`).
- Whether the absence means the control is not present, the repository does not declare it, or you could not examine the area.

Example:

```
No rate limiting found in the web host. Searched `**/Startup.*`, `**/Program.*`, `**/*Middleware.*`, and `**/*Filter.*` for `RateLimiter`, `Throttle`, `UseRateLimiting`, and `RequestSizeLimit`; no matches in reviewed files. Platform assumption: the gateway or load balancer may enforce this.
```
