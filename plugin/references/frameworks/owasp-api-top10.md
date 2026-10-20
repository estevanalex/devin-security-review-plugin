# OWASP API Security Top 10 — 2023

**Pinned version:** OWASP API Security Top 10 2023 (current stable; no later edition published as at retrieval date)
**Source:** https://owasp.org/API-Security/editions/2023/en/0x11-t10/
**Retrieved:** 2026-08-14

Apply to every exposed API surface: REST, GraphQL, gRPC, message-broker endpoints
reachable by an external producer, and internal APIs that cross a trust boundary.

## Categories

| ID | Category |
|---|---|
| API1:2023 | Broken Object Level Authorization |
| API2:2023 | Broken Authentication |
| API3:2023 | Broken Object Property Level Authorization |
| API4:2023 | Unrestricted Resource Consumption |
| API5:2023 | Broken Function Level Authorization |
| API6:2023 | Unrestricted Access to Sensitive Business Flows |
| API7:2023 | Server Side Request Forgery |
| API8:2023 | Security Misconfiguration |
| API9:2023 | Improper Inventory Management |
| API10:2023 | Unsafe Consumption of APIs |

## What to check per category

**API1:2023 Broken Object Level Authorization (BOLA)** — The highest-yield check in most reviews. For every handler that accepts an object identifier from the caller, trace whether the data access is constrained by the caller's identity **and** tenant. A query of the form `WHERE id = @id` with no ownership or tenant predicate is a BOLA finding. Sequential or guessable IDs raise likelihood; GUIDs reduce it but do not remove the finding — object IDs are not an access control.

**API2:2023 Broken Authentication** — Unauthenticated endpoints that should not be (look for explicit anonymous-access attributes/decorators and question each one). Token validation gaps: signature, issuer, audience, expiry, revocation. Long-lived or non-rotating tokens. Credentials or tokens in URLs or query strings. Authentication implemented per-handler rather than centrally, where one handler can be missed.

**API3:2023 Broken Object Property Level Authorization** — Over-return: response DTOs exposing fields the caller is not entitled to (internal IDs, other tenants' references, cost/margin data, audit columns, password hashes). Over-accept / mass assignment: request binding straight onto a persistence model, letting a caller set `role`, `tenant_id`, `is_admin`, `version`, or `price`. Check both directions — reviews commonly cover output and miss input.

**API4:2023 Unrestricted Resource Consumption** — Missing or absent pagination limits; a `pageSize` accepted from the caller with no server-side maximum is exploitable. No rate limiting per principal. Unbounded upload size. Expensive operations reachable unauthenticated. GraphQL query depth/complexity unbounded. Unbounded fan-out to downstream services or third-party paid APIs (a cost-amplification path as well as an availability one).

**API5:2023 Broken Function Level Authorization** — Administrative or privileged operations distinguished only by route naming or client-side UI hiding. Role checks missing on a subset of handlers. HTTP verb reachable that the design did not intend (DELETE on a read-only resource). Check the full route table, not just the documented endpoints.

**API6:2023 Unrestricted Access to Sensitive Business Flows** — Business flows that are individually authorised but abusable at volume: bulk export, invitation/enumeration endpoints, payment or refund initiation, credit application, discount redemption. Ask what an authenticated but malicious tenant could automate.

**API7:2023 Server Side Request Forgery** — Any outbound HTTP where the URL, host, or path derives from caller input: webhook registration, avatar-by-URL, document fetch, callback URLs, integration configuration. Check for allowlisting, DNS-rebinding protection, redirect following, and cloud metadata endpoint reachability. Note that the 2025 Web Top 10 folded SSRF into A01:2025; report once, cite both.

**API8:2023 Security Misconfiguration** — Permissive CORS (reflected origin, wildcard with credentials). Missing TLS or downgrade paths. Verbose errors returning stack traces or SQL. Unnecessary HTTP methods enabled. Missing security headers. Default framework endpoints exposed (Swagger UI, actuator, health with detail, debug consoles) in production.

**API9:2023 Improper Inventory Management** — Undocumented, deprecated, or superseded API versions still routable. Non-production endpoints reachable from production. No inventory of which endpoints exist, who owns them, or which are public. Documentation that has drifted from the route table — code is authoritative; log the drift as its own finding.

**API10:2023 Unsafe Consumption of APIs** — Third-party responses trusted implicitly: no schema validation, no size limit, no timeout, TLS verification disabled, redirects followed blindly. Data from an integration written straight to storage or rendered without encoding. Treat every third-party response as untrusted input.

## Application rules

- Cite with the year (`API1:2023`).
- Where an API finding also maps to the Web Top 10, report the issue once and cite both IDs (e.g. BOLA → `API1:2023` + `A01:2025`).
- BOLA, BFLA, and BOPLA findings must each cite the specific handler and the specific data-access line. "Authorisation may be insufficient" without a `path:line` is not a usable finding.
- Cross-reference the Discovery tenancy negative test: an unscoped data access path is simultaneously a tenancy isolation finding and an `API1:2023` finding.
