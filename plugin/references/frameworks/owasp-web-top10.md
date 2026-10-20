# OWASP Top 10 (Web) — 2025

**Pinned version:** OWASP Top 10:2025
**Released:** November 2025 (first revision since 2021)
**Source:** https://owasp.org/Top10/2025/
**Retrieved:** 2026-08-14

> **Version warning.** This is the 2025 list, not the 2021 list. Category IDs and
> ordering changed. If a report cites `A03` meaning Injection, it is using the
> superseded 2021 numbering — in 2025, `A03` is Software Supply Chain Failures
> and Injection moved to `A05`. Always cite with the year: `A05:2025`.

## Categories

| ID | Category | Change from 2021 |
|---|---|---|
| A01:2025 | Broken Access Control | Unchanged at #1. **SSRF (A10:2021) rolled into this category** |
| A02:2025 | Security Misconfiguration | Up from #5 |
| A03:2025 | Software Supply Chain Failures | Expanded from A06:2021 Vulnerable and Outdated Components — now covers dependencies, build systems, and distribution infrastructure |
| A04:2025 | Cryptographic Failures | Down from #2 |
| A05:2025 | Injection | Down from #3 |
| A06:2025 | Insecure Design | Down from #4 |
| A07:2025 | Authentication Failures | Same rank |
| A08:2025 | Software or Data Integrity Failures | Same rank |
| A09:2025 | Security Logging and Alerting Failures | Same rank; "Alerting" replaces "Monitoring" |
| A10:2025 | Mishandling of Exceptional Conditions | **New** — improper handling of unusual or unpredictable conditions, including race conditions and replay |

Honourable mentions that fell just short and are worth noting if evidenced:
lack of application resilience, memory mismanagement, AI-assisted coding risks.

## What to check per category

**A01:2025 Broken Access Control** — Per-object authorisation on every data access path, not just per-endpoint. Look for IDs taken from request input and used without an ownership check. Vertical escalation (reaching admin routes). Tenant scoping (cross-reference the tenancy negative test in Discovery). **SSRF now lives here:** any outbound request whose destination is influenced by user input, plus metadata-endpoint reachability.

**A02:2025 Security Misconfiguration** — Debug or verbose error modes enabled outside development. Default credentials. Permissive CORS. Missing security headers. Over-broad cloud IAM. Publicly-exposed management endpoints, storage buckets, or dashboards. Framework defaults left in place where they are insecure.

**A03:2025 Software Supply Chain Failures** — Unpinned or floating dependency versions. Lockfile absent or not enforced in CI. Dependencies from untrusted registries or forks. Build system able to be influenced by untrusted input (e.g. workflows triggered by fork PRs with secret access). Unsigned or unverified artefacts. No SBOM. Base images pulled by mutable tag rather than digest.

**A04:2025 Cryptographic Failures** — Sensitive data in transit without TLS, or with verification disabled. Weak or homegrown algorithms. ECB mode. Static IVs. Hardcoded or derived-from-constant keys. Passwords hashed with a fast algorithm instead of a memory-hard KDF. Secrets stored reversibly. Missing encryption at rest where the data classification requires it.

**A05:2025 Injection** — SQL/NoSQL via string concatenation or interpolation. OS command construction from input. LDAP, XPath, template, and expression-language injection. Server-side and client-side template injection. Also covers XSS: unescaped output into HTML, `dangerouslySetInnerHTML`, `innerHTML`, unsafe sinks.

**A06:2025 Insecure Design** — Missing control at the design level rather than a coding defect: no rate limiting on an authentication endpoint, no tenant isolation model, business logic that trusts client-computed values (prices, totals, entitlements), missing workflow state validation, absent segregation of duties.

**A07:2025 Authentication Failures** — Credential stuffing exposure (no lockout, no throttling). Weak session management: predictable IDs, no rotation on privilege change, no server-side invalidation. JWT handling defects: `alg:none` accepted, signature unverified, `exp` unchecked, symmetric/asymmetric confusion. Password reset token weaknesses. MFA absent on privileged paths.

**A08:2025 Software or Data Integrity Failures** — Insecure deserialisation. Auto-update or plugin mechanisms without signature verification. CI/CD able to deploy unreviewed code. Missing integrity verification on critical data at rest or in transit.

**A09:2025 Security Logging and Alerting Failures** — Authentication and authorisation decisions not logged. No alerting path from log to responder. Logs lacking a principal, timestamp, or correlation ID. Logs containing secrets or PII (this is a confidentiality finding as well). Logs mutable by the audited principal. No retention sufficient for investigation.

**A10:2025 Mishandling of Exceptional Conditions** — Errors swallowed by empty catch blocks. Failure paths that fail **open** (this plugin's own v1.x webfetch hook was a textbook case). Race conditions: TOCTOU, missing idempotency on retryable operations, concurrent update without optimistic concurrency control. Replay-able operations. Partial failure leaving inconsistent state — mutations not wrapped in a transaction. Resource cleanup skipped on the error path.

## Application rules

- Apply to any component with an HTTP surface, a browser-facing UI, or server-side request handling.
- Cite with the year (`A05:2025`).
- This list is complementary to the API Security Top 10 — for an API surface, apply both. `A01:2025` and `API1:2023`/`API5:2023` overlap; report the issue once, cite both IDs.
- A category with no evidenced finding needs no entry. Do not pad the report with ten "no issues found" rows; instead state coverage once in the Framework Application section.
