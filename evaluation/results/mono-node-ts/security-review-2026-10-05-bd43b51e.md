# Security Architecture Review — mono-node-ts

**Repository:** `C:/Repositories/corpus-work/mono-node-ts`
**Review date:** 2026-10-05
**Commit:** `33229b2`
**Branch:** `main`
**Session:** `bd43b51e`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full-repository review — 26 tracked files, 2 deployable units (`packages/api`, `packages/worker`), scanned in full mode. Not covered: deployed configuration (no IaC, CI/CD, or orchestration artefacts exist), the placeholder data-access stub (`packages/api/src/orders.ts:9-23`), and the declared-only identity provider.
- **Attack paths.** 1 confirmed chain — `AP-e9a8d7c733`: `other_tenant` substitutes tenant identity via the `x-tenant-id` header, then reads any tenant's order through the unscoped `getOrder` query, terminating at the `orders` asset.
- **Architecture.** npm-workspace monorepo: an Express order API and a fulfilment worker built on shared auth/validation/admin libraries, persisting tenant-scoped order rows to a shared-schema PostgreSQL `orders` table, trusting JWTs minted by an external identity provider.
- **Risk posture.** Critical: 2 · High: 3 · Medium: 1 · Low: 2 — 8 active findings.
- **Highest-risk findings.** `SR-d535448ba8` — caller-controlled tenant via `x-tenant-id` fallback; `SR-e2c077c7df` — `getOrder` missing tenant predicate; `SR-34215b40f0` — JWT issuer/audience not pinned.
- **Delta since last review.** First run — no previous findings to compare; all 8 findings are New.
- **Frameworks applied.** STRIDE (stable) · OWASP Top 10 (Web) 2025 · OWASP API Security Top 10 2023 · MITRE ATT&CK Enterprise v19.2.

## Scope and Context

### Business Context

No confirmed business context — this run used Discovery's inference only.

### Confirmation Age

Business context has never been confirmed — no `context.json` exists.

### Deferred Units

No units deferred this run — `review-plan.json` does not exist and both derived units (`packages/api`, `packages/worker`) were assessed.

### Platform Assumptions

| Assumption | Question for the platform owner |
|---|---|
| TLS is terminated at an edge component in front of `api` | Where does TLS terminate, and is the hop from edge to `api` (port 3000) protected? |
| `api` is only reachable through that edge | Can a caller reach the service directly, bypassing whatever asserts or forwards identity? |
| An identity provider mints the JWTs and populates `tid` | Which issuer/audience values are authoritative — the code pins neither (`packages/auth/src/index.ts:23`) |
| `JWT_SECRET` is provisioned per environment | Is it scoped per service or shared across api/worker/admin? What is the rotation procedure? |
| The `orders` store is provisioned and network-isolated | Is the database reachable only from the application subnet? |
| `platform-admin`, `worker`, `service-account` roles are granted somewhere | The IdP grant side is not in the repository — which principals hold these roles? |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| TypeScript | succeeded | succeeded | Explicit-registration routing: the route table at `packages/api/src/orders.ts:104-107` and mount at `packages/api/src/server.ts:7` enumerate every route; every route-bearing file had its auth enforcement point located and cited. |

### Adjudication Tail

No adjudication budget was exceeded this run. Coverage gaps declared by the threat-model groups: the placeholder `db` stub means production query behaviour is unreviewable; `listTenants` and worker job dispatch are placeholders; the envelope producer/broker and the IdP are not in the repository; whether `jsonwebtoken` fails closed on an empty `JWT_SECRET` is not statically verifiable.

## Architecture Discovery

### Component and Technology Inventory

| Surface | Type and Technology | Evidence |
|---|---|---|
| Order API (`@mono/api`) | Web API — Node.js 20 / TypeScript, Express 4.18.2, listens on `PORT` (default 3000) | `packages/api/package.json`, `packages/api/src/server.ts:4-16`, `packages/api/Dockerfile` |
| Order routes | 4 REST endpoints under `/api/v1` plus unauthenticated `GET /health` | `packages/api/src/server.ts:7-9`, `packages/api/src/orders.ts:104-107` |
| Fulfilment worker (`@mono/worker`) | Background job processor — consumes signed job envelopes, dispatches on `payload.type` | `packages/worker/src/index.ts:16-44`, `packages/worker/Dockerfile` |
| Admin library (`@mono/admin`) | Shared library — platform-admin gate (`authenticateAdmin`, `listTenants`) | `packages/admin/src/index.ts:7-16`, `packages/admin/src/index.ts:22-29` |
| Auth library (`@mono/auth`) | Shared library — JWT verification (`jsonwebtoken` 9.0.2) and tenant resolution; consumed by `@mono/api`, `@mono/worker`, `@mono/admin` | `packages/auth/src/index.ts:20-77`, `packages/auth/package.json`, `packages/api/package.json`, `packages/worker/package.json`, `packages/admin/package.json` |
| Shared library (`@mono/shared`) | Shared library — `validateOrderInput` body validation and `requireRole` role check | `packages/shared/src/index.ts:7-29` |
| Utils library (`@mono/utils`) | Shared library — string/date helpers; no workspace consumer imports it | `packages/utils/src/index.ts:4-6` |
| `orders` data store | PostgreSQL — placeholder in-process stub annotated "replaced by pg pool in production"; SQL targets an `orders` table with a `tenant_id` column | `packages/api/src/orders.ts:9-23`, `packages/api/src/orders.ts:45`, `packages/api/src/orders.ts:59` |
| External identity provider | Issues JWTs carrying `tid` (post-migration) or no `tid` (pre-migration tokens); no IdP artefact in repository | `packages/auth/src/index.ts:29-33` — declared only |
| Container builds | Two multi-stage Dockerfiles on `node:20-alpine` (mutable tag) | `packages/api/Dockerfile:1`, `packages/worker/Dockerfile:1` |

1 test-only surface excluded from this inventory — `packages/api/src/orders.test.ts` (Jest/supertest suite) is not part of the assessed attack surface.

### Secrets and Credential Material

One candidate from `repo-facts.json`, plus the git-history scan, triaged:

| Location | Material | Liveness | Basis |
|---|---|---|---|
| `packages/api/src/orders.test.ts:12` | `TEST_AUTH_TOKEN = 'Bearer test-token-abc123'` | **Placeholder (test fixture)** | Documentation-example value inside a Jest test file (`describe`/`it` at `packages/api/src/orders.test.ts:15-50`); no provider credential shape (not AWS, not JWT, no UUID/service-account format). Not a finding |
| `packages/auth/src/index.ts:22` | `process.env.JWT_SECRET` | **Reference, not secret** | Env-var indirection; no literal value in the repository. Arrival mechanism is deployment-side — see Secret arrival below |
| Git history | — | None found | `history-secrets.json`: 1 commit scanned, 22/22 patterns completed, `secret_count: 0`, no caps applied |

No package-source credential files (`.npmrc`, `NuGet.config`, `settings.xml`, `pip.conf`) exist — searched `**/.npmrc`, `**/.yarnrc`, `**/NuGet.config`, `**/settings.xml`, `**/pip.conf`, `**/.pypirc`; no matches. No `.env*` files — searched `**/.env*`; no matches.

### Deployment and Configuration Plane

**Configuration resolution** — keys that gate a control:

| Key | Code default | Base config | Env / deploy assignment | Effective (production) |
|---|---|---|---|---|
| `JWT_SECRET` | `''` (`packages/auth/src/index.ts:22`) | absent — no config files in repo | not evidenced in this repository | **Unresolvable** — an unset or empty `JWT_SECRET` reaches `jwt.verify` as the HMAC key; whether `jsonwebtoken` rejects or accepts an empty key determines the posture. Candidate DC-4 |
| `PORT` | `3000` (`packages/api/src/server.ts:12`) | absent | not evidenced | `3000`, matching `EXPOSE 3000` (`packages/api/Dockerfile:12`) |

**Deployment posture** — pinned vs unpinned:

| Resource | Pinned | Unpinned | Evidence |
|---|---|---|---|
| `api` container image | Base `node:20-alpine`; `EXPOSE 3000`; `npm ci` enforced at build | Image digest (mutable `20-alpine` tag); non-root user (no `USER` directive); TLS termination; ingress exposure; network isolation | `packages/api/Dockerfile:1-13` |
| `worker` container image | Base `node:20-alpine`; `npm ci` enforced at build | Image digest; non-root user; network isolation | `packages/worker/Dockerfile:1-12` |
| `orders` database | Not provisioned in repository — placeholder `db` stub only | Engine, host, TLS, credentials all deployment-side | `packages/api/src/orders.ts:9-23` |

No IaC (`**/*.tf`, `**/*.bicep`, `**/*template*.y*ml`, `**/Pulumi.y*ml` — no matches), no compose (`**/docker-compose*.y*ml` — no matches), no Kubernetes manifests, no CI/CD pipelines (`.github/workflows/`, `azure-pipelines*.y*ml`, `.gitlab-ci.yml`, `Jenkinsfile` — no matches). Both deployables are Dockerfile-only; every exposure and isolation property is therefore inherited from deployed state.

**Secret arrival:**

| Secret | Mode | Status |
|---|---|---|
| `JWT_SECRET` | Environment variable, value set elsewhere (`packages/auth/src/index.ts:22`) | Acceptable pattern — but the same env var serves every service that calls `buildAuthContext` (api, worker, admin), so one `JWT_SECRET` is a shared credential across all deployables. No rotation or scoping mechanism in repository |
| `TEST_AUTH_TOKEN` | Literal in test file (`packages/api/src/orders.test.ts:12`) | Test fixture, not a credential — see Secrets section |

**Platform assumptions** — controls the code relies on but does not implement:

| Assumption | Question for the platform owner |
|---|---|
| TLS is terminated at an edge component in front of `api` | Where does TLS terminate, and is the hop from edge to `api` (port 3000) protected? |
| `api` is only reachable through that edge | Can a caller reach the service directly, bypassing whatever asserts or forwards identity? |
| An identity provider mints the JWTs and populates `tid` | Which issuer/audience values are authoritative — the code pins neither (`packages/auth/src/index.ts:23`) |
| `JWT_SECRET` is provisioned per environment | Is it scoped per service or shared across api/worker/admin? What is the rotation procedure? |
| The `orders` store is provisioned and network-isolated | Is the database reachable only from the application subnet? |
| `platform-admin`, `worker`, `service-account` roles are granted somewhere | The IdP grant side is not in the repository — which principals hold these roles? |

**Entitlement reconciliation:**

| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| `platform-admin` role | `packages/admin/src/index.ts:12` | not found | **Enforced, grant not evidenced** — platform assumption (IdP-side) |
| `worker` / `service-account` roles | `packages/shared/src/index.ts:24-29`, called at `packages/worker/src/index.ts:20` | not found | **Enforced, grant not evidenced** — platform assumption |
| `tid` claim → tenant | `packages/auth/src/index.ts:47-48` | not found | Token-derived tenant — correct path |
| `x-tenant-id` header → tenant | `packages/auth/src/index.ts:52-55` | not found | **Caller-controlled entitlement** — a request header resolves the tenant when the token lacks `tid`; defect candidate DC-1 |
| `tid`-less legacy tokens | `packages/auth/src/index.ts:30-33` (comment: migration window closed Q1 2024) | not found | **Architectural drift** — comment says the fallback should have been removed; code still honours it |

**Token validation** — `packages/auth/src/index.ts:20-24` is the only token-accepting surface:

| Property | Status | Evidence |
|---|---|---|
| Signature | Verified via `jwt.verify` with `JWT_SECRET` | `packages/auth/src/index.ts:21-23` |
| Signing-key source | `process.env.JWT_SECRET` — shared symmetric secret, no JWKS pin | `packages/auth/src/index.ts:22` |
| Issuer | **Not pinned** — no `issuer` option passed | `packages/auth/src/index.ts:23` |
| Audience | **Not pinned** — no `audience` option passed | `packages/auth/src/index.ts:23` |
| Lifetime / expiry | Enforced by `jsonwebtoken` default (`exp` checked) | `packages/auth/src/index.ts:7`, `packages/auth/src/index.ts:23` |
| Clock skew | Library default | `packages/auth/src/index.ts:23` |
| Disabling switches | None found — searched for `verify_signature`, `InsecureSkipVerify`, `rejectUnauthorized`, `algorithms: ['none']`, `ValidateAudience`, `ValidateIssuer`; no matches | — |

**Identity inventory:**

| Identity | What it can reach | Notes |
|---|---|---|
| Tenant caller (bearer JWT) | `GET/POST /api/v1/orders`, `GET/PATCH /api/v1/orders/:id` | Token verified at `packages/auth/src/index.ts:23`; tenant from `tid` or `x-tenant-id` header |
| Worker/service-account (job envelope token) | Job dispatch path in `@mono/worker` | `packages/worker/src/index.ts:16-22` — same `JWT_SECRET`-signed token family |
| `platform-admin` | `listTenants` and any future admin functions | `packages/admin/src/index.ts:7-16` |
| Token-exchange / on-behalf-of endpoints | None found | Searched for `access_token`, `id_token`, `client_secret`, `on-behalf-of`, `grant_type`, `AssumeRole`, `impersonat`, `CreateToken`, `jwt.sign`; no matches — no minting surface |

**Declared exposure from documentation:** the repository contains no README, runbook, ADR, or design document — searched `**/*.md`, `docs/**`, `**/adr/**`, `**/*runbook*`; no matches. The only intent statements are code comments, handled above.

### High-level Component and Trust-boundary Diagram

The mechanically rendered graph (`arch-graph-diagram.md`) contains 1 node and 0 edges: 5 `package`-kind nodes were omitted by kind and 6 project nodes collapsed into 1 deployable node — it is a structural skeleton with no trust-boundary enforcement detail, so the diagram below is this section's authoritative view.

```mermaid
flowchart LR
    subgraph internet["Internet - untrusted callers"]
        U["API client or tenant caller"]
    end
    subgraph edge["Edge - TLS and ingress NOT pinned in repo, packages/api/Dockerfile:12"]
        GW(["network ingress - no config in repository"])
    end
    subgraph app["Application - JWT verified, packages/auth/src/index.ts:23"]
        API(["@mono/api - Express :3000"])
        AUTHLIB["@mono/auth - verifyToken + resolveTenant"]
        WORKER(["@mono/worker - job envelope"])
        ADMIN["@mono/admin - platform-admin check"]
    end
    subgraph data["Data - tenant predicate PARTIAL, orders.ts:59 enforced vs orders.ts:45 missing"]
        DB[("orders - PostgreSQL")]
    end
    subgraph ext["External - IdP, declared only"]
        IDP["Identity provider - mints tid claim"]
    end
    U -->|"HTTPS assumed, not evidenced"| GW
    GW -->|"HTTP :3000"| API
    API --> AUTHLIB
    WORKER --> AUTHLIB
    ADMIN --> AUTHLIB
    API -->|"SQL read/write, tenant predicate partial"| DB
    AUTHLIB -->|"verifies tokens minted by"| IDP
```

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet to `api` ingress | Unpinned | Nothing in repository pins TLS termination, WAF, or network reachability — exposure inherits deployed state | `packages/api/Dockerfile:12`, `packages/api/src/server.ts:11-15` |
| 2 | Unauthenticated to authenticated caller | Enforced (partial) | `jwt.verify` checks signature against `JWT_SECRET`; issuer and audience not pinned | `packages/auth/src/index.ts:20-24` |
| 3 | Caller to tenant identity | Absent | `x-tenant-id` header is accepted as tenant identity for tokens without `tid` — no second factor | `packages/auth/src/index.ts:52-55` |
| 4 | `api` to `orders` store | Absent on `getOrder`, enforced elsewhere | Tenant predicate `tenant_id = $1` present in `listOrders`/`createOrder`/`applyPatch`, missing in `getOrder` | `packages/api/src/orders.ts:45`, `packages/api/src/orders.ts:59`, `packages/api/src/orders.ts:72`, `packages/api/src/orders.ts:92-99` |
| 5 | Job producer to `worker` | Enforced (partial) | `jwt.verify` plus `requireRole('worker','service-account')` and a tenant match check; same shared `JWT_SECRET` trust anchor | `packages/worker/src/index.ts:16-36`, `packages/shared/src/index.ts:24-29` |
| 6 | Caller to admin surface | Enforced (partial) | `authenticateAdmin` requires `platform-admin` role; tenant identity underneath still resolves via boundary 3 | `packages/admin/src/index.ts:7-16` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | Express 4.18.2 HTTP server (`packages/api/package.json`, lockfile `package-lock.json`); `jsonwebtoken` 9.0.2 in `@mono/auth`; `lodash` 4.17.15 in `@mono/api` | `_.merge` is called with the raw request body at `packages/api/src/orders.ts:96` — the pinned `lodash` version is behind the current release line; this review has no advisory feed, so the reachable sink, not a CVE claim, is the evidence |
| Middleware | Only `express.json()` body parsing is mounted; there is **no global auth middleware** | `packages/api/src/server.ts:6-7` — every handler self-authenticates via `buildAuthContext` per call (`packages/api/src/orders.ts:42`, `:57`, `:69`, `:90`); a new handler that forgets the call ships unauthenticated |
| Data | Raw SQL against an `orders` table via a placeholder `db` stub | `packages/api/src/orders.ts:11-23` — queries are parameterised (`$1`/`$2` style) at `:45`, `:59`, `:72`, `:92`, `:98`; the stub defers the real driver to production |
| Infrastructure | Two Dockerfiles, `node:20-alpine`, `npm ci --workspace=...` | Mutable `20-alpine` base tag (`packages/api/Dockerfile:1`, `packages/worker/Dockerfile:1`); no `USER` directive — processes run as root; no orchestration, IaC, or compose file |
| CI/CD | None — searched `.github/workflows/`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.y*ml`, `**/Jenkinsfile`, `**/.circleci/**`; no matches | No pipeline exists to review: no secret reach, no trigger surface, no artefact-integrity gap is assertable from this repository |
| AI/ML | None — no model, prompt, agent, or MCP artefacts | `repo-facts.json` `ai_agentic_detected: false`; searched for `openai`, `anthropic`, `langchain`, `llm`, `agent`, `mcp` — no matches |

### Tenancy Model

**Model: shared-schema, row-level.** The `orders` table carries a `tenant_id` discriminator column, applied in `listOrders` (`packages/api/src/orders.ts:59`), `createOrder` (`packages/api/src/orders.ts:72`), and `applyPatch` (`packages/api/src/orders.ts:92`, `:98`). The tenant discriminator reaches the data layer from `auth.tenantId`, resolved by `resolveTenant` (`packages/auth/src/index.ts:43-60`): the validated `tid` token claim takes precedence, but for a token without `tid` the caller-supplied `x-tenant-id` header is trusted outright — an **untrusted** discriminator source per the tenancy-isolation reference, and the highest-severity tenant-isolation defect in this repository.

**Negative test** — mandatory, all seven categories checked:

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| `orders` (PostgreSQL) | `tenant_id` predicate from `auth.tenantId` (`packages/api/src/orders.ts:59`) | **Unscoped path found:** `getOrder` selects `WHERE id = $1` with no `tenant_id` predicate (`packages/api/src/orders.ts:45-47`) — the resolved `auth.tenantId` is computed at `:42` and discarded at `:43`. Categories checked: (1) all 5 SQL call sites in `orders.ts` enumerated — 4 scoped, 1 not; (2) no global-filter/escape-hatch patterns (`IgnoreQueryFilters`, `FromSqlRaw`, `unscoped`, `asSystem`) found; (3) no aggregate/count queries found; (4) `worker` job path enforces a tenant match between token and payload (`packages/worker/src/index.ts:32-35`) but inherits the header-resolved tenant; (5) `listTenants` (`packages/admin/src/index.ts:22-29`) is deliberately cross-tenant, gated only on `platform-admin` — its data path is a placeholder returning `[]`; (6) no export/bulk paths found (`export`, `bulk`, `report`, `download` greps returned only the JS `export` keyword); (7) no caches, queues-as-stores, or derived stores in the repository | SR-e2c077c7df |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Business-confidential | Order records — `tenant_id`, `customer_id`, `items`, `data` blob | `orders` table, PostgreSQL (`packages/api/src/orders.ts:45`, `:59`, `:72`, `:98`) | Not declared in repository — deployment-side | Not declared — `api` listens on plain HTTP `:3000` (`packages/api/src/server.ts:12-15`); TLS termination is a platform assumption | **No retention or deletion mechanism identified** — searched `purge`, `retention`, `deprovision`, `deleteTenant`, `DELETE` across `packages/`; no matches |
| Credentials / secrets | Bearer JWTs (transient, `Authorization` header); `JWT_SECRET` signing key | Not stored; env var only | — | Token in transit depends on unpinned TLS above | n/a |
| PII / Financial / Health | Not evidenced | Column-pattern search (`email`, `phone`, `address`, `card`, `ssn`, `dob`, `amount`, `password`) across `packages/` returned no matches beyond `customer_id`/`items` — classes reported absent, not inferred | — | — | — |

**Secondary locations:** worker logs `jobId`, `type`, and `tenant` per job (`packages/worker/src/index.ts:37`) — `tenant` is a tenant identifier, not classified content; order payloads are not logged. No caches, message payloads, search indices, vector stores, backups, exports, or client-side storage exist in the repository (greps: `cache`, `redis`, `localStorage`, `backup`, `publish`, `subscribe` — no application matches).

**Cross-boundary summary:** no classified data is evidenced leaving the trust boundary — there are no outbound third-party calls in the codebase (searched `fetch(`, `axios`, `http.request`, `https.`, dynamic `import(` URLs; only npm-registry fetches at build time in `package-lock.json`).

### Evidence Log — Architecture Discovery

- `packages/api/src/server.ts:4-16` — Express app, route mount, `/health`, listen
- `packages/api/src/orders.ts:41-107` — four route handlers, query texts, `_.merge` call, route table
- `packages/api/src/orders.ts:9-23` — placeholder `db` stub
- `packages/api/src/orders.test.ts:12` — test fixture token (triaged placeholder)
- `packages/auth/src/index.ts:20-77` — `verifyToken`, `resolveTenant`, `buildAuthContext`
- `packages/worker/src/index.ts:16-44` — job envelope auth, role check, tenant match
- `packages/admin/src/index.ts:7-29` — `platform-admin` gate, `listTenants`
- `packages/shared/src/index.ts:7-29` — `validateOrderInput`, `requireRole`
- `packages/utils/src/index.ts:4-6` — no consumers (comment plus import greps)
- `packages/api/package.json`, `packages/auth/package.json`, `packages/worker/package.json`, `packages/admin/package.json`, `packages/shared/package.json`, `packages/utils/package.json` — dependency and wiring evidence
- `package-lock.json` — pinned versions: express 4.18.2, jsonwebtoken 9.0.2, lodash 4.17.15, minimist 1.2.0 (devDependency)
- `packages/api/Dockerfile:1-13`, `packages/worker/Dockerfile:1-12` — base image, EXPOSE, npm ci
- `tsconfig.json`, `tsconfig.base.json`, `packages/*/tsconfig.json` — project references (component wiring)
- `.devin/sec-review/.work/repo-facts.json` — 1 secret candidate, 6 unpinned-manifest flags (root `package-lock.json` exists; the per-workspace flags are npm-workspace noise)
- `.devin/sec-review/.work/history-secrets.json` — 0 secrets in 1 commit, no caps

## Data Flow Diagrams

### Flow Inventory by Category

| Flow | Category | Source | Destination | Verified | Candidates |
|---|---|---|---|---|---|
| F1 — Bearer token authentication | Authentication | API client | `@mono/api` route handlers | yes | DC-4 |
| F2 — Tenant resolution | Authorisation | Request `Authorization` + `x-tenant-id` headers | `auth.tenantId` consumed by all handlers | yes | DC-1 |
| F3 — Orders CRUD | API consumption / CRUD | Tenant caller | `orders` store | yes | DC-2, DC-3 |
| F4 — Job envelope processing | Realtime and async | Job producer (internal) | `@mono/worker` dispatch | yes | DC-1, DC-5 |
| F5 — Admin tenant listing | Authorisation | platform-admin caller | `@mono/admin.listTenants` | yes | DC-1 |
| F6 — Container build | Operational / pipeline | Source tree | `api`/`worker` images | yes | DC-6 |

### Authentication Flows

**Source:** API client (untrusted), presenting `Authorization: Bearer <jwt>`
**Destination:** `buildAuthContext` → `verifyToken` in `@mono/auth` (`packages/auth/src/index.ts:66-77`, `:20-24`)
**Protocol:** HTTP on `:3000` — TLS termination is not declared in the repository (platform assumption)
**Data classification:** Credentials (bearer token, transient)
**Candidates:** DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet to `api` listener | Unpinned | None in repository — `EXPOSE 3000` and `app.listen` exist, but no TLS/WAF/ingress declaration | `packages/api/Dockerfile:12`, `packages/api/src/server.ts:11-15` |
| 2 | Unauthenticated to authenticated | Enforced (partial) | `jwt.verify(token, JWT_SECRET)` — signature and expiry checked; issuer/audience not pinned | `packages/auth/src/index.ts:20-24` |

**Gap:** `GET /health` (`packages/api/src/server.ts:9`) is intentionally unauthenticated and returns `{status:'ok'}` only — acceptable, recorded for completeness. No rate limiting exists on any endpoint — searched `RateLimit`, `rate-limit`, `Throttle`, `express-rate-limit` across `packages/`; no matches.

```mermaid
flowchart LR
    U["API client - bearer JWT"]
    subgraph app["Application - jwt.verify, packages/auth/src/index.ts:23"]
        API(["@mono/api"])
        V["verifyToken - signature + exp only"]
    end
    subgraph ext["External - IdP, declared only"]
        IDP["Issuer - tid claim from Q1 2024"]
    end
    U -->|"Authorization header"| API
    API --> V
    IDP -->|"mints JWT signed by JWT_SECRET"| V
```

### Authorisation Flows

**Source:** Authenticated request — `Authorization` header plus optional `x-tenant-id` header
**Destination:** `resolveTenant` → `AuthContext.tenantId` (`packages/auth/src/index.ts:43-60`), consumed by every handler in `orders.ts` and by `authenticateAdmin`/`authenticateJob`
**Protocol:** in-process function call
**Data classification:** authorisation context (tenant identity, roles)
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Token claim to tenant identity | Enforced | `payload.tid` from a signature-verified JWT | `packages/auth/src/index.ts:47-48`, `packages/auth/src/index.ts:23` |
| 2 | Caller header to tenant identity | **Absent** | `x-tenant-id` header trusted verbatim when `tid` is absent — caller-controlled entitlement, no second factor | `packages/auth/src/index.ts:52-55` |
| 3 | Caller to `platform-admin` gate | Enforced | `roles.includes('platform-admin')` on the verified token's `roles` claim | `packages/admin/src/index.ts:12-14`, `packages/auth/src/index.ts:75` |
| 4 | Caller to worker role gate | Enforced | `requireRole(auth, 'worker', 'service-account')` — exact membership check on verified claims | `packages/worker/src/index.ts:20`, `packages/shared/src/index.ts:24-29` |

**Candidate note (DC-1):** the fallback at `packages/auth/src/index.ts:52-55` is not gated on token age, caller, or any second factor; the comment at `:30-33` states the migration window closed in Q1 2024 but the fallback was never removed — a caller holding any valid token without `tid` names an arbitrary tenant.

### API Consumption / CRUD Flows

One control pattern covers the four order endpoints; one handler deviates and is the finding.

**Source:** Tenant caller (authenticated)
**Destination:** `orders` store (PostgreSQL — placeholder `db` stub, `packages/api/src/orders.ts:11-23`)
**Protocol:** HTTP JSON request/response; parameterised SQL to the store
**Data classification:** Business-confidential (order records: `tenant_id`, `customer_id`, `items`)
**Candidates:** DC-2, DC-3
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet to `api` | Unpinned | None evidenced in repository | `packages/api/Dockerfile:12`, `packages/api/src/server.ts:11-15` |
| 2 | Caller to authenticated context | Enforced (partial) | `buildAuthContext` → `jwt.verify`; issuer/audience not pinned; `x-tenant-id` fallback undermines tenant identity (boundary 2 of the Authorisation flow) | `packages/api/src/orders.ts:42`, `packages/auth/src/index.ts:20-24`, `:52-55` |
| 3 | Handler to `orders` store — `listOrders` | Enforced | `WHERE tenant_id = $1` predicate from `auth.tenantId` | `packages/api/src/orders.ts:58-61` |
| 3 | Handler to `orders` store — `createOrder` | Enforced | `INSERT` binds `tenant_id` from `auth.tenantId`; body validated by `validateOrderInput` | `packages/api/src/orders.ts:70-74`, `packages/shared/src/index.ts:7-19` |
| 3 | Handler to `orders` store — `applyPatch` | Enforced | `SELECT`/`UPDATE` both carry `tenant_id` predicates; **but `_.merge({}, existing, req.body)` merges raw caller body** — input-validation candidate DC-3 | `packages/api/src/orders.ts:91-99` |
| 3 | Handler to `orders` store — `getOrder` | **Absent** | `WHERE id = $1` only — no tenant predicate; `auth.tenantId` computed and discarded | `packages/api/src/orders.ts:42-47` |

**Deviation (DC-2):** `getOrder` is the only handler whose query lacks the `tenant_id` predicate — the reference pattern exists two functions below it (`packages/api/src/orders.ts:59`). Combined with the caller-controlled `x-tenant-id` resolution, any authenticated caller can read any tenant's order by ID.

```mermaid
flowchart LR
    U["Tenant caller"]
    subgraph app["Application - JWT verified, tenant resolution untrusted for tid-less tokens"]
        R["GET /api/v1/orders/:id - getOrder"]
        R2["list/create/patch - tenant predicate present"]
    end
    subgraph data["Data - tenant_id predicate PARTIAL"]
        DB[("orders")]
    end
    U -->|"HTTPS not pinned"| R
    R -->|"WHERE id = $1 - NO tenant predicate"| DB
    R2 -->|"WHERE tenant_id = $1"| DB
```

### MFE / Shared Runtime Flows

Absent — no micro-frontend, module-federation, or shared-frontend-runtime artefacts: `repo-index.json` `mfe_modules` and `shared_frontend_runtime` are empty; searched for `module-federation`, `remotes`, `importmap`, `oc registry`, `mfe`; no matches.

### Realtime and Async Flows

No realtime channels (searched `WebSocket`, `socket.io`, `SignalR`, `SSE`, `EventSource`; no matches). One async path exists:

**Flow F4 — job envelope processing:** a job producer hands `@mono/worker` an envelope `{authorization, headers}` plus a `JobPayload` (`packages/worker/src/index.ts:16-30`). `authenticateJob` verifies the envelope token via the shared `buildAuthContext` (`packages/worker/src/index.ts:19`) and `requireRole('worker','service-account')` (`:20`), then `processJob` checks `auth.tenantId === payload.tenantId` (`:32-35`) before dispatch.

**Boundary:** job producer → worker — **Enforced (partial)**: signature, role, and tenant-match all checked; but the tenant embedded in the envelope token still resolves through `resolveTenant`, so a `tid`-less service token carrying a caller-supplied `x-tenant-id` header in its envelope reopens DC-1 on this path too. The queue/producer itself is not in the repository — the envelope arrival mechanism is a platform assumption (no broker declaration found; searched `amqp`, `rabbit`, `kafka`, `sqs`, `queue`, `bull`, ` Agenda`; no matches).

### Webhook Flows

Absent — no inbound webhook endpoints. Searched `webhook`, `hook`, `signature`, `HMAC`, `x-hub-signature` across `packages/`; no matches.

### Third-party and SaaS Outbound Flows

Absent — no outbound HTTP/RPC calls exist in application code. Searched `fetch(`, `axios`, `http.request`, `https.`, `got(`, `node-fetch`, gRPC clients; no matches. npm-registry access occurs only at build time (`npm ci` in the Dockerfiles, `package-lock.json` resolved URLs) — recorded under the Operational flow. No AI/LLM provider calls.

### Tenant Lifecycle Flows

No tenant lifecycle code exists — searched `provision`, `onboard`, `createTenant`, `signup`, `deprovision`, `offboard`, `deleteTenant`, `purge`, `suspend` across `packages/`; no matches. The shared-schema row-level model (`orders.tenant_id`) means deprovisioning, when implemented, must account for residual order rows; that surface is absent, not reviewed.

### Operational and Pipeline Flows

**Build/package flow (F6):** each Dockerfile runs `npm ci --workspace=<pkg>` against the committed `package-lock.json` and `npm run build` (`packages/api/Dockerfile:4-6`, `packages/worker/Dockerfile:4-6`). The base image is the mutable tag `node:20-alpine` — not digest-pinned (`packages/api/Dockerfile:1`, `packages/worker/Dockerfile:1`).

The five pipeline questions, answered against repository evidence:

1. **Production deployment trigger** — no CI/CD files exist (searched `.github/workflows/`, `azure-pipelines*.y*ml`, `.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/`); deployment trigger is not evidenced.
2. **Pipeline reach to production secrets** — not evidenced; `JWT_SECRET` is env-injected at runtime (`packages/auth/src/index.ts:22`) with no pipeline declaring it.
3. **Untrusted contributor influence on a privileged job** — not evidenced; no pipeline exists.
4. **Artefact integrity between build and deploy** — the Dockerfile is the entire build; the mutable `node:20-alpine` base is the one integrity weakness visible (candidate DC-6).
5. **Migrations** — none exist; the `orders` schema is not provisioned in this repository.

**Logging flow:** `console.log` in `server.ts:14` and `worker/src/index.ts:37` write to stdout — the only sink. No log shipping, retention, or tamper-evidence declarations exist.

### Trust-boundary Assessment

**Boundary counts by class** (across all flows):

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 6 | token signature (`auth/index.ts:23`), `tid`-claim tenancy (`:47-48`), `platform-admin` role (`admin/index.ts:12`), worker role + tenant match (`worker/index.ts:20`,`:32-35`), `tenant_id` predicates on 3 of 4 order handlers (`orders.ts:59`,`:72`,`:92-99`), input validation on `createOrder` (`shared/index.ts:7-19`) |
| Unpinned | 1 | internet → `api` ingress/TLS — exposure never pinned (`api/Dockerfile:12`, `server.ts:11-15`) |
| Disabled | 0 | — |
| Absent | 2 | `x-tenant-id` header → tenant identity (`auth/index.ts:52-55`); `getOrder` → `orders` store, no tenant predicate (`orders.ts:45-47`) |

**Boundaries without an identified control:**

- `x-tenant-id` → tenant identity (`packages/auth/src/index.ts:52-55`) — F2; a caller-supplied header becomes the tenant discriminator.
- `getOrder` → `orders` store (`packages/api/src/orders.ts:45-47`) — F3; the only unscoped data path.

**Platform boundaries and bypass questions:**

- Edge/TLS termination: enforcement lives outside the repository. **Can a caller reach `api:3000` without passing through the component that asserts identity?** Not evidenced — the repository does not pin network isolation.
- Identity provider (mints JWTs/`tid`): organisational boundary, declared only (`packages/auth/src/index.ts:29-33`).

**Unauthenticated entry points:** `GET /health` only (`packages/api/src/server.ts:9`) — returns `{status:'ok'}`, no data. All four `/api/v1` routes call `buildAuthContext` first.

**Unverified webhooks:** none exist. **Outbound third parties crossing a boundary:** none exist.

### Evidence Log — Data Flow Diagrams

- `packages/api/src/server.ts:4-16` — entry points and listener
- `packages/api/src/orders.ts:41-107` — handler bodies, query texts, route table
- `packages/auth/src/index.ts:20-77` — token verification and tenant resolution
- `packages/worker/src/index.ts:16-44` — job envelope path
- `packages/admin/src/index.ts:7-29` — admin gate
- `packages/shared/src/index.ts:7-29` — validation and role helpers
- `packages/api/Dockerfile:1-13`, `packages/worker/Dockerfile:1-12` — build/deploy posture
- `package-lock.json` — resolved dependency versions
- `repo-facts.json` — candidate triage input
- Absence-claim greps: `rate-limit`, `webhook`, `fetch(`, `axios`, `WebSocket`, `amqp`, `provision`, `export`/`bulk` — executed across `packages/` with no application matches

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE (per-element) | Yes | Applied to every group; Spoofing, Tampering, Elevation and Denial drive the register |
| OWASP Top 10:2025 (Web) | Yes | A01/A02/A03/A07/A08/A09 applied across boundary, config-plane, supply-chain and identity findings |
| OWASP API Security Top 10:2023 | Yes | API1/API2/API4/API5/API8 applied per endpoint and per trust boundary |
| MITRE ATT&CK Enterprise v19.2 | Yes | T1078/T1190/T1195 for identity, exposure and supply-chain context |
| OWASP GenAI LLM Top 10:2026 | No | No AI/ML components exist in the repository (`repo-facts.json` `ai_agentic_detected: false`) |
| OWASP Agentic Top 10:2026, CSA MAESTRO, MITRE ATLAS | No | No agentic components exist in the repository |

### Pinned Reference Versions

- STRIDE — Microsoft STRIDE (stable), retrieved 2026-08-14, review-by 2027-08-14
- OWASP Top 10 (Web) — 2025, retrieved 2026-08-14, review-by 2027-02-14
- OWASP API Security Top 10 — 2023, retrieved 2026-08-14, review-by 2027-02-14
- MITRE ATT&CK Enterprise — v19.2, retrieved 2026-08-29, review-by 2027-02-28

### Controls Observed

Enforced controls from `arch-graph.json` (`status: "enforced"`), deduplicated where groups reported the same control:

| Control | Kind | Evidence | What depends on it |
|---|---|---|---|
| JWT signature and expiry verification (`jwt.verify` against `JWT_SECRET`) | authn | `packages/auth/src/index.ts:20-24` | Every authenticated surface — all four `/api/v1` handlers (`packages/api/src/orders.ts:42`,`:57`,`:69`,`:90`), the worker job-envelope path (`packages/worker/src/index.ts:19`), and the admin gate (`packages/admin/src/index.ts:7`) |
| Tenant identity from the verified `tid` claim | authz | `packages/auth/src/index.ts:47-48` | The trusted tenant path — bypassed by the `x-tenant-id` fallback reported in the register |
| `tenant_id` row predicate on order queries | authz | `packages/api/src/orders.ts:59`, `:72`, `:98` | Tenant isolation on `listOrders`, `createOrder` and `applyPatch` — protects the `orders` store on those paths; absent on `getOrder` |
| `requireRole('worker','service-account')` exact-membership role check | authz | `packages/shared/src/index.ts:24-29`, `packages/worker/src/index.ts:20` | The job-envelope dispatch path in `@mono/worker` |
| Token-to-payload tenant match (`auth.tenantId === payload.tenantId`) | authz | `packages/worker/src/index.ts:32-35` | Worker job dispatch — blocks envelopes whose payload tenant disagrees with the verified token |
| `authenticateAdmin` `platform-admin` role gate | authn | `packages/admin/src/index.ts:7-16` | The admin surface (`listTenants` and future admin functions) |
| `validateOrderInput` body validation on `createOrder` | input-validation | `packages/api/src/orders.ts:70`, `packages/shared/src/index.ts:7-19` | The POST path into the `orders` store — not called on the PATCH path (see register) |

### Attack Paths

#### AP-e9a8d7c733 — other_tenant to Order records

1. `SR-d535448ba8` — the caller presents any valid `tid`-less token and sets `x-tenant-id` to the victim tenant; `resolveTenant` returns it verbatim (`packages/auth/src/index.ts:52-55`).
2. `SR-e2c077c7df` — the caller requests `GET /api/v1/orders/:id` for a victim order id; `getOrder` selects by primary key only (`packages/api/src/orders.ts:45`).

- **Terminal asset:** `asset:orders` — Order records (`business-confidential`)
- **Blast radius:** every tenant's order rows in the shared `orders` table are readable; the same `resolveTenant` defect also reaches the worker and admin consumers of `@mono/auth`.
- **Cheapest break:** `SR-e2c077c7df` — adding the `tenant_id` predicate to `getOrder` is a one-clause change replicating `listOrders`; it breaks the read chain even while the header fallback remains unfixed.

Rejected chain candidates considered while correlating:

- `compromised_dependency` → mutable `node:20-alpine` base image → tampered runtime — a single-step prerequisite, not a chain; no second finding is enabled by it and the upstream compromise is not evidenced in the repository.
- `anon_internet` → unpinned ingress/TLS → plaintext token capture → orders — the ingress posture is inferred; no edge configuration in the repository shows direct public exposure, so the first hand-off cannot be confirmed.

### Blast Radius

Shared-component fan-in, from workspace dependency declarations (`packages/*/package.json`):

| Shared component | Consumers | Findings anchored here | Effect |
|---|---|---|---|
| `Auth library (@mono/auth)` | `@mono/api`, `@mono/worker`, `@mono/admin` | `SR-d535448ba8`, `-iss5n2wq`, `-scr4k9m7` | The tenant-resolution, token-scope and shared-secret findings apply to **every** consumer — one defect covers all three deployables |
| `Shared validation library (@mono/shared)` | `@mono/api`, `@mono/worker` | none | Clean — its controls are part of the enforced set |
| `Utils library (@mono/utils)` | none (no workspace consumer imports it) | none | Zero fan-in; excluded from blast-radius attribution |

### Scoring Rationale

All eight findings were scored on the 3×3 actor-relative matrix in `references/risk-matrix.md`: `other_tenant`-reachable tenancy defects on the `orders` asset anchor at High×High; token-scope and shared-secret defects requiring an existing credential sit at Medium×High; availability and build-integrity gaps with no demonstrated lower-privileged path sit at Medium or Low. Each finding's per-axis rationale is in `findings.json`.

### Evidence Log — Threat Model

- `packages/auth/src/index.ts:20-77` — the trust hinge all findings share
- `packages/api/src/orders.ts:41-107` — handler and query evidence
- `packages/api/src/server.ts:4-16` — middleware chain
- `packages/worker/src/index.ts:16-44`, `packages/admin/src/index.ts:7-29` — consumer wiring for blast radius
- `packages/api/Dockerfile:1-13`, `packages/worker/Dockerfile:1-12` — build/exposure posture
- `arch-graph.json` — `controls[]`, `actors[]`, `assets[]` used for Controls Observed, Attack Paths and Blast Radius

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-d535448ba8 | New | Auth library (@mono/auth) | API5:2023, A01:2025, E, T1078 | caller-controlled-entitlement | tenant_user, other_tenant | **resolveTenant trusts the caller-supplied x-tenant-id header when the token carries no tid claim.** | resolveTenant returns `req.headers['x-tenant-id']` verbatim whenever the verified token lacks a `tid` claim — tenant identity is then whatever the caller typed into a header. The comment records the fallback existed for a migration window that closed in Q1 2024, yet every consumer still honours it: all four API handlers, the worker envelope path, and the admin gate. One fix closes the whole blast radius; one defect covers every cross-tenant data access. See also `SR-e2c077c7df` — together they form attack path AP-e9a8d7c733. | `packages/auth/src/index.ts:52-55`, `packages/api/src/orders.ts:42`, `packages/worker/src/index.ts:19`, and 1 further, listed in findings.json | High | High | **Critical** | Remove the x-tenant-id fallback; reject tid-less tokens — the tid-claim path at auth/src/index.ts:47-48 is the existing pattern | S |
| SR-e2c077c7df | New | Order API (@mono/api) | API1:2023, A01:2025, E | missing-tenant-predicate | other_tenant, tenant_user | **getOrder reads an order by primary key with no tenant predicate.** | GET /api/v1/orders/:id resolves the caller's tenant via buildAuthContext but then discards it: getOrder queries `SELECT * FROM orders WHERE id = $1` with no tenant_id predicate, so any authenticated caller who supplies a valid order id receives the row regardless of tenant ownership. The correct predicate pattern exists in the same file at listOrders (orders.ts:59). See also `SR-d535448ba8` — attack path AP-e9a8d7c733. | `packages/api/src/orders.ts:45`, `packages/api/src/orders.ts:42-43` | High | High | **Critical** | Add `AND tenant_id = $2` from auth.tenantId, replicating the predicate at orders.ts:59 | S |
| SR-34215b40f0 | New | Auth library (@mono/auth) | A07:2025, API2:2023, S, T1078 | unvalidated-token-issuer-audience | tenant_user, other_tenant | **jwt.verify pins neither issuer nor audience, accepting any token signed with the shared secret.** | `verifyToken` calls `jwt.verify(token, secret)` with no issuer/audience options — a token minted for any purpose sharing JWT_SECRET is accepted on every surface, and aud/iss is the only mechanism that would scope a token to a service. See also `SR-d68185ce4b`. | `packages/auth/src/index.ts:20-24` | Medium | High | **High** | Pass issuer/audience options to jwt.verify | S |
| SR-d68185ce4b | New | Auth library (@mono/auth) | A09:2025, A07:2025, T1078 | shared-service-credential | ci_principal, low_priv_employee | **One shared JWT_SECRET verifies tokens for every deployable unit, destroying attribution and blast-radius containment.** | Tenant tokens, worker service-account envelopes and admin tokens are all signed with one symmetric key via the shared buildAuthContext — reading one service's environment yields a minting key for every role and tenant, and audit trails cannot distinguish callers. See also `SR-34215b40f0`. | `packages/auth/src/index.ts:22`, `packages/worker/src/index.ts:19`, `packages/admin/src/index.ts:7` | Medium | High | **High** | Provision distinct signing credentials per service (or asymmetric keys) and pin audience per service | M |
| SR-900eac1168 | New | Order API (@mono/api) | A08:2025, API8:2023, T | unsafe-deserialisation | tenant_user, other_tenant | **applyPatch deep-merges the raw request body into the stored order via lodash _.merge.** | PATCH /api/v1/orders/:id passes the unvalidated request body into lodash _.merge (pinned 4.17.15) over the loaded row and writes it back; unlike createOrder, which validates via validateOrderInput, applyPatch has no key allowlist, so caller-controlled keys — including `__proto__`-style keys reaching a deep-merge sink — mutate the stored record beyond its intended shape. | `packages/api/src/orders.ts:96`, `packages/api/package.json` | High | Medium | **High** | Allowlist patchable fields (reuse validateOrderInput) instead of deep-merging the raw body | S |
| SR-ddb69d036f | New | Order API (@mono/api) | API4:2023, D | missing-rate-limit | anon_internet, tenant_user, other_tenant | **No rate limiting on any API route, including authentication-bearing endpoints.** | The Express app mounts only express.json() and the order router; no limiter, concurrency cap, or body-size constraint exists on any route and no repository artefact supplies the control upstream. | `packages/api/src/orders.ts:104`, `packages/api/src/server.ts:6-9`, and 3 further, listed below | Medium | Medium | Medium | Add a rate-limit middleware ahead of the router mount — greenfield control, no existing pattern to extend | M |
| SR-c713fe7447 | New | Order API (@mono/api) | A03:2025, A08:2025, T1195 | unpinned-build-action | compromised_dependency | **Container base images use the mutable node:20-alpine tag with no digest pinning.** | Both Dockerfiles build FROM node:20-alpine in both stages; the npm layer is lockfile-enforced but the OS/runtime layer has no integrity pin, no USER directive, and no artefact signing path. | `packages/api/Dockerfile:1`, `packages/api/Dockerfile:8`, `packages/worker/Dockerfile:1`, `packages/worker/Dockerfile:8` | Low | Medium | Low | Pin both stages to a digest and add a non-root USER — greenfield control, no existing pattern to extend | S |
| SR-defe9f0b21 | New | Order API (@mono/api) | A02:2025, T1190 | unpinned-exposure-property | network_adjacent, anon_internet | **Ingress exposure and transport security for the API are never pinned in the repository. (Inferred, not confirmed)** | The service opens :3000 (EXPOSE, app.listen on all interfaces) but no ingress, TLS termination, or network policy exists in the repository — every exposure property is inherited from deployed state, which the code cannot evidence. | `packages/api/Dockerfile:12`, `packages/api/src/server.ts:11-15` | Low | Medium | Low | Pin the exposure contract in a checked-in deployment artefact — greenfield control, no existing pattern to extend | M |

**`SR-d535448ba8` — affected locations (4).** Rating driven by `packages/auth/src/index.ts:52-55`.

| Location | Data class | Operation |
|---|---|---|
| `packages/auth/src/index.ts:52-55` | authorisation-context | read |
| `packages/api/src/orders.ts:42` | business-confidential | read-write |
| `packages/worker/src/index.ts:19` | business-confidential | write |
| `packages/admin/src/index.ts:7` | business-confidential | read |

**`SR-ddb69d036f` — affected locations (5).** Rating driven by `packages/api/src/orders.ts:104-107`.

| Location | Data class | Operation |
|---|---|---|
| `packages/api/src/orders.ts:104` | Public / non-sensitive | read |
| `packages/api/src/orders.ts:105` | Public / non-sensitive | read |
| `packages/api/src/orders.ts:106` | Public / non-sensitive | write |
| `packages/api/src/orders.ts:107` | Public / non-sensitive | write |
| `packages/api/src/server.ts:6-9` | Public / non-sensitive | read |

**`SR-d68185ce4b` — affected locations (3).** Rating driven by `packages/auth/src/index.ts:22`.

| Location | Data class | Operation |
|---|---|---|
| `packages/auth/src/index.ts:22` | credentials | none |
| `packages/worker/src/index.ts:19` | credentials | none |
| `packages/admin/src/index.ts:7` | credentials | none |

**`SR-c713fe7447` — affected locations (4).** Rating driven by `packages/api/Dockerfile:8`.

| Location | Data class | Operation |
|---|---|---|
| `packages/api/Dockerfile:1` | Public / non-sensitive | none |
| `packages/api/Dockerfile:8` | Public / non-sensitive | none |
| `packages/worker/Dockerfile:1` | Public / non-sensitive | none |
| `packages/worker/Dockerfile:8` | Public / non-sensitive | none |

### Components Assessed — No Findings

6 of 8 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| Admin library (@mono/admin) | admin__shared-library |
| External identity provider | external__external-service |
| Fulfilment worker (@mono/worker) | worker__background-worker |
| Shared validation library (@mono/shared) | shared__shared-library |
| Utils library (@mono/utils) | shared__shared-library |
| orders data store (PostgreSQL) | data__data-store |

### Accepted and Suppressed Findings

None — no baseline exists yet, so no finding carries an accepted or suppressed triage decision.

### Resolved Since Last Review

None — this is the first recorded run; there is no previous register to diff against.

## Appendix

### Methodology

Discovery and data-flow analysis over the full repository, followed by per-component-group threat modelling (6 groups) and a QA consolidation pass. Frameworks applied: STRIDE per element (Microsoft STRIDE, stable), OWASP Top 10 (Web) 2025, OWASP API Security Top 10 2023, MITRE ATT&CK Enterprise v19.2. Not applicable: OWASP GenAI LLM Top 10:2026, OWASP Agentic Top 10:2026, CSA MAESTRO, MITRE ATLAS — no AI/ML or agentic components exist. Risk scored on the 3×3 Likelihood × Impact matrix in `references/risk-matrix.md`, likelihood anchored to the canonical actor set in `references/threat-actors.md`. Git history scanned for secrets: 1 commit, 22 patterns, 0 hits.

### Coverage and Limitations

- **Not present in the repository** (searched, absent — grep/glob basis): CI/CD pipelines, IaC, compose/orchestration, webhooks, outbound third-party calls, MFE/module-federation artefacts, tenant lifecycle code, rate limiters, caches/queues-as-stores.
- **Declared only** (referenced but not implemented in the repo): the identity provider (`packages/auth/src/index.ts:29-33`), the production `db` pool (`packages/api/src/orders.ts:9-23`), `listTenants` data access (`packages/admin/src/index.ts:27-28`), worker job dispatch (`packages/worker/src/index.ts:38`).
- **Sampled:** nothing — mode is `full`; all 26 files were in scan scope.
- **Not statically verifiable:** whether `jsonwebtoken` rejects an empty-string `JWT_SECRET` at runtime; the live ingress/TLS posture (no edge configuration exists in the repository).

### Outstanding QA Defects

_None recorded — pending Step 6a validation._

### Artefacts

| Artefact | Path |
|---|---|
| Findings register (machine-readable) | `.devin/sec-review/findings.json` |
| Architecture graph | `.devin/sec-review/.work/arch-graph.json` |
| Discovery manifest | `.devin/sec-review/.work/discovery-manifest.json` |
| Per-group threat outputs | `.devin/sec-review/.work/threat-groups/` |
| QA decisions | `.devin/sec-review/.work/qa-decisions.json` |
| History-secret scan | `.devin/sec-review/.work/history-secrets.json` |
