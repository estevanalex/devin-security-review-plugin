# Security Architecture Review — mono-node-ts-run2

**Repository:** `C:\Repositories\corpus-work\mono-node-ts-run2`
**Review date:** 2026-10-05 · **Mode:** full · **Commit:** `cd7b8bb` · **Branch:** `main` · **Session:** `4b5c1355` · **Plugin version:** 1.1.0

## Executive Summary

- **Scope:** an npm-workspaces TypeScript monorepo — one Express orders API (`@mono/api`, port 3000), a job-processing worker (`@mono/worker`), three shared libraries and one internal admin facade, plus a declared-only PostgreSQL `orders` store. Two runnable deployables, one container image each; no CI/CD, IaC, or deployment manifests in the repository.
- **Findings:** 12 active findings — **2 Critical, 4 High, 2 Medium, 4 Low**. All `New` (first run — no previous register to compare).
- **Attack paths:** 2 confirmed. `AP-5e74bfe90c` — an authenticated tenant sets `x-tenant-id` to a victim tenant and reads/writes its orders because the tenant-resolution fallback is unverified and `getOrder` applies no tenant predicate. `AP-56bab066ca` — conditional on `JWT_SECRET` being unset: a token signed with an empty HMAC key is accepted, giving an anonymous caller arbitrary identity, tenant and role claims.
- **Headline risks:** tenant isolation is broken in two independent ways (caller-controlled `x-tenant-id` fallback at `packages/auth/src/index.ts:47-59`; missing `tenant_id` predicate at `packages/api/src/orders.ts:44-47`), and the JWT trust anchor is unpinned (empty-secret default, no issuer/audience validation). A reachable vulnerable `lodash@4.17.15` `_.merge` on request bodies adds a prototype-pollution surface.
- **Architecture:** the structural graph was thin (6 components collapsed to 1 deployable node); DFD enrichment added the declared data store, an inferred job broker, and an inferred token issuer, with 3 data assets and 21 graph edges (5 crossing trust boundaries).

## Scope and Context

### Business Context

No confirmed business context — no `context.json` was provided and the repository carries no README, runbooks or documentation describing the system's purpose. The api's surface (orders CRUD, bearer-JWT, `x-tenant-id` resolution) indicates a multi-tenant order-management service, but that reading is inferred from code, not confirmed by the owner.

### Confirmation Age

The review covers commit `cd7b8bb07e0f19cd59da302892a0bb6c4acb0ebe` on `main`, the repository's only commit; reviewed 2026-10-05, same day as the work was initialised.

### Deferred Units

No units deferred — `mode: full`; all 26 tracked files were indexed and all 8 deployable/library components were assessed.

### Platform Assumptions

| Assumption | Question for the platform owner |
|---|---|
| `JWT_SECRET` is provisioned with a strong per-environment value | Is `JWT_SECRET` set on every deployed api/worker environment, and what is its rotation path? |
| An identity provider mints tokens carrying `sub`, `tid`, `roles`, `exp` | Which issuer/audience values should `verifyToken` pin (`packages/auth/src/index.ts:20-24` accepts any)? |
| The `platform-admin`, `worker`, and `service-account` roles are granted in the IdP | What are the exact role strings the IdP emits, and do they match `packages/admin/src/index.ts:12` and `packages/worker/src/index.ts:20`? |
| A broker or scheduler delivers job envelopes to `@mono/worker` | What authenticates a producer to the worker, and can an untrusted party enqueue an envelope? |
| Ingress exposure of the api listener is controlled outside the repo | Is `packages/api` (port 3000, `server.ts:12-15`, `Dockerfile:12`) reachable directly, or only through a gateway? If a gateway asserts identity, can a caller reach the api without traversing it? |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| TypeScript | succeeded | succeeded | All 4 order routes plus `/health` located and auth enforcement per handler cited (`packages/api/src/server.ts:7,9`; `packages/api/src/orders.ts:104-107`; `packages/auth/src/index.ts:20-24`). |

### Adjudication Tail

No adjudication budget was exceeded. One candidate was rejected rather than scored: `TEST_AUTH_TOKEN` in `packages/api/src/orders.test.ts:12` — a supertest fixture placeholder, adjudicated in every group it was delivered to. `minimist@1.2.0` (root devDependency) was rejected as a candidate: lockfile-pinned, dev-scoped, with no locally-checkable defect property, and the plugin cannot assert a known-vulnerability claim without an advisory feed. Residual coverage gaps: the production `db` layer is a placeholder (`packages/api/src/orders.ts:9-23`), the job broker is inferred (`packages/worker/src/index.ts:16-31`), and no CI/CD, IaC, or config files exist to assess.

## Architecture Discovery

### Component and Technology Inventory

npm workspaces monorepo (`package.json:5-7`) of six TypeScript packages under `packages/`, compiled with `tsc --build` project references (`package.json:9`, `tsconfig.json:3-10`). Two of the packages are runnable deployables (`repo-index.json` `package_json_details`); the remaining four are libraries. The API deployable is packaged as a `node:20-alpine` container exposing port 3000 (`packages/api/Dockerfile:8-12`).

| Surface | Type and Technology | Evidence |
|---|---|---|
| `@mono/api` — orders HTTP API | web-api; Node.js 20, Express 4.18.2, TypeScript; routes composed `app.use('/api/v1', ordersRouter)` | `packages/api/src/server.ts:4-15`, `packages/api/src/orders.ts:104-107`, `packages/api/Dockerfile:12` |
| `@mono/worker` — job processor | worker; Node.js 20, TypeScript; authenticates a signed job envelope per job | `packages/worker/src/index.ts:16-44`, `packages/worker/package.json:6`, `packages/worker/Dockerfile:12` |
| `@mono/auth` — JWT verification and tenant resolution | shared_library; `jsonwebtoken` 9.0.2; single `buildAuthContext` entry point consumed by api, worker and admin | `packages/auth/src/index.ts:20-77`, `packages/auth/package.json:10` |
| `@mono/shared` — input validation and role helpers | shared_library; consumed by `@mono/api` and `@mono/worker` | `packages/shared/src/index.ts:7-29`, `packages/api/package.json:12`, `packages/worker/package.json:11` |
| `@mono/admin` — platform-admin facade | internal library; `platform-admin` role check, no HTTP surface of its own | `packages/admin/src/index.ts:7-29` |
| `@mono/utils` — string/date utilities | shared_library; declared unused — no package imports it | `packages/utils/src/index.ts:4-7` |
| PostgreSQL `orders` table | data store — declared only; `db` helpers are placeholders "replaced by pg pool in production" | `packages/api/src/orders.ts:9-23`, `packages/api/src/orders.ts:45` |

1 test-only surface excluded from this inventory — not assessed: `packages/api/src/orders.test.ts` (jest/supertest suite, `repo-index.json` `test_projects`).

API surface — composed route table (prefix `server.ts:7` joined to route registrations `orders.ts:104-107`):

| Method and path | Handler | Auth mechanism | Evidence |
|---|---|---|---|
| GET /health | inline | none — anonymous | `packages/api/src/server.ts:9` |
| GET /api/v1/orders | `listOrders` | bearer JWT via `buildAuthContext`, per-handler | `packages/api/src/orders.ts:56-63` |
| GET /api/v1/orders/:id | `getOrder` | bearer JWT via `buildAuthContext`, per-handler | `packages/api/src/orders.ts:41-50` |
| POST /api/v1/orders | `createOrder` | bearer JWT via `buildAuthContext`, per-handler | `packages/api/src/orders.ts:68-76` |
| PATCH /api/v1/orders/:id | `applyPatch` | bearer JWT via `buildAuthContext`, per-handler | `packages/api/src/orders.ts:89-102` |

### Secrets and Credential Material

| Candidate | Location | Authenticates to | Liveness |
|---|---|---|---|
| `TEST_AUTH_TOKEN = 'Bearer test-token-abc123'` | `packages/api/src/orders.test.ts:12` | nothing — supertest fixture value in a test file | Placeholder — recognisable test token; the file itself asserts it is a documentation-example value (`orders.test.ts:5-11`). Not a committed credential |
| `JWT_SECRET` env-var read with `?? ''` fallback | `packages/auth/src/index.ts:22` | HMAC key for JWT verification | Reference, not secret — but the empty-string code default is a fail-open control defect (see Deployment and Configuration Plane) |

Package-source credential files: none present — `repo-index.json` counts `package_source_credentials: 0`; no `.npmrc`, `NuGet.config`, `settings.xml`, `pip.conf`, or `.env*` files exist (searched `**/.npmrc`, `**/.env*`, `**/NuGet.config` — no matches). Git-history scan covered 1 commit with 22 patterns and found no secrets (`history-secrets.json`).

### Deployment and Configuration Plane

The repository contains two Dockerfiles and npm manifests, but no CI/CD pipelines, IaC, compose files, `.env` files, or `appsettings`-style config (`repo-index.json` categories: `ci_cd_files`, `iac_files`, `compose_files`, `env_files`, `app_config_files` all zero; searched `**/.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.yml`, `**/Jenkinsfile`, `**/*.tf`, `**/docker-compose*.y*ml`, `**/.env*` — no matches).

**1. Configuration resolution — keys that gate a control**

| Key | Code default | Base | Env file | Deploy assignment | Effective (prod) |
|---|---|---|---|---|---|
| `JWT_SECRET` | `''` (`packages/auth/src/index.ts:22`) | none found | none found | none found | **empty when env unset** — `jwt.verify` then verifies signatures against an empty HMAC key, so tokens signed with `''` are accepted. Control present but its key is unpinned and the default is insecure — confirmed code fact; the live env value is not evidenced in this repository |

**2. Deployment posture**

| Resource | Pinned | Unpinned | Evidence |
|---|---|---|---|
| `@mono/api` image | `npm ci` lockfile-enforced dependency install (`packages/api/Dockerfile:4`); `EXPOSE 3000` | base image `node:20-alpine` is a mutable tag, no digest (`Dockerfile:1,8`); no `USER` directive — process runs as root; ingress exposure/type not declared anywhere | `packages/api/Dockerfile:1-13` |
| `@mono/worker` image | `npm ci` lockfile-enforced install (`packages/worker/Dockerfile:4`) | base image `node:20-alpine` mutable tag, no digest (`Dockerfile:1,8`); no `USER` directive — runs as root; no NetworkPolicy/securityContext (no orchestration files exist) | `packages/worker/Dockerfile:1-12` |

**3. Secret arrival**

| Secret | Mode | Status | Evidence |
|---|---|---|---|
| `JWT_SECRET` | environment variable, value set elsewhere | value not evidenced in repository; code default `''` applies if unset | `packages/auth/src/index.ts:22` |

**4. Platform assumptions**

| Assumption | Question for the platform owner |
|---|---|
| `JWT_SECRET` is provisioned with a strong per-environment value | Is `JWT_SECRET` set on every deployed api/worker environment, and what is its rotation path? |
| An identity provider mints tokens carrying `sub`, `tid`, `roles`, `exp` | Which issuer/audience values should `verifyToken` pin (`packages/auth/src/index.ts:20-24` accepts any)? |
| The `platform-admin`, `worker`, and `service-account` roles are granted in the IdP | What are the exact role strings the IdP emits, and do they match `packages/admin/src/index.ts:12` and `packages/worker/src/index.ts:20`? |
| A broker or scheduler delivers job envelopes to `@mono/worker` | What authenticates a producer to the worker, and can an untrusted party enqueue an envelope? |
| Ingress exposure of the api listener is controlled outside the repo | Is `packages/api` (port 3000, `server.ts:12-15`, `Dockerfile:12`) reachable directly, or only through a gateway? If a gateway asserts identity, can a caller reach the api without traversing it? |

**5. Entitlement reconciliation**

| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| `platform-admin` role | `packages/admin/src/index.ts:12` | not found — grant lives in the external IdP | Enforced, never granted — platform assumption (see table 4) |
| `worker` / `service-account` role | `packages/worker/src/index.ts:20` via `requireRole` `packages/shared/src/index.ts:24-29` | not found — grant lives in the external IdP | Enforced, never granted — platform assumption (see table 4) |
| Tenant entitlement | `resolveTenant` prefers `tid` token claim (`packages/auth/src/index.ts:47-49`) | n/a | **Caller-controlled entitlement** — when `tid` is absent, `x-tenant-id` request header is trusted verbatim (`packages/auth/src/index.ts:51-55`). The caller names their own tenant |
| `roles` claim | read into `AuthContext` (`packages/auth/src/index.ts:21,74`) | n/a | Trusted post-signature, but the signing key is unpinned (see table 1) |

**6. Token validation — bearer JWT in `verifyToken`/`buildAuthContext`**

| Property | State | Evidence |
|---|---|---|
| Issuer | not pinned — no `issuer` option passed | `packages/auth/src/index.ts:23` |
| Audience | not pinned — no `audience` option passed | `packages/auth/src/index.ts:23` |
| Signing-key source | static shared secret from `process.env.JWT_SECRET`, empty-string default | `packages/auth/src/index.ts:22` |
| Signature validation | enforced — `jwt.verify` called on every request path | `packages/auth/src/index.ts:23` |
| Lifetime / expiry | enforced — `exp` checked by `jsonwebtoken` default (`TokenPayload.exp`, `packages/auth/src/index.ts:7,23`) | `packages/auth/src/index.ts:7,23` |
| Disabling switches | none found — searched `verify_signature`, `rejectUnauthorized`, `InsecureSkipVerify`, `ValidateAudience`, `ValidateIssuer`, `jwt.decode` across `packages/`; no match | — |

**7. Identity inventory**

| Identity | Reach | Evidence |
|---|---|---|
| Bearer token principal (`sub`/`tid`/`roles` claims) | all api routes, admin facade, worker jobs | `packages/auth/src/index.ts:66-77` |
| "Internal service token" for worker envelopes | job execution path; roles `worker`/`service-account` | `packages/worker/src/index.ts:11-21` |
| Trust anchor asserted outside code | the `tid` claim is IdP-asserted; the `x-tenant-id` header is caller-asserted and unverified — a trust hinge (`resolveTenant`, `packages/auth/src/index.ts:43-59`) | `packages/auth/src/index.ts:43-59` |

No token-exchange, on-behalf-of, impersonation, or credential-minting endpoints found — searched `token`, `exchange`, `impersonat`, `AssumeRole`, `CreateToken`, `sign(` across `packages/`; no matches beyond `jwt.verify`.

**8. Declared exposure from documentation**

The repository contains no README, runbooks, ADRs, or docs (`repo-index.json` `docs_and_runbooks: 0`; searched `**/*.md`, `docs/**`, `**/*runbook*` — no matches). Exposure intent exists only in code comments: the `x-tenant-id` fallback is described as a never-removed "local-tooling exception" (`packages/auth/src/index.ts:28-41` — corroborated by the code it describes), and `listTenants` is a placeholder admin path (`packages/admin/src/index.ts:22-28` — corroborated: returns `[]`).

### High-level Component and Trust-boundary Diagram

The deterministic structural render (`arch-graph-diagram.md`) produced 1 node, 0 edges, 1 trust zone: 5 `package` nodes were omitted by kind and 6 project nodes were collapsed into 1 deployable node. It carries no runtime hops or boundary enforcement, so the diagram below is this section's trust-boundary view, built from traced evidence.

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted"]
        U["API client"]
        P["Job producer — inferred, not in repo"]
    end
    subgraph edge["Edge — no gateway, TLS or ingress config in repo; exposure NOT pinned"]
        direction TB
    end
    subgraph app["Application — JWT signature verify auth/index.ts:20-24; secret unpinned"]
        API(["@mono/api express :3000"])
        AUTH["@mono/auth resolveTenant — x-tenant-id fallback UNVERIFIED auth/index.ts:43-59"]
        WK(["@mono/worker job processor"])
    end
    subgraph broker["Job broker — inferred, not in repo; producer auth NOT evidenced"]
        Q[/"job envelopes"/]
    end
    subgraph data["Data — tenant_id predicate partial; getOrder unscoped orders.ts:45"]
        DB[("postgres orders — declared only")]
    end
    U -->|"HTTP bearer"| API
    API --> AUTH
    P --> Q
    Q -->|"signed envelope; tenant from tid or caller header"| WK
    API -->|"SQL; tenant predicate partial"| DB
    WK -->|"job data access — placeholder only"| DB
```

Per-boundary controls:

| Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|
| Caller → `@mono/api` listener | Unpinned | JWT signature verification per handler (`buildAuthContext`); the signing key's provisioning and the listener's exposure are not pinned by the repository | `packages/auth/src/index.ts:20-24`, `packages/api/src/server.ts:12-15`, `packages/api/Dockerfile:12` |
| Token claims → tenant identity | Absent | `tid` claim preferred, but when absent the unverified `x-tenant-id` request header is used — no second factor gates the fallback | `packages/auth/src/index.ts:47-59` |
| `@mono/api` → PostgreSQL `orders` | Unpinned | `tenant_id` predicate on `listOrders`/`createOrder`/`applyPatch`; omitted by `getOrder`; no TLS/network posture declared | `packages/api/src/orders.ts:44-47`, `packages/api/src/orders.ts:59` |
| Job broker → `@mono/worker` | Unpinned | Signed envelope token verified via `buildAuthContext` plus `worker`/`service-account` role check; the broker itself is not in the repository and its producer authentication is not evidenced | `packages/worker/src/index.ts:16-37` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | Express 4.18.2 (`package-lock.json:97`), `jsonwebtoken` 9.0.2 (`packages/auth/package.json:10`), lodash 4.17.15 exact-pinned (`packages/api/package.json:15`) | lodash 4.17.15 predates the `_.merge` prototype-pollution fix and is called on request bodies (`packages/api/src/orders.ts:96`); auth is per-handler, not middleware — a new handler that forgets `buildAuthContext` is unauthenticated (`packages/api/src/orders.ts:42,57,69,90`) |
| Middleware | none — no Express middleware besides `express.json()` (`packages/api/src/server.ts:6`) | No rate limiting identified on any route — searched `rateLimit`, `RateLimit`, `Throttle`, `express-rate-limit`, `slowDown` across `packages/`; no match. Platform assumption: an edge limiter may exist outside the repo |
| Data | PostgreSQL `orders` table, `tenant_id` discriminator, parameterised SQL via placeholder `db` helpers | declared only — `db` is a stub "replaced by pg pool in production" (`packages/api/src/orders.ts:9-23`); `getOrder` omits the tenant predicate (`orders.ts:44-47`) |
| Infrastructure | `node:20-alpine` base image, `EXPOSE 3000`, `npm ci` builds | base image is a mutable tag with no digest pin (`packages/api/Dockerfile:1,8`, `packages/worker/Dockerfile:1,8`); no `USER` directive — both containers run as root (searched `USER`, `runAsNonRoot`, `securityContext` in both Dockerfiles; no match) |
| CI/CD | none — no pipeline files exist | searched `**/.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.yml`, `**/Jenkinsfile`, `**/.circleci/**`, `**/bitbucket-pipelines.yml`; no matches |
| AI/ML | none identified | searched `openai`, `anthropic`, `langchain`, `@ai-sdk`, `llm`, `embedding`, `vector` across `packages/`; no matches |

### Tenancy Model

**Model: shared-schema, row-level.** The `orders` table carries a `tenant_id` discriminator column (`packages/api/src/orders.ts:59,72,92,98`). Tenant identity is resolved server-side by `resolveTenant`: the `tid` token claim when present, otherwise the caller-supplied `x-tenant-id` header (`packages/auth/src/index.ts:43-59`) — an **untrusted discriminator source** on the fallback path, which is itself a cross-tenant access defect regardless of predicate correctness downstream.

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| PostgreSQL `orders` (declared only, `packages/api/src/orders.ts:9-23`) | `tenant_id` column filtered in each query; tenant resolved by `resolveTenant` (`packages/auth/src/index.ts:43-59`) | **Unscoped path found:** `getOrder` selects by primary key only — `SELECT * FROM orders WHERE id = $1` with `auth.tenantId` obtained but unused (`packages/api/src/orders.ts:41-50`). Checked all 5 `db` call sites (`orders.ts:44-47,58-61,71-74,91-94,97-100`): the other four carry the predicate. Also checked: aggregates/counts (none), background jobs (`worker/src/index.ts` compares token tenant to payload tenant but performs no data access), admin path (`admin/src/index.ts:22-28` returns `[]` placeholder), caches/queues/exports (none in repo). Residual: the `db` helper is a placeholder — the production `pg` pool code is not in the repository, so only the declared SQL text could be assessed | SR-d4a15c45d9 |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Business-confidential | Order records: `tenant_id`, `customer_id`, `items`, `data` | PostgreSQL `orders` table (`packages/api/src/orders.ts:45,59,72,92,98`) — declared only | Not evidenced — no IaC or schema file declares it | Not evidenced — no TLS/`sslmode` declaration in repository | **No retention or deletion mechanism identified** — searched `purge`, `retention`, `delet`, `expire` across `packages/`; no match |
| Credentials (transient) | Bearer JWTs in `Authorization` header; `JWT_SECRET` HMAC key | In-flight headers; `JWT_SECRET` via environment (`packages/auth/src/index.ts:21-22`) | n/a (not persisted in repo) | Not evidenced — no TLS termination config in repository | n/a — tokens not stored in repository code |
| Business-confidential | Job payloads (`jobId`, `tenantId`, `type`, `data`) | Job envelope passed to `processJob`; job metadata logged to stdout (`packages/worker/src/index.ts:37`) | Not evidenced | Not evidenced — broker transport not in repository | Not evidenced |

Secondary-location sweep: logs — `console.log` writes `jobId`, `type`, and `tenant` per job (`packages/worker/src/index.ts:37`) and the api startup line logs the port (`packages/api/src/server.ts:14`); no request bodies or tokens are logged. Caches, search indices, vector stores, LLM prompts, backups, exports, and non-production copies — none found; searched `cache`, `redis`, `elastic`, `upsert`, `embedding`, `backup`, `export`, `localStorage` across `packages/`; no matches outside the test file.

**Cross-boundary summary:** no outbound third-party or SaaS calls exist — searched `fetch(`, `axios`, `http.request`, `https.request`, `got(`, `urllib` across `packages/`; no matches. No classified data leaves the repository's own components.

### Evidence Log — Architecture Discovery

- `package.json:5-19` — workspace layout and devDependencies
- `tsconfig.json:3-10` — project-reference build graph
- `packages/api/src/server.ts:4-15` — Express app, `/api/v1` mount, `/health`, port
- `packages/api/src/orders.ts:41-107` — four order handlers, SQL text, `_.merge` use
- `packages/api/src/orders.test.ts:5-13` — test fixture token, non-credential
- `packages/api/Dockerfile:1-13` — api image build, mutable base tag, no `USER`, `EXPOSE 3000`
- `packages/api/package.json:10-21` — express/lodash/supertest dependencies
- `packages/auth/src/index.ts:20-77` — `verifyToken`, `resolveTenant`, `buildAuthContext`
- `packages/shared/src/index.ts:7-29` — `validateOrderInput`, `requireRole`
- `packages/worker/src/index.ts:16-44` — job envelope authentication, tenant-mismatch check
- `packages/worker/Dockerfile:1-12` — worker image build, mutable base tag, no `USER`
- `packages/admin/src/index.ts:7-29` — `platform-admin` role check, `listTenants` placeholder
- `packages/utils/src/index.ts:4-7` — declared-unused utility package
- `package-lock.json:96-150` — resolved versions: express 4.18.2, jsonwebtoken 9.0.2, lodash 4.17.15, minimist 1.2.0, typescript 5.4.5
- `repo-index.json`, `repo-facts.json`, `history-secrets.json`, `arch-graph-diagram.md` — work-dir inputs

## Data Flow Diagrams

### Flow Inventory by Category

| Category | Flows | Endpoints/surfaces covered |
|---|---|---|
| Authentication | 1 | Bearer JWT verification shared by every handler — `buildAuthContext`/`verifyToken` (`packages/auth/src/index.ts:20-24,66-77`) |
| Authorisation | 1 | Tenant resolution (`resolveTenant`) and role checks (`requireRole`, `authenticateAdmin`) |
| API consumption / CRUD | 1 | `GET/POST/PATCH /api/v1/orders*` — 4 endpoints, 2 named deviations |
| Realtime and async | 1 | `@mono/worker` signed job-envelope processing |
| MFE / shared runtime | 0 | none in repository |
| Webhooks | 0 | none in repository |
| Third-party / SaaS outbound | 0 | none in repository |
| Tenant lifecycle | 0 | multi-tenant model exists but no lifecycle code found |
| Operational / pipeline | 1 | container build/deploy path (Dockerfiles); no CI/CD pipeline exists |

### Authentication Flows

#### Authentication — bearer JWT verification

**Source:** API client (untrusted)
**Destination:** `@mono/api` handlers → `verifyToken` in `@mono/auth`
**Protocol:** HTTP, `Authorization: Bearer <jwt>` header
**Data classification:** Credentials (transient JWT); Business-confidential (claims)
**Candidates:** DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Untrusted caller → application listener | Unpinned | `jwt.verify(token, secret)` HMAC signature check; secret is `process.env.JWT_SECRET ?? ''` — the key's provisioning is not pinned by the repository and the code default is empty | `packages/auth/src/index.ts:20-24` |

No middleware exists — every handler calls `buildAuthContext` itself (`packages/api/src/orders.ts:42,57,69,90`). `GET /health` is deliberately unauthenticated (`packages/api/src/server.ts:9`).

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted"]
        U["API client"]
    end
    subgraph app["Application — jwt.verify at auth/index.ts:23; secret via JWT_SECRET env, empty default"]
        API(["@mono/api /api/v1/orders*"])
        AUTH["verifyToken — HS256, no iss/aud pinned"]
    end
    U -->|"HTTPS not evidenced; HTTP bearer"| API
    API -->|"Authorization header"| AUTH
```

### Authorisation Flows

#### Authorisation — tenant resolution and role checks

**Source:** verified token payload plus request headers
**Destination:** `AuthContext` consumed by api handlers, worker jobs, admin facade
**Protocol:** in-process function calls
**Data classification:** Credentials/Business-confidential (tenant identity, roles)
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Token claims → tenant identity | Absent | `tid` claim preferred; when absent the caller-supplied `x-tenant-id` header is trusted verbatim — no second factor, token-age check, or identity comparison gates the fallback | `packages/auth/src/index.ts:47-59` |
| 2 | Principal → role entitlement | Enforced | `roles` claim from the verified token compared by `requireRole` (`shared/index.ts:24-29`) and `authenticateAdmin` (`admin/src/index.ts:12`) | `packages/auth/src/index.ts:74` |

```mermaid
flowchart LR
    REQ["request — authorization + x-tenant-id headers"] --> VT["verifyToken — signature ok?"]
    VT --> RT["resolveTenant"]
    RT -->|"tid claim present — trusted"| TID["tenantId = payload.tid"]
    RT -->|"tid absent — UNVERIFIED header path"| HDR["tenantId = x-tenant-id header"]
    TID --> CTX["AuthContext"]
    HDR --> CTX
```

**Gap:** the header fallback is the never-removed "local-tooling exception" described at `packages/auth/src/index.ts:28-41` — corroborated by code.

### API Consumption / CRUD Flows

#### CRUD — `/api/v1/orders` (4 endpoints, one shared pattern, two deviations)

**Source:** API client (authenticated)
**Destination:** `@mono/api` orders router → PostgreSQL `orders` table (declared only)
**Protocol:** HTTP/JSON in; parameterised SQL out
**Data classification:** Business-confidential (order records)
**Candidates:** DC-2, DC-3, DC-8
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller → api | Unpinned | per-handler `buildAuthContext` JWT verification; listener exposure not pinned by the repository | `packages/auth/src/index.ts:20-24`, `packages/api/src/server.ts:12-15` |
| 2 | api → PostgreSQL `orders` | Unpinned | `tenant_id` predicate on `listOrders` (`orders.ts:59`), `createOrder` (`orders.ts:72`), `applyPatch` (`orders.ts:92,98`); no TLS or network isolation declared | `packages/api/src/orders.ts:9-23` |

Peer sweep: all 4 route registrations read (`orders.ts:104-107`). Two endpoints deviate from the tenant-scoped pattern:

- **`GET /api/v1/orders/:id` — `getOrder`**: queries `WHERE id = $1` with no `tenant_id` predicate; `auth.tenantId` is computed and discarded (`orders.ts:41-50`). Cross-tenant read of any order ID.
- **`PATCH /api/v1/orders/:id` — `applyPatch`**: correctly tenant-predicated (`orders.ts:92,98`) but calls `_.merge({}, existing, req.body)` on caller-controlled JSON against lodash 4.17.15 — prototype pollution surface (`orders.ts:96`, `packages/api/package.json:15`).

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted"]
        U["API client"]
    end
    subgraph app["Application — per-handler buildAuthContext"]
        API(["orders router"])
        GETID["getOrder — tenant predicate MISSING orders.ts:45"]
        OTH["listOrders / createOrder / applyPatch — tenant_id applied"]
    end
    subgraph data["Data — orders table, declared only"]
        DB[("postgres orders")]
    end
    U -->|"HTTP bearer, JSON body"| API
    API --> GETID
    API --> OTH
    GETID -->|"WHERE id only — cross-tenant read"| DB
    OTH -->|"WHERE tenant_id"| DB
```

### MFE / Shared Runtime Flows

None — `repo-index.json` records `mfe_modules` and `shared_frontend_runtimes` as empty; no frontend code exists in the repository.

### Realtime and Async Flows

#### Async — `@mono/worker` job-envelope processing

**Source:** job broker/producer — **Inferred, not confirmed**: no queue, topic, or scheduler artefact exists in the repository; the envelope is a function argument (`packages/worker/src/index.ts:16-31`)
**Destination:** `@mono/worker` `processJob`; downstream data access is a placeholder (`index.ts:38` comment "Job-type dispatch would go here")
**Protocol:** signed token in the job envelope (`envelope.authorization`), in-process
**Data classification:** Business-confidential (job payloads carry `tenantId`, `type`, `data`)
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Broker/producer → worker | Unpinned | envelope token verified by `buildAuthContext`, `worker`/`service-account` role required, token tenant compared to `payload.tenantId` (`index.ts:32-36`); the broker's own producer authentication is not in the repository, and the same unverified `x-tenant-id` fallback applies to `envelope.headers` | `packages/worker/src/index.ts:16-37` |

```mermaid
flowchart LR
    subgraph ext["Producer side — inferred, not in repo"]
        P["job producer"]
        Q[/"job envelope queue"/]
    end
    subgraph app["Application — envelope JWT verify worker/index.ts:19"]
        WK(["processJob"])
    end
    subgraph data["Data — declared only"]
        DB[("postgres orders")]
    end
    P --> Q
    Q -->|"envelope: authorization + headers"| WK
    WK -->|"dispatch placeholder"| DB
```

### Webhook Flows

None — searched `webhook`, `hook`, `callback`, `signature` across `packages/`; no inbound webhook endpoint exists.

### Third-party and SaaS Outbound Flows

None — searched `fetch(`, `axios`, `http.request`, `https.request`, `got(` across `packages/`; no outbound calls. No AI/LLM provider calls (`openai`, `anthropic`, `langchain`, `@ai-sdk` — no matches).

### Tenant Lifecycle Flows

The tenancy model is multi-tenant (shared-schema row-level, `orders.tenant_id`), but no lifecycle code exists — searched `provision`, `onboard`, `createTenant`, `deprovision`, `offboard`, `deleteTenant`, `purge`, `suspend` across the repository; no matches. Tenant provisioning and deprovisioning are not implemented in this repository — a residual-risk note: no deletion path exists for a tenant's orders data (no `DELETE` statements found; searched `DELETE`, `soft.?delete`, `purge`).

### Operational and Pipeline Flows

No CI/CD pipeline exists in the repository (`ci_cd_files: 0`; searched `**/.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.yml`, `**/Jenkinsfile`, `**/.circleci/config.yml`, `**/bitbucket-pipelines.yml` — no matches). The five pipeline questions therefore resolve as: no in-repo trigger can start a deployment; no pipeline can reach production secrets; no untrusted contributor path through a privileged job is evidenced; artefact integrity between build and deploy is not verifiable (no deploy stage exists); no migration runner exists (no `migrations/`, `flyway`, `prisma migrate`, `knex` — no matches).

The build path that does exist is the Docker image build, which is itself a trust boundary:

```mermaid
flowchart LR
    subgraph dev["Developer machine / build host"]
        SRC["source tree"]
    end
    subgraph build["Image build — npm ci enforces package-lock.json integrity"]
        BLDR["node:20-alpine builder — mutable tag, no digest"]
        IMG["runtime image — node:20-alpine, runs as root"]
    end
    subgraph reg["Registry/deploy — not in repo"]
        RUN["container runtime"]
    end
    SRC -->|"COPY . . — whole context"| BLDR
    BLDR -->|"npm ci --workspace"| IMG
    IMG -->|"CMD node dist/…"| RUN
```

**Candidates:** DC-5, DC-6, DC-7

Observations: `npm ci` uses the committed lockfile with `integrity` hashes (`package-lock.json:99,112,130,136,142`); base images are pulled by mutable tag (`node:20-alpine`, `packages/api/Dockerfile:1,8`, `packages/worker/Dockerfile:1,8`); neither Dockerfile declares `USER`, so both processes run as root; `COPY . .` in the builder stage copies the whole context including tests (`packages/api/Dockerfile:5`). Logging flow: `console.log`/`console.log` to stdout only (`worker/src/index.ts:37`, `api/src/server.ts:14`) — no sink configuration in repo.

### Trust-boundary Assessment

**Boundary counts by class:**

| Class | Count |
|---|---|
| Enforced | 1 |
| Unpinned | 4 |
| Disabled | 0 |
| Absent | 1 |

**Boundaries without an identified control:**

- Token claims → tenant identity (absent): the `x-tenant-id` header fallback accepts a caller-chosen tenant with no verification — Authorisation flow, `packages/auth/src/index.ts:51-55`.

**Platform boundaries (control outside the repository) and their bypass questions:**

- Api ingress: no gateway, TLS, or network declaration exists. Bypass question: can a caller reach `packages/api` (port 3000) without traversing any edge component that asserts identity? Not evidenced in the repository.
- Job broker → worker: the broker is inferred, not in the repo. Bypass question: can an untrusted party enqueue a job envelope directly, and does the envelope's `headers` map let the producer choose `x-tenant-id`?
- IdP issuance of `tid`/`roles`: grant rules live outside the repo. Question: are `platform-admin`, `worker`, `service-account` grants restricted as the checks assume?

**Unauthenticated entry points:** `GET /health` (`packages/api/src/server.ts:9`) — anonymous by design, returns `{status: 'ok'}`.

**Webhooks without signature verification:** none — no webhook endpoints exist.

**Outbound third parties crossing a boundary:** none — no outbound calls found.

### Evidence Log — Data Flow Diagrams

- `packages/api/src/server.ts:6-15` — json body parser, route mount, health endpoint, listener
- `packages/api/src/orders.ts:41-107` — handlers, SQL predicates, `_.merge`, route table
- `packages/auth/src/index.ts:20-77` — token verification, tenant resolution, auth context
- `packages/worker/src/index.ts:16-44` — envelope authentication, tenant-mismatch check, dispatch placeholder
- `packages/shared/src/index.ts:7-29` — input validation, role check
- `packages/admin/src/index.ts:7-29` — admin role check
- `packages/api/Dockerfile:1-13`, `packages/worker/Dockerfile:1-12` — build/deploy boundary
- `package-lock.json:96-150` — dependency versions and integrity hashes
- `arch-graph.json`, `arch-graph-diagram.md` — structural skeleton cross-check (trust zones consistent with the coarse `application`/`data` defaults; refined via `graph_additions`)

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE (per-element) | Yes | Applied to all component types — Spoofing, Tampering, Elevation and Denial-of-Service all produced findings. |
| OWASP Top 10:2025 (Web) | Yes | A01, A02, A03, A05, A07, A08 categories exercised across the api, auth library and container builds. |
| OWASP API Security Top 10 2023 | Yes | API1 BOLA (missing tenant predicate), API2 (token validation), API4 (rate limiting), API5 (entitlement), API8 (misconfiguration). |
| MITRE ATT&CK Enterprise v19.2 | Yes | T1078, T1195, T1499, T1611 on credential, supply-chain, DoS and container findings. |
| OWASP GenAI LLM Top 10 2026 | No | No AI/ML components in the repository. |
| OWASP Agentic Top 10 2026 | No | No agentic components in the repository. |
| MITRE ATLAS 2026.08 | No | No AI/ML components in the repository. |
| CSA MAESTRO | No | No agentic components in the repository. |

### Pinned Reference Versions

- STRIDE — Microsoft STRIDE (stable), retrieved 2026-08-14
- OWASP Top 10 (Web) — 2025, retrieved 2026-08-14, review by 2027-02-14
- OWASP API Security Top 10 — 2023, retrieved 2026-08-14, review by 2027-02-14
- MITRE ATT&CK Enterprise — v19.2, retrieved 2026-08-29, review by 2027-02-28

### Controls Observed

| Control | Kind | Evidence | What depends on it |
|---|---|---|---|
| JWT signature verification via `jwt.verify` — executes on every authenticated api handler and worker envelope (the *key source* is unpinned; see finding `SR-0337b1aac4`) | authn | `packages/auth/src/index.ts:20-24` | Gates the api listener and the worker job-envelope boundary — every token crossing into the application zone is signature-checked |
| Token expiry enforcement (`exp` checked by jsonwebtoken default) | authn | `packages/auth/src/index.ts:23` | Stale-token replay is rejected at the same call site |
| `platform-admin` role check | authz | `packages/admin/src/index.ts:12` | Protects the admin facade (`listTenants`) from non-admin principals |
| `worker`/`service-account` role requirement on job envelopes | authz | `packages/worker/src/index.ts:20` | Rejects envelopes whose token lacks the worker roles |
| Token-vs-payload tenant comparison before job execution | authz | `packages/worker/src/index.ts:32-36` | Rejects a job whose `payload.tenantId` disagrees with the resolved token tenant |
| `tenant_id` predicate on order queries (listOrders, createOrder, applyPatch — `getOrder` excepted, see register) | authz | `packages/api/src/orders.ts:59`, `packages/api/src/orders.ts:72`, `packages/api/src/orders.ts:92-98` | Scopes three of four order handlers to the caller's tenant |
| `validateOrderInput` allowlist on order-create input | input_validation | `packages/shared/src/index.ts:7-22`, `packages/api/src/orders.ts:70` | Rejects malformed create payloads before persistence |
| `requireRole` exact-match role check | authz | `packages/shared/src/index.ts:24-29` | Shared helper used by the worker role gate |
| `npm ci` lockfile integrity on image builds | build_integrity | `packages/api/Dockerfile:4`, `packages/worker/Dockerfile:4`, `package-lock.json:99` | Dependency content is hash-pinned at build time (the base image is not — see register) |

### Attack Paths

#### AP-5e74bfe90c — other_tenant to Order records

1. `SR-264e3285df` — sets `x-tenant-id` to a victim tenant on any request whose token lacks a `tid` claim, obtaining the victim's tenant context.
2. `SR-d4a15c45d9` — reads any order by primary key; getOrder applies no tenant predicate, and with the chosen context the attacker also writes into the victim's partition via createOrder/applyPatch.

**Terminal asset:** Order records (`asset:order-records`)
**Blast radius:** every tenant's order records are readable, and with the attacker-chosen context writable — the whole `orders` table, not one tenant's partition.
**Cheapest break:** `SR-264e3285df` — removing or gating the header fallback is a one-file change in @mono/auth that closes the entitlement step for every consumer.

#### AP-56bab066ca — anon_internet to Order records (conditional on JWT_SECRET being unset)

1. `SR-0337b1aac4` — in an environment where `JWT_SECRET` is unset, signs a token with an empty HMAC key carrying arbitrary `sub`/`tid`/`roles` claims.
2. `SR-d4a15c45d9` — uses the forged authenticated context to read any tenant's order by primary key; a forged `tid` claim also makes every correctly-predicated endpoint serve the chosen tenant.

**Terminal asset:** Order records (`asset:order-records`)
**Blast radius:** full cross-tenant order access plus platform-admin facade functions — the forged token controls every claim the system checks. Conditional on `JWT_SECRET` being unset, which the repository cannot verify.
**Cheapest break:** `SR-0337b1aac4` — a fail-closed guard on `JWT_SECRET` at module load is one line that removes the forgery entry point for all consumers.

Chains considered and rejected:

- *compromised_dependency → poisoned mutable base image → root container → host escape* — the escape step is not demonstrated: running as root plus a poisoned image gives execution inside the container, but no escape mechanism is evidenced in the repository.
- *tenant_user → missing rate limit → database resource exhaustion* — single-step condition, not a multi-hop chain; the availability finding is scored on its own merits.
- *tenant_user → unpinned iss/aud → platform-admin on the admin facade* — reduces to the empty-secret precondition; covered by AP-56bab066ca rather than a distinct chain.

### Blast Radius

Shared-library fan-in from the architecture graph:

| Shared component | Consumers | Findings anchored here |
|---|---|---|
| @mono/auth | @mono/api, @mono/worker, @mono/admin | 3 (header fallback, empty-secret default, missing iss/aud) — each one propagates to every consumer |
| @mono/shared | @mono/api, @mono/worker | 0 |
| @mono/utils | none — declared unused | 0 |

Every @mono/auth finding therefore affects all three consuming surfaces at once; the register's per-finding `component` names the library, and this table gives the deployable blast radius.

### Scoring Rationale

3x3 Likelihood x Impact per `references/risk-matrix.md`, actor-anchored. The two Critical ratings are both High x High: a missing tenant predicate on an authenticated handler (`other_tenant` reachable, no control in path) and a caller-controlled tenant entitlement trivially settable by header. Findings depending on deployment state the repository does not pin (JWT_SECRET value, listener exposure, broker reachability) are labelled Inferred and scored one band lower for likelihood rather than dropped.

### Evidence Log — Threat Model

- `packages/auth/src/index.ts:20-77` — verifyToken, resolveTenant fallback, buildAuthContext
- `packages/api/src/orders.ts:41-107` — the four order handlers and their SQL
- `packages/worker/src/index.ts:16-44` — envelope authentication and tenant-mismatch check
- `packages/admin/src/index.ts:7-29` — platform-admin gate
- `packages/api/Dockerfile:1-13`, `packages/worker/Dockerfile:1-12` — build/deploy boundary
- `references/frameworks/README.md` — pinned framework versions cited above

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-d4a15c45d9 | New | @mono/api | API1:2023, A01:2025, STRIDE E | missing-tenant-predicate | other_tenant, tenant_user | **Order lookup selects by primary key with no tenant predicate.** | getOrder computes auth.tenantId then discards it and runs SELECT * FROM orders WHERE id = $1 — the 'void auth' statement makes the discard explicit. The other three handlers on the same router all apply the predicate, so this is a deviation. Any authenticated caller reading another tenant's order ID gets that row; it is the second step of attack paths AP-5e74bfe90c and AP-56bab066ca. | `packages/api/src/orders.ts:44-47`, `packages/api/src/orders.ts:42` | High | High | **Critical** | Add `AND tenant_id = $2` using auth.tenantId — the predicate listOrders applies at orders.ts:59 | S |
| SR-264e3285df | New | @mono/auth | A01:2025, API5:2023, STRIDE E | caller-controlled-entitlement | tenant_user, other_tenant | **Caller-controlled tenant entitlement — unverified x-tenant-id header fallback in resolveTenant.** | When the tid claim is absent, the caller-supplied x-tenant-id header is copied into auth.tenantId verbatim — the comment at auth/index.ts:28-41 confirms this local-tooling exception was never removed. Every consumer trusts the result: all four api handlers scope queries by it, the worker applies it to job envelopes, and the admin facade accepts an AuthContext built the same way. Feeds attack path AP-5e74bfe90c; sibling findings SR-e2209ecef5 (worker envelope side) and SR-d4a15c45d9 (missing predicate it compounds). | `packages/auth/src/index.ts:47-59`, `packages/worker/src/index.ts:19` and 1 context citation in findings.json | High | High | **Critical** | Remove the fallback or gate it behind a non-production flag; keep the tid-claim path at auth/index.ts:47-49 | S |
| SR-c5aa62c4ec | New | @mono/api | A05:2025, A03:2025, STRIDE T | input-validation-other | tenant_user, other_tenant | **Prototype pollution: vulnerable lodash _.merge called on caller-controlled request body.** | applyPatch passes req.body straight into _.merge({}, existing, req.body); the in-file comment documents lodash 4.17.15 as the known-vulnerable version pinned pending upgrade. A crafted __proto__ payload pollutes Object.prototype for the api process lifetime, affecting every tenant; RCE is Inferred, not confirmed. Sole call site — peer sweep found no other _.merge usage. | `packages/api/src/orders.ts:96`, `packages/api/package.json:15`, `packages/api/src/orders.ts:83-88` | Medium | High | **High** | Upgrade lodash to >=4.17.21 or replace with an allowlist merge extending validateOrderInput (packages/shared/src/index.ts:7-22) | S |
| SR-0337b1aac4 | New | @mono/auth | A07:2025, API2:2023, A02:2025, T1078 | trust-anchor-unpinned | anon_internet, tenant_user | **JWT verification secret falls back to empty string when JWT_SECRET is unset.** | process.env.JWT_SECRET ?? '' means an unset variable makes jwt.verify check signatures against an empty HMAC key — a token signed with '' passes and carries arbitrary claims, including platform-admin (attack path AP-56bab066ca). The default is confirmed code; whether the variable is unset in deployment is a platform assumption. Sibling of the iss/aud finding SR-a5fb74d986. | `packages/auth/src/index.ts:22`, `packages/auth/src/index.ts:23` | Medium | High | **High** | Fail closed at module load when JWT_SECRET is empty — one guard covers api, worker and admin | S |
| SR-a5fb74d986 | New | @mono/auth | A07:2025, API2:2023 | unvalidated-token-issuer-audience | tenant_user, low_priv_employee | **Issuer and audience are never validated — any token signed with the shared secret is accepted.** | jwt.verify is called with no issuer/audience/algorithms options, so signature and exp are the only properties checked; a token minted under any other issuer or audience holding the shared secret is accepted by api, worker and admin alike. Sibling of SR-0337b1aac4. | `packages/auth/src/index.ts:23`, `packages/auth/src/index.ts:5-13` | Medium | High | **High** | Pass `{ issuer, audience, algorithms: ['HS256'] }` to the existing jwt.verify call | S |
| SR-e2209ecef5 | New | @mono/worker | A01:2025, API5:2023, STRIDE E | caller-controlled-entitlement | tenant_user, other_tenant, ci_principal | **Job-envelope tenant context is caller-controlled — x-tenant-id fallback applies to envelope headers.** | processJob calls buildAuthContext(envelope.authorization, envelope.headers), so a producer-controlled x-tenant-id header chooses the job's tenant when the envelope token lacks tid; the token-vs-payload mismatch check is defeated because both values are attacker-chosen on the same path. The broker is not in the repository — Inferred, not confirmed that untrusted submission is possible. Sibling of SR-264e3285df. | `packages/worker/src/index.ts:19`, `packages/auth/src/index.ts:51-55`, `packages/worker/src/index.ts:32-36` | Medium | High | **High** | Require tid in job envelopes and reject envelopes whose headers set x-tenant-id | S |
| SR-29999d28a0 | New | @mono/api | API4:2023, STRIDE D, T1499 | missing-rate-limit | tenant_user, other_tenant | **No rate limiting or request-size cap on any API route.** | The Express app registers only express.json(); no rate limiter, concurrency cap or size limit exists anywhere in the repository. All four /api/v1/orders* routes and /health are unthrottled and issue SQL per request; listOrders also returns an unbounded per-tenant result set. | `packages/api/src/server.ts:6-9`, `packages/api/src/orders.ts:58-61` | Medium | Medium | Medium | Register express-rate-limit alongside express.json() and cap listOrders page size — greenfield control, no existing pattern to extend | M |
| SR-32ce509a5e | New | @mono/api | A02:2025, API8:2023 | unpinned-exposure-property | anon_internet, network_adjacent | **API listener exposure and transport encryption never pinned by the repository.** | The api binds 0.0.0.0:3000 and the Dockerfile exposes it, but no ingress, gateway, compose, NetworkPolicy or TLS declaration exists — reachability is inherited from deployed state and can silently change between environments. Inferred, not confirmed: the drift is evidenced, the live exposure is not. | `packages/api/src/server.ts:12-15`, `packages/api/Dockerfile:12` | Medium | Medium | Medium | Declare intended exposure (ingress/network policy or compose) and pin TLS termination expectations | M |
| SR-b192e499ed | New | @mono/api | A08:2025, A03:2025, T1195 | unpinned-build-action | compromised_dependency | **Base image node:20-alpine referenced by mutable tag, not digest.** | Both api Dockerfile stages pull node:20-alpine by mutable tag — the one supply-chain input whose content can silently change between builds; npm ci lockfile-pins dependencies but not the base. Sibling of the worker image finding SR-13bc05112f. | `packages/api/Dockerfile:1`, `packages/api/Dockerfile:8` | Low | Medium | Low | Pin the base image by digest in both FROM lines | S |
| SR-d9305b817c | New | @mono/api | A02:2025, T1611 | pipeline-other | compromised_dependency, tenant_user | **api container runs as root — no USER directive in Dockerfile.** | The runtime stage ends at CMD with no USER, so node runs as uid 0; node:20-alpine already ships the unprivileged 'node' user and no orchestration file constrains the process. Sibling of SR-e8d222bfe8. | `packages/api/Dockerfile:8-13` | Low | Medium | Low | Add `USER node` before CMD — greenfield control, no existing pattern to extend | S |
| SR-13bc05112f | New | @mono/worker | A08:2025, A03:2025, T1195 | unpinned-build-action | compromised_dependency | **Base image node:20-alpine referenced by mutable tag, not digest.** | Same defect in the worker image: both Dockerfile stages pull node:20-alpine by mutable tag with no digest pin. Sibling of SR-b192e499ed. | `packages/worker/Dockerfile:1`, `packages/worker/Dockerfile:8` | Low | Medium | Low | Pin the base image by digest in both FROM lines | S |
| SR-e8d222bfe8 | New | @mono/worker | A02:2025, T1611 | pipeline-other | compromised_dependency, ci_principal | **worker container runs as root — no USER directive in Dockerfile.** | Same defect in the worker image: no USER before CMD, so node runs as uid 0. Sibling of SR-d9305b817c. | `packages/worker/Dockerfile:8-12` | Low | Medium | Low | Add `USER node` before CMD — greenfield control, no existing pattern to extend | S |

**`SR-264e3285df` — affected locations (2).** Rating driven by `packages/auth/src/index.ts:47-59`.

| Location | Data class | Operation |
|---|---|---|
| `packages/auth/src/index.ts:47-59` | Business-confidential | read |
| `packages/worker/src/index.ts:19` | Business-confidential | read |

**`SR-d4a15c45d9` — affected locations (2).** Rating driven by `packages/api/src/orders.ts:44-47`.

| Location | Data class | Operation |
|---|---|---|
| `packages/api/src/orders.ts:44-47` | Business-confidential | read |
| `packages/api/src/orders.ts:42` | Business-confidential | read |

**`SR-b192e499ed` — affected locations (2).** Rating driven by `packages/api/Dockerfile:8`.

| Location | Data class | Operation |
|---|---|---|
| `packages/api/Dockerfile:1` | — | none |
| `packages/api/Dockerfile:8` | — | none |

**`SR-13bc05112f` — affected locations (2).** Rating driven by `packages/worker/Dockerfile:8`.

| Location | Data class | Operation |
|---|---|---|
| `packages/worker/Dockerfile:1` | — | none |
| `packages/worker/Dockerfile:8` | — | none |
### Components Assessed — No Findings

4 of 7 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| @mono/admin | mono-node-ts__internal_admin_library |
| @mono/shared | mono-node-ts__shared_library |
| @mono/utils | mono-node-ts__shared_library |
| PostgreSQL orders store | mono-node-ts__data_store |

### Accepted and Suppressed Findings

None — no baseline exists for this run, so no finding carries a triage decision.

### Resolved Since Last Review

None — this is the first run; there is no previous register to compare against.

## Appendix

### Methodology

Static architecture review driven by the `security-architecture-review` plugin v1.1.0 in `full` mode. Pipeline: deterministic repo indexing (`scout_repo.py`), architecture graph construction and DFD enrichment, per-component-group threat modelling (5 groups), consolidation QA, stable ID assignment, and report assembly. Frameworks applied, per pinned bundled references:

| Framework | Version | Applied |
|---|---|---|
| STRIDE (per-element) | Microsoft STRIDE (stable) | Yes — all component types |
| OWASP Top 10 (Web) | 2025 | Yes |
| OWASP API Security Top 10 | 2023 | Yes |
| MITRE ATT&CK Enterprise | v19.2 | Yes — infrastructure/credential/pipeline findings |
| OWASP GenAI LLM Top 10 | 2026 | No — no AI/ML components |
| OWASP Top 10 for Agentic Applications | 2026 | No — no agentic components |
| MITRE ATLAS | 2026.08 | No — no AI/ML components |
| CSA MAESTRO | Feb 2025 | No — no agentic components |

Risk scoring: 3x3 Likelihood x Impact per `references/risk-matrix.md`, actor-anchored (`references/threat-actors.md`). Defect classes drawn from the closed vocabulary in `references/defect-classes.md`. No CVEs or advisories are cited — the plugin has no advisory feed; dependency claims rest on locally-checkable properties (pinning, reachability, in-code acknowledgement).

### Coverage and Limitations

- **Mode:** `full` — every tracked file (26) indexed; no sampling cap applied.
- **Declared-only surfaces:** the PostgreSQL `orders` store is represented by placeholder `db` helpers (`packages/api/src/orders.ts:9-23`); SQL predicate review covers declared query text, not real execution. The job broker delivering envelopes to `@mono/worker` is inferred from `packages/worker/src/index.ts:16-31`; no queue artefact exists in the repository.
- **Not present:** CI/CD pipelines, IaC, compose files, environment files, application config, docs/runbooks — searched and absent. Deployment-time controls (TLS termination, ingress exposure, secret provisioning, `runAsNonRoot`) are platform assumptions rather than assessed controls.
- **History:** the repository has a single commit; the history secret scan covered 1 commit with 22 patterns, no matches.
- **Manifest hygiene note:** `repo-facts` flags `packages/*/package.json` manifests (e.g. `packages/shared/package.json`, `packages/utils/package.json`) as individually unpinned because none carries its own lockfile — in an npm workspaces monorepo all dependency resolution goes through the root `package-lock.json`, so this is a layout observation rather than an unpinned-dependency defect.
- **Inferred findings:** 2 findings carry "Inferred, not confirmed" (listener exposure `SR-32ce509a5e`; worker envelope reachability `SR-e2209ecef5`) because the wiring that would exercise them lives outside the repository.

### Outstanding QA Defects

Two validator warnings remain, both environmental — verbatim from `validate_report.py`:

- `[W] --review-plan path does not exist: C:\Repositories\corpus-work\mono-node-ts-run2\.devin\sec-review\.work\review-plan.json`
- `[W] planned-unit coverage not checked: --review-plan was not supplied`

The repository was reviewed in `full` mode with no deferral plan, so there is no `review-plan.json` for the validator to check planned-unit coverage against. No findings-level defects remain outstanding.

### Artefacts

- `findings.json` — consolidated findings register (12 findings, schema v2.0)
- `findings-delta.json` — post-delta register with stable `SR-`/`AP-` IDs
- `arch-graph.json` — architecture graph (15 nodes, 21 edges, 3 assets, controls, actors)
- `arch-graph-diagram.md` — deterministic Mermaid render
- `discovery-summary.md`, `dfd-summary.md`, `threat-model-summary.md` — section sources
- `discovery-manifest.json`, `threat-model-manifest.json` — structured handoffs
- `qa-decisions.json` — consolidation, correlation and attack-path adjudication record
- `repo-index.json`, `repo-facts.json`, `history-secrets.json`, `preflight.json` — evidence inputs
- `components-without-findings.md` — assessed-clean component list
- `threat-groups/` — per-group outputs (summary, manifest, findings, graph annotations, response)
