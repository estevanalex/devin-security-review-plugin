# Security Architecture Review — python-fastapi-run2

**Repository:** `C:\Repositories\corpus-work\python-fastapi-run2`
**Review date:** 2026-10-05
**Commit:** `46f6dd7`
**Branch:** `main`
**Session:** `492cacfa`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full repository (7 tracked files, all read end-to-end); a single FastAPI orders service — `app/` plus `requirements.txt`. No deployment, IaC, or test artefacts exist to cover.
- **Attack paths.** 1 confirmed chain: `other_tenant` asserts a victim tenant via `X-Tenant-ID` (SR-60d11d06ac) then reads any order by primary key (SR-94b4379cd6), terminating at `asset:order-records`.
- **Architecture.** A minimal FastAPI service exposing an authenticated orders CRUD surface and an unauthenticated payment-webhook endpoint, backed by a PostgreSQL store; no deployment configuration exists in the repository, so all exposure posture is unpinned.
- **Risk posture.** Critical: 3 · High: 2 · Medium: 5 · Low: 5.
- **Highest-risk findings.** SR-60d11d06ac — tenant identity taken from the caller-supplied `X-Tenant-ID` header; SR-94b4379cd6 — `get_order` filters by primary key with no tenant predicate; SR-9d583fca2f — payment webhook processed with no signature verification.
- **Delta since last review.** New: 15 · Persisting: 0 · Resolved: 0 · Accepted: 0 — first run.
- **Frameworks applied.** STRIDE (stable) · OWASP Top 10 (Web) 2025 · OWASP API Security Top 10 2023 · MITRE ATT&CK Enterprise v19.2.

## Scope and Context

### Business Context

No confirmed business context — no `context.json` was supplied for this run. The repository is a small FastAPI orders service; data classifications and asset values were inferred from code (order records carrying `customer_id` were classified business-confidential / possible-PII) rather than stated business facts.

### Confirmation Age

Findings were verified against HEAD commit `46f6dd7` (`main`) on 2026-10-05 — the code under review is the current committed state, so there is no staleness window. The repository docstrings themselves confirm the two most severe defects are long-lived and known internally ("the header was added as a workaround during a migration and was never replaced", `app/auth.py:53-54`; a `TODO` marks the missing signature call, `app/webhooks.py:36`).

### Deferred Units

No units deferred — `review-plan.json` does not exist; all 7 tracked files were in scope and assessed.

### Platform Assumptions

| Assumption | Question to ask the owner |
|---|---|
| An edge component terminates TLS and restricts ingress to the FastAPI service | Can a caller reach uvicorn directly, bypassing any edge authentication or WAF? The repository pins no exposure property |
| `JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE` are provisioned correctly per environment | Which issuer/audience values are live, and who controls rotation of the public key? |
| `DB_URL` resolves to a network-isolated, TLS-enforced PostgreSQL | Does the database accept connections only from the application subnet, and is `sslmode` enforced? |
| `WEBHOOK_SECRET` is provisioned non-empty wherever the webhook is deployed | Is the secret set in every environment, given the code default is empty (`app/webhooks.py:53`)? |
| The `roles` claim is minted by the IdP with meaningful values | The code reads `roles` into `AuthContext` (`app/auth.py:62`) but never checks them — is role-based authorisation expected at the gateway? |
| `acme-notifications` resolves from an internal package index | Which index serves this package? No `pip.conf`, `--index-url`, or private feed is declared |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| Python | succeeded | succeeded | All 5 routes enumerated and every auth enforcement point read (`app/main.py:10`, `app/orders.py:20,39,55`, `app/webhooks.py:21`; auth wiring `app/auth.py:25-62`). |

### Adjudication Tail

- Deployed exposure and network/encryption posture of the API and PostgreSQL store are not determinable from the repository — scored as unpinned/inferred drift.
- Whether the `acme-notifications` name is claimable on the public index is not verifiable offline (no fetch path in this pipeline).
- Upstream payment-gateway signature/replay behaviour is not evidenced.
- Env-var effective values (`JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE`, `DB_URL`, `WEBHOOK_SECRET`) are unresolvable without deployment artefacts.

## Architecture Discovery

### Component and Technology Inventory

The repository is a single Python/FastAPI deployable — an "Orders API" — backed by a SQL database, with a JWT bearer authentication dependency and an inbound payment-webhook receiver. No frontend, IaC, CI/CD, or test artefacts are present.

| Surface | Type and Technology | Evidence |
|---|---|---|
| Orders API | Web API — Python, FastAPI 0.111.0 on uvicorn | `app/main.py:5`, `requirements.txt:1-2` |
| Orders router | Route module — `APIRouter(prefix="/orders")` mounted at `/api/v1` | `app/orders.py:17`, `app/main.py:6` |
| Webhook router | Route module — `APIRouter(prefix="/webhooks")`, mounted with no additional prefix | `app/webhooks.py:18`, `app/main.py:7` |
| Auth dependency | Shared `Depends` module — PyJWT RS256 validation + tenant resolution | `app/auth.py:25-62`, `requirements.txt:3` |
| PostgreSQL (`orders`) | Data store — SQLAlchemy 2.0 engine + psycopg2 driver | `app/database.py:5-6`, `app/models.py:11`, `requirements.txt:4-5` |
| Payment gateway | External service — declared sender of `POST /webhooks/payment` status updates | `app/webhooks.py:21-31` |
| JWT issuer (external IdP) | External service — mints RS256 tokens verified against env-supplied key/issuer/audience | `app/auth.py:31-38` |
| `acme-notifications` | Declared package dependency — pinned `==1.0.0`, never imported anywhere in `app/` | `requirements.txt:6` |

API surface (all routes, composed from router prefixes):

| Route | Auth dependency | Evidence |
|---|---|---|
| `GET /health` | none | `app/main.py:10-12` |
| `GET /api/v1/orders/{order_id}` | `get_current_tenant` | `app/orders.py:20-36`, `app/main.py:6` |
| `GET /api/v1/orders/` | `get_current_tenant` | `app/orders.py:39-52`, `app/main.py:6` |
| `POST /api/v1/orders/` | `get_current_tenant` | `app/orders.py:55-70`, `app/main.py:6` |
| `POST /webhooks/payment` | none | `app/webhooks.py:21-40`, `app/main.py:7` |

### Secrets and Credential Material

No secret values are present in the working tree. The repository contains only environment-variable references, which are references, not findings:

- `JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE` — JWT trust anchors read from the environment (`app/auth.py:33-36`).
- `DB_URL` — database connection string read from the environment (`app/database.py:5`).
- `WEBHOOK_SECRET` — HMAC key read with an empty-string default (`app/webhooks.py:53`).

Git-history scan covered all history: 1 of 1 commits scanned, all 22 patterns completed, no caps applied (`history-secrets.json`); zero secrets returned. No package-source credential files found — searched for `NuGet.config`, `.npmrc`, `pip.conf`, `.pypirc`, `settings.xml`, `.env*`, `**/appsettings*.json`; no matches in the 7 tracked files.

### Deployment and Configuration Plane

The repository contains **no deployment artefacts**: no IaC, container, compose, CI/CD, or application-configuration files. Searched `**/*.tf`, `**/*.bicep`, `**/Dockerfile*`, `**/docker-compose*.y*ml`, `**/*.yml`, `**/*.yaml`, `.github/workflows/**`, `**/appsettings*.json`, `**/.env*` — no matches. The tables below therefore resolve keys the code reads, with no committed layer to resolve them against.

#### 1. Configuration resolution for keys that gate a control

| Key | Code default | Committed config | Deploy assignment | Effective (prod) |
|---|---|---|---|---|
| `JWT_PUBLIC_KEY` | none — `os.environ[...]` raises if unset (`app/auth.py:33`) | no config files in repo | not evidenced in this repository | unresolvable — set at deploy time |
| `JWT_ISSUER` | none (`app/auth.py:35`) | none | not evidenced | unresolvable |
| `JWT_AUDIENCE` | none (`app/auth.py:36`) | none | not evidenced | unresolvable |
| `DB_URL` | none (`app/database.py:5`) | none | not evidenced | unresolvable |
| `WEBHOOK_SECRET` | `""` empty default (`app/webhooks.py:53`) | none | not evidenced | **empty if unset — HMAC key computable**; latent, as the verifier is never invoked (`app/webhooks.py:33-40`) |

#### 2. Deployment posture — pinned vs unpinned

| Resource | Pinned in repo | Unpinned | Evidence |
|---|---|---|---|
| Orders API ingress / exposure | none | Internet exposure, TLS termination, and network isolation are not declared anywhere in the repository | searched `**/*.tf`, `**/*.yml`, `**/Dockerfile*`; no matches |
| PostgreSQL instance | engine created from `DB_URL` only (`app/database.py:5`) | Public network access, TLS enforcement (`sslmode`), firewall rules all unpinned | `app/database.py:5` |
| Package install | versions pinned with `==` (`requirements.txt:1-6`) | No lockfile and no `--require-hashes`; install source/index not declared | `requirements.txt` |

#### 3. Secret arrival mode

| Secret | Mode | Note |
|---|---|---|
| `JWT_PUBLIC_KEY` | Environment variable, value set elsewhere | `app/auth.py:33` |
| `JWT_ISSUER` / `JWT_AUDIENCE` | Environment variable | `app/auth.py:35-36` |
| `DB_URL` | Environment variable | `app/database.py:5` |
| `WEBHOOK_SECRET` | Environment variable with insecure empty default | `app/webhooks.py:53` |

#### 4. Platform assumptions

The platform-assumptions table is promoted to **Scope and Context → Platform Assumptions** (six assumptions, each with the owner question) — see that subsection rather than a second copy here.

#### 5. Entitlement reconciliation

| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| Tenant scope | `get_current_tenant` takes it from the `X-Tenant-ID` **header**, not the token (`app/auth.py:44-62`) | no committed grants | **Caller-controlled entitlement** — the tenant is whatever the caller asserts; finding candidate DC-1 |
| `roles` claim | read into `AuthContext` (`app/auth.py:62`) but no endpoint inspects it — searched `app/` for `roles`, `require`, `permission`; no check exists | no committed grants | **Read, never enforced** — any role checks are assumed at a layer the repository does not contain |

#### 6. Token validation

| Surface | Signature | Issuer | Audience | Lifetime | Disabling switches |
|---|---|---|---|---|---|
| `/api/v1/orders/*` (via `get_current_tenant` → `verify_token`) | RS256 verified, key from `JWT_PUBLIC_KEY` env (`app/auth.py:31-39`) | pinned to `JWT_ISSUER` env (`app/auth.py:35`) | pinned to `JWT_AUDIENCE` env (`app/auth.py:36`) | `exp` required, 30 s leeway (`app/auth.py:37-38`) | none found — searched for `verify_signature` `False`, `verify=` options, `InsecureSkipVerify`; no match |
| `POST /webhooks/payment`, `GET /health` | no token accepted or validated | — | — | — | — |

#### 7. Identity inventory

- Workload identities: none evidenced — the database credential arrives inside `DB_URL` (`app/database.py:5`); no managed identity or IRSA artefact exists.
- Shared vs per-service credentials: a single `DB_URL` serves every request (`app/database.py:5-6`).
- Token-exchange / credential-vending endpoints: none — searched for `token`, `access_token`, `AssumeRole`, `impersonat` across `app/`; no matches.
- Trust anchors asserted outside the code: `X-Tenant-ID` is a **caller-asserted** identity attribute accepted without any cross-check (`app/auth.py:46,61`); JWT trust anchors are env-supplied (`app/auth.py:33-36`).

#### 8. Declared exposure from documentation

| Declaration | Citation | Verdict |
|---|---|---|
| Module docstring states `get_current_tenant` reads tenant from `X-Tenant-ID`, "Any authenticated user can name an arbitrary tenant" | `app/auth.py:4-8` | Corroborated by code (`app/auth.py:61`) |
| Module docstring states webhook body is processed before any HMAC check | `app/webhooks.py:4-8` | Corroborated by code (`app/webhooks.py:33-40`) |
| Module docstring states `get_order` queries without a tenant predicate | `app/orders.py:4-6,29-32` | Corroborated by code (`app/orders.py:33`) |
| "The header was added as a workaround during a migration and was never replaced" | `app/auth.py:53-54` | Corroborated — accepted/deferred risk, still live |

### High-level Component and Trust-boundary Diagram

The mechanically rendered graph is empty — `scout_repo.py` seeded 0 nodes, 0 edges, and 0 trust zones for this repository, so no structural skeleton exists to cross-check. The diagram below is drawn entirely from code evidence.

Inbound paths into the Orders API and the boundaries each crosses. The webhook path reaches handler logic with its signature check disabled (the verifier exists but is never invoked), and tenant identity on the orders path is caller-asserted.

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted, exposure NOT pinned (no IaC or ingress config in repo)"]
        U["API client"]
        G["Payment gateway"]
    end
    subgraph edge["Edge — NO gateway or WAF evidenced in repository"]
        I["Ingress (unpinned)"]
    end
    subgraph app["Application — JWT RS256 validated app/auth.py:31-39; tenant asserted by caller header app/auth.py:61"]
        A(["Orders API — FastAPI"])
        W(["Webhook handler — signature verification DISABLED, verifier never called app/webhooks.py:36"])
    end
    subgraph data["Data — tenant predicate on list path only app/orders.py:48"]
        DB[("PostgreSQL orders")]
    end
    subgraph idp["Identity provider — organisational boundary"]
        P["JWT issuer"]
    end
    U -->|"HTTPS assumed, bearer JWT"| I
    G -->|"HTTPS assumed, signature NOT checked"| W
    I -->|"GET POST /api/v1/orders"| A
    U -->|"GET /health, no auth"| A
    A -->|"SQLAlchemy session, TLS unpinned"| DB
    P -.->|"RS256 public key via env"| A
```

| Boundary | Control | Evidence |
|---|---|---|
| Internet → application ingress | None declared — exposure unpinned, no IaC/pipeline pins ingress or network isolation | searched `**/*.tf`, `**/Dockerfile*`, `**/*.yml`; no matches |
| Unauthenticated → authenticated (orders routes) | JWT RS256 signature, issuer, audience, `exp`/`sub` validation | `app/auth.py:25-41` |
| Tenant boundary (per-request) | **Absent** — tenant taken from `X-Tenant-ID` header, never compared to a token claim | `app/auth.py:44-62` |
| Payment gateway → webhook handler | **Disabled** — `_verify_signature` defined but never invoked; `WEBHOOK_SECRET` defaults to empty | `app/webhooks.py:36`, `app/webhooks.py:43-59`, `app/webhooks.py:53` |
| Application → PostgreSQL | Unpinned — no TLS mode or network isolation declared | `app/database.py:5` |
| `GET /health` | Absent — unauthenticated by design, returns only `{"status": "ok"}` | `app/main.py:10-12` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | FastAPI 0.111.0 (`requirements.txt:1`), served by uvicorn 0.29.0 (`requirements.txt:2`); routers `app/orders.py`, `app/webhooks.py` | No rate limiting, request-size, or timeout controls found — searched `app/` for `limit`, `throttle`, `RateLimit`, `timeout`; only the `limit` pagination parameter (`app/orders.py:43`) |
| Auth/JWT | PyJWT 2.8.0 `[crypto]` (`requirements.txt:3`), `verify_token` (`app/auth.py:25-41`) | Validation itself is complete (sig, iss, aud, exp, sub); the defect is downstream — tenant resolved from a caller header (`app/auth.py:61`) |
| Data | SQLAlchemy 2.0.30 + psycopg2-binary 2.9.9 (`requirements.txt:4-5`), single `orders` table (`app/models.py:10-22`) | Tenant isolation rests on a per-query predicate applied inconsistently (`app/orders.py:33` vs `app/orders.py:48`) |
| Infrastructure | none in repository | No IaC, container, or orchestration manifests — exposure, TLS, and isolation are all unpinned |
| CI/CD | none in repository | No pipeline files; dependency manifest has no lockfile or hash pinning (`requirements.txt`) |
| Dependency | `acme-notifications==1.0.0` (`requirements.txt:6`) | Declared but never imported in `app/`; internal-looking name with no private index configured — dependency-confusion exposure |

### Tenancy Model

**Model: shared schema, row-level.** The `orders` table carries a `tenant_id` discriminator column (`app/models.py:14`), and tenant identity reaches the data layer through `AuthContext.tenant_id` — which is populated from the caller-supplied `X-Tenant-ID` header, not from a validated token claim (`app/auth.py:61`). The discriminator source is therefore **untrusted**, which is itself a cross-tenant access defect even where the predicate is applied.

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| PostgreSQL (`orders`) | `tenant_id` column (`app/models.py:14`) filtered per-query; no ORM-level/global filter — searched `app/` for `query(`, `select(`, `filter(`; the three query sites are listed here | **Unscoped path found:** `GET /api/v1/orders/{order_id}` filters by primary key only (`app/orders.py:33`) — no `tenant_id` predicate, and its own docstring confirms the omission (`app/orders.py:29-32`). Reachable by any authenticated tenant caller who supplies an `X-Tenant-ID` header (`app/auth.py:61`). Correctly-scoped contrast: `app/orders.py:48`. Also checked: no aggregates/counts, no background jobs, no admin endpoints, no bulk/export paths, no caches or derived stores exist in `app/` — all 6 source files read in full | SR-94b4379cd6 |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Business-confidential | Order records: `id`, `tenant_id`, `customer_id`, `items`, `status`, `created_at` | PostgreSQL `orders` table (`app/models.py:10-22`) | Not evidenced in this repository — no IaC; engine created from `DB_URL` only (`app/database.py:5`) | Client→service TLS unpinned (no config); service→DB TLS unpinned — `DB_URL` content not evidenced (`app/database.py:5`) | **No retention or deletion mechanism identified** — searched `app/` for `delete`, `purge`, `retention`; no match |
| Credentials / secrets | Bearer JWTs (transient), `WEBHOOK_SECRET`, `JWT_PUBLIC_KEY`, `DB_URL` | Environment only (`app/auth.py:33-36`, `app/database.py:5`, `app/webhooks.py:53`) | n/a — not persisted in repo | Bearer token in `Authorization` header (`app/auth.py:45`) | n/a |
| PII (possible) | `customer_id` — opaque identifier; may map to a natural person | `orders` table (`app/models.py:15`) | as above | as above | as above |

**Secondary-location sweep:** application logs write the webhook `X-Webhook-Signature` header value (`app/webhooks.py:34`) and the webhook `event_type` (`app/webhooks.py:38`) — a signature is credential-adjacent material and should not be logged. No caches, queues, search indices, vector stores, exports, or backups exist in the repository — searched `app/` for `cache`, `redis`, `queue`, `export`, `backup`; no matches.

**Cross-boundary summary:** no classified data leaves the service outbound — there are no outbound calls in `app/` (searched for `requests.`, `httpx`, `urllib`, `http://`; no matches). Classified data *enters* across the boundary: order data in from authenticated callers, payment event payloads in from the webhook path.

### Evidence Log — Architecture Discovery

- `app/main.py:5-7` — FastAPI app assembly and router mounting
- `app/main.py:10-12` — unauthenticated `GET /health`
- `app/auth.py:25-41` — JWT RS256 validation (signature, iss, aud, exp, sub)
- `app/auth.py:44-62` — tenant resolved from `X-Tenant-ID` header, never cross-checked
- `app/orders.py:33` — `get_order` query without tenant predicate
- `app/orders.py:48` — `list_orders` tenant predicate (reference pattern)
- `app/orders.py:57-64` — `create_order` accepts an untyped `dict` body
- `app/webhooks.py:21-40` — webhook handler processes payload without signature verification
- `app/webhooks.py:43-59` — `_verify_signature` defined, never invoked; empty `WEBHOOK_SECRET` default at `:53`
- `app/webhooks.py:34` — signature header value written to logs
- `app/database.py:5` — engine from `DB_URL` env, no TLS/isolation pinning
- `app/models.py:10-22` — `orders` schema with `tenant_id` discriminator
- `requirements.txt:1-6` — pinned versions, no lockfile/hashes; `acme-notifications` unused

## Data Flow Diagrams

### Flow Inventory by Category

| Category | Status | Flows |
|---|---|---|
| Authentication | documented | F-1 — JWT bearer validation on `/api/v1/orders/*` |
| Authorisation | documented | F-2 — tenant resolution via `get_current_tenant` |
| API consumption / CRUD | documented | F-3 — orders read/write (3 endpoints, one deviating) |
| Webhooks (inbound) | documented | F-4 — `POST /webhooks/payment` |
| API consumption / health | documented | F-5 — `GET /health` (unauthenticated) |
| MFE / shared runtime | absent | no frontend, MFE, or shared-runtime artefacts |
| Realtime and async | absent | no websockets, SSE, queues, or consumers — searched `websocket`, `sse`, `celery`, `consumer`; no matches |
| Third-party / SaaS outbound | absent | no outbound calls — searched `requests.`, `httpx`, `urllib`, `http://`; no matches. `acme-notifications` declared but never imported (`requirements.txt:6`) |
| Tenant lifecycle | absent | no provisioning/deprovisioning code — searched `provision`, `onboard`, `deprovision`, `offboard`, `deleteTenant`, `suspend`; no matches |
| Operational / pipeline | absent | no CI/CD, Dockerfile, deploy script, or migration files — searched `.github/workflows/**`, `**/*.yml`, `**/Dockerfile*`, `**/migrations/**`; no matches |

### Authentication Flows

**F-1 — JWT bearer authentication on the orders routes**

**Source:** API client (untrusted)
**Destination:** `verify_token` → route handler (`app/orders.py`)
**Protocol:** HTTP; `Authorization: Bearer <jwt>` header
**Data classification:** Credentials (transient token); response carries Business-confidential order data
**Candidates:** none
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application ingress | Unpinned | None declared in repository — no IaC, gateway, or network policy pins exposure | searched `**/*.tf`, `**/*.yml`, `**/Dockerfile*`; no matches |
| 2 | Unauthenticated → authenticated | Enforced | `verify_token` — RS256 signature, `iss`, `aud`, `exp`+`sub` required, 30 s leeway | `app/auth.py:25-41` |

**Gap:** no rate limiting on any endpoint. Searched `app/` for `RateLimit`, `Throttle`, `limiter`, `slowapi`; no matches.

### Authorisation Flows

**F-2 — Tenant resolution (`get_current_tenant`)**

**Source:** API client (untrusted)
**Destination:** `AuthContext` consumed by orders handlers (`app/orders.py:23,41,58`)
**Protocol:** HTTP headers — `Authorization` (validated) and `X-Tenant-ID` (unvalidated)
**Data classification:** Business-confidential (scopes all subsequent data access)
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Authenticated principal → tenant context | Absent | **None** — `tenant_id` is copied from the caller's `X-Tenant-ID` header and never compared to any token claim | `app/auth.py:46`, `app/auth.py:57-62` |

The token is verified (`app/auth.py:56`), but the tenant it is verified *for* is chosen by the caller. `roles` from the token are carried (`app/auth.py:62`) but no endpoint reads them — no role check exists in `app/` (searched `roles`, `require`, `permission`, `has_role`; no enforcement call sites).

### API Consumption / CRUD Flows

**F-3 — Orders CRUD (3 endpoints, one deviating)**

**Source:** API client (untrusted)
**Destination:** PostgreSQL `orders` table via SQLAlchemy `SessionLocal`
**Protocol:** HTTP in; SQL via psycopg2 out (`app/database.py:5-6`, `requirements.txt:5`)
**Data classification:** Business-confidential; possible PII (`customer_id`, `app/models.py:15`)
**Candidates:** DC-1, DC-3, DC-7, DC-8
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application | Unpinned | ingress exposure not declared in repository | searched `**/*.tf`, `**/*.yml`; no matches |
| 2 | Unauthenticated → authenticated | Enforced | JWT validation via `Depends(get_current_tenant)` | `app/auth.py:25-41`, `app/orders.py:23,41,58` |
| 3 | Principal → tenant scope | Absent | tenant from `X-Tenant-ID` header, unvalidated | `app/auth.py:61` |
| 4 | Application → database | Unpinned | no TLS/`sslmode` or network isolation declared; `DB_URL` opaque | `app/database.py:5` |

Endpoints and their tenant-predicate posture — all three traced by reading the handlers:

| Endpoint | Tenant predicate applied | Evidence |
|---|---|---|
| `GET /api/v1/orders/{order_id}` | **No** — filters `Order.id == order_id` only; deviation and finding | `app/orders.py:33` |
| `GET /api/v1/orders/` | Yes — `.filter(Order.tenant_id == auth.tenant_id)`; `limit` capped at 100 | `app/orders.py:46-51` |
| `POST /api/v1/orders/` | Tenant set from `auth.tenant_id` on write — but that value is caller-supplied via header | `app/orders.py:62`, `app/auth.py:61` |

`POST /api/v1/orders/` also accepts `body: dict` with no schema validation — `customerId`/`items` read via `.get()` with no types or constraints (`app/orders.py:57-64`).

```mermaid
flowchart LR
    subgraph untrusted["Untrusted callers"]
        C["API client"]
    end
    subgraph edge["Edge — ingress exposure NOT pinned"]
        I["Ingress"]
    end
    subgraph svc["Application — JWT enforced, tenant header NOT validated"]
        H(["Orders handlers"])
    end
    subgraph db["Data — per-query predicate, one path unscoped"]
        D[("PostgreSQL orders")]
    end
    C -->|"bearer JWT + caller-chosen X-Tenant-ID"| I
    I -->|"HTTPS assumed"| H
    H -->|"scoped: list, create"| D
    H -->|"UNSCOPED: get_order by pk app/orders.py:33"| D
```

### MFE / Shared Runtime Flows

None — the repository contains no frontend, micro-frontend, or shared-runtime artefacts (`repo-index.json` categories `mfe_modules`, `shared_frontend_runtime`, `node_package_manifests` all empty).

### Realtime and Async Flows

None — no websockets, SSE, message consumers, producers, or scheduled jobs. Searched `app/` for `websocket`, `sse`, `EventSource`, `celery`, `consumer`, `producer`, `cron`, `schedule`; no matches.

### Webhook Flows

**F-4 — `POST /webhooks/payment`**

**Source:** Payment gateway (declared; in practice anyone who can reach the route)
**Destination:** webhook handler — downstream processing stubbed (`app/webhooks.py:39`)
**Protocol:** HTTP POST, JSON body; optional `X-Webhook-Signature` header
**Data classification:** Financial-adjacent payment status events; signature secret material in transit
**Candidates:** DC-2, DC-9
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application | Unpinned | ingress exposure not declared | searched `**/*.tf`, `**/*.yml`; no matches |
| 2 | Unauthenticated → handler execution | Disabled | `_verify_signature` exists but is **never called** — the handler reads and processes the body first (`app/webhooks.py:33-38`), with a `TODO` marking the missing call (`app/webhooks.py:36`); `WEBHOOK_SECRET` defaults to `""` (`app/webhooks.py:53`) | `app/webhooks.py:21-40`, `app/webhooks.py:43-59` |

The handler takes no `Depends` and performs no authentication at all — an unauthenticated write path into the system. The signature header is logged (`app/webhooks.py:34`) but never compared (`hmac.compare_digest` exists only inside the uncalled `_verify_signature`, `app/webhooks.py:55`). No replay/timestamp tolerance and no rate limit.

```mermaid
flowchart LR
    subgraph untrusted["Internet — untrusted"]
        G["Payment gateway or arbitrary caller"]
    end
    subgraph edge["Edge — ingress exposure NOT pinned"]
        I["Ingress"]
    end
    subgraph svc["Application — signature check DISABLED, verifier never invoked app/webhooks.py:36"]
        W(["receive_payment_webhook"])
    end
    G -->|"POST /webhooks/payment, unsigned JSON"| I
    I -->|"no auth dependency"| W
    W -.->|"_verify_signature defined but uncalled"| X(["dead control app/webhooks.py:43-59"])
```

### Third-party and SaaS Outbound Flows

None — the code makes no outbound calls (searched `requests.`, `httpx`, `urllib`, `aiohttp`, `http://`, `https://` across `app/`; no matches). `acme-notifications==1.0.0` is declared in `requirements.txt:6` but is never imported — no outbound flow exists to trace.

### Tenant Lifecycle Flows

None — no provisioning, deprovisioning, or suspension code exists. Searched `provision`, `onboard`, `deprovision`, `offboard`, `delete`, `suspend`, `purge` across `app/`; the only matches are HTTP method decorators and the unscoped `get_order` query. Tenants are created implicitly by whatever the caller asserts in `X-Tenant-ID` (`app/auth.py:61`).

### Operational and Pipeline Flows

None — the repository contains no CI/CD pipeline, Dockerfile, deploy script, migration, or IaC. Searched `.github/workflows/**`, `azure-pipelines*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `Dockerfile*`, `docker-compose*.yml`, `**/migrations/**`, `**/*.sh`, `**/*.ps1`; no matches. Explicit answers to the pipeline checklist: nothing in the repository can trigger a production deployment; no pipeline exists to reach production secrets; artefact integrity and migration privilege are not evidenced. The only supply-chain artefact is `requirements.txt` — pinned versions, but no lockfile and no hash enforcement (`requirements.txt:1-6`). Application logging goes to the default `logging` sink with no configured retention or access control (`app/webhooks.py:17,34,38`).

### Trust-boundary Assessment

Counts by class across all documented flows:

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 1 | JWT bearer validation on `/api/v1/orders/*` (`app/auth.py:25-41`) |
| Unpinned | 3 | Internet→app ingress (F-1, F-3, F-4 share it); app→PostgreSQL (F-3) |
| Disabled | 1 | Webhook HMAC verification — `_verify_signature` never invoked (`app/webhooks.py:36,43-59`) |
| Absent | 2 | Tenant scope from caller header (`app/auth.py:61`); `GET /health` unauthenticated (`app/main.py:10-12`) |

**Boundaries without an identified control:**

- Tenant context boundary in `get_current_tenant` — F-2/F-3; `tenant_id` taken verbatim from `X-Tenant-ID` (`app/auth.py:61`).
- `GET /health` — F-5; no auth dependency (`app/main.py:10-12`). Non-sensitive response; noted for completeness.
- `POST /webhooks/payment` — F-4; no auth dependency and its signature control is dead code (`app/webhooks.py:21-40`).

**Platform boundaries with bypass questions:**

- Ingress/edge: no gateway, WAF, or network policy is declared in the repository. **Can a caller reach uvicorn directly, bypassing any edge control?** Not evidenced — exposure is unpinned.
- Database: `DB_URL` is opaque env configuration (`app/database.py:5`). **Is the database reachable only from the application, over TLS?** Not evidenced.

**Unauthenticated entry points:** `POST /webhooks/payment` (`app/webhooks.py:21`), `GET /health` (`app/main.py:10`).

**Webhooks without signature verification:** `POST /webhooks/payment` — verifier defined but never called (`app/webhooks.py:33-40` vs `app/webhooks.py:43-59`).

**Outbound third parties:** none — no outbound calls exist in `app/`.

### Evidence Log — Data Flow Diagrams

- `app/main.py:6-7` — router mounting: orders at `/api/v1`, webhooks at root
- `app/main.py:10-12` — unauthenticated health endpoint
- `app/auth.py:25-41` — enforced JWT validation boundary
- `app/auth.py:56-62` — caller-controlled `X-Tenant-ID` becomes `AuthContext.tenant_id`
- `app/orders.py:33` — unscoped `get_order` (deviating peer)
- `app/orders.py:46-51` — scoped `list_orders` (conforming peer)
- `app/orders.py:55-70` — `create_order` writes caller-influenced tenant, untyped body
- `app/webhooks.py:21-40` — webhook handler with no authentication, dead verifier
- `app/webhooks.py:36,53` — TODO marking the missing call; empty `WEBHOOK_SECRET` default
- `app/database.py:5-6` — engine/session to PostgreSQL
- `requirements.txt:6` — unused `acme-notifications` dependency

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE (per element) | yes | Applied to every component element; drives the S/T/I/R/D/E lettering on findings |
| OWASP Top 10 (Web) 2025 | yes | Web-facing service; A01, A02, A03, A04, A06, A08, A09 all evaluated |
| OWASP API Security Top 10 2023 | yes | REST API surface; API1 (BOLA), API2, API3, API4, API5, API8 evaluated |
| MITRE ATT&CK Enterprise v19.2 | yes | T1190, T1195.001, T1499, T1530 cited where infrastructure-relevant |
| OWASP GenAI LLM Top 10 2026 | not applicable | No LLM or model component (discovery manifest: ai_ml_components=no) |
| OWASP Agentic Top 10 2026 / CSA MAESTRO / MITRE ATLAS | not applicable | No agentic component (discovery manifest: agentic_components=no) |

### Pinned Reference Versions

- STRIDE — Microsoft STRIDE (stable), retrieved 2026-08-14
- OWASP Top 10 (Web) — 2025 edition
- OWASP API Security Top 10 — 2023 edition
- MITRE ATT&CK Enterprise — v19.2
- All pinned versions within their review-by windows per `references/frameworks/README.md`

### Controls Observed

| Control | Kind | Evidence | Depends on it |
|---|---|---|---|
| JWT RS256 validation — signature, issuer, audience, expiry, subject enforced (`verify_token`) | authn | `app/auth.py:25-41`, `app/orders.py:23` | Every authenticated route; the only working control on the internet-to-application edge |
| Tenant predicate on `list_orders` (`Order.tenant_id == auth.tenant_id`) | authz | `app/orders.py:48` | The list path only — `get_order` and `create_order` lack an equivalent enforced check (see findings) |

(7 enforced entries in `arch-graph.json` collapse to these two distinct controls; the remaining entries are disabled or unpinned and are registered as findings, not controls.)

### Attack Paths

#### AP-271d389d43 — other_tenant to asset:order-records

1. `SR-60d11d06ac` — Authenticate with a valid token for the attacker's own tenant, then set `X-Tenant-ID` to the victim tenant so `AuthContext.tenant_id` resolves to the victim's namespace (`app/auth.py:61`).
2. `SR-94b4379cd6` — Call `GET /api/v1/orders/{order_id}`; the query filters by primary key alone, so a known order ID returns a record regardless of even the asserted tenant (`app/orders.py:33`).

- **Terminal asset:** `asset:order-records` (business-confidential order data, possible PII)
- **Blast radius:** every order record in the shared `orders` table is readable — and via `create_order`'s caller-influenced `tenant_id`, writable — across all tenants.
- **Cheapest break:** `SR-60d11d06ac` — sourcing `tenant_id` from a validated token claim breaks this chain and every other tenant-scoped path at once; adding the missing predicate to `get_order` alone still filters by a caller-chosen value.

Rejected while correlating: *anon_internet → unverified payment webhook → forged payment events* — a single-finding path, not a chain; the forged payload's processing is a stub with no evidenced downstream hand-off, and the finding's own Critical rating already captures it.

### Blast Radius

No shared-library consumer fan-in: `arch-graph.json` contains one deployable unit (`deployable:orders-api`) and no shared package node with consumers, so there is no library whose compromise would amplify across deployables.

### Scoring Rationale

All findings are scored on the 3x3 likelihood x impact matrix in `references/risk-matrix.md`, with likelihood anchored to the canonical actor able to reach each defect (`anon_internet` for the unauthenticated webhook and public routes, `other_tenant` for tenant-scoping defects, `compromised_dependency` for the manifest, `network_adjacent`/`low_priv_employee` for store and log-access paths). Where the repository never pins a deployed property, the finding is marked "Inferred, not confirmed" and likelihood reflects that the live value is unevidenced rather than confirmed-bad.

### Evidence Log — Threat Model

- `app/auth.py:61` — the caller-controlled entitlement on which the confirmed attack path's first step rests
- `app/orders.py:33` — the unscoped read on which the path's second step rests
- `references/frameworks/README.md` — pinned framework versions cited above

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-60d11d06ac | New | Auth dependency | STRIDE E; OWASP-WEB A01:2025; OWASP-API API5:2023 | caller-controlled-entitlement | tenant_user, other_tenant | **Tenant identity is taken from the X-Tenant-ID header, not the validated token** | get_current_tenant verifies the JWT correctly (app/auth.py:56) then copies x_tenant_id — a caller-supplied header — into AuthContext.tenant_id (app/auth.py:61) with no comparison against any claim; the docstring confirms the token carries no tid claim and the header was a migration workaround never replaced (app/auth.py:53-54). Every tenant-scoped query downstream (app/orders.py:48,62) therefore scopes by whatever the caller asserts. Systemic cause of the per-path defect in SR-94b4379cd6. | `app/auth.py:61`, `app/auth.py:44-58` | High | High | Critical | Derive tenant from a validated token claim — add a tid/tenant claim at the IdP and read it inside verify_token, removing the header; builds on the existing validation block at app/auth.py:31-39 | M |
| SR-94b4379cd6 | New | Orders router | STRIDE I; OWASP-API API1:2023; OWASP-WEB A01:2025 | missing-tenant-predicate | tenant_user, other_tenant | **get_order filters by primary key with no tenant predicate** | GET /api/v1/orders/{order_id} runs filter(Order.id == order_id) only (app/orders.py:33) — its own docstring concedes the omission (app/orders.py:29-32). Because tenant identity is itself caller-chosen (sibling finding SR-60d11d06ac), even a correct predicate would only filter by whatever the caller asserted; this path removes the predicate entirely, so any authenticated caller who knows an order ID reads another tenant's record. The conforming peer is list_orders at app/orders.py:48. | `app/orders.py:33`, `app/orders.py:48` | High | High | Critical | Add .filter(Order.tenant_id == auth.tenant_id) to the query, matching the existing pattern at app/orders.py:48 | S |
| SR-9d583fca2f | New | Webhook receiver | STRIDE S; OWASP-API API8:2023; OWASP-WEB A08:2025; MITRE-ATTACK T1190 | unverified-webhook | anon_internet | **POST /webhooks/payment processes payloads with no signature verification** | receive_payment_webhook reads the body, logs the signature header, and processes the payload (app/webhooks.py:33-40) — _verify_signature, a correct HMAC-SHA256 constant-time verifier, exists at app/webhooks.py:43-59 but is never called; a TODO marks the omission (app/webhooks.py:36). The route takes no Depends, so this is an unauthenticated write path into payment-status handling. | `app/webhooks.py:33-40`, `app/webhooks.py:43-59` | High | High | Critical | Call _verify_signature(body, x_webhook_signature) before processing, per the TODO at app/webhooks.py:36 — the verifier already exists, so this extends an existing pattern | S |
| SR-0ba0170bfb | New | acme-notifications | OWASP-WEB A03:2025; MITRE-ATTACK T1195.001 | dependency-confusion-exposure | compromised_dependency | **acme-notifications is declared but never imported, with no private index configured** | Inferred, not confirmed: acme-notifications==1.0.0 (requirements.txt:6) has an internal-looking name, is imported nowhere in app/ (all imports enumerated: app/main.py:1-3, app/orders.py:8-15, app/webhooks.py:10-15, app/auth.py:10-15, app/database.py:1-3, app/models.py:1-3), and no pip.conf, .pypirc, or --index-url pins a private feed. If the name is unclaimed on the public index — or is claimed by a squatter — install resolves whatever the public index serves for it. Whether the name is currently claimable cannot be verified offline. | `requirements.txt:6` | Medium | High | High | Confirm which index serves acme-notifications and pin it (private --index-url) or remove the unused dependency; add hash pinning alongside — greenfield control, no existing pattern to extend | S |
| SR-823d1b2843 | New | Orders API | STRIDE D; OWASP-API API4:2023; OWASP-WEB A06:2025; MITRE-ATTACK T1499 | missing-rate-limit | anon_internet, tenant_user, other_tenant | **No rate limiting or request-size limits on any endpoint** | The FastAPI application is assembled with no middleware, throttling, or body-size cap (app/main.py:5-7), so every route — including the unauthenticated POST /webhooks/payment — can be driven at arbitrary volume by anonymous callers. No edge artefact in the repository supplies the control instead. Sibling finding SR-9d583fca2f makes the unauthenticated endpoint the worst affected surface. | `app/main.py:5-7`, `app/webhooks.py:21` | High | Medium | High | Introduce request rate limiting (e.g. a slowapi limiter dependency) or enforce limits at the serving layer, starting with the unauthenticated webhook route; greenfield control, no existing pattern to extend | M |
| SR-3d5a81ba48 | New | Orders API | OWASP-WEB A02:2025; MITRE-ATTACK T1190 | unpinned-exposure-property | anon_internet | **Ingress exposure of the Orders API is never pinned** | Inferred, not confirmed: the repository declares the service and its routes (app/main.py:5-7) but contains no IaC, compose, or pipeline artefact pinning whether the API is internal or internet-facing, so deployed exposure is inherited from platform state the review cannot see. The boundary matters because an unauthenticated write path (the payment webhook, see SR-9d583fca2f) sits behind whatever exposure the platform happens to grant. | `app/main.py:5-7`, `requirements.txt:1-2` | Medium | Medium | Medium | Pin the service's ingress/exposure and TLS posture in deployment configuration or IaC so the internet-to-application boundary is verifiable from the repository; greenfield control, no existing pattern to extend | M |
| SR-65816b5ca0 | New | Orders API | OWASP-API API2:2023; OWASP-WEB A01:2025 | unauthenticated-entry-point | anon_internet | **GET /health is reachable without authentication** | health() is registered directly on the app with no dependency (app/main.py:10-12) and returns a static {'status': 'ok'} payload. The response is non-sensitive, but the pattern matters: authentication is opt-in per-route in this codebase, so any future route added without Depends(get_current_tenant) is silently public — the webhook route demonstrates exactly that failure mode. | `app/main.py:10-12` | High | Low | Medium | Confirm the anonymous health route is intentional and document it; the dependency-injection pattern at app/orders.py:23 is the existing pattern to apply to any route that should not be public | S |
| SR-d0835eaa58 | New | Orders API | OWASP-WEB A03:2025; MITRE-ATTACK T1195.001 | unpinned-dependency-manifest | compromised_dependency | **requirements.txt has no lockfile and no hash pinning** | All six dependencies carry == pins (requirements.txt:1-6), but there is no lockfile, no --require-hashes, and no declared package index, so install-time resolution integrity depends entirely on whatever index pip consults. Pairs with the acme-notifications dependency-confusion exposure: a name the manifest declares but no code imports (requirements.txt:6). | `requirements.txt` | Medium | Medium | Medium | Generate a lockfile or add --require-hashes to the install path so package integrity is verified; greenfield control, no existing pattern to extend | S |
| SR-3cea395255 | New | Orders router | STRIDE T; OWASP-API API3:2023 | input-validation-other | tenant_user, other_tenant | **create_order accepts an untyped dict body with no schema validation** | create_order takes body: dict (app/orders.py:57) and reads customerId/items via .get() with no type, shape, or size constraint (app/orders.py:63-64), storing the result verbatim into the orders table. Combined with the caller-controlled tenant context, an authenticated caller can write arbitrary-shaped records — including into another tenant's namespace. | `app/orders.py:57-64` | Medium | Medium | Medium | Introduce a Pydantic request model with typed fields and bounds; no schema-validation pattern exists yet — greenfield control, no existing pattern to extend | M |
| SR-69597d7827 | New | PostgreSQL (orders) | OWASP-WEB A02:2025; MITRE-ATTACK T1530 | unpinned-exposure-property | network_adjacent | **Database network exposure and TLS are never pinned** | Inferred, not confirmed: the repository creates the engine from DB_URL alone (app/database.py:5) — no sslmode, firewall, or network-isolation artefact exists anywhere, so whether the store accepts only application-subnet TLS connections is inherited deployed state. The query paths this protects are already weakened by SR-94b4379cd6 and SR-60d11d06ac. | `app/database.py:5` | Medium | Medium | Medium | Pin the connection posture (e.g. sslmode=require in DB_URL provisioning) and network isolation in deploy config; greenfield control, no existing pattern to extend | M |
| SR-3ef5038045 | New | Auth dependency | STRIDE R; OWASP-WEB A09:2025 | missing-security-event-logging | tenant_user, other_tenant, anon_internet | **Authentication denials and tenant assertions are never logged** | auth.py has no logging at all — a 401 rejection (app/auth.py:28,41) and every caller-chosen tenant assertion (app/auth.py:61) leave no audit record, so cross-tenant probing via X-Tenant-ID is invisible to downstream detection. The only logging in the codebase is informational webhook logging (app/webhooks.py:34,38). | `app/auth.py:41`, `app/auth.py:61` | Medium | Low | Low | Log auth failures and the resolved tenant_id/sub pair in get_current_tenant; no security-event logging exists — greenfield control, no existing pattern to extend | S |
| SR-544b64dea0 | New | Auth dependency | STRIDE I; OWASP-API API8:2023 | verbose-error-disclosure | anon_internet | **401 responses echo the raw PyJWT error detail** | verify_token returns detail=str(exc) (app/auth.py:41), leaking which specific claim or signature check failed — materially assisting token probing: a caller learns whether exp, iss, aud, or the signature is the failing check on each attempt. | `app/auth.py:41` | Medium | Low | Low | Return a fixed Invalid token detail and keep the exception detail server-side only | S |
| SR-6ca6f8ab11 | New | PostgreSQL (orders) | OWASP-WEB A04:2025 | weak-or-absent-encryption-at-rest | network_adjacent | **No encryption-at-rest posture is evidenced for the orders store** | Inferred, not confirmed: nothing in the repository declares disk, volume, or column encryption for the orders table, which holds business-confidential records and possible PII (customer_id, app/models.py:15). Provider-managed encryption may exist — it is simply not declared anywhere the review can verify. | `app/models.py:10-22`, `app/database.py:5` | Low | Medium | Low | Declare the at-rest encryption posture in IaC or provider config so the claim is verifiable; greenfield control, no existing pattern to extend | M |
| SR-43049fb1ab | New | Webhook receiver | OWASP-WEB A02:2025; OWASP-WEB A08:2025 | disabled-by-config-control | anon_internet | **WEBHOOK_SECRET defaults to an empty string** | Inferred, not confirmed: os.environ.get("WEBHOOK_SECRET", "") (app/webhooks.py:53) means that if the verifier were wired in, an unset environment variable yields an HMAC computed over an empty key — a signature anyone can forge. Latent today only because the verifier is dead code (sibling SR-9d583fca2f); whether the variable is provisioned is not evidenced in the repository. | `app/webhooks.py:53` | Low | Medium | Low | Remove the empty default so an unset secret fails closed (os.environ["WEBHOOK_SECRET"]), matching the os.environ[...] pattern already used for JWT_PUBLIC_KEY at app/auth.py:33 | S |
| SR-ec63ab377e | New | Webhook receiver | STRIDE I; OWASP-WEB A09:2025 | sensitive-data-in-logs | low_priv_employee | **Webhook handler logs the caller-supplied signature header value** | logger.info writes the X-Webhook-Signature header content to application logs (app/webhooks.py:34) — credential-adjacent material (the value the sender claims is a valid HMAC) persisted to a log store with no declared access control or redaction. | `app/webhooks.py:34` | Medium | Low | Low | Drop the signature value from the log line (log presence/absence only); no redaction helper exists — greenfield control, no existing pattern to extend | S |

### Components Assessed — No Findings

2 of 8 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| JWT issuer (IdP) | external__external_service |
| Payment gateway | external__external_service |

## Appendix

### Methodology

This review followed the plugin's staged pipeline: repository preflight and full-file scout; architecture discovery and data-flow analysis; per-component-group threat modelling across seven groups; QA consolidation with citation verification; then mechanical ID assignment, sorting, and report assembly. Findings are scored on the 3x3 likelihood x impact matrix in `references/risk-matrix.md`, with likelihood anchored to the canonical actor set in `references/threat-actors.md` and evidence cited as `path:line` against the reviewed source.

Frameworks applied, with pinned versions from `references/frameworks/README.md`:

| Framework | Version | Applied to |
|---|---|---|
| STRIDE | Microsoft STRIDE (stable) | every component element |
| OWASP Top 10 (Web) | 2025 | web/API surface, configuration plane, supply chain |
| OWASP API Security Top 10 | 2023 | all HTTP routes and the webhook |
| MITRE ATT&CK Enterprise | v19.2 | public surface, credentials, supply chain |

Not applicable — no AI/ML or agentic components: OWASP GenAI LLM Top 10 2026, OWASP Agentic Top 10 2026, CSA MAESTRO, MITRE ATLAS.

### Coverage and Limitations

- **Full coverage.** All 7 tracked files were read end-to-end (mode `full`, no sampling bound); the git history scan covered 1 commit with 22 patterns, zero hits.
- **Not present in the repository (declared coverage boundaries):** deployment/IaC/CI-CD artefacts, container definitions, tests, lockfiles, package-index configuration, `.env` material. Their absence is itself reported — several findings exist because the repository never pins properties a deployed environment must answer for.
- **Declared-only elements.** Payment gateway and JWT issuer are external entities evidenced only by the code that talks to them; their internal behaviour is out of scope.
- **Unevidenced deployed state.** Effective values of `JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE`, `DB_URL`, `WEBHOOK_SECRET`, ingress exposure, and store encryption are unresolvable — findings depending on them are marked "Inferred, not confirmed".
- **Offline supply-chain check.** Whether `acme-notifications` is claimable on the public index cannot be verified without network access; the finding is inferred from the absent index pin and the unused import.

### Outstanding QA Defects

Report QA verdict: **PASS_WITH_DEFECTS** — 0 critical, 0 major, 2 minor. Both were remediated during assembly finalisation:

1. The platform-assumptions table was duplicated between `### Platform Assumptions` (Scope and Context) and `#### 4. Platform assumptions` (Deployment and Configuration Plane) — fixed by replacing the config-plane copy with a cross-reference.
2. This subsection held its placeholder comment — fixed by recording this audit outcome.

Validator warnings carried forward verbatim (not defects — no review plan exists by design): `--review-plan` path does not exist; planned-unit coverage not checked.

### Artefacts

Machine-readable outputs of this run, under `.devin/sec-review/.work/`:

- `findings-delta.json` — final findings register with stable `SR-*` IDs and delta status
- `arch-graph.json` — architecture graph (8 nodes, 4 edges, 10 controls, 10 actors, 4 assets)
- `discovery-manifest.json`, `discovery-summary.md`, `dfd-summary.md` — discovery and DFD artefacts
- `threat-model-summary.md`, `threat-model-manifest.json` — consolidated threat model
- `qa-decisions.json` — QA consolidation decisions (4 correlations, 1 confirmed attack path)
- `components-without-findings.md` — mechanical assessed-but-clean list (2 external entities)
- `history-secrets.json` — git-history secret scan result (0 hits)
- `preflight.json` — run metadata (session `492cacfa`)
