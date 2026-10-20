# Security Architecture Review — python-fastapi

**Repository:** `C:\Repositories\corpus-work\python-fastapi`
**Review date:** 2026-10-05
**Commit:** `e55dd16`
**Branch:** `main`
**Session:** `a82de541`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full review of `python-fastapi` — a seven-file Python/FastAPI orders service. All source was read; no deployment artefacts (IaC, pipelines, containers) exist in the repository, so platform-enforced controls are recorded as assumptions rather than findings.
- **Attack paths.** One confirmed chain — `AP-5f9403f3fe`: `other_tenant` spoofs the tenant through the caller-controlled `X-Tenant-ID` header, then reads victim order records through the unscoped `get_order` query; terminal asset `asset:orders`.
- **Architecture.** A single FastAPI service exposing authenticated order CRUD plus an inbound payment webhook, backed by a shared-schema PostgreSQL store using row-level tenancy; no frontend, pipeline or IaC artefacts in-repo.
- **Risk posture.** Critical: 1 · High: 3 · Medium: 2 · Low: 2 — 8 findings total.
- **Highest-risk findings.** `SR-5560eadd51` — tenant entitlement is read from the caller-supplied header, never the token (Critical); `SR-a1ad97bcc4` — payment webhook processed without signature verification; `SR-b2c2c3b920` — `get_order` queries without a tenant predicate.
- **Delta since last review.** First run — New: 8 · Persisting: 0 · Resolved: 0 · Accepted: 0.
- **Frameworks applied.** STRIDE per element; OWASP API Security Top 10 2023; OWASP Top 10:2025; MITRE ATT&CK bundled subset.

## Scope and Context

### Business Context

No confirmed business context — `context.json` does not exist for this run, so the review proceeded on repository evidence alone.

### Confirmation Age

Not applicable — no business context was supplied or confirmed.

### Deferred Units

No units deferred — `review-plan.json` was not produced; mode is `full` and the entire repository (7 files) was reviewed.

### Platform Assumptions

| Assumed control | What the code relies on | Question for the platform owner |
|---|---|---|
| TLS termination and ingress restriction | The FastAPI app accepts HTTP per uvicorn defaults; no TLS or ingress config exists in the repository | Where does TLS terminate, and can a caller reach the service without passing through the intended edge? |
| JWT key/issuer/audience provisioning | `verify_token` reads all three from environment (app/auth.py:33-36) | How are the public key, issuer and audience values provisioned and rotated? |
| Internal package registry | `requirements.txt:6` declares `acme-notifications==1.0.0`, an internal-looking name, with no `--index-url`, `pip.conf` or `.pypirc` restricting resolution | Which registry is `acme-notifications` intended to resolve from, and is the resolver pinned to it? |
| Rate limiting / WAF | No rate limiting anywhere in the application code (searched `RateLimit`, `Throttle`, `slowapi`, `limiter` across `app/`; no match) | Does an edge component throttle `/webhooks/payment` and the orders routes? |
| Webhook secret provisioning | `WEBHOOK_SECRET` is read from environment with an empty default (app/webhooks.py:53) | Is `WEBHOOK_SECRET` always set in deployed environments? |
| Database network isolation | `create_engine(os.environ["DB_URL"])` (app/database.py:5) — no IP restriction or TLS requirement is declared | Is PostgreSQL reachable only from the application tier? |

### Language Coverage

| Language | Route extraction | Auth-flow resolution |
|---|---|---|
| Python | succeeded | succeeded |

### Adjudication Tail

- No deployment artefacts exist in the repository (no IaC, pipelines, containers, or config files) — deployment posture and platform-enforced controls are stated as assumptions, not findings.
- Whether the acme-notifications package name is registered on a public index cannot be checked offline; the exposure is reported from repository evidence (no index pinning) alone.
- No git-history secrets found: scan covered 1 of 1 commits, all 22 patterns completed (history-secrets.json).
- DC-6 (WEBHOOK_SECRET empty default) was retained as "Inferred, not confirmed" — the verifier is dead code and deployed provisioning cannot be evidenced.
- Downstream webhook processing is absent in this revision; impact of forged events is bounded to what the handler actually does.

## Architecture Discovery

### Component and Technology Inventory

| Surface | Type and Technology | Evidence |
|---|---|---|
| Orders API | Python / FastAPI 0.111.0 web API served by uvicorn; application object `app` mounts two routers | app/main.py:5-7, requirements.txt:1-2 |
| Orders data store | PostgreSQL reached via SQLAlchemy 2.0 ORM and psycopg2 driver; `orders` table with `tenant_id` discriminator column | app/database.py:5-6, app/models.py:10-22, requirements.txt:4-5 |
| Payment gateway (external) | Third-party sender of `POST /webhooks/payment` events; intended authentication is an `X-Webhook-Signature` HMAC | app/webhooks.py:21-40, app/webhooks.py:24 |
| JWT issuer (external IdP) | RS256 bearer-token issuer; public key, issuer and audience arrive via environment variables | app/auth.py:31-38 |
| PyPI package index (external) | Default dependency-resolution source for `requirements.txt`; no private index or source pinning declared | requirements.txt:6 |

Route table (FastAPI routes composed from `APIRouter(prefix=...)` + per-method decorators; mounted in `app/main.py:6-7`):

| Method | Path | Authentication | Evidence |
|---|---|---|---|
| GET | `/health` | None | app/main.py:10-11 |
| GET | `/api/v1/orders/{order_id}` | Bearer JWT via `Depends(get_current_tenant)` | app/orders.py:20-36, app/auth.py:44-62 |
| GET | `/api/v1/orders/` | Bearer JWT via `Depends(get_current_tenant)` | app/orders.py:39-52 |
| POST | `/api/v1/orders/` | Bearer JWT via `Depends(get_current_tenant)` | app/orders.py:55-70 |
| POST | `/webhooks/payment` | None — `X-Webhook-Signature` header is read but never verified | app/webhooks.py:21-40 |

No test-only components exist in this repository — no test files or fixtures were found under any path.

### Secrets and Credential Material

No credential material is committed to the working tree. All six source files and `requirements.txt` were read in full; `repo-facts.json` reports zero `secret_candidates` and zero `package_source_credentials`, and the git-history scan (`history-secrets.json`) covered 1 of 1 commits with all 22 provider patterns completed and found nothing.

Environment-variable references — references, not secrets, so no findings:

| Variable | Consumed at | Purpose |
|---|---|---|
| `JWT_PUBLIC_KEY` | app/auth.py:33 | RS256 verification key for caller tokens |
| `JWT_ISSUER` | app/auth.py:35 | Expected token issuer |
| `JWT_AUDIENCE` | app/auth.py:36 | Expected token audience |
| `DB_URL` | app/database.py:5 | PostgreSQL connection string |
| `WEBHOOK_SECRET` | app/webhooks.py:53 | HMAC key for webhook signature verification |

`WEBHOOK_SECRET` carries an empty-string code default (`os.environ.get("WEBHOOK_SECRET", "")`, app/webhooks.py:53): if the variable is unset the HMAC key is the empty string, a value any caller can reproduce. The sole consumer `_verify_signature` is never invoked from the request path (defined at app/webhooks.py:43-59; no call site exists — the handler's TODO at app/webhooks.py:36 marks where the call belongs), so the weak default is currently latent rather than reachable.

### Deployment and Configuration Plane

The repository contains no deployment artefacts: no Dockerfile/compose, no IaC, no pipeline definitions, no `.env*` or application config files, and no runbooks. Searched globs `**/Dockerfile*`, `**/docker-compose*.y*ml`, `**/*.tf`, `**/*.bicep`, `.github/workflows/*.y*ml`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.y*ml`, `**/*.y*ml` with `kind:`, `**/appsettings*`, `**/.env*`, `**/pip.conf`, `**/.pypirc`, `README*`, `docs/**` — none present (repo-index.json `counts` corroborates: all IaC/CI/config categories are 0).

**1. Configuration resolution — keys that gate a control.**

| Key | Code default | Base config | Deploy assignment | Effective value | Classification |
|---|---|---|---|---|---|
| `WEBHOOK_SECRET` | `""` (app/webhooks.py:53) | none in repo | not evidenced in repo | Empty when env unset | `disabled-by-default` — an empty HMAC key is computable by any caller; currently unreachable because `_verify_signature` is never called (app/webhooks.py:33-40) |
| `JWT_PUBLIC_KEY` | none — `os.environ["JWT_PUBLIC_KEY"]` raises KeyError if unset (app/auth.py:33) | none in repo | not evidenced in repo | Not resolvable from repo | `unresolvable` — fail-closed (request fails rather than accepts); value provisioned outside the repository |
| `JWT_ISSUER` | none (app/auth.py:35) | none in repo | not evidenced in repo | Not resolvable from repo | `unresolvable` — same fail-closed behaviour |
| `JWT_AUDIENCE` | none (app/auth.py:36) | none in repo | not evidenced in repo | Not resolvable from repo | `unresolvable` — same fail-closed behaviour |
| `DB_URL` | none (app/database.py:5) | none in repo | not evidenced in repo | Not resolvable from repo | `unresolvable` — required at engine creation |

**2. Deployment posture.** No resource is configured by any script or IaC in this repository, so nothing pins the service's network exposure, TLS termination point, or database network isolation — all inherit deployed state. Drift surface: the repository does not pin whether the FastAPI service is internet-reachable or fronted by a gateway.

**3. Secret arrival.** Every secret arrives by environment-variable indirection (table above); no literal secret, vault reference, or managed-identity binding is declared anywhere in the repository. No sibling inconsistency exists — but also no evidence the mechanism is anything stronger than a process environment.

**4. Platform assumptions** — controls the code relies on but the repository does not implement or declare:

| Assumed control | What the code relies on | Question for the platform owner |
|---|---|---|
| TLS termination and ingress restriction | The FastAPI app accepts HTTP per uvicorn defaults; no TLS or ingress config exists in the repository | Where does TLS terminate, and can a caller reach the service without passing through the intended edge? |
| JWT key/issuer/audience provisioning | `verify_token` reads all three from environment (app/auth.py:33-36) | How are the public key, issuer and audience values provisioned and rotated? |
| Internal package registry | `requirements.txt:6` declares `acme-notifications==1.0.0`, an internal-looking name, with no `--index-url`, `pip.conf` or `.pypirc` restricting resolution | Which registry is `acme-notifications` intended to resolve from, and is the resolver pinned to it? |
| Rate limiting / WAF | No rate limiting anywhere in the application code (searched `RateLimit`, `Throttle`, `slowapi`, `limiter` across `app/`; no match) | Does an edge component throttle `/webhooks/payment` and the orders routes? |
| Webhook secret provisioning | `WEBHOOK_SECRET` is read from environment with an empty default (app/webhooks.py:53) | Is `WEBHOOK_SECRET` always set in deployed environments? |
| Database network isolation | `create_engine(os.environ["DB_URL"])` (app/database.py:5) — no IP restriction or TLS requirement is declared | Is PostgreSQL reachable only from the application tier? |

**5. Entitlement reconciliation.**

| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| Tenant membership | `AuthContext.tenant_id` populated from the caller-supplied `X-Tenant-ID` header (app/auth.py:46, app/auth.py:61); consumed as the row predicate in `list_orders`/`create_order` (app/orders.py:48, app/orders.py:62) | Not declared anywhere | **Caller-controlled entitlement** — the token carries no `tid` claim (app/auth.py:52-54) and the header is never reconciled against the verified token; any authenticated user can name an arbitrary tenant |
| `roles` claim | Read into `AuthContext.roles` from the verified token (app/auth.py:62) | Not declared anywhere | **Read but never checked** — no handler or guard inspects `roles` (searched `roles`, `require`, `scope` across `app/`); role-based authorisation does not exist in this service |

**6. Token validation.**

| Surface | Issuer | Audience | Key source | Signature | Lifetime | Disabled switches |
|---|---|---|---|---|---|---|
| Orders routes via `verify_token` | Pinned to `JWT_ISSUER` env (app/auth.py:35) | Pinned to `JWT_AUDIENCE` env (app/auth.py:36) | `JWT_PUBLIC_KEY` env, static RS256 public key (app/auth.py:33-34) | RS256 only — algorithm pinned (app/auth.py:34) | `exp`/`iss`/`aud`/`sub` required, 30 s leeway (app/auth.py:37-38) | None — searched `verify_signature`, `options`, `verify=` across `app/` |

**7. Identity inventory.** Callers prove identity with RS256 bearer JWTs verified against a static public key (app/auth.py:31-41). The service's own identity toward PostgreSQL is whatever credential `DB_URL` carries (app/database.py:5) — not evidenced in the repository. No workload identity, service-to-service credential, token-exchange, or impersonation endpoint exists in the repository (searched `token`, `exchange`, `on-behalf`, `AssumeRole`, `impersonat` across `app/`; no match).

**8. Declared exposure from documentation.** The repository has no README, docs, or runbooks. Module docstrings and comments are the only prose: `app/auth.py:4-8`, `app/orders.py:4-6` and `app/webhooks.py:4-8` document the seeded defects themselves, and the `TODO` at app/webhooks.py:36 is corroborated by the absent `_verify_signature` call. The docstring at app/auth.py:52-54 states the header-based tenant resolution "was added as a workaround during a migration" — corroborated by the code it describes.

### High-level Component and Trust-boundary Diagram

The deterministic render of `arch-graph.json` (`arch-graph-diagram.md`) produced 0 nodes, 0 edges and 0 trust zones: `scout_repo.py` seeded no structural nodes for this repository shape, so the mechanical rendering carries nothing. The diagram below is built from repository evidence instead, and is this section's diagram.

Inbound request paths and the trust boundaries they cross. The webhook path reaches handler logic without signature verification, and the tenant boundary inside the authenticated path is absent — the caller names their own tenant.

```mermaid
flowchart LR
    subgraph internet["Internet - untrusted"]
        C["API caller - bearer JWT"]
        PG["Payment gateway - webhook sender"]
    end
    subgraph app["Application - JWT RS256 verified at app/auth.py:31-39"]
        API(["Orders API - FastAPI"])
        WH["Webhook handler - signature NOT verified app/webhooks.py:21-40"]
    end
    subgraph data["Data - tenant predicate partial"]
        DB[("PostgreSQL - orders table")]
    end
    subgraph registry["Package index - resolution scope NOT pinned"]
        PYPI["PyPI - acme-notifications"]
    end
    C -->|"HTTPS, Bearer JWT plus caller-set X-Tenant-ID"| API
    PG -->|"HTTPS POST /webhooks/payment, HMAC never checked"| WH
    API -->|"SQL via SQLAlchemy; list_orders tenant-scoped, get_order NOT"| DB
    API -.->|"pip install resolves acme-notifications at build"| PYPI
```
| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet to Orders API (orders routes) | Enforced (authentication only) | RS256 signature plus iss/aud/exp validation in `verify_token` | app/auth.py:25-41 |
| 2 | Caller to tenant entitlement | Absent | None — `X-Tenant-ID` header is trusted verbatim, never reconciled with the token | app/auth.py:46, app/auth.py:61 |
| 3 | Internet to webhook handler | Absent | None in the request path — `_verify_signature` exists but is dead code | app/webhooks.py:21-40, app/webhooks.py:43-59 |
| 4 | Orders API to PostgreSQL, per-query tenant predicate | Absent on `get_order`, enforced on `list_orders`/`create_order` | `Order.tenant_id == auth.tenant_id` predicate where applied | app/orders.py:33 vs app/orders.py:48, app/orders.py:62 |
| 5 | Build host to PyPI (dependency resolution) | Unpinned | None — no `--index-url`, `pip.conf`, lockfile or hash checking | requirements.txt:6 |
| 6 | Internet to `/health` | Absent (by convention) | None; returns `{"status": "ok"}` only | app/main.py:10-11 |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | FastAPI 0.111.0 on uvicorn (requirements.txt:1-2); PyJWT 2.8 for RS256 token verification (requirements.txt:3, app/auth.py:31-39) | Token verification is correctly wired, but the tenant entitlement it should feed is read from an unauthenticated header instead (app/auth.py:61) |
| Data | SQLAlchemy 2.0 ORM plus psycopg2 to PostgreSQL (requirements.txt:4-5, app/database.py:5) | One of three data-access sites omits the tenant predicate (app/orders.py:33); ORM parameterised filters are in use — no string-interpolated SQL found (searched `execute(`, `text(`, f-string query construction across `app/`) |
| Infrastructure | None declared in the repository | No IaC, container or orchestration artefact exists; exposure and isolation inherit deployed state |
| CI/CD | None declared in the repository | No pipeline files; `pip install` against a manifest with no lockfile, no hashes and an unpinned private-looking package name (requirements.txt:6) is the entire build-integrity surface |
| AI/ML | None | No AI/ML or agentic components detected (`ai_agentic_detected: false` in repo-facts.json; no matching imports) |

### Tenancy Model

Shared-schema, row-level isolation. The `orders` table carries a `tenant_id` discriminator column (app/models.py:14). The discriminator reaches the data layer through `AuthContext.tenant_id` — which is populated from the caller-supplied `X-Tenant-ID` header (app/auth.py:46, app/auth.py:61), **not** from a validated token claim. The isolation mechanism is structurally present but its input is untrusted: the happy path filters correctly (app/orders.py:48) while letting the caller choose which tenant the filter names.

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| PostgreSQL (`orders` table) | `tenant_id` column (app/models.py:14), filtered in `list_orders` (app/orders.py:48) and set on write in `create_order` (app/orders.py:62); discriminator source is the unvalidated `X-Tenant-ID` header (app/auth.py:61) | Unscoped path found: `get_order` filters on `Order.id == order_id` only, with no `tenant_id` predicate (app/orders.py:33) — reachable by any authenticated caller. Additionally the discriminator itself is caller-controlled at app/auth.py:61. Checked: all three data-access call sites in `app/` (app/orders.py:33, 48, 62). No background jobs, exports, caches, admin endpoints or raw SQL exist — searched `jobs`, `worker`, `export`, `bulk`, `admin`, `cache`, `text(`, `execute(` across the repository; no match. | SR-b2c2c3b920 |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Business-confidential | Order records: id, items, status, created_at | `orders` table (app/models.py:10-22) | Not evidenced in repository — no IaC or encryption config exists | Not evidenced in repository — `DB_URL` contents and any TLS setting are provisioned outside the repo (app/database.py:5) | None identified — searched `delete`, `purge`, `retention`, `archive` across `app/`; no match |
| PII | `customer_id` — a customer identifier on every order row | `orders` table, `customer_id` column (app/models.py:15) | Not evidenced, as above | Not evidenced, as above | None identified, as above |
| Credentials | `JWT_PUBLIC_KEY`, `WEBHOOK_SECRET`, `DB_URL` values | Environment only; no storage in repository (app/auth.py:33-36, app/webhooks.py:53, app/database.py:5) | Not applicable in-repo | Not applicable in-repo | Rotation not evidenced in repository |
| Financial-adjacent | Payment gateway event payloads (`event_type` and body fields) | Processed transiently in `receive_payment_webhook` (app/webhooks.py:33-40); `payload.get("event_type")` is written to logs (app/webhooks.py:38) | Not applicable — transient | Not evidenced | Not evidenced |

Secondary-location sweep: application logging via `logging` writes the webhook signature header value and the caller-supplied `event_type` (app/webhooks.py:34, app/webhooks.py:38) — log content includes unvalidated input; no other log sinks, caches, message payloads, search indices, exports, backups or client-side stores exist in the repository.

Cross-boundary summary: order and payment-event data enters across the internet boundary into the service; nothing in the repository makes an outbound call carrying classified data to a third party (no HTTP client usage found — searched `httpx`, `requests`, `urllib`, `aiohttp` across `app/`; `acme-notifications` is declared in requirements.txt:6 but never imported — searched `import acme`, `acme_notifications`; no match).

### Evidence Log — Architecture Discovery

- app/main.py:5-11 — FastAPI app, router mounts, unauthenticated `/health`
- app/auth.py:25-41 — `verify_token`: RS256, issuer/audience/expiry validation
- app/auth.py:44-62 — `get_current_tenant`: tenant from `X-Tenant-ID` header, not the token
- app/orders.py:20-52 — `get_order` unscoped vs `list_orders` scoped
- app/orders.py:55-70 — `create_order` writes `tenant_id` from the auth context
- app/webhooks.py:21-40 — webhook handler processes body without verification; TODO at line 36
- app/webhooks.py:43-59 — `_verify_signature`: defined, never called; `WEBHOOK_SECRET` empty default at line 53
- app/database.py:5-6 — SQLAlchemy engine and session from `DB_URL`
- app/models.py:10-22 — `orders` schema with `tenant_id` discriminator
- requirements.txt:1-6 — pinned versions, no lockfile/hashes, `acme-notifications` internal-looking dependency

## Data Flow Diagrams

### Flow Inventory by Category

| Flow | Category | Source | Destination | Verified | Candidates |
|---|---|---|---|---|---|
| F-1 Bearer token authentication | Authentication | API caller | `verify_token` in Orders API | yes | — |
| F-2 Tenant entitlement resolution | Authorisation | Caller `X-Tenant-ID` header | `AuthContext.tenant_id` → order queries | yes | DC-1 |
| F-3 Orders CRUD | API consumption / CRUD | API caller (authenticated) | PostgreSQL `orders` | yes | DC-3 |
| F-4 Payment webhook | Webhooks (inbound) | Payment gateway (unauthenticated) | webhook handler → logs | yes | DC-2 |
| F-5 Dependency resolution | Operational / pipeline | Build host | PyPI index → `acme-notifications` | yes | DC-4, DC-5 |

Categories absent: MFE / shared runtime (no frontend artefacts), realtime and async (no consumers, hubs or producers — searched `WebSocket`, `websocket`, `consumer`, `producer`, `celery`, `kafka`, `redis` across `app/`; no match), tenant lifecycle (no provisioning/deprovisioning code — searched `provision`, `onboard`, `deprovision`, `deleteTenant` across `app/`; no match), third-party SaaS outbound (no outbound HTTP client calls in code; `acme-notifications` is declared but never imported).

### Authentication Flows

**F-1 — Bearer JWT on orders routes**

**Source:** API caller (untrusted)
**Destination:** `verify_token` → `get_current_tenant` → orders handlers
**Protocol:** HTTPS assumed at the edge (not evidenced in repo); HTTP in application code
**Data classification:** Credentials (bearer token, transient)
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application | Enforced | RS256 signature, issuer, audience, expiry, required claims; 30 s leeway | app/auth.py:25-41 |

The authentication boundary itself is correctly implemented — signature algorithm pinned to RS256, `exp`/`iss`/`aud`/`sub` required, all parameters sourced from environment (`JWT_PUBLIC_KEY`, `JWT_ISSUER`, `JWT_AUDIENCE`; app/auth.py:33-38). No disabling switches found. This flow covers `GET /api/v1/orders/{order_id}`, `GET /api/v1/orders/` and `POST /api/v1/orders/` — all three order handlers share `Depends(get_current_tenant)` (app/orders.py:23, 41, 58) with no deviation in the authentication step. `GET /health` carries no authentication by convention and returns only `{"status": "ok"}` (app/main.py:10-11).

```mermaid
flowchart LR
    subgraph internet["Internet - untrusted"]
        U["API caller"]
    end
    subgraph app["Application - JWT RS256 verified at app/auth.py:31-39"]
        V["verify_token - auth.py:25"]
        H["orders handlers - orders.py:20-70"]
    end
    U -->|"HTTPS, Authorization: Bearer JWT"| V
    V -->|"verified claims: sub, roles"| H
```

### Authorisation Flows

**F-2 — Tenant resolution from caller-controlled header**

**Source:** API caller (authenticated)
**Destination:** `AuthContext.tenant_id`, consumed by order queries
**Protocol:** HTTP header `X-Tenant-ID`
**Data classification:** Tenant scope selector — decides which tenants' data the query reaches
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Authenticated principal → tenant entitlement | Absent | None — `tenant_id` is assigned from the header with no comparison to any token claim | app/auth.py:57-61 |

`get_current_tenant` verifies the bearer token (app/auth.py:56) but assigns `tenant_id=x_tenant_id` directly from the request header (app/auth.py:61). The docstring confirms the token carries no `tid` claim (app/auth.py:52-54). Any holder of a valid token can therefore operate inside any tenant. `roles` from the token (app/auth.py:62) is never consulted by any handler — the only authorisation decision in the service is which tenant the caller claims to belong to, and that decision is caller-controlled.

### API Consumption / CRUD Flows

**F-3 — Orders CRUD to PostgreSQL**

**Source:** API caller (authenticated, tenant asserted)
**Destination:** PostgreSQL `orders` table via SQLAlchemy session
**Protocol:** HTTPS at edge (unpinned); SQL over TCP via psycopg2
**Data classification:** Business-confidential + PII (`customer_id`); write and read
**Candidates:** DC-3
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application | Enforced | JWT verification (F-1) | app/auth.py:25-41 |
| 2 | Application → data store, tenant predicate | Absent on `get_order` | None — filter is `Order.id == order_id` only | app/orders.py:33 |
| 3 | Application → data store, tenant predicate | Enforced on `list_orders`, `create_order` | `Order.tenant_id == auth.tenant_id` predicate / write | app/orders.py:48, app/orders.py:62 |

Three endpoints share the pattern; `get_order` is the deviation and is the finding (candidate DC-3). All queries use SQLAlchemy ORM `filter()` with column comparisons — parameterised, no raw SQL. `create_order` writes `tenant_id` from the auth context (app/orders.py:62), so rows created under a spoofed tenant are attributed to that tenant.

```mermaid
flowchart LR
    subgraph internet["Internet - untrusted"]
        U["API caller"]
    end
    subgraph app["Application - JWT verified; tenant header NOT reconciled"]
        API(["Orders API"])
    end
    subgraph data["Data"]
        DB[("PostgreSQL - orders")]
    end
    U -->|"HTTPS, JWT plus X-Tenant-ID"| API
    API -->|"SELECT scoped by tenant_id - orders.py:48"| DB
    API -->|"SELECT by id ONLY - orders.py:33"| DB
    API -->|"INSERT tenant_id from header-derived context - orders.py:62"| DB
```

### MFE / Shared Runtime Flows

None. The repository contains no frontend shell, MFE modules, shared runtime or OC publish artefacts — `repo-index.json` reports zero `mfe_modules` and zero `shared_frontend_runtime`, and no `package.json` exists.

### Realtime and Async Flows

None. No WebSocket/SSE handlers, message consumers or producers, or scheduled tasks exist — searched `WebSocket`, `websocket`, `consumer`, `producer`, `celery`, `kafka`, `redis`, `BackgroundTasks` across `app/`; no match.

### Webhook Flows

**F-4 — `POST /webhooks/payment`**

**Source:** Payment gateway (external; in practice any internet caller)
**Destination:** `receive_payment_webhook` handler → application logs (`logger.info`)
**Protocol:** HTTPS assumed at edge (unpinned); HMAC-SHA256 signature scheme intended
**Data classification:** Financial-adjacent payment event data (inbound); signature header value echoed to logs
**Candidates:** DC-2
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → webhook handler | Absent | None in the request path — `_verify_signature` is defined but never called; the TODO at line 36 marks the missing call | app/webhooks.py:21-40, app/webhooks.py:43-59 |

The handler reads the body (app/webhooks.py:33), logs the signature header (app/webhooks.py:34), parses JSON and processes `event_type` (app/webhooks.py:37-38), and returns 200 — all without invoking the verification function defined at app/webhooks.py:43-59. Even if wired, `WEBHOOK_SECRET` defaults to empty (app/webhooks.py:53). No replay/timestamp tolerance, no rate limiting, no payload schema validation — the body is an unvalidated `dict` (`await request.json()`, app/webhooks.py:37).

```mermaid
flowchart LR
    subgraph internet["Internet - untrusted"]
        PG["Payment gateway or any caller"]
    end
    subgraph app["Application - NO webhook control in path"]
        WH["receive_payment_webhook - webhooks.py:21"]
        LG["app logs"]
        VS["_verify_signature - DEAD CODE webhooks.py:43"]
    end
    PG -->|"HTTPS POST, X-Webhook-Signature unverified"| WH
    WH -->|"event_type logged"| LG
    WH -.->|"never invoked"| VS
```

### Third-party and SaaS Outbound Flows

None exercised in code. No HTTP client is used anywhere (`httpx`, `requests`, `urllib`, `aiohttp` searched across `app/`; no match). `acme-notifications==1.0.0` is declared as a dependency (requirements.txt:6) but no module imports it (`import acme`/`acme_notifications` searched; no match) — the package is a supply-chain surface, documented under Operational and Pipeline Flows, not a runtime outbound flow.

### Tenant Lifecycle Flows

None. The model is shared-schema row-level multi-tenant (see Architecture Discovery → Tenancy Model), but no provisioning, deprovisioning, suspension or tenant-administration code exists — searched `provision`, `onboard`, `deprovision`, `suspend`, `deleteTenant`, `createTenant` across the repository; no match. A platform assumption: tenant onboarding happens outside this repository.

### Operational and Pipeline Flows

No CI/CD pipeline, build script, Dockerfile, deploy script or migration mechanism exists in the repository (searched `.github/workflows`, `**/azure-pipelines*`, `**/Dockerfile*`, `**/migrations/**`, `alembic`, `Makefile`, `**/*.sh`, `**/*.ps1`; no match). The five required pipeline questions — deploy triggers, pipeline-to-production-secret reach, untrusted influence on privileged jobs, artefact integrity, migration privileges — are not answerable from this repository and are recorded as platform assumptions.

**F-5 — Dependency resolution (build-time supply chain)**

**Source:** Build/deploy host running `pip install -r requirements.txt`
**Destination:** Default public index (PyPI)
**Protocol:** HTTPS to PyPI
**Data classification:** None (build artefacts); package integrity is the asset
**Candidates:** DC-4, DC-5
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Build host → package index | Unpinned | None — no `--index-url`, `pip.conf`, `.pypirc`, lockfile or `--require-hashes` | requirements.txt:1-6 |

`acme-notifications==1.0.0` (requirements.txt:6) is a private-looking package name with no declared private index; if that name is unregistered publicly, an attacker who publishes it to PyPI has it installed at build time — dependency confusion. The manifest also has no lockfile and no hashes (repo-facts.json `unpinned_dependency_manifests`).

```mermaid
flowchart LR
    subgraph build["Build host - pip install"]
        B["pip resolver"]
    end
    subgraph registry["Public index - scope NOT pinned"]
        P["PyPI"]
    end
    B -->|"requirements.txt incl. acme-notifications==1.0.0"| P
```

### Trust-boundary Assessment

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 2 | Internet→app authentication on orders routes (app/auth.py:25-41); tenant predicate on `list_orders`/`create_order` (app/orders.py:48, 62) |
| Unpinned | 1 | Build host → PyPI resolution scope (requirements.txt:6) |
| Disabled | 0 | — |
| Absent | 4 | Caller→tenant entitlement (app/auth.py:61); webhook signature verification (app/webhooks.py:21-40); `get_order` tenant predicate (app/orders.py:33); `/health` (by convention, app/main.py:10-11) |

**Boundaries without an identified control:**

- Tenant entitlement boundary — `X-Tenant-ID` trusted verbatim (app/auth.py:46, 61), flow F-2.
- Webhook signature boundary — verification function dead code (app/webhooks.py:43-59), flow F-4.
- `get_order` tenant predicate — missing WHERE clause on `tenant_id` (app/orders.py:33), flow F-3.

**Platform boundaries (control lives outside the repository) — bypass question for each:**

- TLS termination / ingress restriction — not evidenced in repo. *Can a caller reach the service without passing through the edge that terminates TLS or filters traffic?* Not evidenced.
- Database network isolation — `DB_URL` sourced externally (app/database.py:5). *Can a non-application principal reach PostgreSQL directly?* Not evidenced.
- `WEBHOOK_SECRET` provisioning — empty default (app/webhooks.py:53). *Is the secret always set in deployed environments?* Not evidenced.

**Unauthenticated entry points:** `POST /webhooks/payment` (app/webhooks.py:21 — the signature scheme exists but is not enforced); `GET /health` (app/main.py:10 — conventional, returns no sensitive data).

**Webhooks without signature verification:** `POST /webhooks/payment` — app/webhooks.py:21-40.

**Outbound third parties crossing a trust boundary:** none in code; `acme-notifications` is a declared-but-never-imported dependency (requirements.txt:6).

### Evidence Log — Data Flow Diagrams

- app/auth.py:25-41 — token verification boundary (F-1)
- app/auth.py:44-62 — tenant header → `AuthContext.tenant_id` (F-2)
- app/orders.py:20-36 — `get_order`, unscoped read (F-3)
- app/orders.py:39-52 — `list_orders`, scoped read (F-3)
- app/orders.py:55-70 — `create_order`, tenant-stamped write (F-3)
- app/webhooks.py:21-40 — unverified webhook handler (F-4)
- app/webhooks.py:43-59 — dead `_verify_signature` (F-4)
- app/database.py:5-6 — SQLAlchemy engine (F-3)
- requirements.txt:6 — `acme-notifications` declaration (F-5)
- app/main.py:10-11 — `/health` unauthenticated (F-1 contrast)

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE per element | Yes | Bundled `stride-per-element.md`; all DFD elements walked |
| OWASP API Security Top 10 2023 | Yes | Bundled `owasp-api-top10.md`; primary taxonomy for the FastAPI surface |
| OWASP Top 10:2025 (web) | Yes | Bundled `owasp-web-top10.md`; A01, A02, A03, A08 applied |
| MITRE ATT&CK (bundled subset) | Yes | Bundled `mitre-attack-subset.md`; T1190, T1195.001/.002, T1499 |
| OWASP LLM Top 10 / Agentic, MITRE ATLAS, CSA MAESTRO | Not applicable | No AI/ML or agentic components in the inventory |

### Pinned Reference Versions

- STRIDE per element — bundled `stride-per-element.md`
- OWASP API Security Top 10 2023 — bundled `owasp-api-top10.md` (current stable at retrieval)
- OWASP Top 10:2025 — bundled `owasp-web-top10.md`
- MITRE ATT&CK subset — bundled `mitre-attack-subset.md`

### Controls Observed

Controls confirmed as `enforced` in the merged architecture graph (seeded controls + group annotations, verified against code):

| Control | Kind | Enforces | Evidence |
|---|---|---|---|
| JWT RS256 signature, issuer, audience and expiry validation | authn | API callers → Orders API; JWT issuer → Orders API | `app/auth.py:25-41` |
| tenant_id predicate on list_orders and create_order (partial) | authz | Orders API → PostgreSQL (read/write) | `app/orders.py:48`, `app/orders.py:62` |

Absent/unpinned boundaries — tenant entitlement (`app/auth.py:61`), webhook signature verification (`app/webhooks.py:21-40`), `get_order` predicate (`app/orders.py:33`), and package-resolution scope (`requirements.txt:6`) — are findings below, not controls.

### Attack Paths

**AP-5f9403f3fe** (`other_tenant` → `asset:orders`): a caller holding a valid own-tenant JWT names the victim tenant through `X-Tenant-ID` (SR-5560eadd51, `app/auth.py:61`), then reads individual victim order records through the unscoped `get_order` query (SR-b2c2c3b920, `app/orders.py:33`) — victim IDs come from the same header defect on `list_orders`, so the ID-guess precondition is satisfied inside the chain. Blast radius: every tenant sharing the orders table. Cheapest break: add the missing tenant predicate at `app/orders.py:33` — a one-line change that stops the read primitive regardless of how the caller arrived.

Rejected candidates:

- `compromised_dependency` → squatted `acme-notifications` → service runtime → orders asset — only the first step cites a real finding; the pivot into runtime data access is a consequence of the same defect, not a second chained defect.
- `anon_internet` → unverified webhook → forged payment events → orders asset — the handler performs no state-changing sink on order data in this revision; the chain reaches logs, not the orders asset.

### Blast Radius

`asset:orders` backs the whole orders table shared by every tenant (stored_in `data_store:orders-postgres`), so both authorisation findings carry all-tenant blast radius rather than single-tenant. The `acme-notifications` dependency is consumed by the only deployable unit (the Orders API image); no shared library fans the supply-chain findings out to additional units — the repository contains a single service.

### Scoring Rationale

3×3 Likelihood × Impact per `references/risk-matrix.md`, with likelihood anchored to the canonical actors in `references/threat-actors.md` and impact following Discovery's data classification (orders = business-confidential + PII; webhook payloads = financial-adjacent). Critical is reserved for High×High. The caller-controlled tenant header qualifies because it is a full authorisation bypass reachable by any authenticated caller; the supply-chain findings are capped at High/Medium because their reach runs through the `compromised_dependency` precondition.

### Evidence Log — Threat Model

- `app/auth.py:25-41`, `app/auth.py:44-62` — token verification; caller-controlled tenant context
- `app/orders.py:20-70` — three CRUD handlers; one unscoped query
- `app/webhooks.py:21-59` — unverified webhook handler; dead verifier; empty secret default
- `app/main.py:5-11` — application wiring; no limiter; unauthenticated `/health`
- `requirements.txt:1-6` — pinned versions, no lockfile/hashes, `acme-notifications` declaration
- `app/database.py:5-6`, `app/models.py:10-22` — store connection and `orders` schema

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-5560eadd51 | New | Orders API | A01:2025, API5:2023, STRIDE-E | caller-controlled-entitlement | tenant_user, other_tenant | **Derive tenant entitlement from the verified token, not the caller-supplied X-Tenant-ID header** | Tenant context is taken verbatim from the X-Tenant-ID header while the verified JWT carries no tid claim; any authenticated caller names an arbitrary tenant, subverting the predicate the orders handlers trust. | `app/auth.py:61`; `app/auth.py:52-54`; `app/orders.py:48`; `app/orders.py:62` | High | High | Critical | Carry tenant membership as a verified JWT claim; reject header/token disagreement | M |
| SR-a1ad97bcc4 | New | Orders API | API8:2023, A08:2025, STRIDE-S, T1190 | unverified-webhook | anon_internet | **Invoke the webhook signature verifier before processing the payload** | POST /webhooks/payment parses and processes the body without calling _verify_signature (dead code; TODO at line 36); anonymous internet callers reach handler logic. | `app/webhooks.py:33-38`; `app/webhooks.py:43-59` | High | Medium | High | Call _verify_signature at the marked TODO and reject failures | S |
| SR-b2c2c3b920 | New | Orders API | A01:2025, API1:2023, STRIDE-I | missing-tenant-predicate | tenant_user, other_tenant | **Scope get_order by tenant_id so reads cannot cross tenants** | get_order filters on Order.id only; any authenticated caller with a valid order ID reads across tenants — and the header defect supplies the IDs (attack path AP-5f9403f3fe). | `app/orders.py:33`; counter-example `app/orders.py:48` | Medium | High | High | Add the tenant predicate following list_orders at `app/orders.py:48` | S |
| SR-056ff04c44 | New | PyPI package index | A08:2025, T1195.001, STRIDE-T | dependency-confusion-exposure | compromised_dependency | **Pin acme-notifications resolution to the intended internal index** | Internal-looking package name with no index pinning anywhere; if the name is unclaimed publicly, squatters install their package at build time. | `requirements.txt:6` | Medium | High | High | Pin --index-url or pip.conf to the internal registry; remove the dependency if unused | S |
| SR-e8d8ed9892 | New | Orders API | API4:2023, STRIDE-D, T1499 | missing-rate-limit | anon_internet, tenant_user, other_tenant | **Apply rate limiting to the unauthenticated webhook and authenticated routes** | No limiter exists anywhere in the application; the anonymous webhook is the exposed case. | `app/webhooks.py:21-40`; `app/main.py:5-11` | High | Low | Medium | Add per-route or middleware rate limiting — greenfield if no edge throttle exists | M |
| SR-2c94c1f525 | New | PyPI package index | A03:2025, T1195.002 | unpinned-dependency-manifest | compromised_dependency | **Enforce a lockfile or hash pinning for dependency installs** | Version pins only — no lockfile, no hashes, no --require-hashes; artefact integrity is never verified at install. | `requirements.txt` | Medium | Medium | Medium | Generate a hashed lockfile and install with --require-hashes | S |
| SR-137f553ad9 | New | Orders API | STRIDE-T, API8:2023 | input-validation-other | tenant_user, other_tenant, anon_internet | **Validate request bodies with a schema before acting on them** | create_order and the webhook consume unvalidated dict bodies; no injection sink beneath them, so this is integrity and robustness exposure. | `app/orders.py:57-64`; `app/webhooks.py:37` | Medium | Low | Low | Introduce Pydantic request models following the FastAPI pattern | M |
| SR-26d627d076 | New | Orders API | A02:2025 | disabled-by-config-control | anon_internet | **Remove the empty-string default on WEBHOOK_SECRET** | Inferred, not confirmed: the HMAC key defaults to empty; if the verifier is wired while the secret is unset, any caller computes the expected signature. Currently latent — the verifier is never called. | `app/webhooks.py:53` | Low | Medium | Low | Read the key with os.environ[...] or fail closed on empty | S |

### Components Assessed — No Findings

2 of 5 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| JWT issuer (external IdP) | external-service |
| Payment gateway (webhook sender) | external-service |

### Accepted and Suppressed Findings

None — no baseline decisions exist for this repository; `baseline.json` is absent and no triage decisions were recorded this run.

### Resolved Since Last Review

None — first run; there is no previous findings register to resolve against.

## Appendix

### Methodology

- STRIDE per element — bundled `stride-per-element.md`
- OWASP API Security Top 10 2023 — bundled `owasp-api-top10.md` (current stable at retrieval)
- OWASP Top 10:2025 — bundled `owasp-web-top10.md`
- MITRE ATT&CK subset — bundled `mitre-attack-subset.md`
- Not applied (no AI/ML or agentic components): OWASP LLM Top 10 2026, OWASP Agentic Top 10 2026, MITRE ATLAS, CSA MAESTRO

Review mode `full`: every file in the repository was read. Three component groups were threat-modelled (web-api, data-store, external-service); findings were consolidated, cross-checked for duplicate defects, and scored on the 3×3 likelihood/impact matrix with actor-anchored likelihood.

### Coverage and Limitations

- **Not present in the repository:** deployment configuration (IaC, pipelines, containers, `.env` files) — platform-enforced controls are recorded as assumptions with owner questions, not scored as findings. Method: exhaustive glob/read of the 7-file tree, corroborated by `repo-index.json` category counts.
- **Declared-only:** TLS termination, ingress restriction, database network isolation, webhook secret and JWT key provisioning, and the registry that hosts `acme-notifications` — each is assumed by the code but undeclared in the repository.
- **Offline limits:** whether the `acme-notifications` name is registered on a public index cannot be checked without network access; the dependency-confusion exposure is reported from repository evidence (no index pinning) alone.
- **Git history:** scanned 1 of 1 commits across all 22 secret patterns; nothing found.
- **Inferred findings:** one finding (SR-26d627d076, `WEBHOOK_SECRET` empty default) is marked "Inferred, not confirmed" — the defect exists in code but is latent behind a never-invoked verifier.

### Outstanding QA Defects

Residual items from the Step 6 report QA audit (verdict PASS):

- **Minor — subsection ordering.** The Threat Model section originally placed '### Scoring Rationale' ahead of '### Controls Observed'/'### Attack Paths'/'### Blast Radius' where report-template.md lists it after Blast Radius. Corrected in the section file during remediation; ordering is cosmetic — no content was missing and the structural validator already passed.
- **Minor — deployable units artefact.** '.work/deployable-units.json' reports unit_count 0: preflight triage found no deployable-unit artefact to record, while the review prose correctly describes the single FastAPI service as the deployable unit. No report section misstates coverage.
- **Recorded, not remediated.** Manifest 'model_used' fields read 'orchestrator-inline (profile configured: ...)' — subagent roles were executed by the orchestrator rather than separate model calls this run; recorded for transparency, not a report defect.

### Artefacts

| Artefact | Path |
|---|---|
| Findings register (JSON) | `.devin/sec-review/findings.json` |
| Triage baseline | `.devin/sec-review/baseline.json` |
| This report | `.devin/sec-review/security-review-2026-10-05-a82de541.md` |
| Working set | `.devin/sec-review/.work/` (discovery manifest, DFD, arch graph, per-group outputs, QA manifests) |
