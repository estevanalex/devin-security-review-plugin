# Security Architecture Review — dotnet-solution

**Repository:** `C:\Repositories\corpus-work\dotnet-solution`
**Review date:** 2026-10-05
**Commit:** `b1f212f`
**Branch:** `main`
**Session:** `23e42dd2` — the report file, session archive, and `review.session_id` in `findings.json` all use this identifier.
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full-repository review (`full` mode) of the `OrdersApi` .NET 8 solution: one ASP.NET Core Web API, one data-access library (Dapper + EF Core), a SQL Server orders store, an external OIDC authority, two NuGet feeds, and an Azure Pipelines build. One test project was excluded as test-only.
- **Attack paths.** No confirmed cross-component chains this run — two candidates were weighed and rejected (PAT-to-poisoned-package, and entitlement-to-injection as parallel rather than sequential defects).
- **Architecture.** A single authenticated JSON API (`GET /api/orders/search`, `GET /api/orders/{id}`) over a shared-schema, row-level multi-tenant `orders` table, built and published — but not deployed — by an Azure Pipelines pipeline.
- **Risk posture.** Critical: 2 · High: 1 · Medium: 2 · Low: 4 (9 findings).
- **Highest-risk findings.** `SR-4a4c6d8808` — interpolated SQL in `SearchOrders` executed verbatim by Dapper (Critical); `SR-319bfb98b9` — tenant discriminator taken from the query string, never reconciled with the token (Critical); `SR-59b2f7c252` — live-format NuGet PAT committed in `azure-pipelines.yml:36` (High).
- **Delta since last review.** First run — all 9 findings are New; no previous register or baseline exists.
- **Frameworks applied.** STRIDE per element (Microsoft STRIDE, stable); OWASP Top 10 for Web 2025; OWASP API Security Top 10 2023; MITRE ATT&CK Enterprise subset v19.2.

## Scope and Context

### Business Context

No confirmed business context — this run used Discovery's inference only (`context.json` does not exist). Inferred values, all marked unconfirmed: application_type "internal order-query API"; exposure "authenticated tenant callers"; operators "not evidenced in the repository"; data_classes "business-confidential order records, credentials".

### Confirmation Age

Never confirmed — no `context.json` and no `confirmed_on` date exist, so there is no confirmation age to report.

### Deferred Units

No units deferred this run — the repository triaged to a single derived unit and every component group was adjudicated.

### Platform Assumptions

| Assumed control | Where the code relies on it | Question for the owner |
|---|---|---|
| Deploy-time token substitution for `#{ORDERS_DB_CONNECTION_STRING}#`, `#{AUTH_AUTHORITY}#`, `#{AUTH_AUDIENCE}#` | `src/OrdersApi.WebApi/appsettings.json:3-7` | Which mechanism substitutes these tokens, and does it cover all three keys? |
| Hosting exposure of the published artifact | `azure-pipelines.yml:76-80` publishes but never deploys | Where is `orders-api` deployed, and is its ingress restricted to intended callers? |
| TLS termination and network isolation in front of the API | `src/OrdersApi.WebApi/Program.cs:38` calls `UseHttpsRedirection` but no edge or infra is declared | Does an edge component terminate TLS, and can a caller reach the app without passing through it? |
| SQL Server authentication and network reachability | `src/OrdersApi.WebApi/Program.cs:13-14` | What credential does `OrdersDb` resolve to, and is the database network-restricted? |
| Token issuance and claim shape at the OIDC authority | `src/OrdersApi.WebApi/Program.cs:24-31` | Does the issued token carry a tenant claim the application could authorise against? |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| C# | succeeded | partial | All route-bearing files resolved: the only controller (OrdersController.cs) exposes GET /api/orders/search and GET /api/orders/{id} via attribute routing; both enforcement points located ([Authorize] at OrdersController.cs:14, AuthMiddleware wired at Program.cs:46). Auth rated partial because the JwtBearer Authority and Audience values are deploy-time substitution tokens (#{AUTH_AUTHORITY}#, #{AUTH_AUDIENCE}# at appsettings.json:6-7) whose effective values cannot be verified from the repository. |

### Adjudication Tail

No adjudication budget exceeded this run. The declared coverage gaps are: the committed PAT's liveness and feed permissions cannot be verified without contacting the service (forbidden by profile rule 11); the three `#{...}#` substitution tokens cannot be resolved — the substitution source is outside the repository; no IaC or deployment stage exists, so hosting exposure and network isolation are platform-side; whether the issued JWT carries a tenant claim is outside the repository.

## Architecture Discovery

### Component and Technology Inventory

| Surface | Type and Technology | Evidence |
|---|---|---|
| OrdersApi.WebApi | ASP.NET Core 8 Web API (Microsoft.NET.Sdk.Web), JWT Bearer authentication via `Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.8 | `src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:1-11`, `src/OrdersApi.WebApi/Program.cs:8-50` |
| OrdersApi.DataAccess | .NET 8 class library; two data-access technologies: Dapper 2.1.28 (raw SQL and parameterised) and EF Core SqlServer 8.0.8 (LINQ) | `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13-16`, `src/OrdersApi.DataAccess/OrderRepository.cs:42-80` |
| SQL Server `orders` database | Relational data store reached through the `OrdersDb` connection string; EF Core `DbSet<Order>` maps the `orders` table | `src/OrdersApi.WebApi/appsettings.json#ConnectionStrings.OrdersDb`, `src/OrdersApi.DataAccess/OrderDbContext.cs:25-31` |
| External OIDC authority | Token issuer for JWT validation; `Auth:Authority` supplies the metadata endpoint | `src/OrdersApi.WebApi/Program.cs:27`, `src/OrdersApi.WebApi/appsettings.json#Auth.Authority` |
| nuget.org package feed | Public NuGet v3 gallery | `NuGet.Config:5-7` |
| internal-feed (Azure Artifacts) | Internal NuGet feed `acme-corp/_packaging/acme-packages`, scoped to `Acme.*` packages by packageSourceMapping | `NuGet.Config:11-13`, `NuGet.Config:21-23` |
| Azure Pipelines CI | Two-stage pipeline (Build, Publish) on `ubuntu-latest`; restore, build, test, publish, artifact upload | `azure-pipelines.yml:10-80` |

1 test-only project excluded from this inventory — not assessed: `tests/OrdersApi.Tests` (xUnit, `tests/OrdersApi.Tests/OrdersApi.Tests.csproj`).

HTTP route surface (single controller, class-level route `api/[controller]` + `[Authorize]`):

| Route | Handler | Evidence |
|---|---|---|
| GET `/api/orders/search?tenantId=...&status=...` | `OrdersController.Search` | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-34` |
| GET `/api/orders/{id}?tenantId=...` | `OrdersController.GetById` | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:38-47` |

### Secrets and Credential Material

**`azure-pipelines.yml:36`** — `externalFeedCredentials: 'ACME_NUGET_PAT=BzP9Abcdefghijklmnopqrstuvwxyz0123456=='`: a personal access token literal embedded in the committed pipeline definition, authenticating to the internal Azure Artifacts NuGet feed via `NuGetAuthenticate@1` (`azure-pipelines.yml:32-36`). **Live — likely active**: the value is consumed at restore time on every Build job run (`azure-pipelines.yml:38-44`); it is readable by every principal with repository read access. The adjacent comment describes the correct secret-variable pattern but the literal remains committed (`azure-pipelines.yml:23-31`).

The following values are substitution tokens or references, **not** secrets:

| Candidate | Classification | Evidence |
|---|---|---|
| `ConnectionStrings:OrdersDb` = `#{ORDERS_DB_CONNECTION_STRING}#` | Reference, not secret — deploy-time token awaiting substitution | `src/OrdersApi.WebApi/appsettings.json:3` |
| `Auth:Authority` = `#{AUTH_AUTHORITY}#` | Reference, not secret | `src/OrdersApi.WebApi/appsettings.json:6` |
| `Auth:Audience` = `#{AUTH_AUDIENCE}#` | Reference, not secret | `src/OrdersApi.WebApi/appsettings.json:7` |
| `nuGetServiceConnections: 'internal-feed'` | Reference, not secret — names a service connection | `azure-pipelines.yml:35` |

Git history was scanned by `scan_history.py`: 1 commit scanned, 22/22 patterns completed, no time or commit cap applied, zero historical secrets found (`.work/history-secrets.json`). `NuGet.Config` itself carries no `packageSourceCredentials` — feed credentials arrive via the pipeline task (`NuGet.Config:8-10`).

### Deployment and Configuration Plane

**1. Configuration resolution (keys that gate a control).** All three security-relevant keys resolve to unsubstituted `#{...}#` tokens; the substitution source (an Azure Pipelines variable group or release-time token replacement) is not present in this repository, so production values are unresolvable here.

| Key | Code default | Base config | Deploy assignment | Effective (prod) |
|---|---|---|---|---|
| `ConnectionStrings:OrdersDb` | none | `#{ORDERS_DB_CONNECTION_STRING}#` (`src/OrdersApi.WebApi/appsettings.json:3`) | not evidenced in this repository | **unresolvable** — substitution source absent |
| `Auth:Authority` | none | `#{AUTH_AUTHORITY}#` (`src/OrdersApi.WebApi/appsettings.json:6`) | not evidenced in this repository | **unresolvable** — a JwtBearer `Authority` left as the literal token fails metadata retrieval, fail-closed |
| `Auth:Audience` | none | `#{AUTH_AUDIENCE}#` (`src/OrdersApi.WebApi/appsettings.json:7`) | not evidenced in this repository | **unresolvable** — as above |

No fail-open branch consuming these keys was found: searched `IsNullOrEmpty`, `IsNullOrWhiteSpace`, `?? true`, `|| true` across `src/`; no match. `AllowedHosts` is `*` (`src/OrdersApi.WebApi/appsettings.json:15`) — no host-header restriction declared.

**2. Deployment posture.** The pipeline builds and publishes a build artifact (`azure-pipelines.yml:60-80`) but contains **no deployment stage** — nothing declares where `orders-api` is hosted, its ingress exposure, or its network isolation. No IaC, Dockerfile, compose file, or Kubernetes manifest exists (searched `**/*.tf`, `**/*.bicep`, `**/Dockerfile*`, `**/docker-compose*.yml`, `**/values*.yml`, `**/Chart.yaml`; zero matches). Every exposure property is therefore unpinned by this repository — see platform assumptions.

**3. Secret arrival.**

| Secret | Mode | Status |
|---|---|---|
| `ACME_NUGET_PAT` (internal NuGet feed PAT) | **Literal in repository** (`azure-pipelines.yml:36`) | Finding — committed credential; sibling `nuGetServiceConnections` uses a named service connection (`azure-pipelines.yml:35`), so the indirection mechanism exists and was bypassed |
| `OrdersDb` connection string | Substitution token (`src/OrdersApi.WebApi/appsettings.json:3`) | Substitution source not in repo — coverage of this key cannot be verified |
| `Auth:Authority` / `Auth:Audience` | Substitution tokens (`src/OrdersApi.WebApi/appsettings.json:6-7`) | Same coverage caveat |

**4. Platform assumptions.**

| Assumed control | Where the code relies on it | Question for the owner |
|---|---|---|
| Deploy-time token substitution for `#{ORDERS_DB_CONNECTION_STRING}#`, `#{AUTH_AUTHORITY}#`, `#{AUTH_AUDIENCE}#` | `src/OrdersApi.WebApi/appsettings.json:3-7` | Which mechanism substitutes these tokens, and does it cover all three keys? |
| Hosting exposure of the published artifact | `azure-pipelines.yml:76-80` publishes but never deploys | Where is `orders-api` deployed, and is its ingress restricted to intended callers? |
| TLS termination and network isolation in front of the API | `src/OrdersApi.WebApi/Program.cs:38` calls `UseHttpsRedirection` but no edge or infra is declared | Does an edge component terminate TLS, and can a caller reach the app without passing through it? |
| SQL Server authentication and network reachability | `src/OrdersApi.WebApi/Program.cs:13-14` | What credential does `OrdersDb` resolve to, and is the database network-restricted? |
| Token issuance and claim shape at the OIDC authority | `src/OrdersApi.WebApi/Program.cs:24-31` | Does the issued token carry a tenant claim the application could authorise against? |

**5. Entitlement reconciliation.**

| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| Authenticated-user requirement (`[Authorize]`, no policy) | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14` | not found (no scopes/roles declared anywhere in the repo) | Enforced; grant side lives outside the repo — platform assumption on token issuance |
| Tenant scope (`tenantId`) | consumed at `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29,41` | none | **Caller-controlled entitlement** — the tenant discriminator arrives from the request query string and is never compared to a validated token claim; any authenticated caller can query any tenant |

**6. Token validation.** Sole token-accepting surface: JWT Bearer on all controller routes.

| Property | Status | Evidence |
|---|---|---|
| Issuer / authority | `options.Authority` from `Auth:Authority` — value unresolvable in repo (substitution token) | `src/OrdersApi.WebApi/Program.cs:27`, `src/OrdersApi.WebApi/appsettings.json:6` |
| Audience | `options.Audience` from `Auth:Audience` — unresolvable in repo | `src/OrdersApi.WebApi/Program.cs:28`, `src/OrdersApi.WebApi/appsettings.json:7` |
| Signing key source | Authority metadata endpoint — external | `src/OrdersApi.WebApi/Program.cs:27` |
| Signature validation flag | No disabling switch — searched `ValidateIssuer`, `ValidateAudience`, `ValidateLifetime`, `RequireSignedTokens`, `SignatureValidator`, `TokenValidationParameters` across `src/`; no matches | `src/OrdersApi.WebApi/Program.cs:24-31` |
| Lifetime / expiry | Default JwtBearer validation enforces expiry; `AuthMiddleware` re-authenticates and returns 401 on failure | `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43` |

**7. Identity inventory.** Workload identities: the SQL connection identity inside `#{ORDERS_DB_CONNECTION_STRING}#` (unresolvable); the pipeline's NuGet service connection `internal-feed` plus the committed PAT (`azure-pipelines.yml:35-36`). No token-exchange, on-behalf-of, or credential-minting endpoint exists — searched `AcquireTokenOnBehalfOf`, `CreateToken`, `WriteToken`, `grant_type`, `AssumeRole`, `impersonat` across `src/`; no matches. Caller identity is asserted solely by the validated JWT principal.

**8. Declared exposure from documentation.** The repository contains no README, runbook, or ADR (searched `**/*.md`, `docs/**`, `**/adr/**`; no matches). No declared exposure to reconcile.

### High-level Component and Trust-boundary Diagram

The mechanically rendered structural graph contains 1 node and 0 edges across 1 trust zone (`.work/arch-graph-diagram.md`): 2 project nodes were collapsed into the `OrdersApi.sln` deployable node and 1 test component was excluded by kind. It carries no runtime hops, no data-store node, and no boundary enforcement detail, so the diagram below — built from traced evidence — is this section's diagram.

One HTTP entry-point group (`api/orders/*`) crosses an enforced authentication boundary into the Web API; the tenant-authorisation boundary is absent (the tenant is caller-chosen), and the database boundary's credential is unpinned in the repository:

```mermaid
flowchart LR
    subgraph internet["Internet / callers — untrusted"]
        U["HTTP client"]
    end
    subgraph app["Application — JWT validated, AuthMiddleware.cs:31, Program.cs:24-31"]
        API(["OrdersApi.WebApi"])
        DAL["OrdersApi.DataAccess"]
    end
    subgraph idp["Identity provider — authority value NOT pinned in repo"]
        I["OIDC authority"]
    end
    subgraph data["Data — credential via unresolved substitution token"]
        DB[("SQL Server — orders")]
    end
    U -->|"HTTPS, Bearer JWT"| API
    API -->|"authority metadata fetch"| I
    API --> DAL
    DAL -->|"SQL, tenant predicate on caller-supplied tenantId"| DB
```

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller to Web API | Enforced | JwtBearer handler + `AuthMiddleware` 401 on failure + `[Authorize]` on the controller | `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14` |
| 2 | Web API to OIDC authority | Unpinned | Authority is a substitution token; the pinned issuer value is not in the repo | `src/OrdersApi.WebApi/Program.cs:27`, `src/OrdersApi.WebApi/appsettings.json:6` |
| 3 | Web API to SQL Server | Unpinned | Connection string arrives as an unresolved substitution token; credential and network restriction unpinned | `src/OrdersApi.WebApi/Program.cs:13-14`, `src/OrdersApi.WebApi/appsettings.json:3` |
| 4 | Tenant isolation (caller-chosen tenantId to data layer) | Absent | None — `tenantId` is a `[FromQuery]` parameter never compared to the token principal | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:41-43` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | ASP.NET Core 8 MVC controllers; `Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.8 (`src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:11`) | `[Authorize]` plus the middleware chain enforce authentication on the only controller (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:14`, `src/OrdersApi.WebApi/Program.cs:41-46`) |
| Middleware | Custom `AuthMiddleware` re-authenticates via the JwtBearer scheme and returns 401 on failure | Runs after `UseAuthentication`/`UseAuthorization` and before `MapControllers` — ordering is correct (`src/OrdersApi.WebApi/Program.cs:41-48`) |
| Data | Dapper 2.1.28 and EF Core SqlServer 8.0.8 against SQL Server (`src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13-16`) | Mixed query construction: `SearchOrders` interpolates caller values into SQL text (`src/OrdersApi.DataAccess/OrderRepository.cs:44`) while `GetOrderById` and the EF Core path are parameterised (`src/OrdersApi.DataAccess/OrderRepository.cs:59-61`, `src/OrdersApi.DataAccess/OrderDbContext.cs:51-57`) |
| Infrastructure | None declared — no IaC, Dockerfile, compose, or Kubernetes manifests (searched `**/*.tf`, `**/*.bicep`, `**/Dockerfile*`, `**/docker-compose*.yml`, `**/values*.yml`, `**/Chart.yaml`; zero matches) | All hosting, TLS, and network-isolation posture is platform-side and unpinned by this repository |
| CI/CD | Azure Pipelines, `ubuntu-latest` hosted pool, .NET 8 SDK via `UseDotNet@2`, tasks referenced by major version (`@1`/`@2`) | PAT literal for the internal feed committed at `azure-pipelines.yml:36`; artifact published without an integrity/attestation step (`azure-pipelines.yml:76-80`) |
| AI/ML | None | No AI/agentic signals (`repo-facts.json` `ai_agentic_detected: false`); searched `OpenAI`, `Anthropic`, `SemanticKernel`, `MCP` across `src/`; no matches |

### Tenancy Model

**Model: shared-schema, row-level.** The `orders` table carries a `tenant_id` discriminator column (`src/OrdersApi.DataAccess/Order.cs:10`, mapped at `src/OrdersApi.DataAccess/OrderDbContext.cs:33-36`), and every repository method applies a `tenant_id` predicate (`src/OrdersApi.DataAccess/OrderRepository.cs:44,60`, `src/OrdersApi.DataAccess/OrderDbContext.cs:54`). The discriminator, however, reaches the data layer **from the caller's query string** — `[FromQuery] string tenantId` (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:29,41`) — and is never compared to a claim on the validated JWT. The predicate is applied, but the tenant itself is attacker-chosen.

**Negative test (mandatory), one row per data store:**

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| SQL Server `orders` | `tenant_id` column predicate in every repository method (`src/OrdersApi.DataAccess/OrderRepository.cs:44,60`, `src/OrdersApi.DataAccess/OrderDbContext.cs:54`) | **Unscoped path found — the discriminator is caller-controlled.** Both HTTP endpoints take `tenantId` from `[FromQuery]` (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:29,41`) and forward it unverified to the repository (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:32,43`); no code compares it to the authenticated principal — `AuthMiddleware` validates the token but surfaces no tenant claim check (`src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-46`). Method: enumerated all data-access call sites — `SearchOrders` (`OrderRepository.cs:42-47`), `GetOrderById` (`OrderRepository.cs:57-63`), `GetOrdersByTenantEfCore`/`GetOrdersByTenant` (`OrderRepository.cs:74-80`, `OrderDbContext.cs:51-57`); all apply the predicate but all receive the tenant value from the request. Additionally checked: background jobs (none — searched `**/*Job*`, `IHostedService`, `BackgroundService`, `Hangfire`, `Quartz`, `cron`), admin/internal endpoints (none — searched `admin`, `internal`, `impersonat`, `/ops/`), bulk/export paths (none — searched `export`, `bulk`, `batch`, `report`, `download`), caches/queues/derived stores (none — searched `IMemoryCache`, `IDistributedCache`, `FromSqlRaw`, `IgnoreQueryFilters`), aggregate/count queries (none — searched `COUNT(`, `.Count(`, `.Any(` in `src/`). | `SR-319bfb98b9` — caller-controlled-entitlement (Critical) |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Business-confidential | Order records: `Id`, `TenantId`, `Status`, `Amount`, `CreatedAt` | SQL Server `orders` table (`src/OrdersApi.DataAccess/OrderDbContext.cs:29-45`) | Not evidenced in this repository — no IaC declares the store | HTTPS redirect enforced inbound (`src/OrdersApi.WebApi/Program.cs:38`); service-to-database transport not declared | **No retention or deletion mechanism identified** — searched `purge`, `retention`, `Delete`, `soft.?delete` across `src/`; no match |
| Credentials | `ACME_NUGET_PAT` literal; `OrdersDb` connection string (substitution token) | `azure-pipelines.yml:36`; `src/OrdersApi.WebApi/appsettings.json:3` | n/a (repository content) | PAT crosses to `pkgs.dev.azure.com` over HTTPS at restore (`NuGet.Config:11-13`) | n/a |

Secondary-location sweep: no classified data in logs — the only log call writes the request path and a failure reason, not tokens or entities (`src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:35-38`). No caches, message payloads, search indices, vector stores, LLM prompts, exports, or client-side storage exist in the repository (searched `IMemoryCache`, `IDistributedCache`, `localStorage`, `export`, `Blob`, `Serilog`, `ApplicationInsights` across `src/`; no matches). The published artifact (`azure-pipelines.yml:76-80`) contains compiled code and `appsettings.json` with unresolved tokens — not classified data as committed.

Cross-boundary summary: order data (Business-confidential) leaves the trust boundary to any authenticated HTTP caller whose query string names a tenant — the tenancy negative test shows the tenant-authorisation boundary control is absent. No other classified data crosses an organisational boundary: the only outbound calls are NuGet package restore (`NuGet.Config:5-13`) and OIDC metadata retrieval (`src/OrdersApi.WebApi/Program.cs:27`), which carry credentials inward and metadata outward, not business data.

### Evidence Log — Architecture Discovery

- `src/OrdersApi.WebApi/Controllers/OrdersController.cs:12-48` — sole controller; `[Authorize]`, two GET endpoints, caller-supplied `tenantId`/`status`
- `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:26-47` — JWT re-authentication, 401 on failure
- `src/OrdersApi.WebApi/Program.cs:13-48` — DI wiring, JwtBearer configuration, middleware ordering
- `src/OrdersApi.WebApi/appsettings.json:3-15` — substitution tokens, `AllowedHosts: *`
- `src/OrdersApi.DataAccess/OrderRepository.cs:42-80` — interpolated SQL sink vs parameterised counterparts
- `src/OrdersApi.DataAccess/OrderDbContext.cs:27-57` — EF Core parameterisation, `orders` table mapping
- `src/OrdersApi.DataAccess/Order.cs:7-14` — entity shape, `tenant_id` discriminator
- `azure-pipelines.yml:1-80` — build/test/publish stages, committed PAT, artifact upload
- `NuGet.Config:3-24` — feed inventory and packageSourceMapping
- `src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:1-18`, `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:1-19`, `tests/OrdersApi.Tests/OrdersApi.Tests.csproj:1-25` — project graph and package pinning
- `OrdersApi.sln:6-11` — solution membership
- `.work/repo-facts.json` — ranked candidates (sql_concat at `OrderRepository.cs:44`; public_access at `azure-pipelines.yml:79`)
- `.work/history-secrets.json` — 1 commit, 22/22 patterns, no historical secrets
- `.work/arch-graph-diagram.md` — mechanical render: 1 node, 0 edges, 1 trust zone; 2 projects collapsed, 1 test node excluded

## Data Flow Diagrams

### Flow Inventory by Category

| Flow | Category | Source | Destination | Verified |
|---|---|---|---|---|
| F-1 | Authentication | HTTP client (Bearer JWT) | OrdersApi.WebApi via `AuthMiddleware` + JwtBearer handler | yes |
| F-2 | Authorisation | Authenticated principal + caller-supplied `tenantId` | `OrdersController` actions | yes |
| F-3 | API consumption / CRUD | `OrdersController.Search` / `GetById` | `OrderRepository` to SQL Server `orders` | yes |
| F-4 | Third-party / SaaS outbound | OrdersApi.WebApi | OIDC authority metadata endpoint | yes |
| F-5 | Operational / pipeline | `main` branch push | Azure Pipelines Build and Publish stages, internal NuGet feed, build artifact | yes |

Absent categories: MFE / shared runtime (no frontend in repo — `repo-index.json` `mfe_modules: 0`); Realtime and async (searched `Hub`, `SignalR`, `WebSocket`, `IHostedService`, `BackgroundService`, `Queue`, `ServiceBus` across `src/`; no matches); Webhooks inbound (no webhook endpoints — the only controller is `OrdersController`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:12-48`); Tenant lifecycle (no provisioning/deprovisioning code — searched `provision`, `onboard`, `deprovision`, `offboard`, `deleteTenant`, `suspend` across `src/`; no matches).

### Authentication Flows

**F-1 — Bearer JWT authentication on all API requests**

**Source:** HTTP client (untrusted)
**Destination:** `OrdersApi.WebApi` controllers → OIDC authority (metadata fetch)
**Protocol:** HTTPS inbound; HTTPS metadata retrieval outbound
**Data classification:** Credentials (Bearer token, transient)
**Candidates:** none

**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller to Web API | Enforced | `JwtBearer` handler validates signature, expiry, issuer, audience; `AuthMiddleware` re-authenticates and returns 401 on failure | `src/OrdersApi.WebApi/Program.cs:24-31`, `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43` |
| 2 | Web API to OIDC authority | Unpinned | `Authority` is the unresolved substitution token `#{AUTH_AUTHORITY}#`; the pinned issuer is not in the repo | `src/OrdersApi.WebApi/Program.cs:27`, `src/OrdersApi.WebApi/appsettings.json:6` |

```mermaid
flowchart LR
    subgraph untrusted["Caller — untrusted"]
        C["HTTP client"]
    end
    subgraph app["Application — JWT enforced, AuthMiddleware.cs:31-43"]
        M["AuthMiddleware + JwtBearer handler"]
        CTL["OrdersController"]
    end
    subgraph ext["External — authority value unpinned"]
        I["OIDC authority"]
    end
    C -->|"HTTPS, Authorization: Bearer"| M
    M -->|"401 on failure"| C
    M -->|"authenticated principal"| CTL
    M -->|"metadata and JWKS fetch"| I
```

### Authorisation Flows

**F-2 — Controller authorisation and caller-chosen tenant discriminator**

**Source:** Authenticated principal (JWT) plus caller-supplied query parameters
**Destination:** `OrdersController.Search`, `OrdersController.GetById`
**Protocol:** HTTPS
**Data classification:** Business-confidential (order records, in the query result downstream)
**Candidates:** DC-3

**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Unauthenticated to authenticated | Enforced | `[Authorize]` at class level on the sole controller | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14` |
| 2 | Tenant isolation | Absent | None — `tenantId` is read from the query string and never reconciled with a token claim | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:41-43` |

```mermaid
flowchart LR
    subgraph caller["Caller — authenticated, tenant value self-asserted"]
        Q["GET api/orders/search?tenantId=T&status=S"]
    end
    subgraph app["Application — [Authorize] enforced, OrdersController.cs:14"]
        A["OrdersController"]
        R["OrderRepository"]
    end
    subgraph data["Data — tenant predicate applied to caller-chosen value"]
        DB[("orders")]
    end
    A -->|"tenantId forwarded unverified"| R
    R -->|"WHERE tenant_id = caller value"| DB
    Q --> A
```

**Gap:** no component checks `tenantId` against the validated principal — searched `tenant` claim reads, `ClaimsPrincipal`, `FindFirst`, `User.Claims` across `src/`; the only principal use is the authentication check itself.

### API Consumption / CRUD Flows

**F-3 — Order queries (2 endpoints, one control pattern with a deviating sink)**

**Source:** Authenticated HTTP caller
**Destination:** SQL Server `orders` table via `OrdersApi.DataAccess`
**Protocol:** HTTPS inbound; ADO.NET over TCP/TDS to SQL Server (transport posture not declared)
**Data classification:** Business-confidential (order records)
**Candidates:** DC-1, DC-3

Two endpoints share one authorisation pattern (`[Authorize]` at class level). The deviation is inside the data layer: `SearchOrders` interpolates caller input into SQL text while `GetOrderById` and the EF Core path are parameterised.

**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller to Web API | Enforced | JwtBearer + `AuthMiddleware` + `[Authorize]` | `src/OrdersApi.WebApi/Program.cs:41-46`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14` |
| 2 | Web API to SQL Server | Unpinned | `OrdersDb` connection string is an unresolved substitution token; credential and network isolation not pinned in repo | `src/OrdersApi.WebApi/Program.cs:13-14`, `src/OrdersApi.WebApi/appsettings.json:3` |
| 3 | Tenant isolation at the query | Absent | `tenant_id` predicate applied to a caller-supplied value; no comparison with the token principal | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32` |

```mermaid
flowchart LR
    subgraph caller["Caller — authenticated"]
        E1["GET api/orders/search"]
        E2["GET api/orders/id"]
    end
    subgraph app["Application — JWT enforced"]
        C["OrdersController"]
        subgraph dal["OrdersApi.DataAccess"]
            S["SearchOrders — interpolated SQL, OrderRepository.cs:44"]
            G["GetOrderById — parameterised, OrderRepository.cs:59-61"]
            F["EF Core LINQ — parameterised, OrderDbContext.cs:51-57"]
        end
    end
    subgraph data["Data — connection credential unpinned"]
        DB[("SQL Server — orders")]
    end
    E1 --> C
    E2 --> C
    C --> S
    C --> G
    S -->|"caller values embedded as SQL text"| DB
    G -->|"bound parameters"| DB
    F -->|"LINQ parameterised"| DB
```

### MFE / Shared Runtime Flows

Absent — the repository contains no frontend shell, MFE module, or shared runtime (`repo-index.json` `mfe_modules: 0`, `shared_frontend_runtime: 0`; no `package.json` files).

### Realtime and Async Flows

Absent — no push channels, hubs, message consumers, or producers. Searched `Hub`, `SignalR`, `WebSocket`, `IHostedService`, `BackgroundService`, `QueueClient`, `ServiceBus` across `src/`; no matches.

### Webhook Flows

Absent — no inbound webhook endpoints. The single controller exposes only `GET /api/orders/search` and `GET /api/orders/{id}` (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:27,38`).

### Third-party and SaaS Outbound Flows

**F-4 — OIDC authority metadata retrieval**

**Source:** OrdersApi.WebApi (JwtBearer handler)
**Destination:** External OIDC authority — `Auth:Authority`, value unresolved (`#{AUTH_AUTHORITY}#`)
**Protocol:** HTTPS (scheme inherited from the authority URL)
**Data classification:** none outbound; trust-anchor metadata inbound
**Candidates:** none

| Property | Status | Evidence |
|---|---|---|
| Authentication of the call | None required — public metadata endpoint | `src/OrdersApi.WebApi/Program.cs:27` |
| TLS verification | No disabling switch — searched `InsecureSkipVerify`, `RequireHttpsMetadata`, `verify`, `rejectUnauthorized` across `src/`; no matches | `src/OrdersApi.WebApi/Program.cs:24-31` |
| Timeout / retry | Defaults — no explicit `Backchannel` configuration | `src/OrdersApi.WebApi/Program.cs:24-31` |
| Destination influenced by caller input | No — authority comes from configuration only | `src/OrdersApi.WebApi/Program.cs:27` |

NuGet package restore also reaches third parties (`nuget.org`, `pkgs.dev.azure.com`) but only inside the pipeline — covered under Operational and Pipeline Flows. No AI/LLM provider calls exist in this repository.

### Tenant Lifecycle Flows

Absent — the tenancy model is shared-schema row-level, but no provisioning, deprovisioning, or suspension code exists in the repository (searched `provision`, `onboard`, `deprovision`, `offboard`, `deleteTenant`, `purge`, `suspend` across `src/`; no matches). Tenant lifecycle is a platform-side gap, not a documented flow — recorded as a coverage note rather than diagrammed.

### Operational and Pipeline Flows

**F-5 — Azure Pipelines build, test, publish**

**Source:** Push to `main` (`azure-pipelines.yml:1-2`)
**Destination:** Build artifact `orders-api` (`azure-pipelines.yml:79`); NuGet feeds during restore
**Protocol:** HTTPS to package feeds
**Data classification:** Credentials (the committed PAT), build output
**Candidates:** DC-2, DC-6, DC-7

Required CI/CD questions, answered with citations:

1. **What can trigger a production deployment?** The pipeline has no deployment stage — it publishes an artifact on `main` only (`azure-pipelines.yml:60-63`, condition `eq(variables['Build.SourceBranch'], 'refs/heads/main')`). Where the artifact goes next is not in this repository.
2. **Can the pipeline reach production secrets?** It holds a literal PAT for the internal NuGet feed (`azure-pipelines.yml:36`) — a build-time credential, not evidenced as production-scoped beyond feed authentication. The application secrets (`#{ORDERS_DB_CONNECTION_STRING}#` etc.) are substitution tokens resolved elsewhere — the substitution source is not in the repo.
3. **Can an untrusted contributor influence a privileged job?** The trigger is `main` only (`azure-pipelines.yml:1-2`); there is no PR trigger, so a fork/PR cannot run this pipeline. Whether `main` accepts direct pushes depends on branch policy outside the repository — platform assumption.
4. **Is artefact integrity verified between build and deploy?** No — `PublishBuildArtifacts@1` uploads the artifact with no signing, digest pinning, or attestation step (`azure-pipelines.yml:76-80`).
5. **Do migrations run with elevated privileges, and from where?** No migration step exists — searched `dotnet ef`, `migrate`, `**/*.sql`, `grate`, `flyway`, `liquibase`; no matches. The `orders` schema is implied only by EF Core mapping (`src/OrdersApi.DataAccess/OrderDbContext.cs:29-45`).

```mermaid
flowchart LR
    subgraph repo["Repository — main branch trigger only"]
        M["push to main"]
    end
    subgraph ci["CI/CD — TRUST BOUNDARY, azure-pipelines.yml"]
        B["Build job — restore, build, test"]
        P["Publish job — unsigned artifact"]
    end
    subgraph feeds["Package feeds — PAT literal committed"]
        N1["nuget.org"]
        N2["internal-feed Azure Artifacts"]
    end
    subgraph out["Artifact store"]
        A["orders-api artifact"]
    end
    M --> B
    B -->|"NuGetAuthenticate@1, committed PAT"| N2
    B --> N1
    B --> P
    P --> A
```

### Trust-boundary Assessment

**Boundaries by class:**

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 2 | Caller to Web API (JWT via JwtBearer + `AuthMiddleware`, `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43`); unauthenticated to authenticated (`[Authorize]`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14`) |
| Unpinned | 3 | Web API to OIDC authority (`#{AUTH_AUTHORITY}#` token, `src/OrdersApi.WebApi/appsettings.json:6`); Web API to SQL Server (`#{ORDERS_DB_CONNECTION_STRING}#` token, `src/OrdersApi.WebApi/appsettings.json:3`); artifact integrity between build and any deploy (no signing step, `azure-pipelines.yml:76-80`) |
| Disabled | 0 | — |
| Absent | 1 | Tenant isolation — `tenantId` accepted from the query string with no check against the token principal (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:29,41`) |

**Boundaries without an identified control:** the tenant-isolation boundary on both GET endpoints — the tenant discriminator is caller-controlled end-to-end from `api/orders` into the `orders` table query.

**Platform boundaries (control lives outside the repo) with bypass questions:**

| Boundary | Assumed control | Bypass question |
|---|---|---|
| Ingress to the hosted API | Unknown — no deployment or IaC declares exposure | Can a caller reach `OrdersApi.WebApi` without passing through any gateway/WAF? Not evidenced — nothing pins ingress |
| OIDC authority | JWT signature/issuer/audience validation against the configured authority | Is `#{AUTH_AUTHORITY}#` substituted to the intended issuer in every environment, or could it resolve empty/literal? Not evidenced |
| SQL Server reachability | Connection-string credential + presumed network restriction | Can a non-application principal reach the database directly? Not evidenced — no firewall/network declaration exists |
| `main` branch protection | Pipeline triggers only on `main` (`azure-pipelines.yml:1-2`) | Can an unreviewed commit reach `main`? Branch policy is outside the repository |

**Unauthenticated entry points:** none — the only controller is gated by class-level `[Authorize]` plus the `AuthMiddleware` 401 path (`src/OrdersApi.WebApi/Controllers/OrdersController.cs:14`, `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:33-42`).

**Webhooks without signature verification:** none — no webhook endpoints exist.

**Outbound third parties crossing a boundary:** the OIDC authority metadata fetch (`src/OrdersApi.WebApi/Program.cs:27`) and NuGet restore to `nuget.org` / `pkgs.dev.azure.com` (`NuGet.Config:5-13`, `azure-pipelines.yml:38-44`).

### Evidence Log — Data Flow Diagrams

- `src/OrdersApi.WebApi/Program.cs:24-48` — JwtBearer wiring, middleware order, controller mapping
- `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:26-47` — authentication enforcement and 401 path
- `src/OrdersApi.WebApi/Controllers/OrdersController.cs:12-48` — routes, `[Authorize]`, caller-supplied `tenantId`/`status`
- `src/OrdersApi.DataAccess/OrderRepository.cs:42-80` — interpolated vs parameterised query paths
- `src/OrdersApi.DataAccess/OrderDbContext.cs:29-57` — EF Core mapping and LINQ path
- `src/OrdersApi.WebApi/appsettings.json:3-7` — unresolved substitution tokens
- `azure-pipelines.yml:1-80` — triggers, PAT literal, publish stage
- `NuGet.Config:3-24` — outbound feed destinations and source mapping
- `.work/arch-graph.json` — seeded nodes used for `graph_additions` id resolution

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE per element | Yes | Applied to every component group; Tampering (SQL construction), Elevation of Privilege (tenant entitlement), Denial of Service, Repudiation, and Spoofing (committed credential) each carried at least one finding. |
| OWASP Top 10:2025 (Web) | Yes | A01/A03/A05/A06/A08/A09 all exercised; the register cites the exact year-qualified IDs. |
| OWASP API Security Top 10 2023 | Yes | API1 (caller-controlled tenant discriminator) and API4 (rate limiting, unbounded results) confirmed; API2 checked and clean — token validation has no disabled switches. |
| MITRE ATT&CK v19.2 (infrastructure subset) | Yes | T1552.001 and T1078 on the committed PAT; T1195.001/.002 and T1554 on supply-chain surfaces; T1190 on the injectable endpoint. |
| OWASP LLM/Agentic 2026, MITRE ATLAS, CSA MAESTRO | No | The repository has no AI/ML or agentic components (repo-facts `ai_agentic_detected: false`; discovery confirmed). Non-applicability stated once here. |

### Pinned Reference Versions

- STRIDE per element — Microsoft STRIDE (stable), retrieved 2026-08-14
- OWASP Top 10 for Web — 2025, retrieved 2026-08-14, review by 2027-02-14
- OWASP API Security Top 10 — 2023, retrieved 2026-08-14, review by 2027-02-14
- MITRE ATT&CK Enterprise subset — v19.2, retrieved 2026-08-29, review by 2027-02-28

### Controls Observed

| Control | Kind | Evidence | What depends on it |
|---|---|---|---|
| JwtBearer handler + AuthMiddleware 401 path + class-level [Authorize] | authn | `src/OrdersApi.WebApi/Program.cs:24-46`, `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:14` | Every route on the API — anonymous callers are rejected before the controller runs |
| NuGetAuthenticate@1 feed authentication | authn | `azure-pipelines.yml:32-36` | The Build job's restore against internal-feed — see also the committed-PAT finding, which makes this control's credential itself a defect |
| packageSourceMapping scopes Acme.* to internal-feed | control | `NuGet.Config:15-24` | Dependency-confusion protection: internal namespaces cannot resolve from nuget.org |
| Trigger restricted to refs/heads/main, no PR trigger | control | `azure-pipelines.yml:1-2`, `azure-pipelines.yml:63` | Untrusted PR input cannot run the pipeline or reach its credentials |

### Attack Paths

None identified. Two candidate chains were weighed and rejected:

- `low_priv_employee` -> committed NuGet PAT (`SR-59b2f7c252`) -> push poisoned Acme.* package -> `orders-api` build — rejected: the PAT's push permission on the internal feed and the artifact's downstream deployment are both outside the repository, so the hand-off cannot be confirmed from evidence (inferred only).
- `tenant_user` -> caller-controlled tenantId (`SR-319bfb98b9`) -> interpolated SQL (`SR-4a4c6d8808`) -> `asset:order-records` — rejected as a chain: the defects are parallel on the same request, not sequential — the injection is reachable regardless of the entitlement gap, and the entitlement gap needs no injection. Each is already rated Critical on its own.

### Blast Radius

No `shared_library` nodes carry `consumed_by` fan-in in the architecture graph. One project-reference dependency is material, however: `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj` is consumed by `src/OrdersApi.WebApi/OrdersApi.WebApi.csproj` (`src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:15`), so the two OrdersApi.DataAccess findings (`SR-4a4c6d8808`, `SR-317b368ebc`) are reachable through the Web API's deployed surface — the only consumer.

### Scoring Rationale

All findings are scored on the 3x3 Likelihood x Impact matrix in `references/risk-matrix.md`, anchored to the canonical actor set in `references/threat-actors.md`: the enforced JWT boundary admits `tenant_user` and `other_tenant`, so application-surface likelihood follows from what authenticated callers can do; pipeline findings are anchored to `ci_principal`, `compromised_dependency`, and `low_priv_employee` (repository read). The committed PAT applies the liveness floor — a live-format credential rates impact High. Every Critical in this register is a High x High cell, not a fifth score.

### Evidence Log — Threat Model

- `src/OrdersApi.WebApi/Program.cs:24-46` — authentication pipeline ordering and JwtBearer wiring, verified against both runtime surfaces
- `azure-pipelines.yml:32-44` — confirmed the committed credential is consumed at restore on every Build run (liveness evidence for the committed-PAT finding)
- `NuGet.Config:15-24` — confirmed packageSourceMapping scopes `Acme.*` to the internal feed (dependency-confusion check resolved to no-finding)
- `src/OrdersApi.DataAccess/OrderRepository.cs:59-61` and `src/OrdersApi.DataAccess/OrderDbContext.cs:51-57` — counter-examples read to verify the SQL-injection claim is specific to `SearchOrders`, not systemic

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-4a4c6d8808 | New | OrdersApi.DataAccess | T, A05:2025, T1190 | sql-injection-sink | tenant_user, other_tenant | **Interpolated SQL in SearchOrders executes caller-controlled query parameters verbatim** | SearchOrders builds its SQL by C# string interpolation, embedding tenantId and status as literal text, and Dapper's QueryAsync<Order>(sql) executes the resulting string verbatim (src/OrdersApi.DataAccess/OrderRepository.cs:44-45). Both parameters arrive unvalidated from GET /api/orders/search (src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-32), so the query string, not just its parameters, is caller-controlled. The sibling methods in the same file and the EF Core path show the parameterised pattern exists: GetOrderById binds @id and @tenantId (src/OrdersApi.DataAccess/OrderRepository.cs:59-61) and GetOrdersByTenant uses LINQ (src/OrdersApi.DataAccess/OrderDbContext.cs:51-57) — peer sweep complete: those are the only other query-construction sites and neither interpolates input. See also SR-319bfb98b9 — the same request's tenantId is caller-chosen with no principal check, so the injection lands on an already-broken tenant boundary. | `src/OrdersApi.DataAccess/OrderRepository.cs:44`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-32`, `src/OrdersApi.DataAccess/OrderRepository.cs:59-61` and 1 further, listed below | High | High | **Critical** | Rewrite SearchOrders to use Dapper parameter binding exactly as GetOrderById already does (src/OrdersApi.DataAccess/OrderRepository.cs:59-61): build the WHERE clause with named @tenantId/@status placeholders and pass a DynamicParameters or anonymous object. | S |
| SR-319bfb98b9 | New | OrdersApi.WebApi | E, A01:2025, API1:2023 | caller-controlled-entitlement | tenant_user, other_tenant | **Tenant discriminator accepted from the query string instead of the validated token** | Both endpoints on the sole controller take a [FromQuery] tenantId and forward it verbatim to the data layer: the tenant predicate applied to every query is the caller's own assertion. AuthMiddleware validates the JWT and the controller is gated by class-level [Authorize], but no code in src/ reads a tenant claim off the principal or compares it to the parameter, so any authenticated caller can name any tenant and read its orders. The tenancy negative test in Discovery confirmed all three repository methods apply the predicate but all receive the tenant value from the request. See also SR-4a4c6d8808 — the same query path is also injectable, compounding this authorisation gap. | `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:41-43`, `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-46` | High | High | **Critical** | Remove tenantId from the request surface: derive the tenant from a claim on the validated JWT (materialised in AuthMiddleware at src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:31-43) and pass that claim value into the repository calls instead of the query parameter. | M |
| SR-59b2f7c252 | New | Azure Pipelines CI | T1552.001, T1078, S | package-source-credential-committed | low_priv_employee, ci_principal | **NuGet feed PAT committed as a literal in the pipeline definition** | azure-pipelines.yml:36 embeds externalFeedCredentials 'ACME_NUGET_PAT=BzP9Abcdefghijklmnopqrstuvwxyz0123456==' as a YAML literal committed to the default branch. NuGetAuthenticate@1 consumes it on every Build job run (azure-pipelines.yml:32-44), so the value is live-format and plausibly still active; every principal with repository read access — all developers and every pipeline agent — can extract it and authenticate to the internal Azure Artifacts feed directly. The adjacent comment block documents the correct secret-variable pattern and the sibling nuGetServiceConnections input already uses a named service connection (azure-pipelines.yml:23-35), so the indirection mechanism exists in-repo and was bypassed. | `azure-pipelines.yml:36`, `azure-pipelines.yml:32-44`, `NuGet.Config:11-13` | Medium | High | **High** | Rotate ACME_NUGET_PAT, remove the literal from externalFeedCredentials, and authenticate the feed through the existing nuGetServiceConnections service connection (azure-pipelines.yml:35) or a secret pipeline variable — the mechanism the adjacent comment already prescribes. History is only one commit deep, so rotation plus a fresh commit suffices. | S |
| SR-317b368ebc | New | OrdersApi.DataAccess | API4:2023, D | unbounded-pagination | tenant_user, other_tenant | **SearchOrders returns an unbounded result set with no pagination or row limit** | SearchOrders issues a plain SELECT * FROM orders filtered only by tenant and status (src/OrdersApi.DataAccess/OrderRepository.cs:44) and materialises the whole result into a list — no TOP/LIMIT, no page parameters on the controller (src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-32). A tenant with many orders makes every search read the full tenant slice; the same query is also the injection sink SR-4a4c6d8808. | `src/OrdersApi.DataAccess/OrderRepository.cs:44-47`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-32` | Medium | Medium | Medium | Add a bounded page contract — accept take/skip (or a cursor) with a server-side maximum on SearchOrders and append the corresponding OFFSET/FETCH or TOP clause; the parameterisation work in SR-4a4c6d8808 can introduce both in the same method. | S |
| SR-28bd226ce4 | New | OrdersApi.WebApi | API4:2023, A06:2025, D | missing-rate-limit | tenant_user, other_tenant | **No rate limiting on the authenticated orders endpoints** | Program.cs registers no rate limiter, request-size bound, or output cache (searched AddRateLimiter, RequireRateLimiting, Throttle, AddOutputCache across src/ — no match), so the two authenticated GET endpoints can be called at arbitrary volume by any valid token holder; the search endpoint is additionally an unbounded SELECT. Whether a platform gateway imposes limits is not declared anywhere in the repository. | `src/OrdersApi.WebApi/Program.cs:8-50`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:27-34` | Medium | Medium | Medium | Add a partitioned rate limiter to the pipeline (AddRateLimiter keyed on the authenticated principal before MapControllers in Program.cs) — ASP.NET Core's built-in middleware is the intended pattern for this stack; no repo pattern exists to extend, so this is a new registration rather than an extension. | S |
| SR-97d4d1ab8d | New | Azure Pipelines CI | A03:2025, A08:2025, T1195.002 | unpinned-build-action | compromised_dependency | **Pipeline tasks referenced by floating major-version tags** | Every task in the pipeline is referenced by major version only — UseDotNet@2, NuGetAuthenticate@1, DotNetCoreCLI@2, PublishBuildArtifacts@1 (azure-pipelines.yml:17,32,38,46,55,68,76) — so each run floats to the latest published minor of that major line. Azure DevOps task versioning is platform-managed rather than commit-hash pinnable, but no organisation policy or task-version pin is declared in the repository, leaving task substitution unmitigated. | `azure-pipelines.yml:17-79` | Low | Medium | Low | Pin task versions where the organisation supports it (Azure DevOps allows full semver on task refs) or enforce an organisation-level task allowlist; at minimum document reliance on the platform-managed versioning as an accepted posture. | S |
| SR-a5e0d19cf1 | New | Azure Pipelines CI | A08:2025, T1554 | pipeline-other | ci_principal | **Published orders-api artifact carries no integrity verification or attestation** | The Publish stage uploads the compiled output as the orders-api artifact with PublishBuildArtifacts@1 (azure-pipelines.yml:76-80) and no signing, digest computation, or attestation step; nothing downstream in this repository verifies it either — there is no deployment stage at all, so whatever consumes the artifact inherits integrity it cannot check. | `azure-pipelines.yml:76-80`, `azure-pipelines.yml:60-80` | Low | Medium | Low | Add a digest/signature step after publish (compute and store a SHA-256 of the artifact, or produce a provenance attestation) and require verification at whatever consumes the artifact — greenfield control, no existing pattern to extend. | M |
| SR-6832976d72 | New | OrdersApi.WebApi | A09:2025, R | missing-security-event-logging | tenant_user, other_tenant | **Cross-tenant data access leaves no attributable application-side audit record** | AuthMiddleware logs only authentication failures (path plus failure reason at src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:35-38); successful queries — including which principal selected which tenantId — are never recorded. Combined with the caller-controlled tenant discriminator, an actor reading other tenants' data produces no application-side trail linking principal to tenant or result. | `src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:35-38`, `src/OrdersApi.WebApi/Controllers/OrdersController.cs:32,43` | Medium | Low | Low | Extend the existing LogWarning call in AuthMiddleware (src/OrdersApi.WebApi/Middleware/AuthMiddleware.cs:35-38) and the controller actions to record the authenticated principal and the tenantId on successful reads — a small extension of the logging pattern already present. | S |
| SR-2da62119bd | New | OrdersApi.WebApi and OrdersApi.DataAccess | A03:2025, T1195.001 | unpinned-dependency-manifest | compromised_dependency | **NuGet dependencies are not lockfile-pinned or hash-verified at restore** | Both production projects declare floating PackageReference entries with plain version numbers (src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:11; src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13,16) and no packages.lock.json exists; the pipeline restore step (azure-pipelines.yml:38-44) runs without --locked-mode. A version string pins intent, not content — transitive resolution and any repackaged entry at the feeds is not checked, so the build silently accepts whatever the feeds serve for those versions. | `src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:11`, `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13-16`, `azure-pipelines.yml:38-44` | Low | Medium | Low | Generate packages.lock.json for each production csproj (RestorePackagesWithLockFile=true) and add --locked-mode to the restore step at azure-pipelines.yml:38-44 — the standard NuGet mechanism, extending the packageSourceMapping control already present in NuGet.Config. | S |

**`SR-319bfb98b9` — affected locations (2).** Rating driven by `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32`.

| Location | Data class | Operation |
|---|---|---|
| `src/OrdersApi.WebApi/Controllers/OrdersController.cs:29-32` | business-confidential | read |
| `src/OrdersApi.WebApi/Controllers/OrdersController.cs:41-43` | business-confidential | read |

**`SR-2da62119bd` — affected locations (2).** Rating driven by `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13-16`.

| Location | Data class | Operation |
|---|---|---|
| `src/OrdersApi.WebApi/OrdersApi.WebApi.csproj:11` | public | read |
| `src/OrdersApi.DataAccess/OrdersApi.DataAccess.csproj:13-16` | public | read |

### Components Assessed — No Findings

4 of 7 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| External OIDC authority | ordersapi__external-identity-provider |
| SQL Server orders database | ordersapi__data-store |
| internal-feed (Azure Artifacts) | ordersapi__external-package-feed |
| nuget.org feed | ordersapi__external-package-feed |

### Accepted and Suppressed Findings

None — no baseline triage decisions exist for this repository (first run; `baseline.json` absent).

### Resolved Since Last Review

Not applicable — first run, so there is no previous register to resolve findings against.

## Appendix

### Methodology

Static review driven by the security-architecture-review plugin (v1.1.0): mechanical repository scan (`scout_repo.py`), a merged Discovery + DFD pass (5 flows, 6 trust-boundary crossings, 1 tenancy negative test), six per-group threat-model passes over the subject-family checklist, and a consolidated QA pass. Frameworks applied with pinned versions: STRIDE per element (Microsoft STRIDE, stable, retrieved 2026-08-14); OWASP Top 10 for Web 2025 (review by 2027-02-14); OWASP API Security Top 10 2023 (review by 2027-02-14); MITRE ATT&CK Enterprise subset v19.2 (review by 2027-02-28). Git history scanned for secrets (1 commit, 22/22 patterns — `history-secrets.json`).

### Coverage and Limitations

- Repository is small enough for exhaustive adjudication — no sampled-mode cap applied; no candidate tail was dropped.
- Declared-only surfaces: the SQL Server store, OIDC authority, and both NuGet feeds are modelled as `declared_only` — their deployed configuration cannot be evidenced from the repository.
- The committed PAT's validity and feed scope could not be tested (live verification is forbidden); it is scored at the live-format liveness floor.
- No IaC, Dockerfile, compose, or deployment stage exists in the repository — hosting posture, TLS termination, and network isolation are platform assumptions, listed under Scope and Context.
- Whether the JWT issued by the OIDC authority carries a tenant claim is outside the repository; the caller-controlled-entitlement finding (SR-319bfb98b9) does not depend on that answer.

### Outstanding QA Defects

None recorded — pending the Step 6 QA gate run.

### Artefacts

- `security-review-20261005-23e42dd2.md` — this report
- `.work/findings.json` — machine-readable findings register (9 findings)
- `.work/arch-graph.json` — architecture graph (10 nodes, 6 added edges, 19 controls, 7 actors, 5 assets)
- `.work/discovery-manifest.json`, `.work/threat-model-manifest.json` — section manifests
- `.work/history-secrets.json` — git history secret scan (0 hits, complete)
- `.work/adjudication-check.json` — adjudication coverage check
