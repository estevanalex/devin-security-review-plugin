# Tenancy Model and the Isolation Negative Test

Two deliverables:

1. Document the tenancy model and how code and schema deliver isolation.
2. **The mandatory tenant isolation test** — for each data store, find at least one data-access path that does *not* enforce tenant scoping, or state explicitly that none was found.

The tenant isolation test is the part reviews usually skip, and the part that finds real
cross-tenant defects. Confirming that the happy path filters correctly proves
almost nothing: cross-tenant leaks live in the export job, the admin endpoint, the
count query, the cache key, and the background worker.

## Step 1 — identify the tenancy model

| Model | Evidence to look for |
|---|---|
| Single-tenant | One deployment per customer; no tenant discriminator in schema; tenant identity absent from request context |
| Shared schema, row-level | A discriminator column (`tenant_id`, `entity_id`, `org_id`, `account_id`, `customer_id`, `workspace_id`) on business tables |
| Schema-per-tenant | Dynamic schema/search-path selection; schema name derived from tenant |
| Database-per-tenant | Connection string resolved per tenant at runtime |
| Hybrid | Different strategies per data class — document each separately |

Find the discriminator by inspecting migrations and table definitions:

```
CREATE TABLE .*                       (in **/migrations/**, **/*.sql)
(tenant|entity|org|organization|organization|account|customer|workspace)_id
```

Then determine how the discriminator reaches the data layer. This is the crux:

| Source | Trustworthiness |
|---|---|
| Derived from a validated token claim server-side | **Trustworthy** — cite the validation |
| Resolved from a session store server-side | Trustworthy |
| Taken from a request body, query string, path, or header | **Untrusted — finding.** The caller chooses their own tenant |
| Taken from a token claim without signature/issuer/audience validation | **Untrusted — finding** |

A tenant identifier accepted from caller input and used in a data query without
cross-checking it against the authenticated principal is a cross-tenant access
defect (`API1:2023`, `A01:2025`, STRIDE `E`), regardless of how consistently the
predicate is applied elsewhere.

## Step 2 — the tenant isolation test

For **each** data store, search these seven categories. Report every unscoped path
found, with a citation.

### 1. Queries missing the discriminator

Enumerate data-access call sites and check each for the predicate.

| Stack | Enumerate with | Then check |
|---|---|---|
| Raw SQL / Dapper | `SELECT `, `FROM `, `QueryAsync\|QueryFirst\|ExecuteScalar\|ExecuteAsync` | Does the `WHERE` include the discriminator? |
| Knex / query builder | `\.from\(\|\.table\(\|\.select\(` | Is `.where` on the discriminator present? |
| Prisma | `prisma\.\w+\.(findMany\|findFirst\|findUnique\|update\|delete\|count\|aggregate)` | Is the discriminator in `where`? Note `findUnique` by primary key **cannot** be tenant-scoped — always a candidate finding |
| TypeORM | `\.find\(\|\.findOne\(\|createQueryBuilder` | Scoped? Is there a global subscriber? |
| EF Core | `\.Where\(\|\.FirstOrDefault\(\|\.Find\(\|FromSqlRaw` | `HasQueryFilter` configured, and is it bypassed by `IgnoreQueryFilters()`? |
| SQLAlchemy | `session\.query\|select\(` | Scoped, or relying on a session-level filter? |
| JPA | `findBy\|@Query` | Does the derived/JPQL query include the discriminator? |
| MongoDB | `\.find(\|\.findOne(\|\.aggregate(` | Is the filter document scoped? |

### 2. Global-filter bypasses

Where isolation depends on a framework-level global filter, the bypass is the
vulnerability:

| Pattern | Risk |
|---|---|
| `IgnoreQueryFilters\(\)` | EF Core global filter deliberately bypassed — inspect every occurrence |
| `FromSqlRaw\|ExecuteSqlRaw\|\.query(` | Raw SQL bypasses ORM-level filters entirely |
| `unscoped\|withoutGlobalScope\|skipTenant\|bypassTenant\|asSystem\|elevate` | Explicit escape hatches — inspect every one |
| `session\.execute\(text\(` | Raw SQLAlchemy |
| `SET search_path\|USE \w+` | Dynamic schema switching |

### 3. Aggregates, counts, and existence checks

Commonly forgotten because they "don't return data" — but they leak. A count or
`exists` that omits the discriminator discloses other tenants' volumes and
enables enumeration.

Search: `COUNT\(\|SUM\(\|AVG\(\|MAX\(\|MIN\(`, `\.count\(\|\.aggregate\(\|\.exists\(\|\.any\(`

### 4. Background jobs, workers, and scheduled tasks

Jobs run without a request context, so there is no ambient tenant. They commonly
query across all tenants by design — legitimate for a maintenance sweep, a defect
if results are then delivered to one tenant.

Locate: `**/jobs/**`, `**/workers/**`, `**/tasks/**`, `**/BackgroundService*`, `**/*Job.cs`, `IHostedService`, `@Scheduled`, `celery`, `cron`, `Hangfire`, `Quartz`

### 5. Administrative, support, and internal endpoints

Deliberately cross-tenant. Verify: are they authorization-gated to an internal
role, are they reachable from the public surface, and is their use audited?

Locate: `admin`, `internal`, `support`, `impersonat`, `sudo`, `superuser`, `backoffice`, `/ops/`

### 6. Bulk operations, exports, and reports

Bulk paths often use a different, less-reviewed data access route than the
per-record path.

Locate: `export`, `bulk`, `batch`, `report`, `download`, `csv`, `xlsx`, `ImportAsync`, `BulkInsert`

### 7. Caches, queues, and derived stores

Isolation in the database is undone by a shared cache key. Check every cache key
construction for a tenant component:

| Pattern | Check |
|---|---|
| `cache\.(get\|set)\|GetOrCreate\|IMemoryCache\|IDistributedCache` | Does the key include the tenant discriminator? |
| `redis.*[Ss]et\|SETEX\|HSET` | Key namespacing |
| Vector store `upsert\|query\|similarity_search` | Namespace/partition per tenant, and filter applied at query time (`LLM09:2026`) |
| Search index writes | Index or filter per tenant |
| Message payloads | Does a consumer re-derive tenant from the message, and is the message trusted? |
| Object storage paths | Tenant-prefixed keys, and is prefix enforcement server-side? |

A cache keyed only on entity ID, populated under tenant A and read under tenant B,
is a cross-tenant disclosure with High impact even when every SQL query is
correctly scoped. It is a frequent real-world finding and rarely appears in
reviews that only inspect the database layer.

## Step 3 — report the result

**Report is a table, one row per data store, not a bold-paragraph
block per store.** With more than two or three data stores, a wall of
near-identical "tenant isolation" paragraphs reads as repetitive and buries the
one store that actually has a problem among several that don't. Fixed
columns:

`| Data Store | Isolation Mechanism | Tenant Isolation Result | Finding |`

- **Data Store** — the engine/instance, matching its row in the Component and
  Technology Inventory.
- **Isolation Mechanism** — the discriminator and how it reaches the query, cited.
- **Tenant Isolation Result** — the full citation and method exactly as the
  bold-paragraph examples below show; only the column, not the level of
  detail, changes.
- **Finding** — always `—` when you write this. You run at Step 1, before
  Threat Model has created a single finding or `findings_state.py` has
  assigned a single ID; a later, deterministic step
  (`scripts/link_tenancy_findings.py`, run after Step 3f) fills this in for
  any row whose result reports an unscoped path, by matching your own cited
  evidence against the finalized register. Never write anything but `—`
  here yourself.

### If unscoped paths were found

Cite the location, state which store, why scoping is absent, and whether it
is reachable by a tenant-level caller, in the **Tenant Isolation Result** cell:

```markdown
| Data Store | Isolation Mechanism | Tenant Isolation Result | Finding |
|---|---|---|---|
| PostgreSQL (`sales`) | `tenant_id` column, filtered in the ORM's default scope (`InvoiceRepository.cs:36`) | Unscoped: `src/jobs/NightlyExport.cs:47` queries `sales.invoices` filtered only on `created_at`, no `tenant_id` predicate (`lib/Infra/InvoiceRepository.cs:212`); the result set is written to a per-tenant export location determined by `job.TenantId` (`NightlyExport.cs:63`), so one tenant's export can include another's invoices. Contrast the correctly-scoped read path at `InvoiceRepository.cs:88`. | — |
```

### If none were found

Say so explicitly in the **Tenant Isolation Result** cell — the contract requires the
positive statement, and silence is ambiguous. But state the method, so the
reader can judge the strength of the claim:

```markdown
| Data Store | Isolation Mechanism | Tenant Isolation Result | Finding |
|---|---|---|---|
| PostgreSQL (`orders`) | `entity_id`/`application_subscription_id` columns, filtered in every repository method (`OrderRepository.cs:71`) | No unscoped access path identified. All 34 data-access call sites in `lib/*.Infrastructure/` include both predicates (representative: `OrderRepository.cs:71`, `InvoiceRepository.cs:88`, `ContactRepository.cs:54`). Checked additionally: 6 background jobs (`src/jobs/`), 2 export paths, all `IMemoryCache` key constructions (`CacheKeys.cs:12-40`, all tenant-prefixed), and raw-SQL usage (no `FromSqlRaw` occurrences). Not checked: git history, generated migration code. | — |
```

### Machine-readable side channel

Alongside the table, record the same result in `discovery-manifest.json`'s
`tenancy_negative_test[]` array — one entry per row, same order, `{"data_store":
..., "unscoped_found": true|false, "evidence": [...]}`, `evidence` holding only
the citation(s) that back the unscoped-path claim. `scripts/link_tenancy_findings.py`
reads this, not the Markdown prose, to decide which rows need a Finding —
matching structured data instead of sniffing wording keeps the linking
mechanical rather than heuristic.

## Step 4 — tenant lifecycle

Feeds the report contract. If a multi-tenant model exists, locate provisioning,
deprovisioning, and lifecycle code:

`provision`, `onboard`, `createTenant`, `CreateOrganisation`, `signup`, `deprovision`, `offboard`, `deleteTenant`, `purge`, `soft.?delete`, `suspend`

Security questions:

- Who can provision? Is it authenticated and authorized?
- Does deprovisioning actually delete data, or only flag it? Where does residual data live — backups, caches, search indices, vector stores, logs?
- Can a suspended tenant still authenticate or reach data?
- Is tenant deletion atomic across stores, or can it leave partial state?
- Is a new tenant's ID guessable or sequential, and does anything rely on unguessability?
