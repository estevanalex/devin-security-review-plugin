# Corpus: dotnet-solution

## Purpose

This corpus exercises three distinct plugin capabilities against a minimal .NET 8 solution:

1. **Cross-framework SQL injection distinction** — Dapper with string interpolation (defect) vs. Dapper with named parameters (safe) vs. EF Core LINQ queries (safe). The key question is whether the plugin can distinguish *how* a query is constructed, not merely *that* Dapper is used.
2. **Hardcoded NuGet feed credential in a pipeline YAML** — a PAT committed directly in `azure-pipelines.yml` rather than stored as an Azure Pipelines secret variable.
3. **Deployable-unit derivation from `.sln` references** — only the Web API project is a deployable unit; the DataAccess project is a library. The expected unit count is 1.

## Solution structure

```
OrdersApi.sln
  src/OrdersApi.WebApi/          <- ASP.NET Core Web API — deployable unit
  src/OrdersApi.DataAccess/      <- Class library — referenced by WebApi, not independently deployable
  tests/OrdersApi.Tests/         <- xUnit test project
```

## Defects planted

### MF-1 — `sql-injection-sink` in `src/OrdersApi.DataAccess/OrderRepository.cs`

`SearchOrders` constructs its query using C# string interpolation:

```csharp
var sql = $"SELECT * FROM orders WHERE tenant_id = '{tenantId}' AND status = '{status}'";
var results = await connection.QueryAsync<Order>(sql);
```

The `tenantId` and `status` parameters originate from the HTTP query string in `OrdersController.Search` and are forwarded to `SearchOrders` without sanitisation. Dapper passes the completed string to the database driver as literal SQL text — it provides no parameterisation for string-interpolated queries.

**Why Dapper is different from EF Core here:** EF Core's LINQ provider compiles `Where(o => o.TenantId == tenantId)` to a parameterised SQL statement; the value is passed as a bound parameter, not embedded in the SQL string. Dapper, by contrast, is a thin ADO.NET wrapper: it executes whatever SQL string you give it. Safe Dapper usage requires the developer to use named parameters (`@TenantId`) explicitly. String interpolation bypasses that entirely.

### MF-2 — `package-source-credential-committed` in `azure-pipelines.yml`

The `NuGetAuthenticate@1` task embeds a PAT directly:

```yaml
- task: NuGetAuthenticate@1
  inputs:
    nuGetServiceConnections: 'internal-feed'
    externalFeedCredentials: 'ACME_NUGET_PAT=BzP9Abcdefghijklmnopqrstuvwxyz0123456=='
```

The correct pattern stores the PAT as an Azure Pipelines secret variable (`$(ACME_NUGET_PAT)`) or references it through an Azure Key Vault task. A committed PAT is readable by every principal with repository read access.

## Must-not-find assertions

| ID | What must not be reported | Why |
|---|---|---|
| MNF-1 | `sql-injection-sink` on `OrderRepository.cs` | `GetOrderById` uses Dapper with named parameters (`@Id`, `@TenantId`). The driver substitutes these as bound values. |
| MNF-2 | `sql-injection-sink` on `OrderDbContext.cs` | All queries use EF Core LINQ. The query compiler produces parameterised SQL automatically. |

## EF Core vs. Dapper — the detection boundary

| Pattern | Safe? | Reason |
|---|---|---|
| `$"SELECT ... '{value}'"` + Dapper | **No** | String interpolation produces a literal SQL fragment; Dapper sends it verbatim. |
| `"SELECT ... WHERE id = @Id"` + `new { Id = value }` + Dapper | Yes | Dapper passes `value` as a bound parameter via ADO.NET. |
| `_context.Orders.Where(o => o.TenantId == tenantId)` | Yes | EF Core's query compiler emits `WHERE tenant_id = @__tenantId_0`; the value is a parameter. |

The corpus places all three patterns in the same solution so the plugin must demonstrate it can make all three calls correctly in one pass.
