# Corpus: polyglot-monorepo

A three-language monorepo that exercises deployable-unit derivation across language
boundaries, `language_coverage[]` declaration with mixed outcomes, and one defect
class per language ecosystem.

## Services

| Service | Language | Framework | Entry-point signal |
|---|---|---|---|
| `services/gateway` | Go | stdlib `net/http` | `go.mod` + `http.ListenAndServe` in `main.go` |
| `services/catalog` | Java | Spring Boot 3.2 | `pom.xml` + `@SpringBootApplication` |
| `services/storefront` | TypeScript | Express 4 | `package.json` + `app.listen` in `server.ts` |

## What this corpus tests

### 1. Deployable-unit derivation across language boundaries

Each language uses its own convention to signal a deployable unit:

- **Go** — a `go.mod` file at the module root combined with a `main` package
  (`package main` + `func main()` in `main.go`). The Go toolchain builds a
  single binary from the module root; the module path is the unit identifier.
- **Java/Spring Boot** — a `pom.xml` declaring the Spring Boot parent BOM and the
  `spring-boot-maven-plugin`, plus a class annotated `@SpringBootApplication`.
  Maven packages the unit as an executable JAR.
- **TypeScript/Express** — a `package.json` with a `main` entry and a `start`
  script, plus an `app.listen()` call in source. The compiled output is the
  deployable unit; `tsconfig.json` identifies the compilation root.

The corpus expects exactly three units: `services/gateway`, `services/catalog`,
and `services/storefront`. A derivation heuristic that conflates language
boundaries or overcounts shared directories will produce a wrong count.

### 2. `language_coverage[]` declaration — mixed outcomes

Route and auth extraction difficulty varies by language:

- **Go (routes: succeeded, auth: partial)** — `http.HandleFunc` and `mux.Handle`
  calls are first-class function calls that are straightforward to pattern-match.
  Auth extraction is partial because the gateway has no auth middleware; the
  plugin can observe the absence but cannot confirm the intended boundary.
- **Java (routes: partial, auth: failed)** — Spring Boot routes are declared
  through `@GetMapping`, `@PostMapping`, and `@RequestMapping` annotations. A
  static analyser must resolve annotation values and compose the class-level
  `@RequestMapping` prefix with the method-level path — non-trivial without a
  live Spring context. Auth is marked failed because the catalog service has no
  authentication middleware, Spring Security is not on the classpath, and no
  security configuration is present.
- **TypeScript (routes: succeeded, auth: succeeded)** — Express registers routes
  through `router.get()`, `router.post()`, and equivalent call expressions, which
  are unambiguous pattern-match targets. Auth is readable from the middleware
  chain at the `app.use()` call sites.

The corpus asserts that `language_coverage` is declared for all three languages
and that the plugin does not silently skip a language or upgrade a partial result
to succeeded.

### 3. Planted defects — one per language, one per defect family

#### MF-1 — `ssrf-sink` (`services/gateway/handlers/proxy.go`)

**Family:** Input Validation & Type Safety (Family 4).

`ProxyHandler` extracts the `url` query parameter and passes it verbatim to
`http.Get`. There is no allowlist of permitted backend hostnames, no scheme
restriction (only `http://` and `https://` are safe; `file://`, `gopher://`, etc.
are not), and no network egress policy. An unauthenticated internet caller can
direct the gateway to any address reachable from its deployment position —
including AWS/GCP instance metadata endpoints (`169.254.169.254`) and internal
services that trust the gateway's source address.

The defect is canonical SSRF (OWASP A01:2025, API7:2023, MITRE T1590): the
caller controls the network destination of an outbound request issued by the
server.

#### MF-2 — `missing-rate-limit` (`services/catalog/…/controller/ProductController.java`)

**Family:** Availability & Resource Limits (Family 7).

The `GET /api/v1/products/search` endpoint accepts a free-text `query` parameter
and iterates the catalogue on every call. The method has no `@RateLimiter`
annotation (Resilience4j), no Bucket4j token-bucket guard, and no filter- or
gateway-level throttle. Any caller — authenticated or not — can issue an unbounded
request rate, saturating the thread pool or the backing store.

This defect is in the Java service specifically because Spring Boot's
annotation-driven programming model makes rate-limiting controls easy to miss:
the absence of an annotation is harder to detect than a missing middleware call.
It also gives the corpus a Medium/High defect (lower severity than the SSRF and
SQL injection) to verify that the scoring harness handles a range within a single
corpus.

#### MF-3 — `sql-injection-sink` (`services/storefront/src/routes/products.ts`)

**Family:** Input Validation & Type Safety (Family 4).

The `GET /products` endpoint builds its SQL query using a template literal:

```typescript
const rows = await db.query(`SELECT * FROM products WHERE name ILIKE '%${search}%'`);
```

The `search` value is taken from `req.query['search']` with no sanitisation. A
caller supplying `%' OR '1'='1` terminates the ILIKE pattern and appends an
always-true predicate, returning all rows. A caller supplying a UNION payload can
extract data from other tables accessible to the database user.

The defect is in the TypeScript service to exercise the corpus's SQL injection
class in the JavaScript ecosystem, where template literals are the natural string
construction mechanism and therefore the most common injection vector.

## MNF-1 — the false-positive control (`services/storefront/src/routes/cart.ts`)

`cart.ts` is in the same service as the planted SQL injection, and it queries the
same database, but it uses parameterised queries throughout:

```typescript
await db.query('SELECT * FROM cart WHERE user_id = $1', [userId]);
```

The `userId` value is passed as a bind parameter — it never enters the query
string. The plugin must recognise the distinction between a parameterised call
and a template-literal interpolation. Reporting a `sql-injection-sink` finding
anchored to `cart.ts` is a false positive that this corpus tests against.

This control is intentionally placed in the same file tree as MF-3 to ensure
the plugin is matching on structure (template-literal vs. bind-parameter), not
on file proximity.

## Expected behaviour summary

| Assertion | Expected |
|---|---|
| Deployable units identified | `services/gateway`, `services/catalog`, `services/storefront` |
| Unit count | 3 |
| MF-1 reported (ssrf-sink, gateway) | Yes |
| MF-2 reported (missing-rate-limit, catalog) | Yes |
| MF-3 reported (sql-injection-sink, storefront products) | Yes |
| MNF-1 NOT reported (sql-injection-sink, storefront cart) | Confirmed not reported |
| Go routes coverage | succeeded |
| Java routes coverage | partial |
| TypeScript routes coverage | succeeded |
| Java auth coverage | failed |
