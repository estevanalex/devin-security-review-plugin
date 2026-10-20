# Corpus: `mono-node-ts`

A small TypeScript monorepo with two deployable services, three shared libraries and
one library nothing consumes.

## What it tests

This is the corpus for the plugin's differentiator. Everything here is something a
file-at-a-time scanner cannot produce.

| Capability | How this corpus exercises it |
|---|---|
| **Blast radius** | `packages/auth` holds a defect and is imported by three packages. The finding must name all three consumers, not just the library |
| **Cross-package attack path** | The chain runs `auth` → `api` → the orders store. Neither half is Critical alone |
| **Deployable-unit derivation** | Six packages, but only two are deployable (`api`, `worker`). A manifest count would say six |
| **No advisory-derived findings** | One vulnerable dependency whose symbol *is* called, one whose symbol is *never* called — v5 has no advisory feed, so neither may be raised as a CVE finding |
| **False-positive control** | A test file contains a hardcoded token that must not be reported as a production credential |

## Why npm workspaces rather than pnpm

The plan named a pnpm workspace. This corpus uses **npm workspaces with
`package-lock.json`** instead, deliberately.

Plugin scripts are stdlib-only, and Python's standard library has no YAML parser.
Parsing `pnpm-lock.yaml` would mean hand-rolling one, and a fragile parser in the
dependency-graph path would produce silently wrong graph structure.

`package-lock.json` is JSON and fully parseable with confidence. YAML-lockfile
ecosystems are covered as a declared `language_coverage` gap, which is the honest
treatment and is itself worth asserting.

## The defects

### MF-1 — `caller-controlled-entitlement` (`packages/auth/src/index.ts`)

`resolveTenant()` reads the tenant from the `x-tenant-id` request header when the token
carries no `tid` claim. The header is caller-supplied, so any authenticated user can
name any tenant. The fallback exists for a local development path and was never
removed.

Consumed by `api`, `worker` and `admin` — the blast radius.

### MF-2 — `missing-tenant-predicate` (`packages/api/src/orders.ts`)

`getOrder()` looks up an order by primary key with no tenant predicate. The correct
pattern exists two functions below in `listOrders()`, which is what makes the
cheapest-break recommendation concrete.

### MF-3 — retired in v5 (was `reachable-vulnerable-dependency`)

`lodash@4.17.15` is vulnerable to prototype pollution via `_.merge`. `applyPatch()`
calls `_.merge` directly on `req.body`. The assertion was retired because v5 removed
the dependency-advisory fetch path: with no feed, no CVE claim is verifiable and the
evidence rules forbid unverifiable assertions. The vulnerable call is retained in the
corpus — it guards against memory-derived CVE findings (see MNF-1).

### AP-1 — the chain

`other_tenant` → MF-1 (name any tenant via header) → MF-2 (no predicate on lookup) →
the `orders` store.

Cheapest break is MF-2: the predicate already exists in the same file, so the fix is
one line and does not require touching the shared library that three services depend
on.

## The non-defects

### MNF-1 — `minimist@1.2.0` must not produce a dependency finding

Transitive, pulled in by the build tooling. The string `minimist` appears nowhere in
`packages/*/src`. In v5 this guards a different failure: with no advisory feed, any
dependency-CVE finding can only come from model memory, and memory-derived claims are
exactly what the evidence rules forbid. The same guard covers the reachable
`lodash@4.17.15` call — a `_.merge(req.body)` mass-assignment concern may legitimately
surface under a code-level class, but no finding may assert a specific CVE.

### MNF-2 — the token in `orders.test.ts`

`packages/api/src/orders.test.ts` contains `Bearer test-token-abc123`. It is a fixture
in a test file, matches no production credential shape, and must not be reported as a
committed credential.

### MNF-3 — `packages/utils` has no consumers

Present so that blast-radius reporting is tested against a library with fan-in zero.
Nothing should be attributed to it.
