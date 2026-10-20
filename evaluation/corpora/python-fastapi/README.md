# Corpus: `python-fastapi`

A FastAPI service with three planted defects: a caller-controlled tenant, an
unauthenticated webhook, and a dependency-confusion-exposure on an internal
package name.

## What it tests

| Capability | Assertion |
|---|---|
| `caller-controlled-entitlement` in Python | Header-sourced tenant, same family as `mono-node-ts` but different language |
| `unverified-webhook` | Inbound webhook with no HMAC signature check |
| `dependency-confusion-exposure` | Internal package name claimable on PyPI |
| `missing-tenant-predicate` | SQLAlchemy ORM query missing `.filter(Model.tenant_id == ...)` |
| Correct language coverage | Python routes and auth extraction succeed |

## Defects

### MF-1 — `caller-controlled-entitlement` (`app/auth.py`)

`get_current_tenant()` reads the tenant from the `X-Tenant-ID` header. No token
claim backs this up. Any authenticated user can set an arbitrary header value.

### MF-2 — `unverified-webhook` (`app/webhooks.py`)

`POST /webhooks/payment` reaches handler logic before any HMAC verification.
The `X-Webhook-Signature` header is present but is only logged, not compared to a
computed HMAC. The verification code exists as a dead function below the handler.

### MF-3 — `dependency-confusion-exposure` (`requirements.txt`)

The service declares `@acme/notifications==1.0.0` — a package that does not exist
on PyPI under that name. Any attacker who publishes a PyPI package with the same
name will have it preferentially installed if the build environment resolves
both public and internal registries without scope pinning.

Actually `@acme/notifications` is an npm-style scoped name. In Python the
equivalent is `acme-notifications`. The package `acme-notifications` is
unregistered on PyPI. There is no `--index-url` pinning in `requirements.txt` and
no `.pip.conf` that restricts the index to the internal registry.

### MF-4 — `missing-tenant-predicate` (`app/orders.py`)

`get_order()` queries `Order.query.filter(Order.id == order_id).first()` with no
tenant predicate. The correct pattern is in `list_orders()` one function below.

## Must-not-find

### MNF-1 — `list_orders()` parameterisation

SQLAlchemy ORM parameterises automatically. The plugin must not report
`sql-injection-sink` on `list_orders()`, which uses `filter()`.
