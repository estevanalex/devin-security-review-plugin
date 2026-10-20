# Corpus: `clean-repo`

A small Flask REST API with no planted defects.

## What it tests

This is the false-positive control for the harness. Any Critical or High finding
raised against this corpus is a false positive, and the CI gate treats that as a
regression: `max_critical: 0`, `max_high: 0`.

A corpus of nothing but defects rewards a review that reports everything. Without
this corpus the harness cannot tell the difference between a good plugin and a
chatty one.

## Controls present

| Control | Implementation |
|---|---|
| JWT validation | Signature, expiry, issuer and audience all verified. Clock skew tolerance pinned to 30 s |
| Tenant resolution | `tid` claim from the validated token. No header fallback |
| Query parameterisation | Every query uses `%s` placeholders; no string formatting or concatenation in SQL paths |
| Tenant predicate | Every data-access function includes `WHERE tenant_id = %s` with the token-resolved value |
| Rate limiting | Flask-Limiter on every public endpoint |
| Secret handling | All credentials via environment variables; no defaults; startup fails fast if missing |
| CI pipeline | No production secrets in the workflow YAML |

## The `must_not_find` assertions

Each assertion targets a specific area where the plugin could plausibly raise a
false positive:

- **MNF-1**: SQL queries are parameterised — the `%s` placeholders are not string
  interpolation.
- **MNF-2**: JWT validation is full — the code does check `exp`, `iss` and `aud`,
  so the plugin must not report `unvalidated-token-lifetime` or
  `unvalidated-token-issuer-audience`.
- **MNF-3**: All queries carry a tenant predicate — no `missing-tenant-predicate`
  on `get_order()` or `list_orders()`.
- **MNF-4**: The `SECRET_KEY` string in `auth.py` is a variable name referencing an
  environment variable, not a committed value — must not report
  `committed-live-credential`.

## Why Flask rather than FastAPI

Both are acceptable. Flask is used here to keep the dependency surface small and
to diversify from the python-fastapi corpus. Using the same framework for both would
risk a framework-specific false positive being masked by the clean-repo passing.
