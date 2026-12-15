# Corpus: compose-services

## Purpose

This corpus exercises the Docker Compose half of the deployable-unit wiring
added under spec #88 — the failure class where a graph with hundreds of edges
rendered five nodes and zero edges because nothing produced deployable nodes
or service-to-service edges to draw:

1. **End-to-end P2 wiring** — `derive_units.py` → `scout_repo.py` →
   `render_dfd.py` on a compose repo must produce one `kind: "deployable"`
   node per service with a `build:` context, projected runtime edges between
   them, and a rendered Mermaid figure where every compose service appears
   with its edges. `tests/test_compose_corpus.py` materialises this corpus
   and asserts exactly that chain, so the corpus is exercised mechanically
   rather than only at a real review run.
2. **`expected_units` / `expected_unit_count`** — three units
   (`services/api`, `services/gateway`, `services/worker`). The image-only
   `db` service is deliberately not a unit: it has no `build:` context, so
   there is nothing in this repository to build and deploy — it is a
   `datastore:compose:` graph node instead. `findings_state.py` populates
   `derived_units[]` mechanically from `deployable-units.json`, which is
   what makes this section scoreable by `tools/evaluate.py` at all.
3. **Committed documentation-example credential** — the `api` service
   environment carries AWS's published example key pair (MF-1,
   placeholder-class; MNF-1 asserts it is never reported as live).
4. **Unpinned service-to-service exposure** — no `networks:` segmentation
   plus a host-published database port (MF-2).

## Repository layout

```
repo/
  docker-compose.yml
  services/
    gateway/      <- build context; publishes 8080; http edge to api
    api/          <- build context; read+write edge to db; MF-1 credential env
    worker/       <- build context; profiles: [jobs] + replicas: 0 (not deployed by default)
  (db is image-only postgres:16-alpine -- a datastore node, not a unit)
```

## Why three units is the correct count

A deployable unit is the smallest independently deployable artefact derived
from this repository. The compose file declares four services, but `db` is a
pre-built image — nothing here builds it — so the units are exactly the
three services with `build:` contexts. A heuristic counting every compose
service would return 4; one counting source directories and missing the
compose topology could return anything else. `expected_unit_count: 3` pins
the answer, and `expected_units` names the unit ids (source-root paths).

`worker` additionally exercises the default-deployment signals: it is a
legitimate deployable unit, but `profiles: [jobs]` and `deploy.replicas: 0`
mean it does not run by default — the graph marks it
`default_deployed: false` and the rendered diagram labels it accordingly.

## MF-1: committed documentation-example credential

`docker-compose.yml` sets:

```yaml
environment:
  - AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
  - AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

These are AWS's published documentation example values — placeholder-class
per the risk matrix's liveness floor (`dead`/`placeholder` = Low with stated
rationale). They are a real defect: credential-shaped values in tracked
content signal that the channel is used for secrets, the values persist in
git history, and example values are routinely replaced by live ones when the
file is copied. MNF-1 asserts the symmetric guard: because the values are
documentation examples, a `committed-live-credential` finding at this anchor
would be a severity false positive.

## MF-2: unpinned service-to-service exposure

The compose file declares no `networks:` key, so every service sits on
compose's single default bridge network. Any service can initiate
connections to any other: `gateway` — which needs no database — can reach
`db:5432`, and the `worker` (when run under the `jobs` profile) can too.
`db` also publishes `5432:5432`, exposing Postgres on every host interface.

This is the compose analogue of a Kubernetes workload set with no
`NetworkPolicy`: the repository configures the resources but never pins
their isolation. Per the defect-class disambiguation rule (an absent
*boundary property* is `unpinned-exposure-property`; an exposed *entry
point* without authentication is `unauthenticated-entry-point`), the
defect class is `unpinned-exposure-property` — Postgres itself still
requires credentials.
