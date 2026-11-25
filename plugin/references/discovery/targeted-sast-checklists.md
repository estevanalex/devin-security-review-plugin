# Targeted defect checklists — discovery deep sweep

Per-bug-class checklists for the Step 7 security-control deep sweep. The
taxonomy (`security-control-taxonomy.md`) says *which control families*
to examine; this file says *what to look for inside the files that
implement them*. Apply each checklist to the file classes it names,
keyed off `repo-index.json` categories, `repo-facts.json` flags, and
`hygiene-facts.json` signals — then widen when a pattern repeats.

Every item produces a `security_finding_candidates` entry only after
`read` confirms the mechanism against source. A checklist item that was
searched and cleared still counts as coverage — record the search
method. These are reasoning aids, not a claim that any listed defect
exists; confidence labels (`confirmed` / `inferred` /
`needs_verification`) carry the honesty burden as usual.

`hygiene-facts.json` risk facts are *seeds*: each cites a file+line that
mechanically matched a pattern. Read the cited source before
promoting — a `candidate`-confidence fact in particular may have its
control registered in a sibling file (shared middleware, edge proxy,
platform layer).

## 1. Authentication, session and token flows

Apply to files matching `auth|login|signin|session|token|oauth|oidc|
credential|password|reset|verify|callback` in path or route literals,
plus anything `repo-facts`/`hygiene-facts` flagged.

- **State/nonce lifecycle including abandonment.** Where a flow stores
  pending state (OIDC `state`, PKCE verifier, invite/reset tickets,
  CSRF nonces, magic-link tokens, WebAuthn challenges) in a Map/Set/
  cache/table: is the entry deleted on *every* terminal path — success,
  error, timeout — or only on success? Entries written per
  unauthenticated request with no TTL/eviction/sweep are
  `unbounded-state-growth` candidates (the stateStore-no-expiry class).
- **Token handling at rest.** Session ids, reset tokens, API keys:
  stored hashed (salted/peppered) or plaintext? Tokens embedded in URLs
  (`?token=`) leak via logs, referer headers and browser history.
- **Timing equalisation.** Credential comparison via `==`/`===` or
  non-constant-time lookup vs `crypto.timingSafeEqual`/`hmac.compare`.
- **Throttling granularity.** Rate limit keyed per-IP only vs also
  per-account — credential stuffing survives per-IP limits behind
  rotating proxies; check whether the limiter counts failed attempts
  per identity, not just per source.
- **Redirect/return-target validation.** `returnTo`, `redirect_uri`,
  `next`, `state`-carried URLs: allowlist of hosts/schemes, rejection
  of `//evil.com`, backslash and encoded variants, open-redirect via
  `@`/userinfo tricks.
- **Issuer/audience/lifetime validation.** JWT/OIDC validation: are
  `iss`, `aud`, `exp`, `nbf` all checked? Is `alg` pinned (no `none`,
  no algorithm confusion RS256→HS256)? Is the JWKS/issuer URL itself
  validated (scheme allowlist, no `http://` for production issuers)?
- **Session fixation/rotation.** Is the session id rotated on
  privilege change (login, role change, MFA completion)? Are cookies
  `Secure`/`HttpOnly`/`SameSite` set?
- **Atomic single-use and sibling revocation.** Reset/invite/magic-link
  tokens: is the validity check and the consume/invalidation one atomic
  operation (a transaction or single conditional write), or a
  read-check-then-write that a parallel request can replay through? A
  credential mechanism *existing* alongside a consume step is not proof
  the pair is atomic. And on credential change (password reset, key
  rotation, MFA change): are the user's *other* live sessions/tokens
  revoked, or only the initiating one?

## 2. Egress and SSRF surfaces

Apply to URL validators, webhook/probe dispatchers, image/URL fetchers,
`fetch`/`axios`/`request`/`got`/`urllib`/`httpx`/`requests` call sites,
redirect followers, and anything `repo-facts` flags as outbound.

- **Resolution-then-connect gap.** Does the code resolve a hostname to
  an IP, validate it against a blocklist/allowlist, then connect — or
  does it pass the hostname to the HTTP client (which re-resolves,
  enabling DNS-rebinding TOCTOU)?
- **Post-redirect revalidation.** Are redirect targets re-checked
  against the same policy, or trusted after the first hop?
- **Scheme and credential binding.** When credentials/tokens are
  attached, is the scheme restricted to `https:` (or `wss:`)? Does the
  allowlist cover userinfo tricks (`https://allowed.com@evil.com`)?
- **Destination allowlist completeness.** Is the allowlist enforced on
  the *resolved* destination including IP literals, IPv6, decimal/octal
  IP encodings, and alternate DNS names (nip.io, sslip.io)? Test every
  canonical form the resolver accepts: IPv6 transition prefixes
  (IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`),
  hex/octal/decimal and trailing-dot IP literals (`0x7f.1`, `0177.0.0.1`,
  `2130706433`, `localhost.`), and IDNA/punycode hostnames. A guard that
  compares only the *written* form is the name-vs-address blind spot —
  it passes the test inputs it was written for and fails the ones the
  underlying resolver happily accepts.
- **Response handling.** Is the fetched content size-bounded before
  parsing? Are content types enforced? Is fetched markup/script ever
  rendered or executed?

## 3. Secret-handling paths

Apply to credential stores, vault/secret-manager clients, config
loaders, loggers, error handlers, run/artifact persistence, and anything
near `secret|credential|token|key|password|env` in path.

- **Masking before storage/logging.** Are secrets masked *before* the
  value reaches a log line, error object, persisted run record, or
  telemetry payload? Check `error.message`/`err.stack`/`String(err)`
  sinks — many SDKs embed request headers or config in messages.
- **Scope of indirection.** Where a secret is fetched (vault, env,
  parameter store): is the fetched value held only as long as needed,
  and does it ever flow into a broader-scope object (shared config
  struct, container env inherited by sibling services — the
  `env_file:`/resolver-chain class)?
- **Rotation and revocation hooks.** Is there a path to rotate without
  redeploy, and does revocation actually invalidate cached copies?
- **Placeholder vs live.** Committed `.env.example`/compose defaults:
  `hygiene-facts` `weak-default-secret`/`insecure-mode-default` facts
  flag assignable literals — confirm whether the value is a real
  deployable credential or an obvious template before candidating.

## 4. State, lifecycle and resource bounds

Apply to caches, queues, session stores, in-memory maps in request
paths, pagination loops, retry/fan-out logic, and anything flagged by
`hygiene-facts` `bounded_state`/`framework_hardening` signals.

- **Bounded state.** Every `new Map()`/`new Set()`/cache in a
  request-reachable path: is there a TTL, max-size, eviction, sweep,
  or `dispose`? A store written per unauthenticated request with no
  expiry is `unbounded-state-growth` even if "small" per entry.
- **Message/request size limits.** Websocket `maxPayload`, HTTP body
  limits (`bodyLimit`, `limit:`), message-bus frame caps, file-upload
  caps: check the *registration options*, not just the handler — the
  framework default may be far larger than intended (ws: 100 MiB).
- **Timeouts and retries.** Every outbound call, lock acquisition,
  queue consumer and DB query: is there a timeout? Is retry bounded
  (count + backoff + jitter)? Can a retry storm amplify?
- **Fan-out and pagination.** Loops over caller-controlled collections:
  is the iteration count bounded? Does pagination cap page size and
  total pages? Is there a max on concurrent sub-requests?
- **Queue/worker bounds.** Queue depth limits, consumer concurrency
  caps, dead-letter handling, backpressure on producers.

## 5. Deployment and config plane

Apply to Dockerfiles, compose files, Caddy/nginx/ingress configs, k8s
manifests, helm values, `.env.example`, and `hygiene-facts`
`container_build`/`compose_config`/`env_hygiene` signals.

- **Secret propagation.** `env_file:` in compose, `ENV`/`ARG` in
  Dockerfiles, `environment:`/`envFrom` in k8s: which secrets reach
  which containers, and can a lower-trust container inherit
  higher-trust credentials (the whole-`.env`-into-agent class)?
- **Image and base pinning.** `FROM` digest vs tag; base images from
  unexpected registries; `USER` directive present and non-root.
- **Build-time secret leakage.** `COPY`/`ADD` of `.env`/key material
  into image layers; `ARG` values that persist in image metadata;
  multi-stage builds that copy secrets into the final stage.
- **Ingress exposure.** Published ports, ingress rules, internal-only
  services accidentally exposed (metrics endpoints, admin UIs, debug
  ports); TLS termination and HSTS at the edge.
- **Dead or drifted config.** `dead-env-var` facts: a variable
  declared but unreferenced may be dead config *or* consumed
  implicitly by a framework — verify before reporting; a referenced
  variable absent from deployment manifests is the inverse drift.

## 6. CI/CD supply chain

Apply to workflow files, Jenkinsfile, cloudbuild, Makefile/CI scripts —
seeded by `hygiene-facts` `ci_supply_chain` signals.

- **Mutable references.** `uses:`/`FROM`-in-CI/image refs pinned to
  SHA/digest vs mutable tags; local `./` actions vs remote.
- **Token and secret scope.** `permissions:` blocks present and
  minimal; `secrets: inherit` on reusable workflows; secrets exposed
  to steps that run untrusted-code-adjacent commands (PR checkout +
  build in the same job).
- **Privileged triggers.** `pull_request_target`, `workflow_run`,
  `issue_comment`-driven deploys: does untrusted input reach a job
  holding production secrets or write credentials?
- **Install-time execution.** Package installs in CI without
  lockfile enforcement (`--frozen-lockfile`/`--immutable`/
  `--require-hashes`); lifecycle-script controls (`onlyBuilt
  Dependencies`, `ignore-scripts`) absent where the ecosystem supports
  them.
- **Audit posture.** Is any dependency-audit command present in CI
  (control fact), and does anything gate merges/releases on it?

## 7. Framework registration hardening

Apply to server bootstrap files (`app.ts`, `server.ts`, `main.*`,
`Program.cs`, `manage.py`, `wsgi/asgi` entrypoints) and route/middleware
registration sites — seeded by `hygiene-facts`
`framework_hardening` signals.

- **Per-registration options, not per-handler code.** Size limits,
  timeouts and parser options live in the *registration call*, not the
  handler: `app.register(websocket, { maxPayload })`,
  `Fastify({ bodyLimit })`, `express.json({ limit })`, Koa `bodyParser`
  options, Nest `rawBody`/payload limits.
- **Security headers.** helmet/CSP/HSTS/frame-options/permissions-
  policy: registered globally or only on some routers? Edge-set vs
  app-set — if neither, that's a candidate.
- **CORS.** `origin: true`/wildcard combined with `credentials: true`
  is the dangerous pair; explicit origin lists with credentials are
  fine. Check preflight handling and `Access-Control-Allow-*` headers
  set manually.
- **Rate limiting on auth surfaces.** Limiters registered on login/
  register/reset/token routes — and whether the limiter is keyed per-IP
  only (see §1 throttling granularity).
- **Error surface.** Global error handlers that return stack traces or
  internal messages in production mode; `NODE_ENV`-gated verbosity.

## 8. Generic defect shapes

These shapes recur across families — apply them to any internet-facing
or data-touching code the earlier checklists routed you to, and record
each as a `sweep_disposition` family outcome (`hits` / `none` /
`not-swept`), not just when something is found.

- **Check-then-act (TOCTOU).** A read validates a predicate (balance,
  ownership, token validity, quota, inventory) and a *separate* later
  write consumes it without re-asserting the predicate — between the two,
  the state can change. Look for: `find`/`get` → condition → `save`/
  `update` sequences in auth, billing, inventory, and token-redemption
  paths, where no transaction, conditional update, or optimistic-lock
  re-check spans both. A check outside the transaction does not hold.
- **Cast-only boundaries.** An inbound payload assigned to a typed shape
  with no validation — `req.body as T`, `as { ... }` in TypeScript,
  `[FromBody]` model binding with no validation attributes,
  `JsonSerializer.Deserialize<T>` / `json.Unmarshal` / `JSON.parse`
  followed by direct use with no schema or validator call. Validation
  *presence* and validation *strictness* are separate checks — a handler
  with no schema is a different defect from one whose schema strips
  unknown fields silently; check both axes on every boundary.
- **Prefix/suffix/shape matching.** A boundary decision based on
  `startsWith`/`endsWith`/`includes`/regex-shape of a path, hostname, or
  identifier (`boundary-control-bypassable-by-path-shape`) — test the
  encoded, absolute-vs-relative, and transition-prefix forms the
  resolver accepts.
- **Default-permit lookups.** `MAP[key] ?? allow`, `get(key) or True`,
  a missing entry falling through to the permissive branch — the
  allowlist that defaults to allow on an unknown key is a default-deny
  violation wearing an allowlist's clothes.
- **Unbounded accumulation on unauthenticated paths.** Stores, logs,
  queues, or recipient lists that grow per anonymous request
  (`unbounded-state-growth`) — see §4 for the bounds checks.
- **Secrets in URL/log fields.** Tokens, keys, or credentials in
  `redirect` targets, query strings, logged request lines, or error
  messages — URLs are logged by proxies, stored in history, and sent as
  referrers.
- **Deprecated bypass paths.** A commented-out/deprecated code path,
  feature flag, `legacy`/`old`/`v1` route, or `if (backwardCompat)`
  branch that still executes the sensitive operation with the old —
  weaker — check. Deprecation is a label, not a removal.

## Cross-cutting rules for all checklists

- A `hygiene-facts` risk fact is a *lead*, not a finding: read the cited
  file, then widen to peer modules if the pattern repeats (peer sweep
  obligation applies — state lower-bound scope if peers unchecked).
- Control facts (`polarity: "control"`) are coverage evidence — cite
  them as mitigations, never as proof of safety.
- Never claim interprocedural reachability you did not trace; "no
  rate-limit keyword in this file" is a candidate until the middleware
  chain is checked.
- Framework defaults are version-dependent: when a default matters
  (ws `maxPayload` = 100 MiB, body-parser `limit` = 100kb), state the
  version you assumed or mark `needs_verification`.
