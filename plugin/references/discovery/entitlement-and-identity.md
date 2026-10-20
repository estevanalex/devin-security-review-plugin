# Entitlement and Identity Wiring

Detection patterns for **who the system trusts, and how that trust is established**
— when the entitlement is declared in one place and enforced in another.

Companion to `deployment-and-config-plane.md`. That file resolves whether a control
is switched on; this one checks whether the identities and permissions the control
depends on are coherent. Both are static reads of declarative artefacts: no SAST,
no SCA, no DAST, no live environment access.

## Why the mismatch matters

An entitlement is almost never expressed in one file. A policy name lives in code, a
role name in an identity provider, a scope string in a pipeline variable, a group ID
in configuration. Nothing checks that they agree, so the two failure directions are
both invisible to a compiler and to a test suite:

| Direction | Effect |
|---|---|
| Code enforces a policy or scope that nothing grants | The path is unreachable, or falls back to a weaker check. Often a dead control that reads as protection |
| Configuration grants a role, scope or claim that no code checks | An entitlement handed out with no consumer. Nobody notices it is over-broad, and it widens the blast radius of any credential compromise |

Reviews miss these because each half looks correct in isolation.

## Class 3 — declared vs enforced entitlements

### Step 1: harvest both sides

Collect every entitlement token from **code**:

| Pattern | Yields |
|---|---|
| `[Authorize(Policy = "...")]`, `RequireClaim(`, `AddPolicy("...`, `RequireRole(` | .NET policy and role names |
| `@PreAuthorize("hasRole('...')")`, `@Secured`, `@RolesAllowed` | Java/Spring roles |
| `@Roles(`, `canActivate`, `CaslAbility`, `defineAbility` | Node/Angular guards |
| `permission_required`, `has_perm`, `@requires_scope` | Python decorators |
| `scope ==`, `scopes.includes(`, `"scp"`, `"roles"`, `"groups"` claim reads | Raw claim inspection |
| `if (user.role ===`, `role != "admin"` | Ad-hoc string comparison — also a finding in its own right |

Then every entitlement token from **declarations**:

| Location | Yields |
|---|---|
| App config (`appsettings*.json`, `application*.yml`, `.env*`) | Allowed scopes, admin group IDs, tenant allowlists, audience values |
| IaC identity resources | App roles, role assignments, scope definitions, policy bindings |
| Pipeline variables and templates | Scope strings, audience values, service-connection identities |
| Kubernetes RBAC (`Role`, `ClusterRole`, `RoleBinding`, `ServiceAccount`) | Verbs and resources granted to a workload |
| IdP manifests committed to the repo (app registration exports, `*.app.json`) | Declared roles and consent scopes |

### Step 2: reconcile, and report both directions

Produce a table. Every row needs a citation on each side it exists.

```markdown
| Entitlement | Enforced in code | Declared in config/IaC | Verdict |
|---|---|---|---|
| `AdeAdmin` policy | `Controllers/AdminController.cs:22` | not found | **Enforced, never granted** — unreachable or falls through |
| `Cim:AllowedAdminScopes` | `Auth/ScopeCheck.cs:41` | `appsettings.Production.json:18` (empty) | **Granted empty** — see fail-open, `deployment-and-config-plane.md` |
| `Reports.ReadAll` | not found | `infra/app-roles.bicep:31` | **Granted, never checked** — over-broad entitlement |
```

Three verdicts, and the wording matters:

- **Enforced, never granted.** Search the repository thoroughly first — the grant may be in an IdP the repository does not contain. If so this is a *platform assumption*, not a finding: state the role name and the question to ask. Only call it a defect when the repository is the source of truth for grants (K8s RBAC, IaC role assignments).
- **Granted, never checked.** A finding regardless of where the grant lives, because the repository shows an entitlement with no consumer. Rate on what the entitlement permits, not on the fact of the mismatch.
- **Name mismatch.** A near-miss between the two sides (`Reports.Read.All` vs `Reports.ReadAll`, casing differences, a renamed policy) is worth more attention than an absence: it usually means the check silently never matches.

### Step 3: check the comparison mechanism, not just the values

An entitlement check can be correct in name and wrong in implementation:

| Pattern | Problem |
|---|---|
| Case-sensitive comparison of a claim the IdP may emit in any case | Check silently fails to match |
| `Contains(` / `includes(` on a scope string rather than exact token match | `Reports.Read` matches `Reports.ReadAll`; prefix confusion grants more than intended |
| Splitting a space-delimited `scp` claim without trimming | Empty tokens, or a trailing token never matching |
| `Any(` over an empty allowlist treated as permit | Fail-open; cross-reference class 1 |
| First-match-wins over an ordered policy list | A permissive earlier entry shadows a restrictive later one |
| Role taken from a request header, body or query rather than the validated token | Caller-controlled entitlement — a direct `A01:2025` finding |

The last row is the highest-severity pattern in this file. Trace every entitlement
value back to a **validated token or platform-asserted identity**. If it can be
influenced by the caller, the check is decorative.

## Class 6 — identity and trust wiring

How the system proves who it is, and who it accepts.

### Inbound trust: token validation

For every token-accepting surface, record whether these are pinned, and cite each:

| Property | Absent or wrong means |
|---|---|
| Issuer / authority | Tokens from any issuer accepted — cross-tenant or foreign-directory access |
| Audience | A token minted for another application is accepted |
| Signing key source (JWKS URI, static key, certificate) | A static or shared key is a credential to manage; a missing JWKS pin allows key substitution |
| Signature validation flag | Frameworks expose switches that disable it; a disabled one is a critical finding |
| Lifetime / expiry validation | Replay of expired tokens |
| Clock skew tolerance | An unusually large tolerance widens replay |

Grep for the disabling switches explicitly — they are usually one line and easy to
miss: `ValidateIssuer = false`, `ValidateAudience = false`, `ValidateLifetime = false`,
`RequireSignedTokens = false`, `SignatureValidator = (t, p) => ...`,
`verify=False`, `jwt.decode(..., options={"verify_signature": False})`,
`InsecureSkipVerify`, `rejectUnauthorized: false`.

### Outbound and workload identity

| Mechanism | What to record |
|---|---|
| Managed / workload identity, IRSA | Which resources it can reach, and whether it is user-assigned or system-assigned. A single identity shared across services collapses their blast radii |
| Client secret or certificate | Where it comes from — vault, environment, literal. Cross-reference `secrets-patterns.md` |
| Service-to-service credential | Whether it is per-caller or one shared credential. A shared credential removes attribution from every audit log |
| Registry / artefact pull identity | Whether pull uses an identity or a stored credential |
| Mutual TLS | Whether the client certificate is verified, and against what trust anchor |

### Token exchange and proxy endpoints

A surface that accepts one credential and returns another is a trust hinge, and it
is a frequent source of privilege escalation. For each, record:

1. **What authenticates the exchange request.** An anonymous or weakly-authenticated token endpoint is a credential vending machine.
2. **Whether the returned credential is narrower than the presented one.** Exchanging a user token for a service credential with broader rights is escalation by design.
3. **Where the resulting credential is stored or logged.** Cross-reference the data-classification secondary-location sweep.
4. **Whether the caller can influence the audience, scope or target of the exchange.** Caller-chosen audience is the same defect class as caller-chosen role.

**Detect these by behaviour, not by path string.** Testing these patterns against a
real repository found zero trust hinges while the repository contained one, because
the route was composed from two attributes:

```csharp
[Route("api/auth")]         // class level
[AllowAnonymous]            // class level - easy to miss when grepping per method
public sealed class AuthController(...)
    [HttpPost("token")]     // method level
```

`/auth/token` never appears as a literal anywhere in the source. Two rules follow:

1. **Compose routes before matching paths.** Join the class-level prefix to the method-level segment — `[Route]` + `[HttpPost]`, `@RequestMapping` + `@PostMapping`, `app.use(prefix, router)` + `router.post`, blueprint prefixes in Flask, `APIRouter(prefix=)` in FastAPI. Never grep for a full path literal and conclude the endpoint does not exist.
2. **Check attributes at class level as well as method level.** A class-level `[AllowAnonymous]`, `@PermitAll` or router-level middleware bypass applies to every action inside it, and per-method greps miss it entirely. This is also the cheapest way to find a whole controller of unauthenticated endpoints.

Behavioural signals, which survive route composition:

| Signal | Indicates |
|---|---|
| Handler builds an outbound request to a URL that comes from configuration named `*token*`, `*auth*`, `*oauth*` | Token proxy or exchange |
| Handler returns a response body containing `access_token`, `id_token`, `client_secret`, a SAS URI or a connection string | Credential-vending endpoint |
| `AcquireTokenOnBehalfOf`, `on-behalf-of`, `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` | Delegation flow |
| `AssumeRole`, `AssumeRoleWithWebIdentity`, `GetFederationToken`, `sts:` | Cloud role assumption |
| `impersonat`, `RunAs`, `switch-user`, `su_` | Impersonation |
| A handler that signs or mints anything — `CreateToken`, `WriteToken`, `SignedCms`, `GenerateSas` | Local credential issuance |

For each hit, resolve the **composed** route and its **effective** authentication —
including class-level attributes and any middleware bypass for that path prefix. An
anonymous credential-vending endpoint is a critical finding regardless of what the
credential is scoped to, because the caller does not have to be anyone to obtain it.

### Trust anchors declared outside the code

Where the application trusts something it does not verify itself — an edge proxy
asserting a client identity, a gateway stripping and re-adding headers, a sidecar
terminating mTLS — record the assumption and the header or mechanism carrying it.

Then ask the question that decides whether it holds: **can a caller reach the
application without passing through the component that asserts the identity?** If
the repository does not pin network isolation or ingress exposure, the answer is not
evidenced — report it as a drift finding per `deployment-and-config-plane.md` class 2,
and note that the asserted identity is spoofable if the bypass exists.

## Class 5 — exposure declared in prose artefacts

Runbooks, ADRs, design documents and README files are repository evidence. They do
not enforce anything, but they state intent, and intent that contradicts the code is
a finding under the existing architectural-drift rule (`evidence-rules.md`).

Grep documentation for declared exposure and accepted risk:

| Pattern | Reads as |
|---|---|
| `public`, `internet-facing`, `publicly accessible`, `open to the internet` | Declared exposure |
| `anonymous`, `no auth`, `without authentication`, `unauthenticated` | Declared missing authentication |
| `full access`, `all entities`, `admin`, `god mode`, `superuser` | Declared broad entitlement |
| `temporar`, `for now`, `TODO`, `FIXME`, `known issue`, `workaround`, `until we` | Accepted or deferred risk |
| `disable`, `bypass`, `skip validation`, `turn off` | Declared control removal |

Three verdicts:

- **Corroborated by code or config.** Cite both; the document is supporting evidence and the finding rests on the enforcement artefact.
- **Contradicted by code or config.** Architectural drift — log it. Code wins, but a runbook telling an operator the wrong thing is itself the risk.
- **Neither corroborated nor contradicted.** A declared exposure the repository cannot verify. Report as a platform assumption with the question to ask, and quote the document. Do not upgrade it to a confirmed finding, and do not discard it — a runbook stating that a component is publicly reachable with anonymous access is the strongest signal available when the platform config is not in the repository.

Note the date and author where the document carries them. A three-year-old runbook
describing a component that no longer exists is a different problem from a current
one describing a live exposure, and the reader needs to tell them apart.

## What to output

These feed the **Deployment and Configuration Plane** section of Architecture
Discovery, alongside the class 1/2/4 tables:

5. **Entitlement reconciliation table** — enforced in code vs declared, with a verdict per row.
6. **Token validation table** — per token-accepting surface: issuer, audience, key source, signature, lifetime, and any disabling switch found.
7. **Identity inventory** — workload identities, shared credentials, exchange endpoints, and trust anchors asserted elsewhere.
8. **Declared exposure from documentation** — quote, citation, and whether code corroborates, contradicts, or is silent.

Every row cites `path:line` or `path#key`. Where one side of a reconciliation lives
outside the repository, say so explicitly and carry it into platform assumptions —
that is a coverage statement, not a finding, and conflating the two misleads the
reader in both directions.
