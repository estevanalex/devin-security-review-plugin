# Flow Categories and Detection

Flows are documented **once per category**,
not once per occurrence. Fifty CRUD endpoints sharing one authorization pattern is
one flow with a noted count — not fifty diagrams.

This economy applies to flows that **share a control**. It does not license
summarizing a set of endpoints that each *lack* one: those must be enumerated
individually, because each is separate remediation work. Counting is for
conformers, naming is for deviants.

Before tracing flows, read the discovery component inventory. The DFD is only as
good as the list of entry points it knows about: every service, bounded context,
shared library, frontend shell, and standalone tool is a potential source or
destination. If the inventory is missing a surface, the DFD will miss it too.

Every flow must annotate: source, destination, protocol, data classification
(from Discovery), every trust boundary crossed, and the specific control enforcing
each boundary with a citation.

Use `references/dfd/flow-extraction-patterns.md` to trace each flow in the code,
and `references/dfd/mermaid-conventions.md` to draw it. Drawing is not optional:
every documented flow embeds a `mermaid` block — the per-flow annotation format
below shows the pairing. An annotation without a diagram is an unfinished flow,
not a summary choice; a category that genuinely does not exist states "none
found" with its search and needs no diagram.

After all flows are documented, produce a consolidated `### Trust-boundary
Assessment` section that rolls up the per-flow boundary work: counts by class
(enforced, unverified, partial, unpinned, disabled, absent), boundaries with no identifiable control,
platform-controlled boundaries with their bypass questions, and any unauthenticated
entry points or unverified webhooks/outbound paths. This is the section the threat
model and the reader use to judge the overall trust posture.

## Categories

| Category | Definition |
|---|---|
| Authentication | Establishing identity — login, token issuance, refresh, SSO, MFA |
| Authorization | Deciding entitlement — role/permission checks, policy evaluation, tenant resolution |
| API consumption / CRUD | Ordinary business data in and out |
| Webhooks (inbound) | External systems calling in, usually unauthenticated by default |
| Third-party / SaaS outbound | This system calling out |
| Tenant lifecycle | Provisioning, deprovisioning, suspension |
| MFE / shared runtime | Shell-to-module loading, module-to-module imports, shared API broker, OC publish |
| Operational / pipeline | Build, deploy, migration, logging (see `cicd-trust-boundary.md`) |

## Detection by category

For every category, identify the pattern, trace one representative flow with `read`,
then `grep` for peers and name every deviation.

### Authentication

**Questions to answer for each auth path:**

- Where do credentials arrive? (route, handler, endpoint, callback, token-accepting surface)
- What validates them? (middleware, guard, filter, validator, library call)
- How is the session or token issued, where is it stored client-side, and how is it revoked?
- Does validation check signature, issuer, audience, expiry, and not-before time? Which checks, if any, are disabled?
- Are there environment or mode-based switches that disable auth?

Record every boundary with a `path:line` citation. A partial validator is a common `A07:2025` finding.

### Authorization

**Questions to answer for each auth path:**

- Is the check in the pipeline or per-handler? Pipeline checks are harder to bypass; per-handler checks can be missed on new handlers.
- What role, scope, permission, or policy is required?
- Are there anonymous or public exemptions? Enumerate and justify each.
- How is the tenant or organization resolved? Is it caller-controlled?
- Are there any modes that disable the check (e.g., `Audit`, `Off`, `local`)?

The critical test: read a sample of handlers and confirm the check is actually present; a middleware that asserts a principal but never calls an authorization decision is not `Authorization`.

### API consumption / CRUD

Group by authorization pattern, not by resource. Produce one diagram per distinct
pattern and state the endpoint count it covers. Where one endpoint deviates from
the group pattern, that deviation is the finding.

**When several endpoints deviate, name every one of them.** Grouping is a rule
about diagrams, not about deviations: one node reading "7 controllers, no control"
is correct in the diagram, but the accompanying flow entry must list all seven with
citations. The group exists to keep the diagram readable; it must never be the
reason a reader cannot find out which seven. See "Illustrative evidence vs
exhaustive scope" in `references/evidence-rules.md` — a set of deviations is
exhaustive scope, because each member needs its own fix.

**Trace at least one representative entry point per component/bounded context**
listed in the discovery inventory, and `grep` for peers in that same module.
If a component has a different entry-point style, auth pattern, or data path, it
gets its own flow or a named deviation. Do not let the dominant service flow
absorb smaller bounded contexts, standalone libraries, or frontend shells.

### Webhooks (inbound)

**Questions to answer for each webhook:**

- Where is the endpoint declared, and what handler receives the payload?
- Is the payload signature verified? Read the verification code.
- Is the comparison constant-time?
- Is there replay/timestamp tolerance protection?
- Is the endpoint rate limited?
- Is the payload schema-validated before use?

An unverified webhook is an unauthenticated write path into the system — treat it accordingly.

### Third-party / SaaS outbound

**Questions to answer for each outbound call:**

- Destination hostname or service, purpose, and data classification crossing the boundary.
- How the caller authenticates (token, certificate, managed identity, static secret).
- Whether TLS verification is disabled or configurable to be disabled.
- Whether the destination URL can be influenced by user input (SSRF — flag for Step 3).
- Timeout, retry, and circuit-breaker settings.

Call out AI/LLM provider calls explicitly: classified data reaching a model
provider crosses an organizational boundary.

### MFE / shared runtime

Trace the frontend shell, MFE modules, shared runtime, and OC publish flows.
The full tracing method — shell-to-module URL resolution and origin pinning,
token passing from shell to module and from module to backend, shared-runtime
entitlement enforcement, and the OC publish/CI pipeline — is in
`flow-extraction-patterns.md`'s "Frontend shell, MFE, and shared runtime
flows" section; do not re-derive it here.

A shared runtime that every MFE trusts is a central trust hinge. If it is missing
per-module authorization checks, treat it as a high-value finding.

### Tenant lifecycle

See `references/discovery/tenancy-isolation-patterns.md` step 4. Diagram
provisioning and deprovisioning as flows, showing **every store touched**. The value
is in making visible which stores deprovisioning **fails** to reach.

### Realtime and async

Easy to miss because they are not request/response:

**Questions to answer:**

- Where are push channels, hubs, message consumers, or producers declared?
- Is the connection authenticated?
- Is authorization enforced **per subscription**, not just per connection?
- What data travels over the channel or in the message payload?

A hub that authenticates the connection but not the group subscription lets a client
subscribe to another tenant's notification group — a cross-tenant disclosure that
never touches the database layer.

## Per-flow annotation format

Each flow entry lives inside its `### <Category> Flows` subsection and opens
with its manifest `flow_id`, so a `*Covers:*` caption can tie a diagram back
to it:

```markdown
**F1 — interactive user login.**

**Source:** Browser (untrusted)
**Destination:** `auth` service → identity provider → session store
**Protocol:** HTTPS; OIDC authorization code with PKCE
**Data classification:** Credentials (transient), PII (profile claims)
**Candidates:** DC-3, DC-7 *(do not draw these in the Mermaid diagram)*
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Internet → application | Enforced | TLS termination + WAF at gateway | `infra/gateway.tf:44` |
| 2 | Unauthenticated → authenticated | Enforced | Token signature, issuer, audience, expiry validation | `src/auth/TokenValidator.ts:38-61` |
| 3 | Application → identity provider (organizational) | Unpinned | Client secret from key vault; TLS verified | `appsettings.json#Auth.ClientSecretRef` |

**Gap:** no rate limiting identified on the token endpoint. Searched
`AddRateLimiter`, `RateLimit`, `Throttle` across `src/` and `infra/`; no match.
```

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted"]
        U[Browser]
    end
    subgraph app["Application — TLS + WAF at gateway.tf:44"]
        A[auth service]
        S[(session store)]
    end
    subgraph idp["Identity provider — organizational boundary"]
        I[Entra ID]
    end
    U -->|"HTTPS OIDC PKCE"| A
    A -->|"client secret from key vault"| I
    A -->|"session write"| S
```

*Covers: F1*

**Caption rule:** every diagram is followed by an italic `*Covers: F<n>…*`
line naming the manifest `flow_id`(s) it draws — `*Covers: F1*` for a single
flow, `*Covers: F1, F4, F5*` when one diagram covers several flows sharing a
control pattern. The caption is the reader-visible link between the drawing
and the `flows[]` entries; `validate_report.py` errors on a documented
`flow_id` that no caption names.

**Candidate handling rule:** Every `security_finding_candidate` that belongs to a
flow must appear in the flow's `candidate_ids` and the Markdown `**Candidates:**`
list. It must **never** appear inside the Mermaid `subgraph` or arrow labels. The
diagram shows the architecture; the narrative and the manifest carry the finding
pointers.

## Coverage checklist

Before finishing, confirm each is documented or explicitly stated absent:

- [ ] Every authentication method, including any secondary path (API key, service-to-service, machine token)
- [ ] Every anonymous endpoint, with justification
- [ ] Every inbound webhook, with signature verification status
- [ ] Every outbound third-party destination, with classification crossing
- [ ] Every AI/LLM provider call
- [ ] Realtime/push channels with per-subscription authorization status
- [ ] Message producers and consumers
- [ ] Tenant provisioning and deprovisioning
- [ ] Build, deploy, migration, and logging flows (`cicd-trust-boundary.md`)
- [ ] File upload and download paths
- [ ] Any administrative or support access path
- [ ] Every `security_finding_candidate` from Discovery is either mapped to a flow's `candidate_ids` or explicitly stated as not diagrammable
- [ ] Every flow documented above embeds a Mermaid diagram in its category subsection — a flow that exists only as annotation text is unfinished — and each diagram carries a `*Covers: F<n>*` caption naming the flow_ids it draws
- [ ] Every flow in a security category (Authentication, Authorization, Webhooks (inbound), Tenant lifecycle) is flagged for the threat-model stage's per-flow property checklist (`flow-property-checklist.md`) — the checklist is dispositioned in `flow_checks[]` during threat modeling, not here, but a flow that cannot map to it should be noted now
