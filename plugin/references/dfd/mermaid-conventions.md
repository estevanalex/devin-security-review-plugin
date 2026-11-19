# Mermaid Diagram Conventions

Diagrams are Mermaid embedded in Markdown — renders natively in Azure
DevOps, GitHub, GitLab, and most Markdown viewers, with no external toolchain.

A diagram that fails to parse is worse than no diagram: the reader sees a wall of
raw syntax instead of the architecture. The syntax rules below are the ones that
actually break rendering in practice.

## Syntax rules that prevent broken diagrams

| Rule | Why |
|---|---|
| Quote any label containing `(`, `)`, `:`, `,`, `/`, `-`, or `\|` | Unquoted punctuation is parsed as syntax. `A[auth service (v2)]` breaks; `A["auth service (v2)"]` renders |
| Node IDs: alphanumeric and underscore only, no spaces | `auth service` is invalid as an ID; use `auth_service["auth service"]` |
| **Always quote edge and node labels that include `<br/>`, paths, or punctuation.** | `A[Auth gate<br/>Startup.cs:246]` breaks; `A["Auth gate<br/>Startup.cs:246"]` renders |
| Quote edge labels containing punctuation | `-->|"HTTPS, mTLS"|` not `-->|HTTPS, mTLS|` |
| Use `<br/>` for line breaks in labels | `\n` does not render |
| Do not use `end` as a node ID | Reserved keyword; terminates `subgraph` |
| Every `subgraph` needs a matching `end` | Unbalanced blocks fail to parse |
| Quote subgraph titles with spaces | `subgraph app["Application tier"]` |
| No Markdown inside labels | `**bold**` renders literally |
| Avoid emoji and non-ASCII in labels | Renderer support varies |
| Keep to ~15 nodes per diagram | Beyond that, split by category — an unreadable diagram communicates nothing |
| Never put `;` outside a quoted label | A semicolon terminates the Mermaid statement. Inside message text or a label it splits the line at parse time and the whole fence fails — write one statement per line and quote labels that need a literal `;` |

Fences must be balanced: open with ` ```mermaid `, close with ` ``` `. The report
validator counts fences and fails on a mismatch.

## Shape vocabulary

Consistent shapes let a reader parse the diagram without a legend.

| Element | Syntax | Renders as |
|---|---|---|
| External entity / actor | `U[Browser]` | Rectangle |
| Process / service | `S(["auth service"])` | Stadium |
| Data store | `D[(database)]` | Cylinder |
| Queue / topic | `Q[/"order events"/]` | Parallelogram |
| Decision / policy check | `P{"authorized?"}` | Diamond |
| Trust boundary | `subgraph name["title"] ... end` | Bounding box |

**Shape delimiters are fixed tokens — never add extra escaping inside them.**
The punctuation-quoting rule above (quote a label containing `/`) governs
the *label text* between the delimiters, not the delimiters themselves.
`Q[/"order events"/]` is the complete, correct token for a queue; do not
write `Q[\/"order events"\/]`, `Q[//"order events"//]`, or any other
slash/backslash variant — none of those are valid Mermaid shapes, and a
diagram with one fails to parse entirely rather than degrading gracefully.
If a shape is not in the table above, do not invent a delimiter: fall back
to a plain rectangle, `Q["order events"]`.

Wrong: `rabbit[\/"RabbitMQ"\/]` — not a valid shape, breaks the fence
Right: `rabbit[/"RabbitMQ"/]` — parallelogram, parses correctly

## Trust boundaries

Every boundary is a `subgraph`, and its title **names the enforcing control** — and
its **class**, so a reader cannot mistake a box for protection.

| Class | Title convention |
|---|---|
| Enforced | `subgraph app["Application - JWT validated, TokenValidator.cs:38"]` |
| Unpinned | `subgraph edge["Edge - header check present, exposure NOT pinned"]` |
| Disabled | `subgraph edge["Edge - header check DISABLED by config, deploy-prod.yaml:261"]` |
| Absent | `subgraph int["Internal - NO control identified"]` |

A disabled or unpinned boundary should also be shown as bypassable on the edges: draw
the path that reaches the inner component without traversing the control, so the
diagram matches the finding rather than contradicting it.

Keep titles short — the citation belongs in the boundary table if it does not fit.
Avoid `(`, `)`, `:` and `,` inside a title unless the whole title is quoted.
A boundary drawn without its control is the most common weakness in generated
DFDs — it shows that a boundary exists while saying nothing about whether it holds.

```mermaid
flowchart LR
    subgraph internet["Internet — untrusted"]
        U[Browser]
        T[Third-party webhook sender]
    end
    subgraph edge["Edge — TLS 1.2+ and WAF, infra/gateway.tf:44"]
        G(["API gateway"])
    end
    subgraph app["Application — JWT validated, src/auth/TokenValidator.cs:38"]
        A(["orders service"])
        C[(redis cache)]
    end
    subgraph data["Data — tenant predicate enforced, OrderRepository.cs:71"]
        DB[(postgres)]
    end
    U -->|"HTTPS, bearer token"| G
    T -->|"HTTPS, HMAC signature unverified"| G
    G -->|"HTTP, internal vnet"| A
    A -->|"tenant-scoped query"| DB
    A -->|"cache key includes tenant"| C
```

That diagram carries the analysis: the unverified webhook signature and the
internal hop dropping to plain HTTP are both visible.

## Required diagrams

Every documented flow is drawn — the annotation and the diagram ship together.
An annotation without a diagram is an unfinished flow, not a summary choice;
the section is named Data Flow *Diagrams*. The required set:

- One high-level component and trust-boundary diagram — entry points, exit points, runtime components
- One per documented flow (one per flow **category** per distinct control pattern, not per occurrence), embedded in that flow's `### * Flows` subsection immediately after its annotation block
- Every diagram followed by an italic `*Covers: F<n>…*` caption naming the manifest `flow_id`s it draws — the reader-visible link between the drawing and the `flows[]` entries
- Tenant provisioning and deprovisioning, showing every store touched
- CI/CD pipeline with the pipeline as an explicit boundary
- Third-party/SaaS outbound, with data classification on each edge

A category that genuinely does not exist states "none found" with the search
performed and carries no diagram — that is the only no-diagram outcome.

## Annotating edges

Edge labels should carry protocol and the control, kept short. Detail belongs in
the accompanying prose table, not the diagram.

Good: `-->|"HTTPS, HMAC verified"|`
Too sparse: `-->|"call"|`
Too dense: `-->|"HTTPS TLS1.3 with HMAC-SHA256 signature verified at WebhookController.cs line 44 using constant-time comparison"|`

Mark gaps directly on the diagram where it aids reading — `-->|"HTTP, no TLS"|`
makes a weakness obvious at a glance in a way prose does not.

## Sequence diagrams

For multi-step flows (OIDC, agent loops, saga/orchestration), a sequence diagram
is clearer than a flowchart:

```mermaid
sequenceDiagram
    participant U as Browser
    participant A as auth service
    participant I as Entra ID
    U->>A: GET /login
    A->>U: 302 to IdP with PKCE challenge
    U->>I: authenticate
    I->>U: 302 with code
    U->>A: GET /callback?code=...
    A->>I: exchange code plus client secret
    I->>A: id_token, access_token
    A->>U: Set-Cookie session
    Note over A: token validated at TokenValidator.cs:38
```

Use `Note over` to attach the control citation to the step it applies to.

Two sequence-diagram traps worth singling out:

- **A `;` inside a message splits it.** `A->>B: verify user; store session hash`
  parses `verify user` as the message and `store session hash` as a second,
  invalid statement — the diagram fails to render. Split compound messages
  into two arrows (`A->>B: verify user` then `A->>B: store session hash`) or
  compress them into one phrase. One statement per line, always.
- **`loop`, `alt`, `opt`, `par`, `rect`, `critical`, `break`, and `box` each
  need their own `end`.** The block keywords nest like `subgraph` does in a
  flowchart — an unclosed `alt` swallows the rest of the diagram, and a bare
  `end` with no opener fails to parse.

## Attack-path diagrams

Confirmed chains under `### Attack Paths` are drawn **deterministically** —
`render_attack_paths.py` splices a `flowchart LR` under every `#### AP-<id>`
subsection at assembly time, from `attack_paths[]` alone. Do not author
Mermaid in that section: a hand-drawn chain can invent an edge the register
does not evidence, which is exactly what the generated diagrams exist to
prevent. The contract the generator follows (and the QA gate checks):

- One `flowchart LR` per confirmed path, marked
  `<!-- attack-path-diagram:AP-<id> -->` … `<!-- /attack-path-diagram -->`,
  followed by a `*Covers: AP-<id>*` caption.
- Actor as a plain rectangle with the canonical actor id; one step node per
  `steps[]` entry labelled `SR-<finding_id><br/><finding title>`; terminal as
  a cylinder — the asset name plus data class, or the data class with a
  `no graph asset` line when `terminal_asset_id` is null.
- Plain `-->` edges in step order; the `cheapest_break.step_finding_id` step
  carries a `:::cheapest` class for a heavier stroke. No invented relation
  verbs on edges — sequence is all the record evidences.

A confirmed path's diagram failing to appear means its `#### AP-<id>`
subsection is missing or mis-keyed — fix the heading, not the drawing.

Precede each diagram with one sentence stating what it shows and, where relevant,
what it reveals. A reader skimming for risk should not have to reverse-engineer
the point from the boxes:

> Inbound request paths and the four trust boundaries they cross. The webhook path
> reaches the orders service without signature verification.
