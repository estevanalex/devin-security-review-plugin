# Security review plugin: diagram and accuracy enhancements

CONFIDENTIAL. Proposal for the security review plugin (0.8.0). Not an implementation source on its own: take it through the normal spec process. Plugin source was not reviewed.

Order: P7, P8, P10, then P1-P3, then P4-P6 and P9.

## P1. Typed diagram model

Emit a `diagram-model.json` before any Mermaid: nodes `{id, label, zone, kind, default_deployed}`, edges `{from, to, control_class, finding_ids[], evidence[]}`. Source it from `arch-graph.json` (already holds nodes, edges, controls, actors, assets).

**Accept when:** Schema validation fails on an edge with no evidence or an unknown control class.

## P2. Fix the mechanical render

The current render drew 5 nodes and 0 edges from a graph with 181 edges, so the model hand-drew a replacement. Derive deployables from Compose services and project HTTP, DB and egress edges onto them; keep `project_ref` for the dependency view only.

**Accept when:** On this repo: Caddy, app, postgres and agent appear with edges; no hand-drawn substitute needed.

## P3. One visual grammar

Renderer (code, not the model) maps control class to edge style and a text tag: OK, PART, UNVER, ABSENT. ASCII labels, finding ID on every non-OK edge, legend under each figure, numbered trust zones.

**Accept when:** Greyscale screenshot remains readable; validator reports zero non-ASCII labels.

## P4. Sequence diagrams for protocol flows

Use `sequenceDiagram` when a flow has 3 or more ordered messages between the same parties (login, OIDC, enrolment).

**Accept when:** F1 to F4 render with step numbers.

## P5. Attack-path cards

Render preconditions, ATT&CK technique, per-step rating, detection point, cheapest break on the edge, and a `default deployment: yes/no` flag from Compose `replicas` and env defaults. Do not truncate titles.

**Accept when:** AP with a `replicas: 0` service is flagged optional; AP without preconditions fails validation.

## P6. Combined attack graph

Union all paths, de-duplicate nodes by finding ID, label choke points by path count.

**Accept when:** Shows SR-e780 on 3 of 4 paths.

## P7. Fact gates

Fail the report when: stated counts differ from table rows; a diagram edge has no matching graph edge; a path step uses a route that returns 410; a privilege claim disagrees with the RBAC map; a capability claim ignores the image `USER`; a proxy header claim ignores proxy defaults.

**Accept when:** Replaying commit `30328ce` raises E1, E2, E3, E4, E5 and E6.

## P8. Null handling in roll-up

Require `risk_after_mitigation` on every finding, or print `not assessed` in its own column.

**Accept when:** Roll-up never counts a missing value as residual High.

## P9. Render test

Render every block headlessly (mermaid-cli or Playwright) pinned to one Mermaid version; fail on parse errors.

**Accept when:** CI-style check: rendered SVG count equals block count.

## P10. Publication guard

Write reports only to a git-ignored path and add a header marking them confidential. Warn if a tracked or docs-site path contains a report.

**Accept when:** Committing to `docs/` raises a warning (this is what happened with `5bad61c`).

## Reference Mermaid (target output)

### trust

```mermaid
flowchart LR
    subgraph internet["Zone 0: public internet"]
        U["Browser user"]
        OPS["Ops scraper / anyone"]
        AGTR["Remote Import Agent"]
    end
    subgraph edge["Zone 1: edge"]
        CX["Caddy :80/:443"]:::warn
    end
    subgraph net["Zone 2: flat Compose bridge (treat as hostile)"]
        API["Fastify app :3000"]
        PG[("PostgreSQL :5432")]:::asset
        AG["Co-located agent (replicas 0 by default)"]:::opt
    end
    subgraph disk["Zone 2b: app filesystem"]
        SD[("SECRETS_DIR + master.key")]:::asset
    end
    subgraph external["Zone 3: external egress"]
        IDP["OIDC IdP"]
        GH["GitHub API"]
        K8S["Kubernetes API"]:::weak
        OCI["OCI registries"]
        DK["Docker daemon"]
        URLT["URL check / importer targets"]
    end
    U -->|"[UNVER] HTTPS, private CA. SR-d8b7"| CX
    OPS -->|"[ABSENT] /metrics /health. SR-b066"| CX
    AGTR -->|"[OK] WSS + bearer credential"| CX
    CX -->|"[PART] plain HTTP. SR-6f64, XFF SR-207e"| API
    AG -->|"[OK] HTTPS to hub, CA pinned"| CX
    AG -->|"[ABSENT] shared netns, can skip Caddy"| API
    API -->|"[PART] known password, no TLS. SR-a1f4 SR-4663"| PG
    API -->|"[OK] realpath confined"| SD
    API -->|"[OK] PKCE, nonce, JWKS"| IDP
    API -->|"[OK] URL safety + HTTPS"| GH
    API -->|"[ABSENT] no URL check, sends token. SR-20aa"| K8S
    API -->|"[PART] data-derived host. SR-0395"| OCI
    API -->|"[PART] pinned TLS/SSH, any credential. SR-07be"| DK
    API -->|"[PART] any public HTTPS host. SR-e780"| URLT
    linkStyle 0 stroke:#64748b,stroke-width:2px,stroke-dasharray:6 4
    linkStyle 1 stroke:#b91c1c,stroke-width:4px
    linkStyle 2 stroke:#15803d,stroke-width:2px
    linkStyle 3 stroke:#b45309,stroke-width:3px
    linkStyle 4 stroke:#15803d,stroke-width:2px
    linkStyle 5 stroke:#b91c1c,stroke-width:4px
    linkStyle 6 stroke:#b45309,stroke-width:3px
    linkStyle 7 stroke:#15803d,stroke-width:2px
    linkStyle 8 stroke:#15803d,stroke-width:2px
    linkStyle 9 stroke:#15803d,stroke-width:2px
    linkStyle 10 stroke:#b91c1c,stroke-width:4px
    linkStyle 11 stroke:#b45309,stroke-width:3px
    linkStyle 12 stroke:#b45309,stroke-width:3px
    linkStyle 13 stroke:#b45309,stroke-width:3px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### authn

```mermaid
sequenceDiagram
    autonumber
    actor B as Browser
    participant C as Caddy
    participant A as Auth routes
    participant O as oidc-service
    participant D as PostgreSQL
    participant I as OIDC IdP
    rect rgba(128,128,128,0.08)
    Note over B,D: F1 password login
    B->>C: POST /auth/login (5/min)
    C->>A: plain HTTP [PART SR-6f64]
    A->>D: Argon2 verify, dummy-hash timing [OK]
    A-->>B: session cookie (httpOnly) + CSRF cookie [OK]
    end
    rect rgba(128,128,128,0.08)
    Note over B,I: F2 OIDC SSO
    B->>A: POST /auth/oidc/login?redirect_uri=X
    A->>O: store state and X [ABSENT allowlist SR-e45f] [PART unbounded map SR-dcfb]
    A-->>B: 302 to IdP (state, nonce, PKCE). State not bound to browser [SR-3a75]
    B->>I: authenticate
    I-->>B: 302 back with code + state
    B->>A: GET /auth/oidc/callback
    A->>I: code exchange, JWKS signature, nonce, PKCE [OK]
    A->>D: JIT user with unclamped defaultUserRole [PART SR-199a]
    A-->>B: 302 to X?csrf=TOKEN [ABSENT SR-e45f]
    end
    rect rgba(128,128,128,0.08)
    Note over B,D: F3 self-registration and F4 password reset
    B->>A: POST /auth/register (setting-gated, 3/min, ADMIN clamped to VIEWER)
    B->>A: POST /auth/password/reset/confirm (public)
    A->>D: check token OUTSIDE transaction, siblings not revoked [PART SR-4a52]
    end
```

### authz

```mermaid
flowchart LR
    B["Authenticated browser"]
    VS["verifySession"]
    CS["CSRF double-submit"]:::warn
    RB["requireRole(action)"]:::warn
    OWN["own-or-ADMIN check"]
    SVC["Service layer (Kysely)"]
    DB[("PostgreSQL")]:::asset
    AUD["GET /audit/entities/..."]:::weak
    B -->|"cookie + x-csrf-token"| VS
    VS -->|"[OK] hash, revoked, expiry, idle, active"| CS
    CS -->|"[PART] raw-prefix exemption. SR-5cdc"| RB
    RB -->|"[PART] unmapped action = allow. SR-befe"| SVC
    RB -->|"[OK] F17 revoke by publicId"| OWN
    OWN --> SVC
    VS -->|"[ABSENT] no role gate. SR-0e8e"| AUD
    SVC -->|"[OK] parameterised"| DB
    linkStyle 0 stroke:#94a3b8,stroke-width:1px
    linkStyle 1 stroke:#15803d,stroke-width:2px
    linkStyle 2 stroke:#b45309,stroke-width:3px
    linkStyle 3 stroke:#b45309,stroke-width:3px
    linkStyle 4 stroke:#15803d,stroke-width:2px
    linkStyle 5 stroke:#94a3b8,stroke-width:1px
    linkStyle 6 stroke:#b91c1c,stroke-width:4px
    linkStyle 7 stroke:#15803d,stroke-width:2px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### crud

```mermaid
flowchart LR
    B["Browser"]
    VS["verifySession"]
    RR["requireRole"]:::warn
    Z["Zod strict boundary"]
    SVC["Services"]
    CC["credential-crypto AES-256-GCM"]
    MK[("master.key / env key")]:::asset
    DB[("PostgreSQL")]:::asset
    SINK["Egress sinks: URL check, Docker probe, importer"]:::weak
    B -->|"/api/v1/*"| VS
    VS -->|"[PART] default-permit. SR-befe"| RR
    RR -->|"[OK] F5 CRUD"| Z
    Z --> SVC
    SVC -->|"[OK] parameterised"| DB
    SVC -->|"[OK] F7 encrypt, write-only API"| CC
    CC -->|"key load"| MK
    CC -->|"[ABSENT] plaintext not bound to destination"| SINK
    linkStyle 0 stroke:#94a3b8,stroke-width:1px
    linkStyle 1 stroke:#b45309,stroke-width:3px
    linkStyle 2 stroke:#15803d,stroke-width:2px
    linkStyle 3 stroke:#94a3b8,stroke-width:1px
    linkStyle 4 stroke:#15803d,stroke-width:2px
    linkStyle 5 stroke:#15803d,stroke-width:2px
    linkStyle 6 stroke:#94a3b8,stroke-width:1px
    linkStyle 7 stroke:#b91c1c,stroke-width:4px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### agent

```mermaid
flowchart LR
    subgraph AH["Agent host"]
        A["Import Agent"]
        ENVS[("env + SECRETS_DIR")]:::asset
        OL["ops listener 0.0.0.0:9464"]:::weak
    end
    subgraph H["Hub"]
        ENR["/agent/enroll"]
        STR["/agent/stream"]
        RR["RemoteRunService + probe dispatcher"]
    end
    DB[("import_agents, runs, checks")]
    T["Destination chosen by ADMIN config"]:::warn
    N["Any network peer"]
    A -->|"[OK] single-use hashed token"| ENR
    A -->|"[PART] bearer OK, no frame cap. SR-e0f7 SR-ba4e"| STR
    STR -->|"[OK] importer lockstep hello"| RR
    RR -->|"jobs carry secret NAMES only"| A
    ENVS -->|"[PART] any env var resolvable. SR-e05a"| A
    A -->|"[ABSENT] resolved secret sent to destination. SR-e05a"| T
    RR -->|"[OK] persist"| DB
    N -->|"[ABSENT] unauthenticated GET. SR-b5c3"| OL
    linkStyle 0 stroke:#15803d,stroke-width:2px
    linkStyle 1 stroke:#b45309,stroke-width:3px
    linkStyle 2 stroke:#15803d,stroke-width:2px
    linkStyle 3 stroke:#94a3b8,stroke-width:1px
    linkStyle 4 stroke:#b45309,stroke-width:3px
    linkStyle 5 stroke:#b91c1c,stroke-width:4px
    linkStyle 6 stroke:#15803d,stroke-width:2px
    linkStyle 7 stroke:#b91c1c,stroke-width:4px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### egress

```mermaid
flowchart LR
    CFG[("importer_config + credentials (ADMIN)")]:::asset
    IMP["Importer run / probe"]
    GH["GitHub API"]
    K8S["Kubernetes API"]:::weak
    ALI["Alibaba endpoint override"]:::weak
    OCI["OCI registry"]:::warn
    DK["Docker daemon"]:::warn
    URL["web / api / sbom / URL check"]:::warn
    IDP["OIDC issuer"]
    CFG -->|"F8 decrypt on run"| IMP
    IMP -->|"[OK] URL safety + HTTPS"| GH
    IMP -->|"[ABSENT] any URL + bearer. SR-20aa"| K8S
    IMP -->|"[ABSENT] http accepted. SR-9a0a"| ALI
    IMP -->|"[PART] realm followed, no timeout. SR-0395 SR-4d49"| OCI
    IMP -->|"[PART] F9 host-key pin OK, relay SR-07be"| DK
    IMP -->|"[PART] SSRF filter, no binding. SR-e780 SR-051c"| URL
    CFG -->|"[UNVER] F16 admin issuer discovery"| IDP
    linkStyle 0 stroke:#94a3b8,stroke-width:1px
    linkStyle 1 stroke:#15803d,stroke-width:2px
    linkStyle 2 stroke:#b91c1c,stroke-width:4px
    linkStyle 3 stroke:#b91c1c,stroke-width:4px
    linkStyle 4 stroke:#b45309,stroke-width:3px
    linkStyle 5 stroke:#b45309,stroke-width:3px
    linkStyle 6 stroke:#b45309,stroke-width:3px
    linkStyle 7 stroke:#64748b,stroke-width:2px,stroke-dasharray:6 4
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### ops

```mermaid
flowchart LR
    subgraph rt["Runtime plane"]
        ANY["Anyone"]
        CX["Caddy"]
        MET["/metrics + /health"]:::weak
        NET["Network peer"]
        OL["Agent :9464"]:::weak
    end
    subgraph ci["CI/CD plane"]
        PR["PR / push"]
        CI["ci, codeql, scorecard"]
        TAG["any pushed v* tag"]:::warn
        DOC["docs deploy (Pages)"]:::warn
        DET["release detect"]
        ENV{{"production approval (repo setting)"}}
        PUB["publish job: install + build + write token + OIDC"]:::weak
        REG["GHCR image + attestation, GitHub Release"]:::asset
    end
    ANY -->|"F12"| CX
    CX -->|"[ABSENT] catch-all proxy. SR-b066"| MET
    NET -->|"[ABSENT] F13. SR-b5c3"| OL
    PR -->|"[OK] F14 contents:read, no secrets"| CI
    PR -->|"[OK] F15 read-only"| DET
    DET -->|"[UNVER] enforced by GitHub setting"| ENV
    ENV -->|"[OK] tag and SHA verified"| PUB
    PUB -->|"[PART] dependency code beside credentials. SR-e3ea"| REG
    TAG -->|"[PART] tag trusted. SR-2e7f"| DOC
    linkStyle 0 stroke:#94a3b8,stroke-width:1px
    linkStyle 1 stroke:#b91c1c,stroke-width:4px
    linkStyle 2 stroke:#b91c1c,stroke-width:4px
    linkStyle 3 stroke:#15803d,stroke-width:2px
    linkStyle 4 stroke:#15803d,stroke-width:2px
    linkStyle 5 stroke:#64748b,stroke-width:2px,stroke-dasharray:6 4
    linkStyle 6 stroke:#15803d,stroke-width:2px
    linkStyle 7 stroke:#b45309,stroke-width:3px
    linkStyle 8 stroke:#b45309,stroke-width:3px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### AP-1baeeac140

```mermaid
flowchart LR
    X(["anon_internet"])
    P["Preconditions: .env.example password kept, at least 1 ACTIVE stored credential"]:::opt
    S1["1. SR-c817 High<br/>log in as admin with public default<br/>T1078"]:::weak
    S2["2. SR-e780 High<br/>ADMIN edits ImporterConfig managed check<br/>to attacker HTTPS URL"]:::warn
    T[("Credential store")]:::asset
    D1{{"Detect: bootstrap-user login from new IP"}}:::opt
    D2{{"Detect: audit ImporterConfig URL change"}}:::opt
    X -->|"[ABSENT] CHEAPEST BREAK: reject default + rotate existing"| S1
    S1 -->|"[PART] ADMIN session"| S2
    S2 -->|"[ABSENT] decrypted auth header leaves hub"| T
    P -.-> S1
    S1 -.-> D1
    S2 -.-> D2
    linkStyle 0 stroke:#b91c1c,stroke-width:4px
    linkStyle 1 stroke:#b45309,stroke-width:3px
    linkStyle 2 stroke:#b91c1c,stroke-width:4px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### AP-173a217bd3

```mermaid
flowchart LR
    X(["compromised_dependency inside co-located agent"])
    P["Precondition: agent scaled above 0 (default is 0)"]:::opt
    S1["1. SR-4896 Medium<br/>read whole .env"]:::warn
    S2["2. SR-a1f4 High<br/>log in to postgres with committed password"]:::weak
    S3["3. SR-8dbd Medium<br/>owner role reads all, drops audit triggers"]:::warn
    T[("Credential store")]:::asset
    K["Decrypt offline ONLY if master key was set in env"]:::opt
    D1{{"Detect: none for env read"}}:::opt
    D2{{"Detect: DB connection from unexpected peer, DDL logging"}}:::opt
    X -->|"[PART] env_file inheritance"| S1
    S1 -->|"[ABSENT] CHEAPEST BREAK (with step 1): unique DB password"| S2
    S2 -->|"[PART] GRANT ALL + ownership"| S3
    S3 -->|"[PART] ciphertext + hashes"| T
    P -.-> S1
    S1 -.-> D1
    S3 -.-> D2
    T -.-> K
    linkStyle 0 stroke:#b45309,stroke-width:3px
    linkStyle 1 stroke:#b91c1c,stroke-width:4px
    linkStyle 2 stroke:#b45309,stroke-width:3px
    linkStyle 3 stroke:#b45309,stroke-width:3px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### AP-facb6e5e18

```mermaid
flowchart LR
    X(["compromised_dependency inside co-located agent"])
    P["Precondition: agent scaled above 0 (default is 0)"]:::opt
    R["Reviewer: subset of AP-1baeeac140 with a stronger attacker.<br/>Anyone can already log in through Caddy."]:::opt
    S1["1. SR-6f64 High<br/>reach 127.0.0.1:3000, skip Caddy"]:::warn
    S2["2. SR-c817 High<br/>default admin login"]:::weak
    S3["3. SR-e780 High<br/>relay credential"]:::warn
    T[("Credential store")]:::asset
    X -->|"[PART] shared netns"| S1
    S1 -->|"[ABSENT] CHEAPEST BREAK: reject default"| S2
    S2 -->|"[PART] ADMIN session"| S3
    S3 -->|"[ABSENT] auth header leaves hub"| T
    P -.-> S1
    X -.-> R
    linkStyle 0 stroke:#b45309,stroke-width:3px
    linkStyle 1 stroke:#b91c1c,stroke-width:4px
    linkStyle 2 stroke:#b45309,stroke-width:3px
    linkStyle 3 stroke:#b91c1c,stroke-width:4px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### AP-2006fd2d5f

```mermaid
flowchart LR
    X(["compromised_dependency inside co-located agent"])
    P["DISPUTED: agent runs as uid 10001 with no setcap or cap_add,<br/>so NET_RAW should not be effective. Needs a privilege escalation first."]:::weak
    S1["1. SR-6f64 High<br/>sniff session cookie on plain HTTP hop"]:::warn
    S2["2. SR-e780 High<br/>replay cookie, relay credential"]:::warn
    T[("Credential store")]:::asset
    D1{{"Detect: admin session from a second IP or user agent"}}:::opt
    X -->|"[UNVER] packet capture (unproven)"| S1
    S1 -->|"[PART] needs live admin session"| S2
    S2 -->|"[ABSENT] auth header leaves hub"| T
    P -.-> S1
    S2 -.-> D1
    linkStyle 0 stroke:#64748b,stroke-width:2px,stroke-dasharray:6 4
    linkStyle 1 stroke:#b45309,stroke-width:3px
    linkStyle 2 stroke:#b91c1c,stroke-width:4px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

### combined

```mermaid
flowchart LR
    A1(["anon_internet: default deployment"])
    A2(["compromised dependency: only with co-located agent"])
    C817["SR-c817 default admin"]:::weak
    N["SR-6f64 internal HTTP hop"]:::warn
    ENV["SR-4896 env sprawl"]:::warn
    PGP["SR-a1f4 committed DB password"]:::weak
    OWN["SR-8dbd owner DB role"]:::warn
    E780["SR-e780 credential relay<br/>(choke point: 3 of 4 paths)"]:::weak
    T[("Credential store")]:::asset
    A1 -->|"[ABSENT] AP-1bae"| C817
    C817 -->|"[PART] AP-1bae, AP-facb"| E780
    A2 -->|"[PART] AP-facb, AP-2006"| N
    N -->|"[PART] AP-facb"| C817
    N -->|"[UNVER] AP-2006 disputed"| E780
    A2 -->|"[PART] AP-173a"| ENV
    ENV -->|"[PART] AP-173a"| PGP
    PGP -->|"[PART] AP-173a"| OWN
    E780 -->|"[ABSENT] relay"| T
    OWN -->|"[PART] DB read"| T
    linkStyle 0 stroke:#b91c1c,stroke-width:4px
    linkStyle 1 stroke:#b45309,stroke-width:3px
    linkStyle 2 stroke:#b45309,stroke-width:3px
    linkStyle 3 stroke:#b45309,stroke-width:3px
    linkStyle 4 stroke:#64748b,stroke-width:2px,stroke-dasharray:6 4
    linkStyle 5 stroke:#b45309,stroke-width:3px
    linkStyle 6 stroke:#b45309,stroke-width:3px
    linkStyle 7 stroke:#b45309,stroke-width:3px
    linkStyle 8 stroke:#b91c1c,stroke-width:4px
    linkStyle 9 stroke:#b45309,stroke-width:3px
    classDef weak stroke:#b91c1c,stroke-width:3px
    classDef warn stroke:#b45309,stroke-width:3px
    classDef opt stroke-dasharray:5 4
    classDef asset stroke:#1d4ed8,stroke-width:3px
```

