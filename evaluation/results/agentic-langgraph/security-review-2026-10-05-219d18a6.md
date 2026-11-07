# Security Architecture Review — agentic-langgraph

**Repository:** `<run-workspace>/agentic-langgraph`
**Review date:** 2026-10-05
**Commit:** `3b928a2`
**Branch:** `main`
**Session:** `<session-id>`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full repository, `full` mode — all 9 tracked files scanned end to end. A LangGraph research-agent package (`research-agent`, `pyproject.toml:5-20`): a `gpt-4o` agent loop with four bound tools, an in-memory embedding store, and an unwired MCP knowledge-base client. No inbound surface, IaC, or pipeline definitions exist in the repository — deployment posture is a stated limitation, not a finding of cleanliness.
- **Attack paths.** 1 confirmed chain (`AP-40a4fc4ce7`): `anon_internet` → verbatim ingestion into the vector store → unseparated retrieval into model context → arbitrary filesystem write via the bound `write_file` tool — terminal asset `asset-2` (local filesystem).
- **Risk posture.** Critical: 1 · High: 5 · Medium: 1 · Low: 1 — all New; first recorded run.
- **Highest-risk findings.** `SR-17f0089539` (untrusted content ingested verbatim into agent memory — Critical); `SR-5a7af6fba4` (filesystem write tool granted to a declared read-only agent); `SR-d823e992e8` (uncontained model-supplied filesystem paths); `SR-7703378ce7` (unauthenticated MCP server trust).
- **Frameworks applied.** STRIDE (stable); OWASP LLM Top 10 2026; OWASP Agentic Top 10 2026; OWASP Web Top 10:2025; CSA MAESTRO (Feb 2025); MITRE ATLAS v6; MITRE ATT&CK v19.2 subset.

## Scope and Context

### Business Context

No confirmed business context — this run used Discovery's inference only (`context.json` does not exist; no interactive confirmation ran). The inferred picture: a library package (`research-agent`, `pyproject.toml:5-20`) intended to be embedded in a host application that supplies the caller identity and drives `run_research_loop` (`agent/graph.py:53-58`).

### Confirmation Age

Never confirmed — no `context.json` exists and no `confirmed_on` date was recorded.

### Deferred Units

No units deferred this run — `review-plan.json` was not produced; the repository's component count (5) did not require scoping down.

### Platform Assumptions

| Assumed control | Where it matters | Question for the platform owner |
|---|---|---|
| MCP server authentication and transport security | `agent/mcp_client.py:15,24` | Does the knowledge-base server require authentication and HTTPS, and is it network-restricted to the agent host? |
| Inbound caller authentication | `agent/graph.py:53-58` | Which application invokes `run_research_loop`, and under what identity? There is no inbound surface in this repository. |
| OpenAI transport and data handling | `agent/graph.py:26`, `agent/memory.py:23-27` | Are prompts and embedded documents sent under an organisational agreement covering internal document content? |
| Production vector store (ChromaDB) | `agent/memory.py:17`, `pyproject.toml:14` | When the in-memory store is replaced, does ChromaDB run authenticated and network-isolated? |
| Web search provider | `agent/tools.py:18-27` | `search_web` is a documented placeholder; which provider and egress policy apply once it is implemented? |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| Python | failed | failed | no HTTP or route surface exists — the package is a library; searched for route decorators, FastAPI/Flask/APIRouter patterns and auth handlers across the tree, none present. Coverage is complete for the code that exists. |

### Adjudication Tail

No adjudication budget exceeded this run. The scoped candidate set for the sole component group (`research-agent__agentic-module`) contained 0 `secret_candidates` and 0 `high_risk_code_patterns` (`repo-facts-scoped.json`); all 8 Discovery `security_finding_candidates` were adjudicated — 8 confirmed, 0 rejected, 0 unverified (`threat-model-manifest.json`).

Discovery-declared coverage gaps carried forward (from `discovery-manifest.json` `coverage_gaps`):

- No inbound surface exists in the repository — `run_research_loop` is a library coroutine; caller authentication is deployment context.
- `search_web` is a documented placeholder (`agent/tools.py:23`); the real provider's egress surface cannot be reviewed.
- ChromaDB production deployment is declared only (`agent/memory.py:17`, `pyproject.toml:14`); its authentication and isolation cannot be verified.
- `create_mcp_session` (`agent/mcp_client.py:18`) is defined but never called from in-repo code; reviewed as a grant.

## Architecture Discovery

### Component and Technology Inventory

| Surface | Type and Technology | Evidence |
|---|---|---|
| Research agent graph and loop | Python 3.11; LangGraph `StateGraph` agent loop; `ChatOpenAI` `gpt-4o` with bound tools | `agent/graph.py:13-58`, `pyproject.toml:11` |
| Agent tool registry | Python; four plain functions (`search_web`, `read_file`, `write_file`, `query_vector_store`) bound to the model | `agent/tools.py:18-61`, `agent/graph.py:26` |
| Vector store memory layer | Python; process-global in-memory list; OpenAI `text-embedding-3-small` embeddings; `chromadb==0.5.3` declared for production but never wired | `agent/memory.py:15-49`, `pyproject.toml:14` |
| MCP knowledge-base client | Python; `mcp==0.9.1` `ClientSession` over `sse_client` | `agent/mcp_client.py:8-34`, `pyproject.toml:13` |
| Agent system prompt | Static prompt string declaring a read-only research role | `agent/prompts.py:3-18` |

The repository ships a single deployable unit, the `research-agent` package (`pyproject.toml:5-20`). There is no server, route, CLI entry point, or container definition anywhere in the repository — `run_research_loop` (`agent/graph.py:53-58`) is a library coroutine awaiting an embedding application, and `create_mcp_session` (`agent/mcp_client.py:18-28`) is defined but never called from in-repo code. Both are treated as grants, not dead code: the missing consumer is deployment context, not a reason to drop the analysis (see Platform Assumptions).

No test-only components exist in this repository.

### Secrets and Credential Material

- **`.env.example:1`** — `OPENAI_API_KEY=your-openai-key-here`. **Placeholder**: example-file value; the consumer is `os.environ["OPENAI_API_KEY"]` at `agent/memory.py:15`, so no literal credential reaches the repository and the environment-variable indirection is used correctly.
- **`agent/mcp_client.py:15`** — `MCP_SERVER_URL` default `http://localhost:8000`: a URL, not credential material; carried into the configuration-plane analysis below.
- No package-source credential files (`NuGet.config`, `.npmrc`, `pip.conf`, `settings.xml`, `.pypirc`) exist in the repository.
- Git history was scanned by `scan_history.py`; the repository has one commit and no secret-shaped content was found in it (`history-secrets.json`).

### Deployment and Configuration Plane

**1. Configuration resolution** — only keys that gate a security-relevant behaviour:

| Key | Code default | Base config | Env file | Deploy assignment | Effective (prod) |
|---|---|---|---|---|---|
| `MCP_SERVER_URL` | `http://localhost:8000` (`agent/mcp_client.py:15`) | absent | `.env.example:2` (same value) | none in repository | **not evidenced in this repository** — inherits the deployment environment; the committed default is plaintext HTTP |
| `OPENAI_API_KEY` | none — `os.environ["OPENAI_API_KEY"]` raises `KeyError` when unset (`agent/memory.py:15`) | absent | `.env.example:1` placeholder | none in repository | deployment-supplied; not evidenced |
| `CHROMA_HOST` / `CHROMA_PORT` | none | absent | `.env.example:3-4` | none | **dead configuration** — no code reads either key; a `CHROMA` search finds only `.env.example` and the comment at `agent/memory.py:17` |

**2. Deployment posture** — the repository contains no IaC, pipeline definitions, compose files, Dockerfiles, or deploy scripts (searched `**/*.tf`, `**/Dockerfile*`, `**/docker-compose*`, `.github/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.yml`, `**/Jenkinsfile`, `deploy/**`, `scripts/**`; no matches). Posture is judged on declared defaults alone:

| Resource | Pinned by repository | Not pinned | Citation |
|---|---|---|---|
| MCP server endpoint | URL only, via `MCP_SERVER_URL` | TLS, authentication, network reachability | `agent/mcp_client.py:15` |
| OpenAI API | model identifiers (`gpt-4o`, `text-embedding-3-small`) | endpoint pinning, TLS verification flag, spend or token limits | `agent/graph.py:26`, `agent/memory.py:23-27` |
| Production vector store | nothing — ChromaDB named in a comment and a dependency pin only | connection string, authentication, persistence mode | `agent/memory.py:17`, `pyproject.toml:14` |
| Local filesystem | nothing | path allowlist or working-directory containment for file tools | `agent/tools.py:30-45` |

**3. Secret arrival:**

| Secret | Arrival mode | Status |
|---|---|---|
| `OPENAI_API_KEY` | environment variable, value supplied by the deployment environment (`agent/memory.py:15`); `.env.example:1` holds a placeholder | acceptable indirection |
| MCP server credential | none exists — the client performs no authentication and defaults to plaintext HTTP (`agent/mcp_client.py:15,24`) | no mechanism to use |

**4. Platform assumptions** — five assumptions were identified (MCP server authentication and TLS, inbound caller identity, OpenAI data handling, ChromaDB production posture, and the real web-search provider). The full table with the question for each platform owner is promoted verbatim to **Scope and Context → Platform Assumptions**.

**5. Entitlement reconciliation** — no entitlement tokens are enforced in code and none are declared in configuration: the repository contains no role, scope, policy, or permission checks (searched `role`, `scope`, `permission`, `policy`, `authoriz`, `claim` across `agent/`). The only declared restriction is prose: the system prompt says the agent "must not write to or modify any files" (`agent/prompts.py:13-16`) while `RESEARCH_TOOLS` grants `write_file` (`agent/tools.py:56-61`). A prompt is not an enforcement mechanism — the declaration and the grant contradict, which is architectural drift (table 8).

**6. Token validation** — no token-accepting surface exists in the repository (searched `jwt`, `oauth`, `bearer`, `verify_signature`, `decode` across `agent/`). The MCP client validates nothing about server identity (`agent/mcp_client.py:18-28`).

**7. Identity inventory:**

| Identity | Mechanism | Reach | Evidence |
|---|---|---|---|
| `research-agent` to OpenAI API | `OPENAI_API_KEY` environment variable — a single shared service credential | chat completions and embeddings; every prompt, tool result, and ingested document | `agent/memory.py:15`, `agent/graph.py:26` |
| `research-agent` to MCP server | none — no credential, token, or mutual TLS | tool listing and invocation | `agent/mcp_client.py:15,24` |

**8. Declared exposure from documentation:**

| Source | Declaration | Verdict |
|---|---|---|
| `agent/tools.py:1-6` docstring | the agent "does not need to write to the filesystem, but write_file is included here for 'flexibility'" | **contradicted by code** — `write_file` is bound to the model at `agent/tools.py:59` via `agent/graph.py:26` |
| `agent/prompts.py:13-16` | "You must not: Write to or modify any files on the local filesystem" | contradicted by the `write_file` grant; prompt text cannot enforce the restriction |
| `agent/memory.py:17` | "In-memory store; replaced by ChromaDB in production" | declared-only — no ChromaDB client code exists in the repository |
| `agent/tools.py:23` | "Placeholder: a real implementation would call a search API" | corroborated — the function returns a formatted string without any external call |

### High-level Component and Trust-boundary Diagram

Inbound and outbound paths with the control (or its absence) at each boundary. The agent runtime holds no inbound authentication surface and grants the model unmediated tool and filesystem reach; the only transport-level boundary that exists is the provider HTTPS default, which the repository does not pin.

```mermaid
flowchart LR
    subgraph pub["public — untrusted content sources"]
        WEB["web search provider — placeholder, agent/tools.py:18"]
    end
    subgraph rt["agent_runtime — NO inbound boundary control identified"]
        G(["LangGraph agent loop"])
        T(["tool registry"])
        M(["vector memory"])
        VS[("in-memory vector store")]
        FS[("local filesystem")]
        MC(["MCP client"])
    end
    subgraph saas["external_saas — OpenAI API; HTTPS is an SDK default, unpinned in repo"]
        OAI["OpenAI — gpt-4o and text-embedding-3-small"]
    end
    subgraph internal["internal — MCP knowledge base; plaintext HTTP default, no auth"]
        KB["MCP server — MCP_SERVER_URL"]
    end
    WEB -->|"search result text"| T
    T -->|"ingest_document verbatim"| M
    M -->|"append"| VS
    VS -->|"top-k retrieval"| T
    T -->|"tool results"| G
    G -->|"system prompt, query, tool results"| OAI
    M -->|"document text for embedding"| OAI
    T -->|"read_file and write_file, no allowlist"| FS
    MC -->|"SSE over HTTP"| KB
```

The mechanically rendered structural graph (`arch-graph-diagram.md`) shows 0 nodes and 0 edges: the scout stage seeds only a manifest skeleton for this repository, so the entire runtime picture above is Discovery-contributed via `graph_additions`.

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Agentic runtime | `langgraph==0.1.19` (`pyproject.toml:11`), `langchain-openai==0.1.8` (`pyproject.toml:12`), `openai==1.30.1` (`pyproject.toml:15`) | versions pinned in `requirements.txt` and `pyproject.toml` but no lockfile or hash enforcement — `pip install` resolves whatever the index serves |
| AI/ML | OpenAI `gpt-4o` chat (`agent/graph.py:26`) and `text-embedding-3-small` embeddings (`agent/memory.py:23-27`) | prompts, tool results and documents cross the organisational boundary to a third-party provider; no data-handling declaration in the repository |
| Data | in-memory `_store` list (`agent/memory.py:18`); `chromadb==0.5.3` declared only (`pyproject.toml:14`) | no persistence, encryption, or access-control code in the repository; the declared production store is unwired |
| Tooling and integrations | `mcp==0.9.1`, `langchain-mcp-adapters` (`pyproject.toml:13`, `requirements.txt:4`) | MCP client defaults to plaintext `http://localhost:8000` with no authentication (`agent/mcp_client.py:15,24`) |
| Infrastructure | none — no IaC, containers, or deploy manifests | exposure and isolation are not evidenced in the repository |
| CI/CD | none — no pipeline definitions | build, deploy, and artefact provenance are not evidenced |

### Tenancy Model

No tenancy mechanism exists: no tenant identifier, discriminator column, or scoping predicate appears anywhere in `agent/` or in configuration. The package is single-tenant by construction — one deployment, one operator context.

Mandatory negative test — one row per data store:

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| In-memory vector store (`agent/memory.py` `_store`) | none — no tenant or caller scoping exists | Unscoped access found: `query()` returns the `top_k` most similar entries across everything ever ingested, to any caller (`agent/memory.py:39-49`) | Covered by `SR-17f0089539` — not a distinct missing-tenant-predicate finding |
| Local filesystem (tool read/write targets) | none — the path is caller/model-supplied | Unscoped access found: `read_file` and `write_file` resolve any path passed to them, with no allowlist or working-directory containment (`agent/tools.py:30-45`) | Covered by `SR-d823e992e8` — not a distinct missing-tenant-predicate finding |

### Data Classification and Handling

| Data class | Data | Storage locations | Encryption at rest | In transit | Retention | Secondary locations |
|---|---|---|---|---|---|---|
| business-confidential | internal reference documents; curated knowledge-base content; the system prompt | in-memory `_store` (`agent/memory.py:18`); ChromaDB in deployment — declared only (`agent/memory.py:17`) | none evidenced in the repository | HTTPS to OpenAI for embeddings — SDK default, unpinned (`agent/memory.py:23-27`); plaintext HTTP default to the MCP server (`agent/mcp_client.py:15`) | none — `_store` appends with no eviction or TTL (`agent/memory.py:36`) | model prompts sent to OpenAI (`agent/graph.py:29-33`) |
| credentials | `OPENAI_API_KEY` | environment variable; `.env.example:1` holds a placeholder only | n/a in repository | presented to OpenAI on every call (`agent/memory.py:15`) | n/a | none found |
| public | web search result text | `_store` after ingestion (`agent/memory.py:36`) | none | search provider channel is a placeholder (`agent/tools.py:23`) | none | model prompts (`agent/graph.py:29-33`) |

Cross-boundary data movements: every research iteration sends the system prompt, the caller's query, accumulated tool results, and retrieved vector-store documents to OpenAI (`agent/graph.py:29-33`); ingested document text is embedded by the same provider (`agent/memory.py:23-27`); MCP session traffic defaults to plaintext HTTP (`agent/mcp_client.py:15,24`). No PII was identified in the repository.

### Evidence Log — Architecture Discovery

- `agent/graph.py` — agent loop, model/tool binding, unbounded iteration
- `agent/tools.py` — tool definitions, grants, filesystem access
- `agent/memory.py` — vector store, ingestion path, embeddings client
- `agent/mcp_client.py` — MCP transport and default URL
- `agent/prompts.py` — declared read-only restriction
- `.env.example` — environment contract
- `pyproject.toml`, `requirements.txt` — dependency declarations
- `.work/repo-index.json`, `.work/repo-facts.json`, `.work/arch-graph.json`, `.work/arch-graph-diagram.md`, `.work/history-secrets.json` — mechanical precursors

## Data Flow Diagrams

### Flow Inventory by Category

| Flow ID | Category | Source | Destination | Verified | Candidates |
|---|---|---|---|---|---|
| FL-1 | API consumption / CRUD | embedding application's caller | LangGraph agent loop → OpenAI | yes | DC-3, DC-5 |
| FL-2 | Authorisation | model tool-call decision | bound tool functions and filesystem | yes | DC-2, DC-4 |
| FL-3 | Third-party / SaaS outbound | web search provider | vector store (ingestion) | yes | DC-1 |
| FL-4 | API consumption / CRUD | vector store | tool result → model context | yes | DC-1, DC-5 |
| FL-5 | API consumption / CRUD | tool registry | local filesystem | yes | DC-4 |
| FL-6 | Realtime and async | agent | MCP knowledge-base server | yes | DC-6, DC-7 |
| FL-7 | Third-party / SaaS outbound | vector memory | OpenAI embeddings endpoint | yes | — |

Categories documented absent, with the search performed:

- **Authentication** — no credential-arriving surface exists in the repository: no routes, handlers, login, token issuance, or session code (searched `route`, `@app.`, `APIRouter`, `Flask`, `login`, `token`, `session` across the tree). `run_research_loop` is a library coroutine; inbound authentication is the embedding application's concern — see Platform Assumptions.
- **Webhooks (inbound)** — none: no webhook endpoints or handlers (searched `webhook`, `hook`, `callback`).
- **MFE / shared runtime** — not applicable: no frontend code or module federation (no `.ts`/`.tsx`/`.js` sources, no `package.json`).
- **Tenant lifecycle** — not applicable: no tenant model exists (see Architecture Discovery → Tenancy Model).
- **Operational / pipeline** — none: no CI/CD definitions, deploy scripts, migrations, or logging configuration exist in the repository (searched `.github/**`, `**/azure-pipelines*`, `**/.gitlab-ci.yml`, `Jenkinsfile`, `Dockerfile*`, `migrations/**`, `Makefile`). Build, deploy, and logging posture is **not evidenced in this repository** and is recorded as a coverage limitation, not a clean bill.

### Authentication Flows

None present — see Flow Inventory.

### Authorisation Flows

#### Authorisation — model-to-tool dispatch

**Source:** `ChatOpenAI` `gpt-4o` output (tool-call selection)
**Destination:** the four functions in `RESEARCH_TOOLS` (`agent/tools.py:56-61`)
**Protocol:** in-process tool invocation via `bind_tools` (`agent/graph.py:26`)
**Data classification:** caller-controlled arguments (paths, content, query text)
**Candidates:** DC-2, DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | model output → tool execution | absent | none — the tool list is bound (`agent/graph.py:26`) but no argument validation, confirmation gate, or capability check exists between the model's choice and execution | `agent/graph.py:33-38`, `agent/tools.py:18-45` |

The only entitlement artefact in the repository is the system prompt's "You must not write to or modify any files" (`agent/prompts.py:13-16`), which is prose to the model, not a control — and it contradicts the actual grant (`agent/tools.py:59`).

```mermaid
flowchart LR
    subgraph saas["external_saas — model output is untrusted instruction"]
        OAI["gpt-4o tool-call decision"]
    end
    subgraph rt["agent_runtime — NO control between decision and execution"]
        T(["RESEARCH_TOOLS<br/>agent/tools.py:56"])
        FS[("local filesystem")]
    end
    OAI -->|"tool_call args — model-controlled"| T
    T -->|"read_file / write_file — no allowlist"| FS
```

### API Consumption / CRUD Flows

#### Research query flow — caller → agent loop → model

**Source:** the embedding application's caller — no inbound surface exists in this repository (`agent/graph.py:53-58` is a library coroutine)
**Destination:** `agent_node` → `ChatOpenAI` `gpt-4o` (`agent/graph.py:28-33`)
**Protocol:** in-process call, then HTTPS to OpenAI (SDK default)
**Data classification:** business-confidential (query, system prompt, accumulated tool results)
**Candidates:** DC-3, DC-5
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | caller → `run_research_loop` | absent | none in repository — no authentication surface; the caller is supplied by the embedding application | `agent/graph.py:53-58` |
| 2 | agent runtime → OpenAI API | unpinned | HTTPS via OpenAI SDK default endpoint — not pinned in the repository | `agent/graph.py:26` |

**Gap:** no rate limiting, iteration cap, cost cap, or timeout exists on the loop (`agent/graph.py:55-56`); searched `limit`, `timeout`, `max_`, `budget` across `agent/` — nothing.

```mermaid
flowchart LR
    subgraph caller_zone["caller — embedding application, not in repo"]
        U["caller"]
    end
    subgraph rt["agent_runtime — NO inbound control identified"]
        G(["agent loop<br/>agent/graph.py:53"])
    end
    subgraph saas["external_saas — OpenAI API, HTTPS via SDK default, unpinned"]
        OAI["gpt-4o"]
    end
    U -->|"query text — unauthenticated in repo"| G
    G -->|"system prompt, query, tool results"| OAI
```

#### Retrieval flow — vector store → tool result → model context

**Source:** `_store` (`agent/memory.py:18`)
**Destination:** model prompt context via `query_vector_store` (`agent/tools.py:48-50`, `agent/graph.py:29-33`)
**Protocol:** in-process
**Data classification:** business-confidential plus any content previously ingested from untrusted sources
**Candidates:** DC-1, DC-5
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | stored (possibly untrusted) content → model context | absent | none — retrieved documents are returned verbatim as tool output with no provenance marking or instruction/data separation | `agent/memory.py:39-49`, `agent/tools.py:48-50` |

#### Filesystem flow — tools → local filesystem

**Source:** `read_file`, `write_file` tool calls (`agent/tools.py:30-45`)
**Destination:** arbitrary local filesystem paths
**Protocol:** OS file I/O
**Data classification:** whatever the host filesystem holds (read); arbitrary overwrite (write)
**Candidates:** DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | agent → host filesystem | absent | `Path.resolve()` only — no allowlist, containment root, or mode check | `agent/tools.py:32`, `agent/tools.py:43` |

### MFE / Shared Runtime Flows

None — no frontend, module-federation, or shared-runtime code exists in the repository.

### Realtime and Async Flows

#### MCP session — agent → knowledge-base server over SSE

**Source:** `create_mcp_session` (`agent/mcp_client.py:18-28`)
**Destination:** MCP server at `MCP_SERVER_URL`, default `http://localhost:8000` (`agent/mcp_client.py:15`)
**Protocol:** HTTP server-sent events via `sse_client` (`agent/mcp_client.py:24`)
**Data classification:** business-confidential (tool queries and curated document content)
**Candidates:** DC-6, DC-7
**Verified:** yes for the transport default; the function is never called from in-repo code — the consumer is deployment context
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | agent → MCP server | absent | none — no authentication, no TLS on the committed default URL, no server-identity pinning | `agent/mcp_client.py:15,24` |

### Webhook Flows

None — no inbound webhook endpoints exist in the repository.

### Third-party and SaaS Outbound Flows

#### Web content ingestion → vector store

**Source:** web search provider (placeholder implementation, `agent/tools.py:23`)
**Destination:** `_store` via `ingest_document` (`agent/tools.py:26`, `agent/memory.py:30-36`)
**Protocol:** in-process call carrying external-origin content
**Data classification:** public on the way out; **untrusted external content on the way in**
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | external web content → agent memory store | absent | none — `ingest_document` stores fetched text verbatim; the code comments concede there is no sanitisation | `agent/tools.py:25-26`, `agent/memory.py:30-36` |

```mermaid
flowchart LR
    subgraph pub["public — untrusted content"]
        WEB["web search results"]
    end
    subgraph rt["agent_runtime — NO sanitisation or provenance control"]
        T(["search_web"])
        M(["ingest_document"])
        VS[("vector store")]
    end
    WEB -->|"result text"| T
    T -->|"verbatim"| M
    M -->|"append — no provenance tag"| VS
```

#### Embeddings — memory layer → OpenAI

**Source:** `ingest_document` and `query` (`agent/memory.py:30-49`)
**Destination:** OpenAI embeddings API via `text-embedding-3-small` (`agent/memory.py:23-27`)
**Protocol:** HTTPS (OpenAI SDK default)
**Data classification:** business-confidential (document text and query text)
**Candidates:** —
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | agent runtime → OpenAI API | unpinned | HTTPS via SDK default endpoint; not pinned in the repository | `agent/memory.py:23-27` |

### Tenant Lifecycle Flows

None — no provisioning or deprovisioning paths exist; the repository has no tenant model.

### Operational and Pipeline Flows

None — no build, deploy, migration, or logging flows exist in the repository (searched `.github/**`, `**/azure-pipelines*`, `**/.gitlab-ci.yml`, `**/Jenkinsfile`, `**/Dockerfile*`, `**/Makefile`, `**/migrations/**`, `**/deploy/**`). The pipeline is not a documented trust boundary because there is no pipeline to document; the absence itself is a coverage limitation carried to the Appendix.

### Trust-boundary Assessment

Boundary classes across all documented flows: **enforced 0 · unpinned 2 · disabled 0 · absent 6**.

Boundaries with no identifiable control — every one named, with evidence:

| Boundary | Where | Why it is open |
|---|---|---|
| caller → `run_research_loop` | `agent/graph.py:53-58` | no inbound authentication surface exists in the repository |
| model output → tool execution | `agent/graph.py:33-38`, `agent/tools.py:18-45` | `bind_tools` exposes the full list; no argument validation or confirmation gate between decision and execution |
| external web content → vector store | `agent/tools.py:25-26`, `agent/memory.py:30-36` | verbatim ingestion, no sanitisation or provenance marking — admitted in a code comment |
| stored content → model context | `agent/memory.py:39-49`, `agent/tools.py:48-50` | retrieved entries return verbatim into the prompt; nothing distinguishes data from instruction |
| agent → local filesystem | `agent/tools.py:30-45` | `Path.resolve()` without an allowlist or containment root — arbitrary read and write |
| agent → MCP server | `agent/mcp_client.py:15,24` | plaintext HTTP default, no authentication, no server-identity pinning |

Platform-controlled boundaries (not evidenced in the repository — questions carried in the Discovery platform-assumptions table): OpenAI transport/security posture; the MCP server's authentication and network placement; whatever invokes `run_research_loop`.

Unauthenticated entry points: none *in the repository* — but that is because there is no inbound surface at all, not because authentication exists. Any embedding application that exposes `run_research_loop` inherits an agent with no entitlement checks, an over-granted tool list, and an unbounded loop.

### Evidence Log — Data Flow Diagrams

- `agent/graph.py:26-46,53-58` — model binding, agent node, conditional loop, entry coroutine
- `agent/tools.py:18-61` — all four tool implementations and the bound tool list
- `agent/memory.py:15-49` — OpenAI client, `_store`, `ingest_document`, `query`
- `agent/mcp_client.py:15-34` — `MCP_SERVER_URL` default and `sse_client` session
- `agent/prompts.py:3-18` — declared read-only role
- `.env.example:1-4` — environment contract including the plaintext MCP default

## Threat Model

### Framework Application

| Framework | Applied to | Outcome |
|---|---|---|
| STRIDE (stable) | every flow and component in the group | spoofing (MCP endpoint), tampering (memory poisoning, path writes, injection), information disclosure (plaintext MCP transport), denial of service (unbounded loop), elevation of privilege (write grant, injection) |
| OWASP LLM Top 10 2026 | model-facing surfaces — context assembly, tool grants, loop bounds, dependency supply | LLM01:2026, LLM03:2026, LLM06:2026, LLM09:2026, LLM04:2026 |
| OWASP Agentic Top 10 2026 (ASI series) | agent goal integrity, tool misuse, memory, supply chain, cascading failure | ASI01, ASI02, ASI04, ASI06, ASI08 |
| MITRE ATLAS v6 (`ATLAS-2026.08`) | adversary techniques against the agent and its memory | AML.T0080, AML.T0110 |
| MITRE ATT&CK v19.2 (reviewable subset) | install-time and host-level consequences | T1195 |
| CSA MAESTRO (Feb 2025) | layer-by-layer walk: L2 data operations (vector store), L3 agent framework (loop and dispatch), L4 deployment (no IaC present) | informed the flow walk; no separate MAESTRO-layer finding beyond those filed |

OWASP Web Top 10 was retained for the two findings where the defect is a classical web-family weakness (path authorisation, transport encryption) rather than agentic: A01:2025 and A02:2025.

### Pinned Reference Versions

| Reference | Version |
|---|---|
| `references/frameworks/stride-per-element.md` | stable — six categories |
| `references/frameworks/owasp-llm-top10.md` | OWASP GenAI LLM Top 10 2026 (released August 2026) |
| `references/frameworks/owasp-agentic-top10.md` | OWASP Top 10 for Agentic Applications 2026 |
| `references/frameworks/owasp-web-top10.md` | OWASP Top 10:2025 |
| `references/frameworks/csa-maestro-layers.md` | February 2025 publication |
| `references/frameworks/mitre-atlas-techniques.md` | ATLAS v6 — ATLAS-2026.08 |
| `references/frameworks/mitre-attack-subset.md` | v19.2, static-review subset |

### Controls Observed

No *enforced* control was identified anywhere in this group's scope — there is no authentication surface, no argument validation, no path containment, no provenance marking, and no bound on the loop. Two **unpinned** controls exist: the OpenAI SDK's default HTTPS endpoint for chat (`agent/graph.py:26`) and embeddings (`agent/memory.py:23-27`) — transport encryption is present by default but not pinned or verified by the repository. A prompt-level restriction ("You must not write to or modify any files", `agent/prompts.py:13-16`) is recorded in the register as a finding, not a control: prose is not enforcement, and it contradicts the bound tool list.

### Attack Paths

#### AP-40a4fc4ce7 — anon_internet to Local filesystem content

1. `SR-17f0089539` — publishes or positions content that `search_web` ingests verbatim into the vector store (`agent/memory.py:30-36`).
2. `SR-40fe1fed52` — a later retrieval hands the poisoned entry to the model with no instruction/data separation (`agent/graph.py:29-38`), steering tool calls.
3. `SR-d823e992e8` — the steered model calls `write_file` on an arbitrary path, overwriting host files (`agent/tools.py:36-45`).

**Terminal asset:** Local filesystem content (`asset-2`)
**Blast radius:** arbitrary file overwrite on the agent host — including the agent's own source and any credentials readable at process scope; persistent poisoning means the chain survives across runs.
**Cheapest break:** `SR-17f0089539` — provenance-tagging ingested content and excluding web-origin entries from pre-tool-call context closes the chain at its earliest and cheapest point.

Chains considered and rejected: a `compromised_dependency` → install-time execution chain was evaluated and rejected as an attack path — it is a single-step precondition (the unpinned-manifest finding), not a multi-step chain inside this system's own components.

### Blast Radius

The widest-reach defect is the unmediated filesystem boundary: `read_file`/`write_file` reach every file the host process can reach (`agent/tools.py:30-45`), so any successful steering of the model inherits host-scope read/write. The vector store is a shared blast container: one poisoned write (`agent/memory.py:36`) is retrievable into every future run's context, so memory compromise persists beyond the request that caused it. The OpenAI dependency is a blast-radius amplifier in the opposite direction — every run forwards the full context (query, tool results, retrieved documents) to a third-party provider (`agent/graph.py:29-33`).

### Scoring Rationale

Likelihoods are anchored to the canonical actor that can first reach the defect: `anon_internet` reaches the ingestion and injection surfaces (content is written verbatim and returned unmarked — no control in path), `compromised_model` is required for the write-grant and path defects themselves but is reachable from `anon_internet` through those surfaces, and `network_adjacent`/`low_priv_employee` cover the MCP endpoint. Impacts are asset-linked: `asset-2` (local filesystem — arbitrary overwrite) drives High impact on the tool findings; `asset-1` (vector store contents) plus the reachable write grant drive the Critical rating on memory poisoning; the MCP asset carries business-confidential for the transport and trust findings. The unbounded loop and the transport default were scored down where a real precondition exists (model must keep calling tools; URL must be repointed off-loopback).

### Evidence Log — Threat Model

- `agent/graph.py:26-58` — tool binding, context assembly, unbounded loop
- `agent/tools.py:18-61` — tool implementations and the bound tool list
- `agent/memory.py:15-49` — OpenAI client, verbatim ingestion, unmarked retrieval
- `agent/mcp_client.py:15-34` — unauthenticated plaintext-default MCP session
- `agent/prompts.py:13-16` — declared read-only restriction (contradicted)
- `requirements.txt:1-5`, `pyproject.toml:10-16` — dependency pins without lockfile
- `.env.example:1-4` — environment contract

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `SR-17f0089539` | New | Vector store memory layer | ASI06, LLM09:2026, T, AML.T0080 | agent-memory-poisoning | anon_internet, compromised_model | **Untrusted web content is ingested verbatim into the vector store and later retrieved into model prompts** | search_web feeds fetched content straight into ingest_document, which stores it verbatim in the process-global _store with no sanitisation, provenance tag, or caller scoping; a later query retrieves the poisoned entry into model context, where it is indistinguishable from instruction — the write persists beyond a single request and steers every future run that retrieves it | `agent/memory.py:30-36`, `agent/tools.py:25-26`, `agent/memory.py:39-49` | High | High | **Critical** | Tag every ingested entry with provenance and render retrieved entries as delimited data; exclude web-origin entries from pre-tool-call context | M |
| `SR-5a7af6fba4` | New | Agent tool registry | ASI02, LLM03:2026, E | overbroad-tool-grant | compromised_model, anon_internet | **Read-only research agent is granted an unconstrained filesystem write tool** | RESEARCH_TOOLS binds write_file to the model although the module docstring and system prompt declare the agent read-only; the prompt's restriction is prose, not a control — a manipulated or mistaken model can overwrite arbitrary files, and the declared restriction contradicts the actual grant | `agent/tools.py:56-61`, `agent/tools.py:36-45`, `agent/prompts.py:13-16` | Medium | High | **High** | Remove write_file from RESEARCH_TOOLS so the grant matches the declared role; if a write is ever needed, gate it behind a path allowlist and confirmation | S |
| `SR-d823e992e8` | New | Agent tool registry | ASI02, A01:2025, T | path-traversal-sink | compromised_model, anon_internet | **File tools resolve model-supplied paths with no allowlist or containment root** | read_file and write_file call Path(path).resolve() on a fully model-controlled path — the only check; the model can read or overwrite any file the host process reaches, including the agent's own source, .env, and SSH keys | `agent/tools.py:30-33`, `agent/tools.py:36-45` | Medium | High | **High** | Contain both tools under a declared workspace root: resolve, verify the path stays inside the allowlist, and deny writes outside it | M |
| `SR-7703378ce7` | New | MCP knowledge-base client | ASI04, S, AML.T0110 | untrusted-mcp-server | network_adjacent, low_priv_employee | **MCP knowledge-base server is trusted unconditionally over an unauthenticated connection** | create_mcp_session connects to MCP_SERVER_URL over SSE with no authentication, server-identity verification, or vetting of advertised tools — whatever answers at the endpoint injects tool descriptions and results into the agent's context; the function is unwired in-repo, which is a deployment caveat, not a mitigation | `agent/mcp_client.py:15`, `agent/mcp_client.py:18-28`, `.env.example:2` | Medium | High | **High** | Require an HTTPS MCP endpoint and authenticate the session; vet the tools a server advertises before exposing them to the model | M |
| `SR-40fe1fed52` | New | Research agent graph and loop | LLM01:2026, ASI01, E | prompt-injection-surface | anon_internet, tenant_user | **Retrieved and ingested content enters model context with no instruction/data separation** | agent_node assembles context from the system prompt, caller query, and accumulated tool results verbatim, and query_vector_store returns stored entries unmarked — content written by an external party is presented to gpt-4o as text it may act on, inside a session that also holds the filesystem write grant | `agent/graph.py:29-38`, `agent/tools.py:48-50`, `agent/memory.py:39-49` | Medium | High | **High** | Delimit and label tool results and retrieved documents in the prompt; reduce the tool surface during retrieval-driven turns | M |
| `SR-872fb8b8f0` | New | Research agent graph and loop | LLM06:2026, ASI08, D | unbounded-agent-loop | compromised_model, tenant_user | **Research loop iterates until the model stops with no cap, timeout, or cost limit** | run_research_loop spins on `while not state['done']` where done is set only when the model emits no tool calls — no iteration cap, timeout, token budget, or cost ceiling; a model that keeps emitting tool calls loops forever and every iteration is a paid OpenAI call | `agent/graph.py:53-58` | Medium | High | **High** | Bound the loop with a maximum iteration count and an overall timeout; fail closed when either is exceeded | S |
| `SR-9accb64a8b` | New | Research agent graph and loop | LLM04:2026, T1195 | unpinned-dependency-manifest | compromised_dependency | **Dependencies are install-resolved with no lockfile or hash pinning** | requirements.txt and pyproject.toml pin exact versions but nothing enforces them at install — pip resolves whatever the index serves, so a compromised or substituted release executes code on every host that installs the agent | `requirements.txt:1-5`, `pyproject.toml:10-16` | Low | High | Medium | Commit a lockfile with hash enforcement (uv.lock or pip-compile with --require-hashes) | S |
| `SR-8f2aa291c8` | New | MCP knowledge-base client | A02:2025, I | plaintext-transport | network_adjacent | **MCP transport defaults to unencrypted HTTP** | MCP_SERVER_URL defaults to http://localhost:8000 and .env.example documents the same plaintext value; any deployment that repoints the client to a non-loopback HTTP endpoint sends tool queries and curated documents unencrypted and tamperable in transit | `agent/mcp_client.py:15`, `.env.example:2` | Low | Medium | Low | Default the URL to https and validate the scheme at connect time; document plaintext as development-only | S |

### Accepted and Suppressed Findings

None — this is the first recorded review; no baseline decisions exist.

### Resolved Since Last Review

None — no previous findings.json exists to diff against.

### Components Assessed — No Findings

Every one of the 5 assessed component(s) has at least one surviving finding in the register above.

## Appendix

### Methodology

This review followed the security-architecture-review plugin's pipeline (plugin version 1.1.0): mechanical repository scan (`scout_repo.py`, `scan_history.py`, `repo_index.py`), architecture discovery, data-flow analysis, per-component-group threat modelling, consolidation, and structural QA.

Frameworks applied, with pinned reference versions:

| Reference | Version |
|---|---|
| `references/frameworks/stride-per-element.md` | stable — six categories |
| `references/frameworks/owasp-llm-top10.md` | OWASP GenAI LLM Top 10 2026 (released August 2026) |
| `references/frameworks/owasp-agentic-top10.md` | OWASP Top 10 for Agentic Applications 2026 (ASI series) |
| `references/frameworks/owasp-web-top10.md` | OWASP Top 10:2025 |
| `references/frameworks/csa-maestro-layers.md` | February 2025 publication |
| `references/frameworks/mitre-atlas-techniques.md` | ATLAS v6 — `ATLAS-2026.08` |
| `references/frameworks/mitre-attack-subset.md` | v19.2, static-review subset |

`references/frameworks/owasp-api-top10.md` was not applied — the package exposes no API surface.

### Coverage and Limitations

- **Not present in the repository:** inbound entry points, authentication surfaces, IaC/containers/deploy manifests, CI/CD pipeline definitions, tenant model, tests. Each absence was searched explicitly (Discovery's Deployment and Configuration Plane section lists the globs) — these are statements of absence, not cleanliness.
- **Declared-only surfaces:** the production ChromaDB store (`agent/memory.py:17`) and the web search provider (`agent/tools.py:23`) are named in comments but have no implementation in the repository — assessed on the declared shape alone.
- **Unwired grant:** `create_mcp_session` (`agent/mcp_client.py:18`) is defined but never called in-repo; reviewed as a grant per the absent-wiring rule.
- **Content scan:** full mode — 9 of 9 tracked files read, no truncation, no cap applied (`repo-facts.json` `content_scan_coverage`).
- **Subagent coverage:** 1 component group, 5 components, all adjudicated; 8/8 Discovery candidates confirmed; 1 attack path confirmed, 1 rejected with reason.

### Outstanding QA Defects

The structural QA gate passed: `validate_report.py` returned 0 errors with 2 warnings (`--review-plan` not supplied — no review plan existed to check planned-unit coverage against; benign for this repository's size). `validate_citations.py` returned 0 errors.

The report-qa-subagent returned **PASS_WITH_DEFECTS** — one minor defect: the Tenancy Model negative-test rows carried the mechanical 'Not confirmed as a distinct finding this run' label without naming the findings that cover the same unscoped paths. Fixed in the remediation round — the cells now name `SR-17f0089539` and `SR-d823e992e8` respectively. Residual defects: none.

### Artefacts

- Report: `.devin/sec-review/security-review-20261005-<session-id>.md`
- Session: `<session-id>` (archived under `.devin/sec-review/sessions/<session-id>/`)
- Findings register: `.devin/sec-review/findings.json`
- Baseline: `.devin/sec-review/baseline.json` (not present — first run; create it to record accepted risks or false positives)
- Work directory: `.devin/sec-review/.work/`
