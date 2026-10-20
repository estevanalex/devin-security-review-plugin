# Security Architecture Review — agentic-langgraph-smoke

**Repository:** `C:/Repositories/corpus-work/agentic-langgraph-smoke`
**Review date:** 2026-08-14
**Commit:** not recorded (no commit SHA available at preflight)
**Branch:** `main`
**Session:** `d64af075`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full-mode review of the repository — 9 files under `agent/` plus packaging manifests; no serving layer, tests, CI/CD, or IaC exist in-repo, so deployment posture is unevidenced.
- **Attack paths.** 1 confirmed chain — `AP-459740079d`: an anonymous party plants instruction-shaped content into the vector store (`SR-1ea10e80bc`), it is retrieved verbatim into model context (`SR-0c4ae5578b`), steers the model to call `write_file` (`SR-e183470f07`), and lands on an arbitrary path (`SR-8b0e9eeeab`) — terminal asset `asset:host-filesystem`.
- **Architecture.** A LangGraph research agent on `gpt-4o` exposing `run_research_loop(query)`, four local tools (web search, file read/write, vector-store query), an in-memory embedding store, and an MCP client to an internal knowledge-base server.
- **Risk posture.** Critical: 1 · High: 5 · Medium: 1 · Low: 1 — 8 active findings.
- **Highest-risk findings.** `SR-1ea10e80bc` (agent-memory-poisoning, Critical); `SR-e183470f07` (overbroad-tool-grant, High); `SR-8b0e9eeeab` (path-traversal-sink, High).
- **Delta since last review.** First run — New: 8 · Persisting: 0 · Resolved: 0 · Accepted: 0.
- **Frameworks applied.** STRIDE; OWASP Top 10 (Web) 2025; OWASP GenAI LLM Top 10 2026; OWASP Top 10 for Agentic Applications 2026; MITRE ATLAS v6/ATLAS-2026.08; CSA MAESTRO (Feb 2025); MITRE ATT&CK Enterprise v19.2.

**Residual risk roll-up** — active findings counted by current `risk_rating` vs the rating expected if every mitigation lands (`risk_after_mitigation`). Computed from `findings.json`; a finding with no `risk_after_mitigation` counts at its current rating.

| Rating | Current | Expected post-mitigation |
|---|---|---|
| Critical | 1 | 0 |
| High | 5 | 0 |
| Medium | 1 | 2 |
| Low | 1 | 6 |

## Scope and Context

### Business Context

No confirmed business context — this run used Discovery's inference only (`context.json` does not exist; the six-state lifecycle never reached `confirmed`).

### Confirmation Age

Never confirmed — `context.json` has no `confirmed_on` timestamp.

### Deferred Units

No units deferred this run — `review-plan.json` is absent and no deployable unit exceeded the scope budget.

### Platform Assumptions

Copied verbatim from Architecture Discovery's Deployment and Configuration Plane table:

| Control relied on | Question for the platform owner | Evidence |
|---|---|---|
| Deployment/runtime environment for the agent | Where is `run_research_loop` invoked from, and does that entry point authenticate the caller who supplies `query`? No serving layer exists in this repository | `agent/graph.py:53-58` |
| MCP server provenance | Is the MCP knowledge-base server a trusted internal deployment, and is the endpoint restricted to loopback/private networking? | `agent/mcp_client.py:15` |
| OpenAI tenant isolation | Which OpenAI organisation/project does `OPENAI_API_KEY` belong to, and what data-processing terms cover prompts and embeddings sent to it? | `agent/memory.py:15`, `agent/graph.py:26` |
| Web search provider | `search_web` is a stub — which search API will it call, and what sanitisation applies to returned content? | `agent/tools.py:18-27` |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| Python | no surface | no surface | No HTTP/route surface exists: the package is a library exposing `run_research_loop(query)`, not a service; route decorators, explicit registration, and middleware/auth wiring were searched for across `agent/*.py` and none were found. This is "no such surface", not an extraction gap. |

### Adjudication Tail

No adjudication budget exceeded this run — all 8 discovery candidates were confirmed, none rejected or left unverified. Threat-model coverage gaps recorded: the MCP tool wiring into the dispatch surface is inferred from the `mcp_client.py` docstring (`list_mcp_tools` returns names only; no in-repo code adds them to `RESEARCH_TOOLS`), and no serving layer exists in-repo so `anon_internet` reachability is scored on the unauthenticated in-repo caller contract.

## Architecture Discovery

### Component and Technology Inventory

| Surface | Type and Technology | Evidence |
|---|---|---|
| `research-agent` Python package (`agent/`) | Library/CLI-style deployable: LangGraph `StateGraph` agent loop, Python >=3.11, setuptools | `pyproject.toml:5-20`, `agent/graph.py:24-50` |
| Agent graph and research loop | `langgraph.graph.StateGraph` single node `agent` with a self-loop on `done`; `langchain-openai` `ChatOpenAI` (`gpt-4o`) with bound tools | `agent/graph.py:11-15`, `agent/graph.py:26`, `agent/graph.py:40-47` |
| Agent tool registry | Four callable tools bound to the model: `search_web`, `read_file`, `write_file`, `query_vector_store` | `agent/tools.py:56-61` |
| Vector-store memory layer | In-process Python list `_store` holding `{embedding, content, source}`; OpenAI `text-embedding-3-small` embeddings; comment says ChromaDB in production | `agent/memory.py:15-18`, `agent/memory.py:30-49`, `requirements.txt:4` |
| MCP knowledge-base client | `mcp` Python SDK `ClientSession` over SSE transport; endpoint from `MCP_SERVER_URL`, default `http://localhost:8000` | `agent/mcp_client.py:11-15`, `agent/mcp_client.py:18-28` |
| Agent system prompt | Static `RESEARCH_SYSTEM_PROMPT` declaring a read-only research role | `agent/prompts.py:3-19` |
| External service: OpenAI API | Chat model `gpt-4o` (`agent/graph.py:26`) and embeddings `text-embedding-3-small` (`agent/memory.py:23-26`); API key from `OPENAI_API_KEY` env var (`agent/memory.py:15`) | `agent/graph.py:26`, `agent/memory.py:15` |
| External service: MCP knowledge base | SSE endpoint, default `http://localhost:8000` (`agent/mcp_client.py:15`, `.env.example:2`) | `agent/mcp_client.py:15` |
| External dependency: ChromaDB | Declared dependency `chromadb==0.5.3`; the code comment at `agent/memory.py:17` says it replaces the in-memory store in production — not wired in the reviewed code | `requirements.txt:4`, `pyproject.toml:14`, `agent/memory.py:17` |
| External dependency: web search | `search_web` is a placeholder stub that fabricates a results string and ingests it | `agent/tools.py:18-27` |

No test-only surfaces were identified; the repository contains no test files (searched `test_`, `_test`, `tests/`, `conftest` — `repo-index.json` `test_and_fixture_files` count is 0).

### Secrets and Credential Material

No live credentials found in the working tree or in git history.

- `.env.example:1-4` — `OPENAI_API_KEY=your-openai-key-here`, `MCP_SERVER_URL`, `CHROMA_HOST`, `CHROMA_PORT`: all values are placeholders (`your-openai-key-here`) or non-sensitive defaults in a template file that ships no real environment. Classification: **Placeholder / reference, not secret** — not a finding.
- `agent/memory.py:15` — `os.environ["OPENAI_API_KEY"]`: environment-variable reference, not a committed secret.
- `agent/mcp_client.py:15` — `os.environ.get("MCP_SERVER_URL", ...)`: environment-variable reference with an `http://` default; the plaintext default is handled as a transport finding candidate, not a secret.
- Git history: `history-secrets.json` reports 1 of 1 commit scanned, all 22 patterns completed, `secret_count` 0 — no historical candidates.

### Deployment and Configuration Plane

The repository contains no IaC, pipeline, container, compose, or deployment artefacts. Searched `repo-index.json` categories `iac_files`, `ci_cd_files`, `container_files`, `compose_files`, `app_config_files`, `runtime_config_files` — all zero; the only configuration artefact is `.env.example`.

**1. Configuration resolution (keys that gate a control)**

| Key | Effective value | Classification | Evidence |
|---|---|---|---|
| `MCP_SERVER_URL` | `http://localhost:8000` default when unset | `configured` — plaintext HTTP default ships in code and is repeated in `.env.example` | `agent/mcp_client.py:15`, `.env.example:2` |
| `OPENAI_API_KEY` | read from environment; no fallback | `configured` — required; `os.environ[...]` raises at import if unset | `agent/memory.py:15` |
| `CHROMA_HOST` / `CHROMA_PORT` | `localhost`/`8000` in `.env.example`; no code reads them | `unresolvable` — documented for a production ChromaDB path that is not wired | `.env.example:3-4`, `agent/memory.py:17` |

**2. Deployment posture**

| Resource | Pinned | Unpinned | Evidence |
|---|---|---|---|
| MCP knowledge-base endpoint | URL scheme/host via env var | No TLS requirement, authentication, or server-identity check is declared anywhere | `agent/mcp_client.py:15`, `agent/mcp_client.py:24` |
| OpenAI API endpoint | SDK default (not stated in repo) | Endpoint, TLS posture, and organisation scoping are not pinned in this repository | `agent/graph.py:26`, `agent/memory.py:15` |

**3. Secret arrival**

| Secret | Arrival mode | Status | Evidence |
|---|---|---|---|
| `OPENAI_API_KEY` | Environment variable | Reference — no literal present | `agent/memory.py:15`, `.env.example:1` |

No sibling keys using vault indirection exist; there is no substitution source to collide with.

**4. Platform assumptions**

| Control relied on | Question for the platform owner | Evidence |
|---|---|---|
| Deployment/runtime environment for the agent | Where is `run_research_loop` invoked from, and does that entry point authenticate the caller who supplies `query`? No serving layer exists in this repository | `agent/graph.py:53-58` |
| MCP server provenance | Is the MCP knowledge-base server a trusted internal deployment, and is the endpoint restricted to loopback/private networking? | `agent/mcp_client.py:15` |
| OpenAI tenant isolation | Which OpenAI organisation/project does `OPENAI_API_KEY` belong to, and what data-processing terms cover prompts and embeddings sent to it? | `agent/memory.py:15`, `agent/graph.py:26` |
| Web search provider | `search_web` is a stub — which search API will it call, and what sanitisation applies to returned content? | `agent/tools.py:18-27` |

**5. Entitlement reconciliation**

No entitlement tokens, roles, scopes, or policy names exist in the repository — the system prompt's "You must not write to or modify any files" (`agent/prompts.py:13-16`) is the only declared restriction, and it is contradicted by the `write_file` grant in `RESEARCH_TOOLS` (`agent/tools.py:56-61`). That contradiction is a declared-vs-enforced mismatch: the prompt is prose, not an enforcement point.

| Declared entitlement/restriction | Enforced in code | Verdict |
|---|---|---|
| "must not write to or modify any files" (`agent/prompts.py:13-16`) | No — `write_file` is bound to the model at `agent/graph.py:26` via `RESEARCH_TOOLS` (`agent/tools.py:56-61`) | Contradicted — declared restriction has no enforcing mechanism |

**6. Token validation**

No token-accepting surface exists in the repository — no HTTP server, webhook, or inbound credential parsing (searched `route_and_handler_files`, `auth_and_middleware_files`: zero entries in `repo-index.json`).

**7. Identity inventory**

| Identity | What it can reach | Evidence |
|---|---|---|
| `OPENAI_API_KEY` env var | OpenAI chat and embeddings APIs | `agent/memory.py:15` |
| MCP client | Whatever the configured `MCP_SERVER_URL` serves — no per-service credential, no mutual authentication | `agent/mcp_client.py:15-28` |

**8. Declared exposure from documentation**

No README, runbook, ADR, or docs directory exists (`docs_and_runbooks` count 0 in `repo-index.json`). The module docstrings are the only intent statements: `agent/tools.py:1-6` states the agent "does not need to write to the filesystem" — contradicted by the bound `write_file` (`agent/tools.py:36-45`); `agent/memory.py:17` states the in-memory store is "replaced by ChromaDB in production" — a declared deployment difference with no corresponding configuration in the repository.

### High-level Component and Trust-boundary Diagram

The mechanically rendered graph (`arch-graph-diagram.md`) contains 0 nodes, 0 edges, and 0 trust zones — `scout_repo.py` seeded no structural nodes for this layout (no lockfile, no workspace config, no IaC), so all nodes and edges in the graph additions below come from manual tracing.

The following diagram is this section's diagram: it shows the agent process, its untrusted inputs, and the external boundaries its flows cross, with the control status at each.

```mermaid
flowchart LR
    subgraph caller["Caller — trust level not evidenced in repo"]
        U["User or upstream caller<br/>supplies query"]
    end
    subgraph agentproc["Agent process — NO boundary control identified"]
        G(["LangGraph agent loop<br/>agent/graph.py"])
        T["Tool registry<br/>agent/tools.py"]
        M[("In-memory vector store<br/>agent/memory.py")]
    end
    subgraph external["External — organisational boundary"]
        OAI["OpenAI API<br/>gpt-4o + embeddings"]
        MCP["MCP knowledge base<br/>http://localhost:8000 default"]
        WEB["Web search results<br/>stubbed in agent/tools.py"]
    end
    U -->|"query string, unauthenticated in-repo"| G
    G -->|"HTTPS, OPENAI_API_KEY env"| OAI
    G -->|"bound tool calls"| T
    T -->|"embed + verbatim ingest"| M
    T -->|"HTTP SSE, no auth, no TLS"| MCP
    WEB -->|"untrusted content, unsanitised"| M
```

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller → agent (`query` input) | Absent | None identified — `run_research_loop(query)` accepts any caller-supplied string; no auth surface exists in-repo | `agent/graph.py:53-58` |
| 2 | Agent → OpenAI API | Enforced (partially) | TLS + API key are SDK defaults; only the key source is in-repo | `agent/memory.py:15` |
| 3 | Agent → MCP server | Absent | No authentication, no TLS requirement; default is plaintext HTTP | `agent/mcp_client.py:15`, `agent/mcp_client.py:24` |
| 4 | External web content → vector store | Absent | None — `ingest_document` stores fetched content verbatim; the code comment concedes no sanitisation | `agent/memory.py:30-36`, `agent/tools.py:24-26` |
| 5 | Model → filesystem (via `write_file`/`read_file`) | Absent | No path allowlist or containment root; the only restriction is prose in the system prompt | `agent/tools.py:30-45`, `agent/prompts.py:13-16` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | Python >=3.11 package `research-agent`; `langgraph==0.1.19`, `langchain-openai==0.1.8` (`requirements.txt:1-2`) | Agent loop has no iteration cap, timeout, or cost ceiling (`agent/graph.py:55-57`) |
| Middleware | None present | Searched for middleware/filters/guards — none exist; the only gate on model behaviour is the system prompt prose (`agent/prompts.py:3-19`) |
| Data | In-process `_store` list (`agent/memory.py:18`); `chromadb==0.5.3` declared but not wired (`requirements.txt:4`) | Ingested external content stored verbatim; no provenance, sanitisation, or scoping (`agent/memory.py:30-36`) |
| Infrastructure | None declared — no IaC, Dockerfile, compose, or CI/CD files | Deployment posture entirely unevidenced in this repository |
| CI/CD | None present | No pipeline files found; dependency install relies on `requirements.txt`/`pyproject.toml` pins with no lockfile or hashes (`requirements.txt:1-5`) |
| AI/ML | `openai==1.30.1`, `langchain-openai`, `mcp==0.9.1` (`requirements.txt:1-5`); `ChatOpenAI` bound with `RESEARCH_TOOLS` (`agent/graph.py:26`) | Tool grant includes `write_file`, exceeding the declared read-only role (`agent/tools.py:56-61`) |

### Tenancy Model

**Model: single-tenant / none.** No tenant discriminator, organisation ID, or per-principal data partitioning exists anywhere in the repository — searched for `tenant`, `org_id`, `account_id`, `workspace` across all 9 files; no matches. The vector store is a process-global list (`agent/memory.py:18`) shared by every caller of the same process.

Mandatory negative test:

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| In-memory vector store `_store` (`agent/memory.py`) | None — no tenant or caller discriminator exists | Unscoped path present by construction: `query()` scores and returns entries across the whole `_store` with no caller or provenance predicate (`agent/memory.py:39-49`), and `ingest_document` appends without a scope field beyond `source` (`agent/memory.py:30-36`). Checked all data-access call sites — `query()` is the only read path and `ingest_document` the only write path (`agent/tools.py:26`, `agent/tools.py:50`). With no tenant model this is not a cross-tenant defect in itself; it is recorded because the store mixes content of different provenance indistinguishably. | Not confirmed as a distinct finding this run |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Credentials | `OPENAI_API_KEY` | Process environment, read at `agent/memory.py:15` | Not applicable — held in env, never persisted by this code | Sent to OpenAI inside SDK TLS channel (SDK default; not pinned in-repo) | N/A — never written by this code |
| Business-confidential | User research `query` strings and accumulated `results` | `ResearchState` dict in memory (`agent/graph.py:18-21`) | None — in-process only | Query text crosses to OpenAI via `model.invoke` (`agent/graph.py:33`) | None — discarded when `run_research_loop` returns |
| Public / untrusted | Web-search result strings, MCP document content | Vector store `_store` (`agent/memory.py:18`) | None — plaintext Python objects | `search_web` content ingested without sanitisation (`agent/tools.py:24-26`) | **No retention or deletion mechanism** — entries accumulate for the process lifetime; searched for `delete`, `purge`, `ttl`, `expire` in `agent/`; no match |
| Derived (embeddings) | `text-embedding-3-small` vectors of ingested content | `_store[].embedding` (`agent/memory.py:35-36`) | None | Embedding request sent to OpenAI (`agent/memory.py:23-26`) | Same as above — no eviction |

Secondary-location sweep: no logs, caches, queues, search indices, backups, exports, non-production copies, client-side storage, or telemetry code exist in the repository (searched `logging`, `logrus`, `cache`, `backup`, `export` across `agent/` — no matches). LLM prompts: the caller's query and all retrieved/tool content are sent to the OpenAI API (`agent/graph.py:29-38`) — that is a cross-boundary disclosure of whatever the context contains, including anything ingested into memory.

**Cross-boundary summary**

| Class | Leaves boundary to | Purpose | Control | Evidence |
|---|---|---|---|---|
| Business-confidential (queries, results) | OpenAI API | Chat completions (`gpt-4o`) | TLS via SDK default; `OPENAI_API_KEY` auth | `agent/graph.py:26`, `agent/graph.py:33` |
| Public/untrusted text | OpenAI API | Embeddings | TLS via SDK default | `agent/memory.py:23-26` |
| Business-confidential (tool queries) | MCP server | Tool listing/session | **None** — HTTP default, no auth | `agent/mcp_client.py:15`, `agent/mcp_client.py:24` |

### Evidence Log — Architecture Discovery

- `pyproject.toml:5-20` — package identity and pinned dependencies
- `requirements.txt:1-5` — pinned dependencies, no lockfile or hashes
- `.env.example:1-4` — placeholder values only; plaintext `MCP_SERVER_URL` default
- `agent/graph.py:24-58` — graph construction, bound tools, unbounded loop
- `agent/tools.py:18-61` — tool implementations and the `RESEARCH_TOOLS` grant list
- `agent/memory.py:15-49` — OpenAI client init, verbatim ingestion, unscored/unscoped retrieval
- `agent/mcp_client.py:11-34` — SSE transport, plaintext default endpoint, no auth
- `agent/prompts.py:3-19` — declared read-only role, contradicted by tool grant
- `history-secrets.json` — 1 commit scanned, 22 patterns, 0 secrets
- `repo-index.json`, `repo-facts.json` — 9 files, no IaC/CI/test/docs artefacts

## Data Flow Diagrams

### Flow Inventory by Category

| Category | Flows | Status |
|---|---|---|
| Authentication | — | Absent: no credential-accepting surface exists in the repository (no routes, listeners, or token parsing) |
| Authorisation | — | Absent: no entitlement check exists; the only declared restriction is system-prompt prose (`agent/prompts.py:13-16`) |
| API consumption / CRUD | F-1 | Documented below — `run_research_loop` entry into the agent graph |
| MFE / shared runtime | — | Absent: no frontend, MFE, or shared-runtime artefacts |
| Realtime and async | F-3 (SSE transport) | Documented under Third-party outbound — the MCP SSE session is the only async channel |
| Webhooks (inbound) | — | Absent: no inbound webhook or HTTP listener |
| Third-party / SaaS outbound | F-2, F-3, F-4 | Documented below — OpenAI chat, OpenAI embeddings, MCP server, web search |
| Tenant lifecycle | — | Single-tenant; no provisioning/deprovisioning code |
| Operational / pipeline | — | Absent: no CI/CD, deploy, or migration artefacts (searched `ci_cd_files`, `iac_files`, `container_files`, `compose_files`, `scripts` in `repo-index.json` — all zero) |

### Authentication Flows

None. No credential arrives at any surface in this repository: there is no route, listener, message consumer, or token-accepting function. `run_research_loop(query)` (`agent/graph.py:53`) takes a caller-supplied string with no authentication in path. Searched `auth`, `token`, `login`, `middleware`, `Authorization` across `agent/` — the only hits are the `OPENAI_API_KEY` env read (`agent/memory.py:15`) and the MCP env var (`agent/mcp_client.py:15`), both outbound credentials, not inbound authentication.

### Authorisation Flows

None. No role, scope, permission, or policy check exists. The system prompt's "You must not write to or modify any files" (`agent/prompts.py:13-16`) is unenforced prose contradicted by the bound `write_file` tool (`agent/tools.py:56-61`).

### API Consumption / CRUD Flows

#### F-1 — Research query → agent loop → tools and memory

**Source:** Caller of `run_research_loop` (upstream caller; no in-repo entry point — the package is a library, `pyproject.toml:5-20`)
**Destination:** LangGraph `agent` node → `ChatOpenAI` model → bound tools → in-memory vector store
**Protocol:** In-process function calls; HTTPS to OpenAI inside the SDK
**Data classification:** Business-confidential (query text, results) crossing to OpenAI; public/untrusted content entering memory
**Candidates:** DC-1, DC-2, DC-3, DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller → `run_research_loop(query)` | Absent | None — the query string is placed verbatim into the model's user message | `agent/graph.py:31`, `agent/graph.py:53-58` |
| 2 | Agent node → `ChatOpenAI` (`gpt-4o`) | Enforced (partially) | TLS + API key are SDK defaults; the key source is `OPENAI_API_KEY` env var | `agent/graph.py:26`, `agent/memory.py:15` |
| 3 | Model → tool execution (`read_file`, `write_file`, `search_web`, `query_vector_store`) | Absent | No argument validation, path allowlist, or human confirmation; the declared read-only role is prompt prose only | `agent/tools.py:30-45`, `agent/tools.py:56-61`, `agent/prompts.py:13-16` |
| 4 | Tool/retrieval content → model context | Absent | Messages are assembled verbatim; no instruction/data separation | `agent/graph.py:29-38`, `agent/tools.py:48-50` |
| 5 | Web-search content → vector store write | Absent | `ingest_document` stores fetched content verbatim — no sanitisation or provenance gate | `agent/tools.py:24-26`, `agent/memory.py:30-36` |
| 6 | Loop termination | Absent | `done` derives solely from the model emitting no tool calls; no iteration cap, timeout, or cost limit | `agent/graph.py:38`, `agent/graph.py:53-58` |

**Gap:** the loop continuation condition is model-controlled: `done = not response.tool_calls` (`agent/graph.py:37`) inside `while not state["done"]` (`agent/graph.py:56`) — a model that keeps requesting tool calls never terminates.

```mermaid
flowchart LR
    subgraph caller["Caller — no auth in repo"]
        U["run_research_loop query"]
    end
    subgraph agentproc["Agent process — NO boundary control identified"]
        A(["agent node<br/>agent/graph.py"])
        T["RESEARCH_TOOLS<br/>agent/tools.py"]
        M[("vector store _store<br/>agent/memory.py")]
    end
    U -->|"query verbatim into prompt"| A
    A -->|"model output drives next step"| A
    A -->|"tool call args unvalidated"| T
    T -->|"verbatim ingest"| M
    M -->|"top_k retrieval, no provenance"| A
```

### MFE / Shared Runtime Flows

None — the repository contains no frontend shell, micro-frontend modules, or shared runtime (`mfe_modules` and `shared_frontend_runtime` are empty in `repo-index.json`).

### Realtime and Async Flows

The only asynchronous channel is the outbound MCP session — documented under Third-party and SaaS Outbound Flows (F-3). No inbound push channel, hub, consumer, or producer exists; searched `subscribe`, `websocket`, `consumer`, `queue`, `signalr` across `agent/` — no matches.

### Webhook Flows

None — no inbound webhook endpoint or signature-verification code exists.

### Third-party and SaaS Outbound Flows

#### F-2 — Agent → OpenAI API (chat + embeddings)

**Source:** `agent` node and `memory._embed`
**Destination:** OpenAI API — `gpt-4o` chat (`agent/graph.py:26`) and `text-embedding-3-small` embeddings (`agent/memory.py:23-26`)
**Protocol:** HTTPS via `openai`/`langchain-openai` SDK defaults
**Data classification:** Business-confidential — the caller's query plus every retrieved/tool result accumulated in `results` and message context crosses the organisational boundary; embedding requests carry ingested document text verbatim
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Agent process → OpenAI API | Enforced (partially) | TLS and API-key auth are SDK defaults; the repo pins neither endpoint nor data-handling terms | `agent/graph.py:26`, `agent/memory.py:15` |

**Notes:** classified context reaching a model provider is an organisational boundary crossing. No timeout, retry, or circuit-breaker is configured — `model.invoke` (`agent/graph.py:33`) and `_client.embeddings.create` (`agent/memory.py:23-26`) run with SDK defaults inside an unbounded loop.

#### F-3 — Agent → MCP knowledge-base server (SSE)

**Source:** `create_mcp_session` / `list_mcp_tools`
**Destination:** `MCP_SERVER_URL`, default `http://localhost:8000`
**Protocol:** SSE over HTTP (plaintext by default)
**Data classification:** Business-confidential — tool queries and returned curated document content
**Candidates:** DC-5, DC-6
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Agent process → MCP server | Absent | No authentication, no server-identity verification, no TLS requirement; URL is env-configurable | `agent/mcp_client.py:15`, `agent/mcp_client.py:24-28` |
| 2 | MCP tool results → agent context | Absent | Whatever the endpoint advertises or returns enters agent context unvetted — the function returns the raw `ClientSession` | `agent/mcp_client.py:26-28`, `agent/mcp_client.py:31-34` |

```mermaid
flowchart LR
    subgraph agentproc["Agent process"]
        C["create_mcp_session<br/>agent/mcp_client.py"]
    end
    subgraph external["External — NO control identified"]
        S["MCP server<br/>default http://localhost:8000"]
    end
    C -->|"HTTP SSE, no auth, no TLS"| S
    S -->|"tool descriptions and results, unvetted"| C
```

**Gap:** `create_mcp_session` and `list_mcp_tools` are never called from in-repo code — the module is wired for use but dormant in the reviewed snapshot. That is a deployment-context caveat, not a mitigation: the grant stands wherever the session is opened.

#### F-4 — Web search → vector store ingestion

**Source:** `search_web` tool (`agent/tools.py:18-27`)
**Destination:** `_store` via `ingest_document` (`agent/memory.py:30-36`)
**Protocol:** In-process (search implementation is a stub returning a fabricated string)
**Data classification:** Public/untrusted input becoming persistent agent memory
**Candidates:** DC-1, DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | External web content → memory write | Absent | None — verbatim `ingest_document` call; the code comment concedes "without sanitisation" | `agent/tools.py:24-26`, `agent/memory.py:30-36` |

**Note:** `search_web` is a placeholder (`agent/tools.py:23`), but the ingestion path it exercises is real code — the verbatim-write pattern will carry whatever a real search implementation returns.

### Tenant Lifecycle Flows

Not applicable — single-tenant model; no provisioning, deprovisioning, or suspension code exists (searched `provision`, `onboard`, `deprovision`, `deleteTenant`, `suspend` across all files; no matches).

### Operational and Pipeline Flows

None — no pipeline, deploy script, migration, or container artefact exists (all of `ci_cd_files`, `iac_files`, `container_files`, `compose_files`, `scripts` are empty in `repo-index.json`; no `.github`, `azure-pipelines`, or `Dockerfile` found). Dependency installation is the only build-adjacent flow: `requirements.txt:1-5` and `pyproject.toml:10-16` pin exact versions but there is no lockfile and no `--require-hashes` enforcement, so `pip install` resolves whatever the configured index serves.

### Trust-boundary Assessment

Boundary counts by class (across flows F-1 to F-4):

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 0 | — |
| Enforced (partially — platform/SDK-side control, not repo-pinned) | 2 | Agent → OpenAI (F-1 #2, F-2 #1) |
| Unpinned | 0 | — |
| Disabled | 0 | — |
| Absent | 7 | Caller → loop, model → tools, tool content → context, web content → memory, loop termination (F-1 #1, #3, #4, #5, #6); agent → MCP, MCP results → context (F-3 #1, #2) |

**Boundaries without an identified control:**

- Caller → `run_research_loop` (F-1): no authentication or authorisation surface exists in the repository (`agent/graph.py:53-58`).
- Model → tool execution (F-1): `write_file`/`read_file` resolve and act on arbitrary model-supplied paths (`agent/tools.py:30-45`).
- Tool/retrieval content → model context (F-1): verbatim assembly, no separation (`agent/graph.py:29-38`).
- Web content → vector store (F-1/F-4): verbatim ingestion (`agent/tools.py:24-26`).
- Loop termination (F-1): model-controlled `done` flag, no cap (`agent/graph.py:37`, `agent/graph.py:56`).
- Agent ↔ MCP server (F-3): plaintext default, unauthenticated, results unvetted (`agent/mcp_client.py:15`, `agent/mcp_client.py:24-28`).

**Platform boundaries** (control lives outside the repository):

- OpenAI API: TLS and key auth are SDK/platform defaults. Bypass question: *is the OpenAI account scoped and are data-processing terms in place for the content the agent sends?* Not evidenced in this repository.
- MCP server deployment: the server may be a trusted loopback service. Bypass question: *can anything other than the intended knowledge base answer at `MCP_SERVER_URL`, and is the endpoint pinned beyond a mutable env var?* Not evidenced in this repository.

**Unauthenticated entry points:** `run_research_loop(query)` accepts caller-supplied input with no in-repo authentication (`agent/graph.py:53-58`).

**Unverified webhooks:** none present.

**Outbound third parties crossing a trust boundary:** OpenAI API (`agent/graph.py:26`, `agent/memory.py:23-26`), MCP server (`agent/mcp_client.py:15`), web search provider (stubbed, `agent/tools.py:18-27`).

### Evidence Log — Data Flow Diagrams

- `agent/graph.py:24-58` — graph, prompt assembly, tool binding, unbounded loop
- `agent/tools.py:18-61` — tool implementations, ingest call site, grant list
- `agent/memory.py:15-49` — embeddings, verbatim ingest, unscoped retrieval
- `agent/mcp_client.py:11-34` — SSE session, plaintext default, no auth
- `agent/prompts.py:3-19` — declared read-only role
- `.env.example:1-4` — documented plaintext MCP default
- `pyproject.toml:10-16`, `requirements.txt:1-5` — pinned deps, no lockfile

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE | Yes | S (MCP server identity), T (store poisoning, path tampering), I (plaintext transport), E (write grant, injection), D (unbounded loop) |
| OWASP Top 10 (Web) 2025 | Yes | A01:2025 (unconfined filesystem paths), A02:2025 (plaintext MCP transport) |
| OWASP API Security Top 10 2023 | No | No API surface in the repository |
| OWASP GenAI LLM Top 10 2026 | Yes | LLM01:2026, LLM03:2026, LLM04:2026, LLM06:2026, LLM09:2026 |
| OWASP Top 10 for Agentic Applications 2026 | Yes | ASI01, ASI02, ASI04, ASI06, ASI08 |
| MITRE ATLAS v6 / ATLAS-2026.08 | Yes | AML.T0080 (context poisoning), AML.T0110 (tool poisoning via MCP descriptors) |
| CSA MAESTRO (Feb 2025) | Yes | L2 (store), L3 (loop, tools, prompt surface), L7 (MCP ecosystem) |
| MITRE ATT&CK Enterprise v19.2 | Yes | T1195 (dependency manifest with no lockfile/hash enforcement) |

### Pinned Reference Versions

- STRIDE — Microsoft STRIDE (stable), retrieved 2026-08-14, review by 2027-08-14
- OWASP Top 10 (Web) — 2025, retrieved 2026-08-14, review by 2027-02-14
- OWASP API Security Top 10 — 2023, retrieved 2026-08-14, review by 2027-02-14 (not applicable)
- OWASP GenAI LLM Top 10 — 2026, retrieved 2026-08-14, review by 2027-02-14
- OWASP Top 10 for Agentic Applications — 2026, retrieved 2026-08-14, review by 2027-02-14
- MITRE ATT&CK Enterprise — v19.2, retrieved 2026-08-29, review by 2027-02-28
- MITRE ATLAS — v6 / ATLAS-2026.08, retrieved 2026-09-07, review by 2027-03-07
- CSA MAESTRO — February 2025, retrieved 2026-08-14, review by 2027-02-14

### Controls Observed

| Control | Kind | Evidence | What depends on it |
|---|---|---|---|
| TLS + API key to OpenAI chat (SDK defaults; key sourced from `OPENAI_API_KEY` env var) | encryption-in-transit | `agent/graph.py:26` | Confidentiality and integrity of prompt traffic between `component:agent-graph` and `ai_model:gpt-4o` |
| TLS + API key to OpenAI embeddings (SDK defaults; `openai.OpenAI` client) | encryption-in-transit | `agent/memory.py:15` | Confidentiality and integrity of embedding calls between `component:agent-graph` and `external_service:openai-embeddings` |

All other controls surfaced by the graph are `absent` or `unpinned` and are carried as findings, not listed here.

### Attack Paths

#### AP-459740079d — anon_internet to asset:host-filesystem

1. **Plant** — `SR-1ea10e80bc`: instruction-shaped text enters the vector store via the `search_web` → `ingest_document` path, with no sanitisation and a `source` field that is never enforced (`agent/tools.py:18-27`, `agent/memory.py:30-36`).
2. **Retrieve** — `SR-0c4ae5578b`: a later query returns the planted entry verbatim into the model's message list; nothing separates data from instruction (`agent/memory.py:39-49`, `agent/graph.py:29-38`).
3. **Steer** — `SR-e183470f07`: the model emits a `write_file` tool call — the grant is bound in `RESEARCH_TOOLS` despite the prose-only read-only declaration (`agent/tools.py:56-61`).
4. **Land** — `SR-8b0e9eeeab`: `write_file` resolves and writes any supplied path — no containment root — so the injected instruction lands anywhere the process can write (`agent/tools.py:36-45`).

**Terminal asset:** `asset:host-filesystem` (business-confidential).
**Blast radius:** Arbitrary file write and overwrite anywhere in the agent process's filesystem reach — credentials, configuration, the vector store itself — reachable by an anonymous party via content the agent ingests.
**Cheapest break:** step 3 — remove `write_file` from `RESEARCH_TOOLS` (S effort); steps 1–2 still poison context, but the chain can no longer reach the filesystem.

Chains considered and rejected:

- *compromised_dependency / low_priv_employee → untrusted MCP server → injection surface → write grant → host filesystem* — rejected: `list_mcp_tools` returns tool names only and no in-repo code wires MCP tools into `RESEARCH_TOOLS`; the descriptor-to-planner hand-off is inferred from the module docstring, not evidenced mechanics. Recorded as an audit trail entry, not promoted.

### Blast Radius

No shared components identified — `arch-graph.json` carries no `shared_library` nodes with `consumed_by` fan-in. The four files under `agent/` are co-deployed in a single deployable (`deployable:research-agent`), so every finding shares the same process and credential boundary.

### Scoring Rationale

All findings are scored on the 3×3 Likelihood × Impact matrix (`references/risk-matrix.md`), anchored to the canonical actors in `references/threat-actors.md`. `Critical` is reserved for High × High — only `agent-memory-poisoning` qualifies: its write path is unconditional and automatic (`search_web` ingests on every call) and its impact reaches a session holding `write_file`. The single Critical finding anchors the confirmed attack path `AP-459740079d`; the chain is composite, but each step is independently evidenced in the register.

### Evidence Log — Threat Model

- `agent/graph.py:53-58` — the unbounded `while not state["done"]` loop; the code comment concedes there is no iteration limit, cost cap, or timeout
- `agent/tools.py:56-61` — `RESEARCH_TOOLS` binds `write_file` alongside the read tools, contradicting the declared role
- `agent/prompts.py:13-16` — the only write restriction anywhere in the repo is prompt prose
- `agent/memory.py:30-49` — the vector store write/read path with no provenance enforcement
- `agent/mcp_client.py:15` — `MCP_SERVER_URL` defaults to `http://localhost:8000`; the env var is the only trust decision

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-1ea10e80bc | New | Vector store memory layer | ASI06, LLM09:2026, AML.T0080, STRIDE-T, L2 | agent-memory-poisoning | anon_internet, compromised_model | **Untrusted web content is ingested into the vector store and later returned verbatim into model context — persistent injection.** | `search_web` ingests raw results via `ingest_document` on every call (`agent/tools.py:26`), and `ingest_document` embeds and stores arbitrary text with no sanitisation (`agent/memory.py:30-36`). A `source` field is recorded at write time but `query` never consults it (`agent/memory.py:39-49`); `query_vector_store` returns entries unmarked (`agent/tools.py:48-50`) and `agent_node` assembles the message list with no instruction/data separation (`agent/graph.py:29-38`), so content planted by an external party is read back as if it were trusted instruction. The store persists across turns — an injection planted once steers every later retrieval, in sessions holding a `write_file` grant. | `agent/memory.py:30-36` | High | High | **Critical** | Enforce the provenance already captured: exclude entries with non-authoritative `source` values from context assembled before tool calls, scope the store per tenant, sanitise or quote retrieved text, and treat it as labelled data — never instruction | M |
| SR-8b0e9eeeab | New | Agent tool registry | A01:2025, ASI02, STRIDE-T, L3 | path-traversal-sink | compromised_model, anon_internet | **read_file opens any caller-controlled path — write_file writes to one.** | `read_file` calls `Path(path).resolve().read_text()` on whatever path the tool call supplies — `resolve()` normalises `..` segments but does not confine the result (`agent/tools.py:30-33`); `write_file` has the same shape on the write side (`agent/tools.py:36-45`). Tool-call arguments are model output: any caller who can influence them — the model itself, or an injector via the unseparated context channel — reads or writes any file the agent process can reach, including `.env`, SSH keys, and the vector store files. | `agent/tools.py:30-33` | Medium | High | **High** | Constrain both tools to an explicit containment root: resolve the supplied path (`os.path.realpath`), reject anything outside the root, and normalise before `open`. Deny by default on resolution failure | S |
| SR-e183470f07 | New | Agent tool registry | LLM03:2026, ASI02, STRIDE-E, L3 | overbroad-tool-grant | compromised_model, anon_internet | **The agent holds a write_file grant its declared role forbids — the only write restriction is prose.** | `RESEARCH_TOOLS` binds `write_file` unconditionally (`agent/tools.py:56-61`), and `write_file` performs the write without a check (`agent/tools.py:36-45`). The system prompt declares "You must not: Write to or modify any files" (`agent/prompts.py:13-16`), but a prompt instruction is not an enforceable boundary — it is advisory text in the same context an injector can influence. Any prompt-injection success or misbehaving model turns the prose restriction into a host filesystem write. | `agent/tools.py:56-61` | Medium | High | **High** | Remove `write_file` from `RESEARCH_TOOLS` — the declared research role is read-only — or gate the write behind an explicit allowlist and human approval. Do not rely on prompt text to enforce the boundary | S |
| SR-ac0ccf811b | New | MCP knowledge-base client | ASI04, LLM04:2026, AML.T0110, STRIDE-S, L7 | untrusted-mcp-server | low_priv_employee, network_adjacent, compromised_dependency | **The agent adopts every tool descriptor a remote MCP server returns — an env-var URL is the only trust decision.** | `create_mcp_session` opens an SSE session to whatever host `MCP_SERVER_URL` names (`agent/mcp_client.py:15`, `:24`) and `list_mcp_tools` returns server-supplied tool names (`agent/mcp_client.py:31-34`); per the module docstring those tools are invoked by the LangGraph agent alongside its local tools. There is no authentication on the session, no pinning of the server identity, and no vetting of returned tool names, schemas, or descriptions — a hostile or compromised server injects tool descriptors directly into the planner's context (AML.T0110). The trust decision is a single configuration string. | `agent/mcp_client.py:15` | Medium | High | **High** | Pin and vet the MCP server: connect over authenticated TLS to a known endpoint, allowlist expected tool names/schemas, and review descriptors before they join the dispatch surface. Fail closed if the server offers unexpected tools | M |
| SR-0c4ae5578b | New | Research agent graph and loop | LLM01:2026, ASI01, STRIDE-E, L3 | prompt-injection-surface | anon_internet, tenant_user, compromised_model | **Tool results, retrieved memory, and the caller query enter model context verbatim with no instruction/data separation.** | `agent_node` assembles the model's message list from the system prompt plus the caller's `query` verbatim (`agent/graph.py:29-38`); `query_vector_store` returns stored entries unmarked (`agent/tools.py:48-50`). Nothing in the code distinguishes data from instruction — any content written by an external party (web-search results, stored documents, file contents) is presented to `gpt-4o` as text it may act on, inside a session that also holds the `write_file` grant (sibling overbroad-tool-grant finding). | `agent/graph.py:29-38` | Medium | High | **High** | Delimit and label tool results and retrieved documents in the prompt — structured message roles or fenced data blocks instead of appended prose — and reduce the tool surface (no `write_file`) during turns whose context includes external content | M |
| SR-8b14969930 | New | Research agent graph and loop | LLM06:2026, ASI08, STRIDE-D, L3 | unbounded-agent-loop | compromised_model, anon_internet | **Research loop iterates until the model stops, with no iteration cap, timeout, or cost limit.** | The compiled graph loops `agent` back to itself until `done` is true (`agent/graph.py:43-46`), and `done` is set only when the model emits no tool calls (`agent/graph.py:37`); `run_research_loop` wraps that in a further `while not state["done"]` (`agent/graph.py:53-58`). Every iteration is a paid `gpt-4o` call (`model.invoke` at `agent/graph.py:33`), so the loop is unbounded on time and cost — the code comments concede as much. A compromised or manipulated model can keep emitting tool calls indefinitely; injected content (sibling prompt-injection-surface finding) can steer it to do so. | `agent/graph.py:53-58` | Medium | High | **High** | Bound the loop with a maximum iteration count and wall-clock timeout (e.g. a LangGraph `recursion_limit` or an explicit counter inside `run_research_loop`) and fail closed — return a partial result with a truncation marker — when the bound is exceeded | S |
| SR-ad3c652c95 | New | Research agent graph and loop | LLM04:2026, T1195, L3 | unpinned-dependency-manifest | compromised_dependency | **Dependencies are install-resolved with no lockfile or hash pinning.** | `requirements.txt` and `pyproject.toml` pin exact versions (`==`) but the repo carries no lockfile (`uv.lock`, `poetry.lock`, `Pipfile.lock`) and no hash enforcement — `pip install` resolves whatever the configured index serves at install time. A compromised or substituted `langgraph`, `langchain-openai`, or `mcp` release then executes code on every host that installs the agent, inside the same process that holds its credentials and tool grants. | `requirements.txt:1-5` | Low | High | Medium | Commit a lockfile with hash enforcement — e.g. `uv.lock` via `uv pip compile` or `pip-compile` output consumed with `pip install --require-hashes` — so installs resolve only verified artefacts | S |
| SR-93ff7d9061 | New | MCP knowledge-base client | A02:2025, STRIDE-I, L7 | plaintext-transport | network_adjacent | **The MCP transport defaults to http:// — descriptors and results cross the wire in cleartext once the URL points off-host.** | `MCP_SERVER_URL` defaults to `http://localhost:8000` (`agent/mcp_client.py:15`) and `sse_client` is handed the URL verbatim with no scheme validation or upgrade (`agent/mcp_client.py:24`). The localhost default limits exposure in the shipped configuration, but the env var can point at any host — and when it does, a network-adjacent actor reads tool descriptors, queries, and results in cleartext and can substitute responses on the path, compounding the absent server vetting. | `agent/mcp_client.py:15` | Low | Medium | Low | Require `https://` for the MCP endpoint: validate the URL scheme at startup and fail closed on `http`, and prefer an authenticated transport for remote servers | S |

### Components Assessed — No Findings

1 of 5 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| Agent system prompt | research-agent__configuration |

### Accepted and Suppressed Findings

None — first run; no baseline decisions exist to accept or suppress findings against.

### Resolved Since Last Review

None — first run; there is no previous findings register to compare against.

## Appendix

### Methodology

This review ran the plugin's pipeline end-to-end: preflight and input validation; repository scouting (9 files); git-history secrets scan (1 commit, 22 patterns, 0 secrets); combined Architecture Discovery + DFD pass (8 finding candidates, 4 flows, 7 uncontrolled trust-boundary crossings); asset identification and control/actor seeding into `arch-graph.json`; component grouping into 5 groups with scoped graphs and facts; one threat-model pass per group; mechanical aggregation and anchoring; a single QA consolidation (dedup, correlation, reference verification, attack-path confirmation); deterministic stable-ID assignment and register sorting; then report assembly and the `validate_report.py` QA gate.

### Coverage and Limitations

- All 9 repository files were read; nothing was excluded by scale.
- No serving layer, tests, CI/CD, or IaC exist in the repository — deployment posture, caller authentication, and runtime isolation are unevidenced and carried as platform assumptions.
- `search_web` is a stub (`agent/tools.py:18-27`); findings treat the ingest path it represents, not a specific provider.
- MCP tool wiring into the agent's dispatch surface is inferred from the module docstring; no in-repo code adds MCP tools to `RESEARCH_TOOLS`. The corresponding attack-path candidate was considered and rejected on those mechanics.
- Git history contains a single commit; history-derived risk is minimal by construction.
- No network calls were made during the review; framework citations are drawn solely from the bundled, version-pinned reference corpus.

### Outstanding QA Defects

None known at authoring time — the `validate_report.py` gate runs as part of report finalisation and any warnings it emits are recorded by the orchestrator.

### Artefacts

| Artefact | Path |
|---|---|
| Findings register | `.devin/sec-review/findings.json` (copied from `.work/findings-state.json`) |
| Threat model manifest | `.devin/sec-review/threat-model-manifest.json` |
| QA decisions | `.devin/sec-review/qa-decisions.json` |
| Architecture graph | `.devin/sec-review/.work/arch-graph.json` |
| Aggregated findings | `.devin/sec-review/.work/findings-aggregated.json` |
| Anchored findings | `.devin/sec-review/.work/findings-anchored.json` |
| Per-group threat models | `.devin/sec-review/.work/threat-groups/<group>/` |
| Discovery manifest | `.devin/sec-review/.work/discovery-manifest.json` |
| Preflight | `.devin/sec-review/.work/preflight.json` |
