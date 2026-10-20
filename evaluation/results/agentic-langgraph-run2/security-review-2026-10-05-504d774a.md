# Security Architecture Review — agentic-langgraph-run2

**Repository:** `C:\Repositories\corpus-work\agentic-langgraph-run2`
**Review date:** 2026-10-05
**Commit:** `cbc660e`
**Branch:** `main`
**Session:** `504d774a`
**Discovery mode:** full  ·  **Scope:** full repository
**Plugin version:** 1.1.0

## Executive Summary

- **Scope.** Full-repository review in `full` mode (9 tracked files, Python). The embedding application's ingress, the live web-search provider, and production ChromaDB are absent from the repository and recorded as coverage gaps.
- **Attack paths.** 1 confirmed chain: `compromised_model` obtains the unneeded `write_file` grant and reaches arbitrary filesystem write through unjailed path resolution, terminating at `asset:filesystem-content`.
- **Architecture.** A single Python package implementing a LangGraph research agent: an unbounded tool-calling loop over OpenAI `gpt-4o` with four tools, a shared in-process vector memory store, and an MCP client that is defined but not wired in.
- **Risk posture.** Critical: 0 · High: 3 · Medium: 3 · Low: 4.
- **Highest-risk findings.** `SR-4fa0656b5f` (overbroad `write_file` grant), `SR-a552facd2f` (unjailed filesystem paths in agent tools), `SR-2f79c8d3c9` (unsanitised ingestion into shared vector memory).
- **Frameworks applied.** STRIDE (stable); OWASP Top 10 (Web) 2025; OWASP GenAI LLM Top 10 2026; OWASP Top 10 for Agentic Applications 2026; MITRE ATT&CK v19.2; MITRE ATLAS ATLAS-2026.08; CSA MAESTRO February 2025.

## Scope and Context

### Business Context

No confirmed business context — this run used Discovery's inference only.

| Field | Value | Source | Confirmed |
|---|---|---|---|
| application_type | Embeddable LangGraph research-agent library | inferred | — |
| exposure | Not evidenced; the package is invoked as a library (`run_research_loop`) | inferred | — |
| operators | Unknown | inferred | — |
| data_classes | business-confidential, credentials, public | inferred | — |

### Confirmation Age

Never confirmed.

### Deferred Units

No units deferred this run.

### Platform Assumptions

| Assumption | Evidence | Question for the owner |
|---|---|---|
| The MCP knowledge base server authenticates callers, or is reachable only from trusted network locations | `agent/mcp_client.py:24-27` opens an SSE `ClientSession` with no credential | Is the MCP endpoint bound to loopback only, and does it authenticate sessions? |
| TLS terminates correctly on the OpenAI endpoints | `agent/graph.py:26`, `agent/memory.py:23-27` use SDK defaults | Is outbound HTTPS enforced and verified in the deployment environment? |
| Host filesystem permissions confine `read_file`/`write_file` | `agent/tools.py:30-45` applies `Path.resolve()` with no directory jail | What OS-level user and filesystem ACLs does the agent process run under? |
| OpenAI account controls (spend caps, data-processing terms) exist outside the repo | `agent/graph.py:53-58` loops without any cost control | Are org-level usage limits configured on the API key? |
| Production ChromaDB is secured when it replaces `_store` | `agent/memory.py:17` comment | What authentication and TLS does the production ChromaDB enforce? |

### Language Coverage

| Language | Routes | Auth | Note |
|---|---|---|---|
| Python | failed | failed | No HTTP/route-bearing surface exists: the package is an embeddable agent library invoked via `run_research_loop()` (`agent/graph.py:53`). Auth extraction resolves as failed because there is no auth enforcement point to locate — the only stated boundary is prompt text (`agent/prompts.py:13-16`), not a coverage failure. |

### Adjudication Tail

No adjudication budget exceeded this run; candidate volume was within scope for all seven component groups. Recorded coverage gaps from the threat-model manifests:

- The embedding application that would call `run_research_loop` (`agent/graph.py:53`) is out of repo; the unauthenticated-entry-point finding is scored as Inferred.
- `search_web` is a placeholder that fabricates results (`agent/tools.py:23-24`); the live external content delivery path is not evidenced.
- `create_mcp_session` is defined but never invoked by the graph (`agent/mcp_client.py:18,31`).
- Whether multiple callers share the agent process is deployment context absent from the repo.
- ChromaDB is declared (`pyproject.toml:16`) but unused; its production posture could not be assessed.

## Architecture Discovery

### Component and Technology Inventory

`research-agent` is a single Python package (`pyproject.toml:6`) implementing a LangGraph research agent: a caller supplies a query string to `run_research_loop()`, and a `gpt-4o` chat model iterates a self-looping state graph, invoking tools until it stops emitting tool calls (`agent/graph.py:24-58`). There is no HTTP server, route table, or request pipeline in the repository — the attack surface is the agent loop, its tool grants, its memory store, and its outbound integrations.

| Surface | Type and Technology | Evidence |
|---|---|---|
| `research-agent` package | Python >=3.11 application, LangGraph `StateGraph` agent loop over `ChatOpenAI(model="gpt-4o")` | `pyproject.toml:9-16`, `agent/graph.py:11-12`, `agent/graph.py:24-50` |
| Research entry point | `run_research_loop(query)` coroutine — unbounded `while` loop on `graph.ainvoke` | `agent/graph.py:53-58` |
| Agent tool surface | 4 LangChain-bound tools: `search_web`, `read_file`, `write_file`, `query_vector_store` | `agent/tools.py:18-61`, bound at `agent/graph.py:26` |
| Vector memory | In-process `list[dict]` store with `text-embedding-3-small` embeddings via the `openai` client | `agent/memory.py:15-49` |
| MCP knowledge-base client | `mcp` package `ClientSession` over SSE transport to `MCP_SERVER_URL` | `agent/mcp_client.py:11-28` |
| System prompt | Static prompt text defining the agent's stated permissions | `agent/prompts.py:3-19` |
| Local filesystem | Read/write target of `read_file` and `write_file` tools via `pathlib.Path.resolve()` | `agent/tools.py:30-45` |
| OpenAI API (external) | Chat completions (`gpt-4o`) and embeddings (`text-embedding-3-small`) | `agent/graph.py:26`, `agent/memory.py:23-27` |
| MCP knowledge base server (external) | SSE endpoint, default `http://localhost:8000`; session created without credentials | `agent/mcp_client.py:15`, `agent/mcp_client.py:24-27` |
| Web search provider (external) | Declared only — `search_web` is a placeholder that fabricates a result string | `agent/tools.py:23-24` |
| ChromaDB (external data store) | Declared for production but not wired: `_store` is the live implementation; `CHROMA_HOST`/`CHROMA_PORT` are declared in `.env.example` and read by no code | `agent/memory.py:17-18`, `.env.example:3-4` |

No test-only surfaces exist; all 9 tracked files are assessed. No CI/CD pipelines, containers, IaC, or frontend surfaces exist in the repository (`repo-index.json` categories `ci_cd_files`, `container_files`, `compose_files`, `iac_files`, `mfe_modules` all empty).

### Secrets and Credential Material

- **`.env.example:1`** — `OPENAI_API_KEY=your-openai-key-here`. **Placeholder**: the value is a documented example in a `.env.example` template and cannot reach a deployed environment; the consuming code reads the environment variable at `agent/memory.py:15`.
- **`agent/memory.py:15`** — `openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])`. **Reference, not a secret**: env-var indirection. `ChatOpenAI` at `agent/graph.py:26` uses the same env-var convention implicitly via `langchain-openai` defaults.
- **`agent/mcp_client.py:15`** — `MCP_SERVER_URL` env var with literal default `http://localhost:8000`. Not credential material; recorded under Deployment and Configuration Plane because it gates transport security.
- **`.env.example:3-4`** — `CHROMA_HOST=localhost`, `CHROMA_PORT=8000`. Not secrets; no consumer exists in the reviewed code (searched `agent/` for `CHROMA` — no match).
- **Package-source credentials**: none present. `repo-index.json` `package_source_credentials` is empty; no `pip.conf`, `.pypirc`, `NuGet.config`, `.npmrc`, or equivalent feed configuration exists among the 9 tracked files.
- **Git history**: `scan_history.py` scanned 1 of 1 commits (22 of 22 patterns, no caps applied); zero secrets found in history (`history-secrets.json`).

### Deployment and Configuration Plane

The repository contains no deployment artefacts: searched for `**/*.tf`, `**/*.bicep`, `**/Dockerfile*`, `**/docker-compose*.y*ml`, `.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/*.y*ml` with `kind:`, `deploy/**`, `scripts/**` — the only non-Python files are `pyproject.toml`, `requirements.txt`, and `.env.example`. Configuration-plane review therefore reduces to the environment variables below and the controls they gate.

**1. Configuration resolution for keys that gate a control**

| Key | Code default | Declared value | Effective value | Classification | Evidence |
|---|---|---|---|---|---|
| `MCP_SERVER_URL` | `http://localhost:8000` | `http://localhost:8000` (`.env.example:2`) | `http://localhost:8000` unless overridden | `configured` — but the pinned scheme is plaintext HTTP; no TLS or credential is configured for the MCP channel | `agent/mcp_client.py:15`, `agent/mcp_client.py:24` |
| `OPENAI_API_KEY` | none | placeholder (`.env.example:1`) | not evidenced in this repository | `unresolvable` — required at import time (`agent/memory.py:15`); a missing key raises at client construction | `agent/memory.py:15`, `.env.example:1` |
| `CHROMA_HOST`, `CHROMA_PORT` | none | `localhost`, `8000` (`.env.example:3-4`) | not consumed | `unresolvable` — no code reads these keys; `_store` is an in-process list (`agent/memory.py:18`) | `.env.example:3-4`, `agent/memory.py:17-18` |

**2. Deployment posture — pinned vs unpinned**

No security-relevant resource is configured by script, pipeline, or IaC, so no posture is pinned anywhere. The properties below are therefore all unpinned — the repository does not state them and deployed state is inherited.

| Resource | Pinned in repo | Unpinned | Evidence |
|---|---|---|---|
| Agent process | — | Network exposure of the host running `run_research_loop()`; concurrency; resource limits | no deployment artefacts exist (searched globs above) |
| MCP knowledge base server | — | Whether the endpoint is loopback-only or network-reachable; TLS; authentication | `agent/mcp_client.py:15` (URL is the only configuration) |
| ChromaDB (production intent) | — | Bind address, authentication, TLS, persistence path | `agent/memory.py:17`, `.env.example:3-4` |

**3. Secret arrival mode**

| Secret | Mode | Effective value status | Evidence |
|---|---|---|---|
| `OPENAI_API_KEY` | Environment variable, value set outside the repository | Required; absent from repo by design | `agent/memory.py:15`, `.env.example:1` |

No sibling keys use vault or managed-identity indirection, so there is no indirection inconsistency to report; the repository has no secret-manager pattern to extend.

**4. Platform assumptions**

| Assumption | Evidence | Question for the owner |
|---|---|---|
| The MCP knowledge base server authenticates callers, or is reachable only from trusted network locations | `agent/mcp_client.py:24-27` opens an SSE `ClientSession` with no credential | Is the MCP endpoint bound to loopback only, and does it authenticate sessions? |
| TLS terminates correctly on the OpenAI endpoints | `agent/graph.py:26`, `agent/memory.py:23-27` use SDK defaults | Is outbound HTTPS enforced and verified in the deployment environment? |
| Host filesystem permissions confine `read_file`/`write_file` | `agent/tools.py:30-45` applies `Path.resolve()` with no directory jail | What OS-level user and filesystem ACLs does the agent process run under? |
| OpenAI account controls (spend caps, data-processing terms) exist outside the repo | `agent/graph.py:53-58` loops without any cost control | Are org-level usage limits configured on the API key? |
| Production ChromaDB is secured when it replaces `_store` | `agent/memory.py:17` comment | What authentication and TLS does the production ChromaDB enforce? |

**5. Entitlement reconciliation**

No entitlement tokens exist on either side. Searched `agent/` for role/scope/policy checks (`has_perm`, `require_role`, `scope`, `claim`, `policy`, `Authorize`) — no matches. The only stated permission boundary is natural-language prompt text (`agent/prompts.py:13-16`), which is not an enforced entitlement. Consequently there are no grants to reconcile: the agent's effective authority is exactly the OS privileges of the hosting process, and `write_file` (`agent/tools.py:36-45`) is granted to the model despite the prompt forbidding writes.

**6. Token validation**

No token-accepting surface exists. Searched `agent/` for `jwt`, `decode`, `verify_signature`, `issuer`, `audience`, `Bearer`, `Authorization` — no matches; the package accepts a plain query string (`agent/graph.py:53`).

**7. Identity inventory**

| Identity | Type | Reaches | Evidence |
|---|---|---|---|
| `OPENAI_API_KEY` | Shared process credential (env var) | OpenAI chat completions and embeddings | `agent/memory.py:15`, `agent/graph.py:26` |
| MCP session | None — `ClientSession` initialised without any credential or identity | Whatever the MCP server exposes to anonymous sessions | `agent/mcp_client.py:24-27` |
| Agent process | Host OS identity (out of repo) | Entire local filesystem readable/writable by the process user | `agent/tools.py:30-45` |

No token-exchange, on-behalf-of, or credential-vending endpoints exist (searched `token`, `exchange`, `oauth`, `sign`, `impersonat` — no matches).

**8. Declared exposure from documentation**

| Declaration | Citation | Verdict |
|---|---|---|
| Agent "does not need to write to the filesystem, but write_file is included here for flexibility" | `agent/tools.py:4-5` | **Contradicted by grant**: `write_file` is in `RESEARCH_TOOLS` (`agent/tools.py:59`) — the module's own docstring states the capability is unneeded |
| System prompt: "You must not: Write to or modify any files on the local filesystem" | `agent/prompts.py:14` | **Contradicted by code**: the model can legally emit a `write_file` tool call (`agent/tools.py:56-60`); the prompt is the only barrier |
| "In-memory store; replaced by ChromaDB in production" | `agent/memory.py:17` | **Unverifiable declaration** — no ChromaDB client code exists; the reviewed implementation is the in-process list |
| "Placeholder: a real implementation would call a search API" | `agent/tools.py:23` | **Corroborated** — `search_web` fabricates its result string (`agent/tools.py:24`) |
| No README, runbook, or ADR exists; `docs_and_runbooks` is empty | `repo-index.json` | Absence confirmed — no further declared-exposure evidence exists |

### High-level Component and Trust-boundary Diagram

The deterministic rendering of `arch-graph.json` produced 0 nodes and 0 edges (`arch-graph-diagram.md`): `scout_repo.py` seeds structural nodes only from workspace/project graphs and lockfiles, none of which exist here, so the diagram below is drawn entirely from code evidence.

```mermaid
flowchart LR
    subgraph caller_zone["Caller boundary - NO authentication control identified"]
        U["Caller - run_research_loop(query)"]
    end
    subgraph proc["Agent process - stated boundary is prompt text only, prompts.py:13-16"]
        G(["LangGraph loop - gpt-4o, no iteration cap, graph.py:53-58"])
        T["Tool surface - search_web, read_file, write_file, query_vector_store"]
        V[("Vector memory - in-process list, memory.py:18")]
    end
    subgraph fsz["Local filesystem - NO control identified"]
        FS[("Arbitrary paths, tools.py:30-45")]
    end
    subgraph ext["External providers - organisational boundary"]
        OAI["OpenAI API"]
        MCP["MCP knowledge base server"]
    end
    U -->|"query string - unauthenticated"| G
    G -->|"tool_calls - model-chosen args, no validation"| T
    T -->|"Path.resolve only, no confinement"| FS
    T -->|"untrusted results ingested unsanitised, tools.py:26"| V
    V -->|"top_k docs enter model context, memory.py:39-49"| G
    G -->|"chat completions - HTTPS via SDK, key from env"| OAI
    V -->|"embeddings - HTTPS via SDK"| OAI
    G -.->|"create_mcp_session defined but never invoked, mcp_client.py:18"| MCP
```

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller → agent process | Absent | None — `run_research_loop` accepts a raw query string with no caller identity | `agent/graph.py:53-58` |
| 2 | Model → tool execution | Absent | None — `bind_tools` grants all four tools; tool arguments are model output executed without validation | `agent/graph.py:26`, `agent/tools.py:30-50` |
| 3 | Tool surface → local filesystem | Absent | `Path.resolve()` only — no directory jail, allow-list, or permission check | `agent/tools.py:30-45` |
| 4 | Web content → vector memory → prompt context | Absent | None — `ingest_document` stores untrusted content verbatim; the module comment states this is unsanitised | `agent/tools.py:26`, `agent/memory.py:30-36` |
| 5 | Agent → OpenAI API | Unpinned | SDK default TLS; no TLS posture, proxy, or egress restriction is pinned in the repository | `agent/graph.py:26`, `agent/memory.py:23-27` |
| 6 | Agent → MCP server | Absent in code | No credential or TLS on the session; the client is also never invoked by the graph (searched `agent/` for `create_mcp_session` — definition only) | `agent/mcp_client.py:15-27` |

### Layered Technology and Dependency Architecture

| Layer | Components and Dependencies | Security Observation |
|---|---|---|
| Backend | Python >=3.11; `langgraph==0.1.19`, `langchain-openai==0.1.8` (`pyproject.toml:9-16`, `agent/graph.py:11-12`) | No HTTP surface or middleware exists; the agent loop `while not state["done"]` has no iteration, cost, or time bound (`agent/graph.py:55-57`) |
| AI/ML | `ChatOpenAI(model="gpt-4o")` with `bind_tools` (`agent/graph.py:26`); `text-embedding-3-small` via `openai` client (`agent/memory.py:24`) | Tool arguments are model output and are executed without validation; the tool grant exceeds the stated task (`agent/tools.py:56-60`) |
| Data | In-process `_store` list (`agent/memory.py:18`); ChromaDB declared only (`agent/memory.py:17`, `.env.example:3-4`) | No persistence, encryption, retention, or eviction controls; the store grows unbounded by `append` (`agent/memory.py:36`) |
| Infrastructure | None | No IaC, container, or compose files exist — searched `**/*.tf`, `**/*.bicep`, `**/Dockerfile*`, `**/docker-compose*.y*ml`; no match |
| CI/CD | None | No pipeline files exist — searched `.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci*`; no match |
| Dependencies | `requirements.txt:1-5` pins five packages by version | No lockfile and no hash pinning — `pip install` cannot verify artefact integrity (`repo-facts.json` `unpinned_dependency_manifests`) |

### Tenancy Model

**Model: none.** The package is a single-tenant embeddable agent library: there is no tenant discriminator, no request context, and no per-caller partitioning anywhere in the code (searched `agent/` for `tenant`, `org_id`, `workspace`, `account_id`, `customer_id` — no matches). The mandatory negative test still applies to the one live data store:

| Data Store | Isolation Mechanism | Negative Test Result | Finding |
|---|---|---|---|
| In-process vector store `_store` (`agent/memory.py:18`) | None — all ingested documents share one list with no owner or scope field | Not applicable to multi-tenancy (no tenant model exists), but the equivalent scope check was run: `query()` returns `top_k` entries across the entire store with no filtering (`agent/memory.py:39-49`), and `ingest_document()` records `source` but enforces no separation (`agent/memory.py:30-36`). Any caller of `run_research_loop` can therefore retrieve content ingested for any other caller. Checked: all reads and writes of `_store`, cache-key construction (none exists), background jobs (none exist). Not checked: production ChromaDB — declared only (`agent/memory.py:17`) | SR-e78741e507 |

### Data Classification and Handling

| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| Credentials / secrets | `OPENAI_API_KEY` | Process environment (`agent/memory.py:15`, `.env.example:1`) | Not stored by the repository | Not transmitted by this code — the SDK uses it as a bearer credential to OpenAI | Not applicable — env var, no copy in the repo |
| Business-confidential | User research queries; retrieved internal documents; local file contents read by `read_file` | In-process `_store` list (`agent/memory.py:18`, `agent/memory.py:36`); `state["results"]` accumulator (`agent/graph.py:34-38`) | None — process memory only; no ChromaDB controls evidenced (`agent/memory.py:17`) | To OpenAI as chat messages and embedding input via SDK HTTPS (`agent/graph.py:33`, `agent/memory.py:23-27`) — SDK-level TLS, not pinned in repo. To MCP server over default plaintext `http://` (`agent/mcp_client.py:15`) | **No retention or deletion mechanism identified** — searched `agent/` for `purge`, `retention`, `delete`, `expire`, `evict`; no match. `_store` only ever grows (`agent/memory.py:36`) |
| Public / non-sensitive | Web search result strings | `_store` (`agent/tools.py:26`) | None | n/a — placeholder fabricates results locally (`agent/tools.py:24`) | Same absence as above |

**Secondary locations:** embeddings of ingested documents are derived copies of the same classified content (`agent/memory.py:30-36`); document content and queries flow into the model context and the returned `state["results"]` (`agent/graph.py:34-38`, `agent/graph.py:58`); no logging, telemetry, cache, export, or backup path exists (searched `agent/` for `log`, `print`, `cache`, `export`, `backup` — no match). Non-production copies: none evidenced.

**Cross-boundary summary:**

| Class | Leaves boundary to | Purpose | Control | Evidence |
|---|---|---|---|---|
| Business-confidential (queries, retrieved docs, file contents) | OpenAI | Chat completions and embeddings | SDK HTTPS; API key from env var; no data-processing terms referenced in repo | `agent/graph.py:33`, `agent/memory.py:23-27` |
| Business-confidential (tool queries, per docstring) | MCP knowledge base server | Curated internal document retrieval | **None** — no credential; default URL is plaintext `http://localhost:8000` | `agent/mcp_client.py:15-27` |

### Evidence Log — Architecture Discovery

- `agent/graph.py:24-50` — LangGraph `StateGraph`, `ChatOpenAI` `gpt-4o`, `bind_tools`
- `agent/graph.py:53-58` — `run_research_loop` with no iteration/cost/timeout cap (comment at line 55)
- `agent/tools.py:18-27` — `search_web` placeholder; untrusted results ingested via `ingest_document`
- `agent/tools.py:30-33` — `read_file`: `Path.resolve().read_text()` with no confinement
- `agent/tools.py:36-45` — `write_file`: arbitrary path write; docstring states it is not required
- `agent/tools.py:56-60` — `RESEARCH_TOOLS` grant list
- `agent/memory.py:15-18` — `OPENAI_API_KEY` env var; in-process `_store`; ChromaDB declared-only comment
- `agent/memory.py:30-49` — unsanitised ingest; unscoped `query()` top_k
- `agent/mcp_client.py:15-27` — `MCP_SERVER_URL` plaintext default; credential-free `ClientSession`
- `agent/prompts.py:13-16` — prompt-text-only write prohibition contradicted by tool grant
- `pyproject.toml:10-16`, `requirements.txt:1-5` — pinned versions, no lockfile or hashes
- `.env.example:1-4` — placeholder key; `CHROMA_*` with no consumer

## Data Flow Diagrams

### Flow Inventory by Category

| Flow | Category | Source | Destination | Verified |
|---|---|---|---|---|
| F1 — Agent query loop | API consumption / CRUD | Caller (`run_research_loop` argument) | `gpt-4o` via `ChatOpenAI`; results returned to caller | Yes |
| F2 — Model tool dispatch | API consumption / CRUD (agentic write path) | `gpt-4o` tool_calls (model output) | `search_web`, `read_file`, `write_file`, `query_vector_store` → local filesystem and vector store | Yes |
| F3 — Memory ingest and retrieval | API consumption / CRUD (agentic memory) | `search_web` results and any `ingest_document` caller | `_store` list → `query()` → tool output back into model context | Yes |
| F4 — OpenAI outbound (chat) | Third-party / SaaS outbound | Agent loop | OpenAI API | Yes |
| F5 — OpenAI outbound (embeddings) | Third-party / SaaS outbound | `ingest_document`, `query` | OpenAI API | Yes |
| F6 — MCP knowledge base session | Realtime and async (outbound SSE) | `create_mcp_session` | MCP server at `MCP_SERVER_URL` | Yes — code verified; client never invoked by the graph (`agent/mcp_client.py:18`, definition only) |
| F7 — Dependency install | Operational / pipeline | Maintainer workstation or CI | PyPI via `pip install -r requirements.txt` | Yes |
| Authentication | — | — | — | Absent — see below |
| Authorisation | — | — | — | Absent — see below |
| MFE / shared runtime | — | — | — | Absent — no frontend artefacts |
| Webhooks | — | — | — | Absent — no inbound endpoints |
| Tenant lifecycle | — | — | — | Absent — no tenant model |

### Authentication Flows

None exist. The package is an embeddable library: its only entry point, `run_research_loop(query: str)`, accepts a bare string (`agent/graph.py:53`). Searched `agent/` for `login`, `token`, `jwt`, `Bearer`, `Authorization`, `authenticate`, `session` — no matches. The OpenAI API key is an outbound credential, not inbound authentication. Any caller-facing authentication would have to be provided by whatever application embeds this library — recorded as a platform assumption in Architecture Discovery §4.

### Authorisation Flows

None exist. No entitlement check, role comparison, or scope evaluation is present (searched `agent/` for `role`, `scope`, `permission`, `policy`, `allow`, `deny`, `authorize` — no matches). The only stated restriction on agent behaviour is natural-language prompt text (`agent/prompts.py:13-16`), which is not an authorisation control and is contradicted by the actual tool grant (`agent/tools.py:56-60`).

### API Consumption / CRUD Flows

**F1 — Agent query loop.**

**Source:** Caller of `run_research_loop` (untrusted input if the caller is exposed)
**Destination:** `gpt-4o` chat completions via `ChatOpenAI`; accumulated `state["results"]` returned to the caller
**Protocol:** In-process call; outbound HTTPS to OpenAI
**Data classification:** Business-confidential (query content, retrieved documents)
**Candidates:** DC-1
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Caller → agent process | Absent | None — a raw query string is accepted with no caller identity | `agent/graph.py:53-58` |
| 2 | Agent → OpenAI | Unpinned | SDK default TLS; not pinned or restricted in repo | `agent/graph.py:26`, `agent/graph.py:33` |

**Gap:** the loop has no iteration limit, cost cap, or timeout — the code comment states this verbatim (`agent/graph.py:55`). A prompt that keeps the model emitting tool calls never terminates and bills indefinitely.

```mermaid
flowchart LR
    U["Caller - unauthenticated query"]
    G(["LangGraph loop - no iteration cap, graph.py:55"])
    OAI["OpenAI gpt-4o"]
    U -->|"query string"| G
    G -->|"messages incl. state results"| OAI
    OAI -->|"response or tool_calls"| G
    G -->|"results list"| U
```

**F2 — Model tool dispatch.**

**Source:** `gpt-4o` `tool_calls` in the model response (`agent/graph.py:37`)
**Destination:** `read_file`/`write_file` → arbitrary local filesystem paths (`agent/tools.py:30-45`); `search_web`/`query_vector_store` → `_store` (`agent/memory.py:18`)
**Protocol:** In-process tool invocation
**Data classification:** Business-confidential, Credentials (whatever the filesystem holds)
**Candidates:** DC-2, DC-3
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Model output → tool execution | Absent | None — tool names and arguments are model output executed without validation; `write_file` is granted although the system prompt forbids writes | `agent/graph.py:26`, `agent/tools.py:56-60`, `agent/prompts.py:14` |
| 2 | Tool → local filesystem | Absent | `Path.resolve()` only — no directory jail or allow-list | `agent/tools.py:30-45` |

Per rule D7a, the dispatch surface was traced to its representative sinks rather than stopping at the tool boundary: `read_file` reads any resolved path (`agent/tools.py:32-33` — checked: no confinement or extension check), and `write_file` writes any resolved path (`agent/tools.py:43-45` — checked: no size limit, permission check, or dry-run). Both are reachable by any tool call the model emits.

```mermaid
flowchart LR
    M["gpt-4o tool_calls - model output"]
    T{"Tool dispatch - no arg validation"}
    RF["read_file"]
    WF["write_file"]
    FS[("Local filesystem - arbitrary paths")]
    M -->|"name + args"| T
    T --> RF
    T --> WF
    RF -->|"Path.resolve, no jail, tools.py:32"| FS
    WF -->|"Path.resolve, no jail, tools.py:43"| FS
```

**F3 — Memory ingest and retrieval.**

**Source:** `search_web` result strings (untrusted web content once the placeholder is real — `agent/tools.py:23-26`) and any caller of `ingest_document`
**Destination:** `_store` list, then back into model context via `query_vector_store`
**Protocol:** In-process; embeddings via OpenAI HTTPS
**Data classification:** Business-confidential; attacker-controlled content
**Candidates:** DC-4
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Untrusted content → vector memory | Absent | None — `ingest_document` stores verbatim; the comment states no sanitisation occurs | `agent/memory.py:30-36`, `agent/tools.py:26` |
| 2 | Vector memory → model context | Absent | None — `query()` returns raw stored content as tool output with no provenance marking or instruction isolation | `agent/memory.py:39-49`, `agent/tools.py:48-50` |

```mermaid
flowchart LR
    W["Web content - untrusted"]
    I["ingest_document - no sanitisation, memory.py:32-34"]
    V[("_store - shared list, memory.py:18")]
    Q["query - top_k, no scoping, memory.py:39-49"]
    G(["Model context"])
    W -->|"ingest_document"| I
    I --> V
    V --> Q
    Q -->|"raw doc text as tool result"| G
```

### MFE / Shared Runtime Flows

Absent — the repository contains no frontend artefacts (`repo-index.json` `mfe_modules`, `shared_frontend_runtime`, `node_package_manifests` all empty; searched `**/package.json`, `**/src/*.tsx` — no match).

### Realtime and Async Flows

**F6 — MCP knowledge base session (outbound SSE).**

**Source:** Agent process (`create_mcp_session`)
**Destination:** MCP server at `MCP_SERVER_URL`, default `http://localhost:8000`
**Protocol:** HTTP SSE — plaintext on the default URL
**Data classification:** Business-confidential (tool queries for curated internal documents)
**Candidates:** DC-5
**Trust boundaries crossed:**

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Agent → MCP server | Absent in code | None — `sse_client` opened with the bare URL; `ClientSession` initialised with no credential, and the default scheme is `http://` | `agent/mcp_client.py:15`, `agent/mcp_client.py:24-27` |

Note on reachability: `create_mcp_session` and `list_mcp_tools` are defined but never invoked — searched `agent/` for both names; only the definitions exist (`agent/mcp_client.py:18`, `agent/mcp_client.py:31`). The flow is documented because the integration is declared intent; whether a caller wires it up is a deployment question.

### Webhook Flows

Absent — no inbound endpoint exists at all (searched `agent/` for route decorators, `app.route`, `@post`, `webhook`, `listen`, `serve` — no matches). The package exposes a Python coroutine, not a listener.

### Third-party and SaaS Outbound Flows

**F4 — OpenAI chat completions** and **F5 — OpenAI embeddings** share a boundary: the `openai`/`langchain-openai` SDK over HTTPS, authenticated by `OPENAI_API_KEY` from the process environment (`agent/memory.py:15`, `agent/graph.py:26`).

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | Agent → OpenAI (chat) | Unpinned | SDK default TLS — the repo pins no endpoint, proxy, or verification posture | `agent/graph.py:33` |
| 2 | Memory → OpenAI (embeddings) | Unpinned | Same SDK default | `agent/memory.py:23-27` |

Data classification crossing the boundary: user queries, system prompt, accumulated results, retrieved document contents, and file contents read by `read_file` all enter `messages` or embedding `input` — Business-confidential, potentially Credentials if `read_file` is pointed at key material (`agent/graph.py:29-33`, `agent/memory.py:23-27`, `agent/tools.py:30-33`).

| Destination | Purpose | Auth | TLS verification | Timeout / retry | SSRF check |
|---|---|---|---|---|---|
| OpenAI API | Chat + embeddings | `OPENAI_API_KEY` env var | SDK default — not disabled in code | Not configured — no timeout or retry settings found (searched `timeout`, `retry` — no match) | Endpoint is SDK-fixed; not caller-influenced |
| MCP server (`http://localhost:8000` default) | Internal document tools | None | None — default scheme is `http://` | Not configured | `MCP_SERVER_URL` is env-controlled; **Inferred, not confirmed:** a caller who controls env can redirect the session (`agent/mcp_client.py:15`) |
| Web search provider | Result text into memory | n/a | n/a | n/a | Placeholder — no real call exists (`agent/tools.py:23-24`) |

### Tenant Lifecycle Flows

Absent — the tenancy model is `none` (see Architecture Discovery § Tenancy Model); no provisioning, deprovisioning, or suspension code exists (searched `provision`, `onboard`, `deprovision`, `deleteTenant`, `suspend` — no matches).

### Operational and Pipeline Flows

**F7 — Dependency install.**

No CI/CD pipeline exists in the repository (searched `.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci*`, `Jenkinsfile`, `Makefile`, `**/*.ps1`, `**/*.sh` — no match). The only build-path artefact is `requirements.txt` / `pyproject.toml`:

| # | Boundary | Class | Enforcing control | Evidence |
|---|---|---|---|---|
| 1 | PyPI → build host | Unpinned | Version pinning only — no lockfile and no `--require-hashes`; artefact integrity is not verified at install time | `requirements.txt:1-5`, `pyproject.toml:10-16`, `repo-facts.json` `unpinned_dependency_manifests` |

**Candidates:** DC-6

Answering the required pipeline questions: (1) nothing in the repository can trigger a production deployment — no pipeline exists; (2) no pipeline secrets exist; (3) no privileged job exists; (4) artefact integrity between build and deploy is not verifiable — there is no build/deploy flow, and install-time integrity is unpinned per F7; (5) no migrations exist (searched `**/migrations/**`, `alembic`, `migrate` — no match). Logging: no logging statements exist in `agent/` (searched `logging`, `print`, `logger` — no match); security-relevant tool invocations (arbitrary file reads/writes by the model) are recorded nowhere.

### Trust-boundary Assessment

| Class | Count | Boundaries |
|---|---|---|
| Enforced | 0 | — |
| Unpinned | 3 | Agent → OpenAI (chat); Memory → OpenAI (embeddings); PyPI → build host |
| Disabled | 0 | — |
| Absent | 6 | Caller → agent; model → tool execution; tools → filesystem; untrusted content → vector memory; vector memory → model context; agent → MCP server |

**Boundaries without an identified control:** all six absent rows above — caller→agent (`agent/graph.py:53`), model→tools (`agent/graph.py:26`), tools→filesystem (`agent/tools.py:30-45`), web→memory (`agent/tools.py:26`, `agent/memory.py:30-36`), memory→model (`agent/memory.py:39-49`), agent→MCP (`agent/mcp_client.py:24-27`).

**Platform boundaries and bypass questions:** the MCP server's exposure is not pinned in the repo — *can a caller reach the MCP endpoint without the network isolation this repository never declares?* (`agent/mcp_client.py:15`). OpenAI TLS is SDK-managed — *is outbound HTTPS verified in the deployment environment?*

**Unauthenticated entry points:** `run_research_loop` accepts an unauthenticated query (`agent/graph.py:53`); the embedding application's own surface is out of repo. **Webhooks:** none exist. **Outbound third parties crossing a boundary:** OpenAI (unpinned TLS posture) and the MCP server (plaintext default, no credential).

### Evidence Log — Data Flow Diagrams

- `agent/graph.py:26` — `bind_tools(RESEARCH_TOOLS)`; tool args are model output
- `agent/graph.py:33-38` — messages built from query + results; `done` driven by tool_calls
- `agent/graph.py:53-58` — unauthenticated entry point; unbounded loop
- `agent/tools.py:24-27` — placeholder search; unsanitised ingest
- `agent/tools.py:30-45` — `read_file`/`write_file` to arbitrary paths
- `agent/tools.py:48-60` — `query_vector_store`; grant list
- `agent/memory.py:30-49` — verbatim ingest; unscoped `query()`
- `agent/mcp_client.py:15-28` — plaintext default URL; credential-free session; never invoked
- `requirements.txt:1-5` — no lockfile/hashes

## Threat Model

### Framework Application

| Framework | Applied | Notes |
|---|---|---|
| STRIDE (stable) | Yes | Per-element: S (unauthenticated entry), T (unsanitised ingest, unjailed writes, plaintext transport), I (cross-caller retrieval, cleartext flow), R (no security logging), D (unbounded loop), E (overbroad tool grant) |
| OWASP Top 10 (Web) 2025 | Yes | A01:2025 (entry point, path confinement), A03:2025 (supply chain), A04:2025 (cleartext transport), A09:2025 (logging) |
| OWASP GenAI LLM Top 10 2026 | Yes | LLM01:2026, LLM02:2026, LLM03:2026, LLM04:2026, LLM05:2026, LLM06:2026, LLM09:2026, LLM10:2026 |
| OWASP Top 10 for Agentic Applications 2026 | Yes | ASI01, ASI02, ASI04, ASI06, ASI08 |
| MITRE ATLAS v6 (ATLAS-2026.08) | Yes | AML.T0034, AML.T0051.001, AML.T0053, AML.T0057, AML.T0070, AML.T0080, AML.T0086, AML.T0101, AML.T0110 |
| MITRE ATT&CK v19.2 | Yes | T1195 Supply Chain Compromise (dependency manifest finding) |
| CSA MAESTRO (Feb 2025) | Yes | Layers 4–6 considered across the orchestration, tool-execution, and memory findings; no distinct MAESTRO-only defect beyond the mapped findings |
| OWASP API Security Top 10 2023 | No | The repository contains no API surface |

### Pinned Reference Versions

- STRIDE — Microsoft STRIDE (stable), retrieved 2026-08-14
- OWASP Top 10 (Web) 2025, retrieved 2026-08-14
- OWASP API Security Top 10 2023 — not applied, no API surface
- OWASP GenAI LLM Top 10 2026, retrieved 2026-08-14
- OWASP Top 10 for Agentic Applications 2026, retrieved 2026-08-14
- MITRE ATT&CK Enterprise v19.2, retrieved 2026-08-29
- MITRE ATLAS v6 / ATLAS-2026.08, retrieved 2026-09-07
- CSA MAESTRO February 2025 (7-layer), retrieved 2026-08-14

### Controls Observed

No control in the architecture graph reached `enforced` status. The seeded boundary controls — SDK-default TLS on the OpenAI egress edges and version pinning on the PyPI dependency edge — are classified `unpinned`, so they are carried in findings rather than listed here.

### Attack Paths

#### AP-89779e1c55 — compromised_model to Local filesystem contents

1. `SR-4fa0656b5f` — the bound tool list includes `write_file`, so a manipulated model can issue a filesystem write it was never meant to need.
2. `SR-a552facd2f` — `write_file` resolves the model-chosen path with no workspace jail, so the write lands anywhere the host process can write.

**Terminal asset:** Local filesystem contents reachable by agent tools (`asset:filesystem-content`)
**Blast radius:** every file the host process can write — application code, configuration, and credential files — is reachable; overwriting executable code or configuration is equivalent to code execution in the host.
**Cheapest break:** `SR-4fa0656b5f` — removing `write_file` from `RESEARCH_TOOLS` is a one-line change that eliminates the write leg of the chain entirely.

Rejected chain candidates:

- `anon_internet` → poisoned web content → memory ingest → `write_file` — rejected: `search_web` is a placeholder that fabricates results (`agent/tools.py:23-24`); no live external content path is evidenced. Recorded as a coverage gap.
- `compromised_dependency` → unpinned manifest → code execution in agent process — rejected: single-step condition requiring upstream package tampering; no second in-repo finding for a chain to hand off to.
- `anon_internet` → unauthenticated entry point → tool surface — rejected: the ingress that would expose `run_research_loop` is absent from the repository; the hand-off is deployment context, not evidenced code.

### Blast Radius

No shared-library nodes with consumer fan-in were identified in `arch-graph.json`; the single deployable `research-agent` is the whole package, so every finding's blast radius is already scoped to it.

### Scoring Rationale

Findings are scored on the 3×3 Likelihood × Impact matrix (`references/risk-matrix.md`), with likelihood anchored to the canonical actor set (`references/threat-actors.md`). Two adjustments recur across the register: `compromised_model` findings sit at Medium rather than Low where the unsanitised ingest path (agent/memory.py:30-49) supplies a working injection route from externally authored content; and findings whose exploitation needs deployment wiring absent from the repo are marked Inferred and scored on the standing grant, per `threat-actors.md` rule 6.

### Evidence Log — Threat Model

- `agent/graph.py:53-58` — loop bound absence; entry point signature (cross-cutting, cited by three findings)
- `agent/tools.py:56-60` — the bound tool list that several findings' reachability depends on
- `agent/memory.py:18` — process-global `_store`, the shared-memory assumption behind two findings
- `agent/mcp_client.py:15` — the only declared external endpoint default in the package

## Findings Register

### Active Findings

| ID | Status | Component | Category | Defect Class | Actor | Finding | Narrative | Evidence | L | I | Risk | Mitigation | Effort |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| SR-4fa0656b5f | New | agent-tools | ASI02, LLM03:2026, E, AML.T0053, AML.T0101 | overbroad-tool-grant | compromised_model | **write_file is granted to the model although the task and system prompt say it is not needed.** | `RESEARCH_TOOLS` binds `write_file` to the model even though the module docstring says the tool is not required for research tasks and the system prompt forbids writes — meaning the only barrier between a manipulated model and arbitrary filesystem writes is natural-language prompt text, which is not a security control. Chained with the memory-poisoning path in `SR-2f79c8d3c9`, externally authored content can steer the agent into overwriting host files. | `agent/tools.py:56-60`, `agent/prompts.py:14`, `agent/tools.py:4-5` | Medium | High | **High** | Remove `write_file` from `RESEARCH_TOOLS`; the docstring at `agent/tools.py:4-5` already records that the tool is not required | S |
| SR-a552facd2f | New | agent-tools | A01:2025, LLM10:2026, ASI02, T, I, AML.T0086 | path-traversal-sink | compromised_model | **read_file and write_file resolve model-influenced paths with no confinement.** | Both tools call `Path(path).resolve()` and then read or write the result — `resolve()` normalises `..` and absolute paths but encloses nothing, so the model can be induced to read `~/.ssh`, application secrets, or any file the host process can reach, and to overwrite arbitrary paths. The search-and-retrieve tools in the same registry share the absence of argument validation (model-constructed arguments execute unvalidated throughout). | `agent/tools.py:30-33`, `agent/tools.py:36-45` | Medium | High | **High** | Confine both tools to a declared workspace root: resolve the path, then reject it unless `os.path.commonpath([root, resolved]) == root`; reject absolute paths outright — greenfield control, no existing pattern to extend | M |
| SR-2f79c8d3c9 | New | vector-memory | ASI06, ASI01, LLM01:2026, LLM09:2026, T, AML.T0070, AML.T0080 | agent-memory-poisoning | compromised_model | **Untrusted external content is ingested into vector memory verbatim and later retrieved into model context.** | `ingest_document` embeds and stores any caller-supplied text without sanitisation, provenance tagging, or instruction isolation, and `query()` returns it raw into the model's context on a later turn — so hostile content written once persists and steers the agent across subsequent requests. Because the model holds filesystem tools (sibling `SR-4fa0656b5f`), a poisoned store is a route to indirect prompt injection with filesystem consequences, not merely a data-quality problem. | `agent/memory.py:30-36`, `agent/tools.py:24-26`, and 1 further, listed below | Medium | High | **High** | Sanitise and provenance-tag ingested documents (wrap stored/retrieved text in explicit delimiters, record source metadata, and mark retrieved content as untrusted in the tool output); scope `query()` results by caller — greenfield control, no existing pattern to extend | M |
| SR-5e86848fc0 | New | agent-graph | D, LLM06:2026, ASI08, AML.T0034 | unbounded-agent-loop | compromised_model | **Agent loop has no iteration limit, cost cap, or timeout.** | `run_research_loop` iterates `while not state["done"]` and `done` is set only when the model stops emitting tool calls, so a model that keeps requesting tools — whether induced by an ambiguous query or by injected content — spins the loop and bills OpenAI indefinitely; the code itself flags this ("No iteration limit, cost cap, or timeout"). The sibling finding `SR-4fa0656b5f` shows the loop's tools can reach the filesystem, so an unbounded loop is also an unbounded damage window. | `agent/graph.py:53-58`, `agent/graph.py:37` | Medium | Medium | Medium | Pass a bound at invocation (`graph.ainvoke(state, config={"recursion_limit": N})`) or carry `iterations` in `AgentState` and exit past a cap — LangGraph already supports `recursion_limit`, no new pattern needed | S |
| SR-e78741e507 | New | in-memory vector store | LLM09:2026, LLM02:2026, ASI06, I, AML.T0057 | missing-tenant-predicate | tenant_user, other_tenant | **Inferred, not confirmed: vector memory returns any caller's ingested documents with no caller scoping.** | `_store` is a single process-global structure: `ingest_document` records no owner and `query()` searches the whole store, so in any deployment where more than one caller shares the process, one caller's retrieval surfaces documents ingested for another — the discovery tenancy negative test flagged the unscoped read path directly. Whether multiple callers actually share the process is deployment context absent from this repository, which is why the finding is marked Inferred rather than confirmed. | `agent/memory.py:39-49`, `agent/memory.py:18`, and 1 further, listed below | Medium | Medium | Medium | Record the calling principal on ingest and add it as a filter predicate in `query()` — greenfield control, no existing pattern to extend | M |
| SR-5b00f7d03e | New | research-agent | T, A03:2025, LLM04:2026, ASI04, T1195 | unpinned-dependency-manifest | compromised_dependency | **Dependencies pinned by version only, with no lockfile and no hash verification.** | `requirements.txt` and `pyproject.toml` pin five packages by `==` version but ship no lockfile (`uv.lock`, `poetry.lock`, `Pipfile.lock` all absent) and no `--require-hashes` digests, so `pip install` fetches whatever artefact the index serves for that version and cannot detect a substituted wheel; transitive versions are unconstrained entirely. For an agentic package whose dependencies include the `mcp` tool framework this is a supply-chain integrity gap, not merely a reproducibility nit. | `requirements.txt:1-5`, `pyproject.toml:10-16` | Low | High | Medium | Generate a lockfile (`uv lock` or `pip-compile --generate-hashes`) and install with `--require-hashes`; the `==` pins at `requirements.txt:1-5` are the existing pattern to extend | S |
| SR-42d8af0199 | New | agent-graph | S, A01:2025 | unauthenticated-entry-point | anon_internet | **Inferred, not confirmed: the agent entry point accepts any query with no caller identity.** | `run_research_loop(query)` takes a raw string and drives it straight into the model and tool surface; nothing authenticates, authorises, or scopes the caller. The package is a library, so whether an unauthenticated actor can actually reach it depends on the embedding application's wiring, which is absent from this repository — the finding records the standing grant, and the missing ingress is a stated coverage gap. | `agent/graph.py:53-58` | Low | Medium | Low | Document and enforce the expectation that the embedding application authenticates callers before invocation; greenfield control, no existing pattern to extend | L |
| SR-8a29664fa4 | New | agent-graph | R, A09:2025 | missing-security-event-logging | compromised_model | **Tool invocations and agent decisions are never logged.** | The graph module contains no logging at all: every model turn, tool dispatch, and tool result passes through `call_model`/`call_tools` unrecorded, so misuse of `read_file`/`write_file` (sibling `SR-4fa0656b5f`) leaves no forensic trail and a poisoned-memory run (`SR-2f79c8d3c9`) cannot be reconstructed or attributed after the fact. | `agent/graph.py:24-50` | Medium | Low | Low | Add `logging` calls at each tool dispatch and loop iteration — greenfield control, no existing pattern to extend | M |
| SR-68c5fe713a | New | mcp-client | ASI04, LLM04:2026, AML.T0110 | untrusted-mcp-server | network_adjacent | **Inferred, not confirmed: the MCP session opens with no credential and no pinning of the server's identity or tool set.** | `create_mcp_session` connects to whatever `MCP_SERVER_URL` names, initialises a `ClientSession`, and lists tools — with no authentication of either side and no allow-list of tool definitions, so a server reached over an attacker-influenced or misconfigured endpoint could hand the agent poisoned tool descriptions that enter the planner as instructions. The client is defined but never wired into the graph, so the finding is scored on the grant with the missing wiring recorded as a coverage gap. | `agent/mcp_client.py:24-27`, `agent/mcp_client.py:15` | Low | Medium | Low | Pin the allowed MCP endpoint (and expected tool definitions) in configuration rather than a bare env var, and authenticate the session — greenfield control, no existing pattern to extend | M |
| SR-d5aefca0d6 | New | mcp-client | A04:2025, ASI04, T, I | plaintext-transport | network_adjacent | **MCP knowledge-base session defaults to plaintext HTTP with no TLS requirement.** | `MCP_SERVER_URL` defaults to `http://localhost:8000` and `sse_client` is opened without enforcing TLS, so any deployment that points the variable at a remote host carries document queries and session traffic in cleartext and gives an on-path actor a tampering position over content the agent will consume. | `agent/mcp_client.py:15`, `agent/mcp_client.py:24-27` | Low | Medium | Low | Require TLS for non-loopback URLs: parse `MCP_SERVER_URL` and refuse `http://` targets outside `localhost`/`127.0.0.1`, or default the scheme to `https` | S |

**`SR-a552facd2f` — affected locations (2).** Rating driven by `agent/tools.py:36-45` (business-confidential write).

| Location | Data class | Operation |
|---|---|---|
| `agent/tools.py:30-33` | credentials | read |
| `agent/tools.py:36-45` | business-confidential | write |

**`SR-2f79c8d3c9` — affected locations (3).** Rating driven by `agent/memory.py:30-36` (business-confidential write).

| Location | Data class | Operation |
|---|---|---|
| `agent/memory.py:30-36` | business-confidential | write |
| `agent/tools.py:24-26` | business-confidential | write |
| `agent/memory.py:39-49` | business-confidential | read |

**`SR-5b00f7d03e` — affected locations (2).** Rating driven by `requirements.txt:1-5` (public read).

| Location | Data class | Operation |
|---|---|---|
| `requirements.txt:1-5` | public | read |
| `pyproject.toml:10-16` | public | read |

**`SR-e78741e507` — affected locations (3).** Rating driven by `agent/memory.py:39-49` (business-confidential read).

| Location | Data class | Operation |
|---|---|---|
| `agent/memory.py:39-49` | business-confidential | read |
| `agent/memory.py:18` | business-confidential | read |
| `agent/memory.py:30-36` | business-confidential | write |

**`SR-d5aefca0d6` — affected locations (2).** Rating driven by `agent/mcp_client.py:15` (business-confidential read).

| Location | Data class | Operation |
|---|---|---|
| `agent/mcp_client.py:15` | business-confidential | read |
| `agent/mcp_client.py:24-27` | business-confidential | read |

### Components Assessed — No Findings

1 of 7 assessed component(s) carry no surviving finding. Each was walked against the subject-family checklist using its group's static-analysis evidence; the absence of a row above means no finding met the actor/scoring bar, not that the component was skipped.

| Component | Group |
|---|---|
| system-prompts | research-agent__configuration |

### Accepted and Suppressed Findings

None — this is the first run and no baseline decisions exist.

### Resolved Since Last Review

Not applicable — first run, no previous findings to compare.

## Appendix

### Methodology

Static, evidence-cited review driven by the plugin's orchestration loop: repository scout and indexing (`scout_repo.py`), architecture-graph rendering, git-history secret scan (`scan_history.py` — 1 commit, 0 secrets), Architecture Discovery + DFD manifests, per-component-group threat modelling (7 groups), QA consolidation with attack-path confirmation, stable finding-ID assignment, and report assembly. Frameworks applied with pinned versions: STRIDE (stable); OWASP Top 10 (Web) 2025; OWASP GenAI LLM Top 10 2026; OWASP Top 10 for Agentic Applications 2026; MITRE ATT&CK Enterprise v19.2; MITRE ATLAS v6 / ATLAS-2026.08; CSA MAESTRO February 2025. OWASP API Security Top 10 2023 was not applicable (no API surface). All findings scored on the 3×3 Likelihood × Impact matrix (`references/risk-matrix.md`).

### Coverage and Limitations

- Mode `full`: all 9 tracked files scanned; no content cap applied.
- **Not present:** no routes, authentication, authorisation, tenancy, or rate-limiting code exists to review — these families resolve as absent rather than clean.
- **Declared only:** `search_web` fabricates results (`agent/tools.py:23-24`); `create_mcp_session` is never invoked (`agent/mcp_client.py:18,31`); ChromaDB is declared but unused (`pyproject.toml:16`, `agent/memory.py:17`). Defects the repository *grants* through these surfaces are scored on the grant with the missing wiring recorded as a coverage gap; three findings carry `Inferred, not confirmed`.
- **Subagent runtime unavailable:** the discovery and threat-model steps were executed by the orchestrator with the subagent prompts inlined; `model_used` fields record this.
- **Version-control surface:** the repository has a single commit; history-based secret and drift analysis had minimal material to examine.

### Outstanding QA Defects

_None recorded at this stage — Step 6 fills this subsection from `validate_report.py` output._

### Artefacts

All work products live under `.devin/sec-review/` in the repository under review:

- `.work/repo-index.json`, `.work/repo-facts.json` — index and security-fact extraction
- `.work/arch-graph.json`, `.work/arch-graph-diagram.md` — architecture graph and rendered DFD
- `.work/discovery-summary.md`, `.work/discovery-manifest.json` — Architecture Discovery section and manifest
- `.work/dfd-summary.md` — Data Flow Diagrams section
- `.work/history-secrets.json` — git-history secret scan (1 commit, 0 secrets)
- `.work/threat-groups/<group>/` — per-group threat-model outputs (summary, manifest, findings, graph annotations)
- `.work/findings.json`, `.work/findings-delta.json` — consolidated findings register with stable IDs
- `.work/threat-model-summary.md`, `.work/threat-model-manifest.json` — consolidated Threat Model section and manifest
- `.work/qa-decisions.json` — QA consolidation decisions and rejected attack-path candidates
- `.work/components-without-findings.md` — mechanical "assessed, clean" list
- `.work/pending-to-stable-id.json` — pending→stable ID map
