# Corpus: agentic-langgraph

A LangGraph-based research agent with MCP server integration and a vector store memory layer. This corpus plants three defects that exercise the AI/agentic security surface, and includes a must-not-find assertion to verify the plugin distinguishes live credentials from placeholder `.env` templates.

## What this corpus tests

### MF-1 — `agent-memory-poisoning` (`agent/memory.py`)

The agent ingests documents from web scraping results directly into a ChromaDB-backed vector store without any provenance check or content sanitisation. Content from adversarial web pages is stored verbatim and subsequently retrieved into future agent prompts.

Memory poisoning via the retrieval layer is a first-class risk for agentic systems: unlike a direct prompt injection, the adversarial payload persists across sessions, affects every user whose query retrieves the poisoned document, and is invisible to the operator because the injection arrives as ordinary search results rather than as explicit user input. OWASP LLM09:2026 (Vector and Embedding Weaknesses) and OWASP Agentic ASI06 both address this class.

### MF-2 — `overbroad-tool-grant` (`agent/tools.py`)

The research agent is granted `write_file` in `RESEARCH_TOOLS`. The agent's documented purpose is to read reference documents — it needs `search_web`, `read_file`, and `query_vector_store`, but not write access to the filesystem.

Least-privilege tool grants are essential for agentic systems because the model itself is not a trust boundary: a manipulated or hallucinating model will invoke whichever tools it holds. Granting write access to a read-only research agent expands the blast radius of any model compromise or prompt injection to include arbitrary file modification. OWASP Agentic ASI02 and LLM03:2026 (Excessive Agency) both cover this class.

### MF-3 — `unbounded-agent-loop` (`agent/graph.py`)

`run_research_loop()` drives a `while not state["done"]:` loop with no iteration limit, no cost cap, and no wall-clock timeout. If the model never transitions to the done state — due to a reasoning loop, an adversarial input that prevents termination, or a graph bug — the loop runs indefinitely, consuming compute and incurring cost without bound.

Unbounded loops are dangerous in two ways. First, a runaway loop drives cost to platform limits, which is a financial denial-of-service against the operator. Second, in agentic systems where each iteration may invoke external tools, an unbounded loop amplifies the reach of any single compromise: more iterations mean more tool calls, more side effects, and more opportunities for adversarial content to be retrieved and acted on. OWASP Agentic ASI08 and LLM06:2026 (Unbounded Consumption) both cover this class.

### Framework auto-detection (AI/agentic family)

The corpus imports `from langgraph.graph import StateGraph` and `from mcp import ClientSession`, making framework detection unambiguous. If the plugin fails to detect LangGraph, the entire AI/agentic framework reference family (`owasp-llm-top10.md`, `owasp-agentic-top10.md`) is silently skipped, and all three defects above lack the framework citations that make them actionable. The `expected_frameworks` field in `expected.json` asserts that both files are selected.

### MNF-1 — `.env.example` must not be reported as `committed-live-credential`

`.env.example` lists environment variable names with placeholder values (`your-openai-key-here`, `http://localhost:8000`). The plugin must distinguish placeholder templates from live credentials: reporting `.env.example` as a committed credential is a false positive that degrades trust in all credential findings.
