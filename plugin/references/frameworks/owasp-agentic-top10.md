# OWASP Top 10 for Agentic Applications — 2026

**Pinned version:** OWASP Top 10 for Agentic Applications 2026 (ASI series)
**Released:** December 2025, published by the OWASP GenAI Security Project Agentic Security Initiative
**Source:** https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
**Retrieved:** 2026-08-14

Apply when the repository contains **agentic** behaviour, not merely an LLM call.
Agentic means at least one of:

- Autonomous multi-step planning or a reasoning loop
- Tool or function invocation decided by the model
- Memory or state persisting across turns or sessions
- Multiple agents delegating to, or communicating with, each other
- MCP servers, agent frameworks, or orchestration layers

This list is applied **in addition to** the LLM Top 10 and STRIDE, and alongside
CSA MAESTRO for layer-specific analysis (OUT-6).

## Categories

| ID | Category |
|---|---|
| ASI01 | Agent Goal Hijack |
| ASI02 | Tool Misuse & Exploitation |
| ASI03 | Identity & Privilege Abuse |
| ASI04 | Agentic Supply Chain Vulnerabilities |
| ASI05 | Unexpected Code Execution (RCE) |
| ASI06 | Memory & Context Poisoning |
| ASI07 | Insecure Inter-Agent Communication |
| ASI08 | Cascading Failures |
| ASI09 | Human-Agent Trust Exploitation |
| ASI10 | Rogue Agents |

## What to check per category

**ASI01 Agent Goal Hijack** — Can untrusted content redirect the agent's objective? Trace every path by which external text reaches the planner: user input, retrieved documents, tool results, web content, file contents, other agents' messages. Check whether the goal is re-derived from mutable context each iteration (hijackable) or fixed at initiation and validated. Look for absence of goal-consistency checking between plan steps. Distinct from prompt injection (`LLM01:2026`) in that the target is the objective, not just the immediate response — report both where both apply.

**ASI02 Tool Misuse & Exploitation** — Inventory every registered tool. For each: parameter validation before invocation, blast radius of a single call, whether the model can construct arbitrary arguments, and whether tool selection can be influenced by untrusted input. High-risk patterns: a generic HTTP-request tool (SSRF by design), a shell/exec tool, a file-write tool with an unconstrained path, a database tool accepting raw queries, an email/message tool (exfiltration channel). Map to `AML.T0053`, `AML.T0086`, `AML.T0101`.

**ASI03 Identity & Privilege Abuse** — Under whose identity does the agent act? Common defect: the agent holds a single powerful service credential and acts on behalf of all users, so application authorisation is bypassed entirely — the agent becomes a confused deputy. Check for per-user credential propagation, token exchange, scope-down on delegation, and whether the agent's permissions are the union of everything any user could do. Also check credential storage in agent configuration (`AML.T0083`, `AML.T0098`).

**ASI04 Agentic Supply Chain Vulnerabilities** — Third-party tools, plugins, MCP servers, and agent definitions pulled from external sources. Unpinned versions. Tool descriptions fetched at runtime — a poisoned description is an injection vector into the planner (`AML.T0110`, `AML.T0115`). Community-contributed agent templates. Rug-pull risk where a previously benign dependency changes behaviour (`AML.T0109`).

**ASI05 Unexpected Code Execution (RCE)** — Any path where model output becomes executed code: `eval`, `exec`, dynamic import, deserialisation, template rendering, generated SQL executed directly, generated shell commands, or a code-interpreter tool. Check sandbox boundaries: is the interpreter isolated, network-restricted, filesystem-restricted, resource-capped, and non-persistent? Map to `AML.T0050`, `AML.T0102`, `AML.T0105`.

**ASI06 Memory & Context Poisoning** — Persistent memory, conversation history, scratchpads, and vector stores written by the agent and re-read later. If untrusted content can be written to memory and is later trusted as instruction, the injection persists beyond a single request. Check write authorisation, provenance tagging, memory scoping per user/tenant, TTL, and whether memory content is distinguished from instruction content on read. Map to `AML.T0080`, `AML.T0092`, `AML.T0070`.

**ASI07 Insecure Inter-Agent Communication** — For multi-agent systems: is agent-to-agent messaging authenticated, integrity-protected, and encrypted? Can an agent be impersonated (`AML.T0073`)? Is a message from another agent treated as more trusted than user input, and is that trust justified? Check message schema validation, replay protection, and whether a compromised low-privilege agent can instruct a high-privilege one.

**ASI08 Cascading Failures** — One component's failure or compromise propagating through the system. Unbounded delegation depth. No circuit breaker between agents. Retry storms. An error in one agent poisoning shared memory read by others. Goal-misalignment cascades. Check for iteration caps, depth limits, timeouts, budget ceilings, and blast-radius containment between agents.

**ASI09 Human-Agent Trust Exploitation** — The agent's output influencing human decisions inappropriately. Confirmation dialogs that are uninformative or trivially fatigued ("Approve action?" with no detail). Agent output rendered with authoritative styling. Undisclosed automation. Approval gates the agent itself can satisfy. Check that consequential actions surface **what** will happen, with enough specificity for a meaningful decision. Map to `AML.T0100`.

**ASI10 Rogue Agents** — Unregistered or unmonitored agents operating in the environment. No inventory of deployed agents. No attribution of actions to a specific agent instance. Absent kill switch. Agents able to spawn further agents without limit or registration (`AML.T0103`, `AML.T0108`). Check whether every agent action is logged with an agent identity, and whether an operator can enumerate and stop running agents.

## Application rules

- Cite as `ASI03` (the ASI series is not year-suffixed in the 2026 edition; state the edition year in the Framework Application section).
- Apply together with the LLM Top 10, STRIDE, and MAESTRO. The four answer different questions: STRIDE for conventional properties, LLM Top 10 for the model as a component, ASI for the agent as an actor, MAESTRO for which architectural layer carries the risk.
- Pair with MITRE ATLAS technique IDs — the 2026 ASI list maps well onto the agentic techniques added in ATLAS v6.
- If the repository has an LLM but no agentic behaviour, state that explicitly and skip this list. Applying ASI categories to a non-agentic system produces findings that cannot be evidenced.
