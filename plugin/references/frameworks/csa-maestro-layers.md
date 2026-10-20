# CSA MAESTRO — Seven-Layer Agentic Threat Model

**Framework:** MAESTRO — Multi-Agent Environment, Security, Threat, Risk, and Outcome
**Author:** Ken Huang, Cloud Security Alliance
**Pinned version:** February 2025 publication (7-layer reference architecture)
**Source:** https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro
**Retrieved:** 2026-08-14

MAESTRO decomposes an agentic system into seven layers, threat-models each layer
independently, then analyses **cross-layer** threats that emerge from layer
interactions. Apply to agentic components only, alongside STRIDE, the LLM Top 10,
and the Agentic Top 10 (OUT-6).

MAESTRO's value over a flat threat list is that it forces the question *which
layer owns this risk* — and surfaces chains where a low-severity issue in one
layer enables a high-severity outcome in another.

## Layers

| Layer | Name | Scope |
|---|---|---|
| L1 | Foundation Models | The core model — LLM or other — the agent is built on |
| L2 | Data Operations | Data processed, prepared, and stored: databases, vector stores, RAG pipelines |
| L3 | Agent Frameworks | Frameworks and toolkits used to build the agent; tool dispatch and the reasoning loop |
| L4 | Deployment and Infrastructure | Where the agent runs: cloud, on-premise, containers, orchestration |
| L5 | Evaluation and Observability | How the agent is evaluated and monitored; performance tracking, anomaly detection |
| L6 | Security and Compliance | **Vertical layer** cutting across all others; also covers agents used *as* security tools |
| L7 | Agent Ecosystem | Where agents meet real-world applications and users: registries, marketplaces, business applications |

Note L6 is a vertical: it intersects every other layer rather than sitting in the
stack. A control gap at L6 typically manifests as a finding at whichever layer it
failed to protect.

## Layer threat landscapes

### L1 — Foundation Models
Adversarial examples; model stealing; backdoor attacks (hidden triggers in the model); membership inference; training-phase data poisoning; reprogramming attacks (repurposing the model for a different task); denial of service through computationally expensive or sponge inputs.

### L2 — Data Operations
Data poisoning of training or operational data; data exfiltration from stores; denial of service on data infrastructure; data tampering in transit or at rest; compromised RAG pipelines through injected code or data.

### L3 — Agent Frameworks
Compromised framework components (malicious library or module); backdoor attacks in the framework; input validation attacks enabling code injection; supply chain attacks on framework dependencies; denial of service on framework APIs; framework evasion where the agent bypasses the framework's own controls.

### L4 — Deployment and Infrastructure
Compromised container images; orchestration attacks (e.g. Kubernetes); Infrastructure-as-Code manipulation (Terraform/CloudFormation tampering provisioning insecure resources); denial of service on supporting infrastructure; resource hijacking for cryptomining or other illicit use; lateral movement from one infrastructure component to others.

### L5 — Evaluation and Observability
Manipulation of evaluation metrics via poisoned datasets or biased test cases; compromised observability tooling; denial of service on evaluation infrastructure; evasion of detection by agents designed to avoid alerting; data leakage through logs and dashboards; poisoning of observability data to mask incidents.

### L6 — Security and Compliance (vertical)
Security-agent data poisoning; evasion of security AI agents; compromised security AI agents turned to malicious use; regulatory non-compliance by security agents; bias in security agents leading to uneven protection; lack of explainability obstructing audit and root-cause analysis; model extraction of a security agent revealing how to bypass it.

### L7 — Agent Ecosystem
Compromised agents posing as legitimate services; agent impersonation; agent identity attacks; agent tool misuse; agent goal manipulation; marketplace manipulation through false ratings or reviews; integration risks in APIs and SDKs; horizontal/vertical solution vulnerabilities; repudiation where agent actions cannot be traced; compromised agent registry; malicious agent discovery; pricing-model manipulation; inaccurate agent capability descriptions leading to misuse or over-reliance.

## Cross-layer threats

These span layers and are where MAESTRO earns its place. Canonical example: an
attacker exploits a container vulnerability (L4), gains access to a running agent
instance, injects malicious data into the agent's data store (L2), which poisons
the next model update and compromises the foundation model (L1).

| Cross-layer threat | Pattern |
|---|---|
| Supply chain attacks | Compromising a component in one layer (a library at L3) to affect others (L7) |
| Lateral movement | Access at one layer (L4) used to compromise another (L2) |
| Privilege escalation | Unauthorised privileges gained at one layer, used to manipulate others |
| Data leakage | Sensitive data from one layer exposed through another (e.g. L2 data via L5 logs) |
| Goal misalignment cascades | Misalignment in one agent (from L2 poisoning) propagating to others through L7 interactions |

Every agentic threat model must include an explicit cross-layer section. A
per-layer list with no cross-layer analysis is an incomplete MAESTRO application.

## Application rules

- Assign every agentic finding a MAESTRO layer (`L1`–`L7`). Findings that span layers are labelled `cross-layer` with the layers named: "cross-layer (L4 → L2 → L1)".
- Layer assignment must follow evidence. If the repository contains no evaluation or observability tooling, L5 has no findings — and the **absence** of L5 tooling is itself worth reporting, since it removes the detection capability the other layers rely on.
- L6 findings usually pair with a finding at another layer. State the pairing.
- Where MAESTRO and the Agentic Top 10 describe the same issue (e.g. agent goal manipulation at L7 and `ASI01`), report the issue once and cite both.
- Cross-reference `references/frameworks/mitre-atlas-techniques.md` for technique IDs; MAESTRO gives the layer, ATLAS gives the technique.
