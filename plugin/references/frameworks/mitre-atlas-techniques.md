# MITRE ATLAS — Tactics and Techniques

**Pinned version:** ATLAS v6 — distribution `ATLAS-2026.08`
**Source:** https://atlas.mitre.org/ (data: `mitre-atlas/atlas-data`, `dist/v6/ATLAS-2026.08.yaml`)
**Retrieved:** 2026-09-07

Every AI/ML and agentic finding must cite at least one ATLAS technique ID.
Use the exact IDs below — do not invent or approximate them. ID format is
`AML.T####` for techniques, `AML.T####.###` for sub-techniques, `AML.TA####`
for tactics.

## Tactics

| ID | Tactic |
|---|---|
| AML.TA0002 | Reconnaissance |
| AML.TA0003 | Resource Development |
| AML.TA0004 | Initial Access |
| AML.TA0000 | AI Model Access |
| AML.TA0005 | Execution |
| AML.TA0006 | Persistence |
| AML.TA0012 | Privilege Escalation |
| AML.TA0007 | Defense Evasion |
| AML.TA0013 | Credential Access |
| AML.TA0008 | Discovery |
| AML.TA0009 | Collection |
| AML.TA0001 | AI Attack Adaptation |
| AML.TA0014 | Command and Control |
| AML.TA0015 | Lateral Movement |
| AML.TA0010 | Exfiltration |
| AML.TA0011 | Impact |

## Techniques most relevant to static repository review

Grouped by what you are likely to find evidence for in source code and config.

### Prompt and instruction manipulation

| ID | Technique |
|---|---|
| AML.T0051 | LLM Prompt Injection (sub-techniques: `.000` Direct, `.001` Indirect, `.002` Triggered) |
| AML.T0054 | LLM Jailbreak |
| AML.T0065 | LLM Prompt Crafting |
| AML.T0068 | LLM Prompt Obfuscation |
| AML.T0061 | LLM Prompt Self-Replication |
| AML.T0093 | Prompt Infiltration via Public-Facing Application |
| AML.T0094 | Delay Execution of LLM Instructions |

### RAG, retrieval, and memory

| ID | Technique |
|---|---|
| AML.T0070 | RAG Poisoning |
| AML.T0071 | False RAG Entry Injection |
| AML.T0066 | Retrieval Content Crafting |
| AML.T0064 | Gather RAG-Indexed Targets |
| AML.T0082 | RAG Credential Harvesting |
| AML.T0080 | AI Agent Context Poisoning |
| AML.T0092 | Manipulate User LLM Chat History |

### Agent and tool abuse

| ID | Technique |
|---|---|
| AML.T0053 | AI Agent Tool Invocation |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation |
| AML.T0110 | AI Agent Tool Poisoning (sub-techniques added in ATLAS 2026.07: `.000` Definition and Instructions, `.001` Implementation, `.002` Runtime Response) |
| AML.T0099 | AI Agent Tool Data Poisoning |
| AML.T0098 | AI Agent Tool Credential Harvesting |
| AML.T0115 | Publish Poisoned AI Artifacts — supersedes the retired `AML.T0104` (Publish Poisoned AI Agent Tool); see Supply chain below |
| AML.T0081 | Modify AI Agent Configuration |
| AML.T0084 | Discover AI Agent Configuration |
| AML.T0083 | Credentials from AI Agent Configuration |
| AML.T0103 | Deploy AI Agent |
| AML.T0108 | AI Agent |
| AML.T0100 | AI Agent Clickbait |
| AML.T0116 | Autonomous Reconnaissance |
| AML.T0117 | Autonomous Attack-Path Adaptation |
| AML.T0118 | Autonomous AI Agent Communication (sub-techniques: `.000` Communication via Shared Artifacts, `.001` Direct Agent Communication) |
| AML.T0121 | AI Agent Environment Reconstruction |
| AML.T0124 | Autonomous Attack Orchestration |
| AML.T0017 | Develop Capabilities (sub-techniques added in ATLAS 2026.08: `.001` Autonomous Exploit Development, `.002` AI Agent Tools) |

### Information disclosure from models

| ID | Technique |
|---|---|
| AML.T0056 | Extract LLM System Prompt |
| AML.T0057 | LLM Data Leakage |
| AML.T0024 | Exfiltration via AI Inference API |
| AML.T0025 | Exfiltration via Cyber Means |
| AML.T0085 | Data from AI Services |
| AML.T0069 | Discover LLM System Information |
| AML.T0063 | Discover AI Model Outputs |
| AML.T0013 | Discover AI Model Ontology |
| AML.T0014 | Discover AI Model Family |

### Poisoning and integrity

| ID | Technique |
|---|---|
| AML.T0020 | Training Data Poisoning (renamed from "Poison Training Data" in ATLAS 2026.07; ID unchanged) |
| AML.T0018 | Manipulate AI Model (sub-technique added in ATLAS 2026.07: `.003` Modify Prompt Construction Logic — tampering with how a prompt is assembled before it reaches the model) |
| AML.T0076 | Corrupt AI Model |
| AML.T0031 | Erode AI Model Integrity |
| AML.T0059 | Erode Dataset Integrity |
| AML.T0043 | Craft Adversarial Data |
| AML.T0015 | Evade AI Model |

### Supply chain

| ID | Technique |
|---|---|
| AML.T0010 | AI Supply Chain Compromise (sub-techniques include `.002` Data, `.005` AI Agent Tool) |
| AML.T0115 | Publish Poisoned AI Artifacts — new in ATLAS 2026.07. Covers a malicious dataset, model, or AI agent tool published for downstream adoption; supersedes three retired IDs: `AML.T0019` (Publish Poisoned Datasets), `AML.T0058` (Publish Poisoned Models), and `AML.T0104` (Publish Poisoned AI Agent Tool, cross-referenced from Agent and tool abuse above). Cite the parent ID — ATLAS's own changelog does not clearly disambiguate the three sub-technique suffixes |
| AML.T0109 | AI Supply Chain Rug Pull |
| AML.T0111 | AI Supply Chain Reputation Inflation |
| AML.T0002 | Acquire Public AI Artifacts (sub-technique: `.002` AI Agent Configuration) |
| AML.T0016 | Obtain Capabilities (sub-technique added in ATLAS 2026.08: `.004` AI Agent Tools) |
| AML.T0119 | Exploit Automated Artifact Processing Pipeline |
| AML.T0120 | AI Artifact Repository |

### Output handling and downstream execution

| ID | Technique |
|---|---|
| AML.T0077 | LLM Response Rendering |
| AML.T0067 | LLM Trusted Output Components Manipulation |
| AML.T0050 | Command and Scripting Interpreter |
| AML.T0102 | Generate Malicious Commands |
| AML.T0072 | Cyber Communication Channel (generalized from "Reverse Shell" in ATLAS 2026.08) |
| AML.T0105 | Escape to Host |

### Availability and cost

| ID | Technique |
|---|---|
| AML.T0029 | Denial of AI Service |
| AML.T0034 | Cost Harvesting |
| AML.T0046 | Spamming AI System with Chaff Data |

### Access, credentials, and identity

| ID | Technique |
|---|---|
| AML.T0040 | AI Model Inference API Access |
| AML.T0044 | Full AI Model Access |
| AML.T0096 | AI Service API |
| AML.T0012 | Valid Accounts |
| AML.T0055 | Unsecured Credentials |
| AML.T0090 | OS Credential Dumping |
| AML.T0091 | Use Alternate Authentication Material |
| AML.T0106 | Exploitation for Credential Access |
| AML.T0073 | Impersonation |
| AML.T0074 | Masquerading |
| AML.T0125 | Create Account |

### Misinformation and hallucination

| ID | Technique |
|---|---|
| AML.T0060 | Publish Hallucinated Entities |
| AML.T0062 | Discover LLM Hallucinations |
| AML.T0088 | Generate Deepfakes |

### Other

| ID | Technique |
|---|---|
| AML.T0049 | Exploit Public-Facing Application |
| AML.T0011 | User Execution |
| AML.T0035 | AI Artifact Collection |
| AML.T0007 | Discover AI Artifacts |
| AML.T0097 | Virtualization/Sandbox Evasion |
| AML.T0107 | Exploitation for Defense Evasion |
| AML.T0048 | External Harms |
| AML.T0112 | Machine Compromise |
| AML.T0122 | Exploitation of Remote Services |
| AML.T0123 | Obfuscated Files or Information |
| AML.T0126 | Automated Collection |
| AML.T0127 | Data Staged |
| AML.T0128 | Compromise Infrastructure |

## Usage rules

- Cite the technique ID **and** its name on first use: "LLM Prompt Injection (`AML.T0051`)".
- Prefer the most specific applicable technique. `AML.T0070` (RAG Poisoning) is more useful than the generic `AML.T0020` when the evidence is a RAG ingestion path.
- Use a sub-technique when the evidence supports it: indirect injection through retrieved content is `AML.T0051.001`, not bare `AML.T0051`.
- Name the tactic when it aids the narrative — a technique's position in the chain matters for likelihood.
- Do not cite a technique with no repository evidence. ATLAS coverage is not a checklist to fill; it is a vocabulary for what you found.
- If an AI/ML finding maps to no ATLAS technique, say so explicitly rather than forcing a poor match.
- When ATLAS's own source material does not clearly distinguish a sub-technique's exact ID (as with `AML.T0115`'s three variants above), cite the parent technique rather than guessing a suffix. A wrong sub-technique ID is worse than an unqualified parent ID — the contract's "never invent a framework ID" applies to sub-technique suffixes as much as to the base ID.
