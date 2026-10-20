# MITRE ATT&CK — Subset for Infrastructure Threats

**Framework:** MITRE ATT&CK Enterprise
**Pinned version:** v19.2
**Pinned scope:** the subset evidenceable from static repository review
**Source:** https://attack.mitre.org/
**Retrieved:** 2026-08-29

**v19 Defense Evasion split (carried into this file).** ATT&CK v19 (April 2026)
retired the Defense Evasion tactic and split it in two: **Stealth** inherits
the tactic ID `TA0005`; **Defense Impairment** is the new `TA0112`. As part of
this, `T1562` (Impair Defenses) was revoked and its content restructured into
the new parent `T1685` (Disable or Modify Tools), under Defense Impairment.
`T1070` (Indicator Removal) and `T1027` (Obfuscated Files or Information) keep
their IDs unchanged, now under the Stealth tactic name. See below.

ATT&CK is designed for observed adversary behaviour, not source code review. Most
of the matrix cannot be evidenced from a repository — you cannot see command-line
activity or lateral movement in a git checkout. Only the techniques below are
reliably groundable in code, configuration, and IaC.

**Use sparingly.** For application-layer findings, STRIDE and the OWASP lists are
more precise. Reach for ATT&CK when the finding concerns infrastructure,
credentials, CI/CD, or deployment.

## Tactics

`TA0001` Initial Access · `TA0002` Execution · `TA0003` Persistence ·
`TA0004` Privilege Escalation · `TA0005` Stealth (formerly Defense Evasion) ·
`TA0112` Defense Impairment (new in v19, split out of the former Defense Evasion) ·
`TA0006` Credential Access · `TA0007` Discovery · `TA0008` Lateral Movement ·
`TA0009` Collection · `TA0010` Exfiltration · `TA0011` Command and Control ·
`TA0040` Impact

## Techniques evidenceable from a repository

### Initial Access (TA0001)

| ID | Technique | Repository evidence |
|---|---|---|
| T1190 | Exploit Public-Facing Application | A publicly reachable surface — route, webhook, admin panel, exposed management port — lacking the control that should gate it |

### Credential Access (TA0006)

| ID | Technique | Repository evidence |
|---|---|---|
| T1552 | Unsecured Credentials | Secrets in source, config, IaC, or committed env files |
| T1552.001 | Credentials In Files | Hardcoded connection strings, keys in config |
| T1552.004 | Private Keys | `.pem`, `.key`, `.pfx`, PKCS#8 blocks committed |
| T1552.005 | Cloud Instance Metadata API | Code reaching the metadata endpoint; SSRF paths that could |
| T1555 | Credentials from Password Stores | Credential store access patterns and their scoping |
| T1078 | Valid Accounts | Shared or static service accounts; long-lived credentials |
| T1078.004 | Cloud Accounts | Over-broad cloud IAM roles in IaC |

### Supply Chain and CI/CD

| ID | Technique | Repository evidence |
|---|---|---|
| T1195 | Supply Chain Compromise | Unpinned dependencies, untrusted registries, mutable image tags |
| T1195.001 | Compromise Software Dependencies and Development Tools | Dependency and toolchain sourcing |
| T1195.002 | Compromise Software Supply Chain | Build and distribution integrity |
| T1554 | Compromise Host Software Binary | Unsigned artefacts, no integrity verification |
| T1546 | Event Triggered Execution | CI triggers reachable by untrusted actors (fork PR with secret access) |

### Execution (TA0002)

| ID | Technique | Repository evidence |
|---|---|---|
| T1059 | Command and Scripting Interpreter | Shell invocation built from untrusted input |
| T1059.004 | Unix Shell | Shell-out patterns in application code |
| T1059.001 | PowerShell | Script execution in build/deploy paths |
| T1203 | Exploitation for Client Execution | Unsafe deserialisation, template injection |

### Persistence and Privilege Escalation

| ID | Technique | Repository evidence |
|---|---|---|
| T1098 | Account Manipulation | Code paths that grant roles or entitlements without authorisation checks |
| T1548 | Abuse Elevation Control Mechanism | A lower-privileged principal reaching an administrative function; over-privileged service accounts and superuser connections |
| T1098.001 | Additional Cloud Credentials | IaC creating long-lived access keys |
| T1136 | Create Account | Self-service account creation without approval gating |
| T1611 | Escape to Host | Privileged containers, host mounts, `hostNetwork`, missing `securityContext` |
| T1610 | Deploy Container | Container deploy paths reachable without review |

### Stealth (TA0005) and Defense Impairment (TA0112)

Split from the pre-v19 "Defense Evasion" tactic (see the note above). `T1070`
and `T1027` sit under Stealth; `T1685` sits under Defense Impairment — the
distinction is why they are listed together here, not that the underlying
repository evidence changed.

| ID | Technique | Tactic | Repository evidence |
|---|---|---|---|
| T1685 | Disable or Modify Tools | Defense Impairment | Disabled TLS verification, disabled auth in config, suppressed security checks. Supersedes the retired `T1562` (Impair Defenses) |
| T1685.002 | Disable or Modify Tools: Disable or Modify Cloud Log | Defense Impairment | IaC that disables audit logging or shortens retention below policy. Supersedes the retired `T1562.008` |
| T1070 | Indicator Removal | Stealth | Log deletion or truncation paths reachable by the audited principal |
| T1027 | Obfuscated Files or Information | Stealth | Obfuscated code or encoded payloads in the repository |
| T1027.018 | Obfuscated Files or Information: Invisible Unicode | Stealth | Invisible/zero-width Unicode characters in source, config, or prompt-template content — a repository-evidenceable technique in its own right, and worth checking alongside `AML.T0068` (LLM Prompt Obfuscation, `mitre-atlas-techniques.md`) for AI/LLM-adjacent findings |

### Discovery and Collection

| ID | Technique | Repository evidence |
|---|---|---|
| T1580 | Cloud Infrastructure Discovery | Broad read permissions granted in IaC |
| T1213 | Data from Information Repositories | Over-broad access to internal document or data stores |
| T1530 | Data from Cloud Storage | Public or over-permissioned buckets in IaC |

### Exfiltration and Impact

| ID | Technique | Repository evidence |
|---|---|---|
| T1567 | Exfiltration Over Web Service | Outbound paths to third-party services carrying classified data |
| T1048 | Exfiltration Over Alternative Protocol | Unexpected egress paths |
| T1485 | Data Destruction | Destructive operations without confirmation, soft-delete, or backup |
| T1486 | Data Encrypted for Impact | Backup and recovery gaps that would amplify ransomware |
| T1499 | Endpoint Denial of Service | Missing rate limits, unbounded resource consumption |
| T1496 | Resource Hijacking | Compute reachable without authorisation |

## Usage rules

- Cite as `T1552.001` with the technique name on first use.
- Do not use ATT&CK where an OWASP category is more precise. A BOLA defect is `API1:2023`, not `T1078`.
- Do not cite a technique you cannot evidence from the repository. ATT&CK describes adversary behaviour; a static review evidences the *condition that would permit* it. Word findings accordingly: "IaC grants a role permitting `T1530` Data from Cloud Storage" is defensible; "adversary exfiltrated data" is not.
- Do not cite `T1562` (Impair Defenses) or `T1562.008` — both are revoked as of ATT&CK v19. Use `T1685` (Disable or Modify Tools) and `T1685.002` instead.
- Name the tactic as **Stealth** or **Defense Impairment**, never "Defense Evasion" — that tactic no longer exists in v19. A finding citing the old name without qualification would misdescribe which of the two current tactics applies.
- For AI/ML components use ATLAS, not ATT&CK. ATLAS is the AI-specific counterpart and its IDs are more informative for those findings.
