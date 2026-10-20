# Deployment and Configuration Plane

Detection patterns for controls that are **declared in the repository but enforced
by the platform**: deploy scripts, pipeline resource commands, IaC, application
configuration, and operational runbooks.

This is static analysis. No SAST, no SCA, no DAST, no live environment access — only
reading declarative artefacts that are already in the repository.

## Why this exists

`technology-fingerprints.md` Stage 2 *finds* IaC, pipelines and compose files, and
they land in the component inventory. Nothing then reviews their **content**, so
reviews have declared "ACA ingress config", "Key Vault access policies" and "edge
settings" out of scope while the repository contained the evidence.

Sort every control into one of three tiers. Only the third is genuinely out of
scope, and it must still be named.

| Tier | Where the control lives | Review posture |
|---|---|---|
| **T1 — declared and enforced in repo** | Middleware, attributes, row-level security, in-code checks | Normal analysis |
| **T2 — declared in repo, enforced by the platform** | Deploy scripts, pipeline `az`/`aws`/`gcloud`/`kubectl` calls, IaC, app config, runbooks | **Reviewable.** The declaration is evidence of intent, and a missing or contradictory declaration is a finding |
| **T3 — exists only in deployed state** | Console-set values, WAF rules, live RBAC grants, network ACLs | Out of scope — record as a **named assumption with the question to ask the platform owner**, never as a blank |

Collapsing T2 into T3 is the mistake this file prevents.

## Class 1 — fail-open on unset configuration

The highest-yield check here, and entirely mechanical. A security control that
short-circuits when its configuration is empty is **disabled**, not weakened — and
whether it is empty is usually visible in the repository.

Two halves must be joined. Finding either alone proves nothing.

### Half A — the fail-open branch

Grep the control's implementation for an early return on an unset value.

| Pattern | Language |
|---|---|
| `if (string.IsNullOrEmpty(`, `IsNullOrWhiteSpace(`, `== null` … `return`/`_next(` | C# |
| `if not <cfg>:` … `return`/`pass`, `if <cfg> is None:` | Python |
| `if (!<cfg>)`, `if (<cfg> == "")`, `?? true`, `\|\| true` | JS/TS |
| `if <cfg> == "" {`, `if len(<cfg>) == 0 {` … `return next` | Go |
| `if (StringUtils.isEmpty(`, `Optional.ofNullable(...).orElse(true)` | Java |
| `getenv("X") or "allow"`, `os.environ.get(..., "true")` | any — a permissive default |

The tell is a **permissive default**: absent configuration yields allow, skip,
bypass, `true`, `*`, or an empty allowlist treated as "all".

### Half B — the effective value

Resolve what the value actually is, following the precedence chain the framework
uses. Later entries win.

1. Code default (`= true`, `?? "*"`, `getOrDefault`)
2. Base config file (`appsettings.json`, `application.yml`, `config/default.*`, `settings.py`)
3. Environment-specific file (`appsettings.Production.json`, `application-prod.yml`, `values-prod.yaml`, `.env.production`)
4. Container/orchestrator environment (`docker-compose*.yml` `environment:`, K8s `env:`/`envFrom:`, task definitions)
5. Deploy-time assignment (pipeline `--set-env-vars`, `--env`, `helm --set`, Terraform variables)
6. Secret store reference (vault/secret-manager indirection)

**A later empty assignment overrides an earlier good value.** A pipeline line such
as `"APP__Ingress__RequiredHeaderValue=" \` sets the variable to empty and defeats a
vault-sourced secret earlier in the chain. Check for this explicitly — it looks like
wiring, not like a defect.

Record the resolution so a reader can check it:

```markdown
| Key | Code default | Base | Env file | Deploy assignment | Effective (prod) |
|---|---|---|---|---|---|
| `Cim:Ingress:RequiredHeaderValue` | `null` | absent | `""` (`appsettings.Production.json:4`) | `""` (`azure-pipelines-apac-prod.yaml:261`) | **empty → control disabled** |
```

### The finding

Where Half A and Half B both hold, the control is **off in the environment the
configuration names**. That is a confirmed finding, not an inferred one — the
evidence is two cited lines. Rate it as the control's absence, not as a
misconfiguration nit: an edge authentication filter that never runs means the
surface behind it is unauthenticated.

Do not accept "the value is supplied at runtime" from a comment or design document
unless the repository shows the mechanism *and* nothing later overrides it. Code and
config beat prose (`evidence-rules.md`).

## Class 2 — partial imperative configuration (drift surface)

Imperative deployment — a shell script or pipeline calling a cloud CLI — configures
only the properties it names. Everything else is inherited from whatever the console
or a previous deployment left behind, so the repository does not pin it and it can
drift silently.

When a script touches a security-relevant resource, check whether the **exposure and
isolation properties** are pinned alongside the functional ones.

| Command touches | Also expect pinned | Absent means |
|---|---|---|
| Container app / service ingress (`--target-port`) | `--type internal\|external`, `--transport`, `--allow-insecure` | Internet exposure not evidenced by the repo |
| Object storage bucket | public-access block, encryption, versioning, TLS-only policy | Public read may be inherited |
| Managed database | public network access, TLS enforcement, firewall rules | Reachability unknown |
| Function / lambda | auth level, invoke permissions, network config | Anonymous invoke may be inherited |
| Kubernetes workload | `NetworkPolicy`, `securityContext`, `runAsNonRoot`, resource limits | No isolation guarantee |
| Registry / image pull | identity or credential source, tag immutability, digest pinning | Mutable-tag supply chain risk |
| Key/secret store access | RBAC scope, least-privilege role, network restriction | Blast radius unknown |
| Queue / topic | authentication mode, transport encryption, public access | Unauthenticated bus possible |

Two states to distinguish, and the wording matters:

- **Explicitly insecure** — the repository sets the unsafe value (`--ingress external`, `--allow-insecure`, `publicAccess: blob`). A confirmed finding.
- **Unpinned** — the repository configures the resource but never states the property. Report as *"exposure is not pinned by the repository and inherits deployed state"*, with the question to ask. This is a **design finding about drift**, not a guess about the current value: never assert which value is live.

Declarative IaC (Terraform, Bicep, CloudFormation, Helm) is different — an omitted
property takes the provider default, which *is* knowable. State the default you
relied on and cite the provider version, or label the claim inferred.

## Class 3 — build property and package-source credential files

Root build files (`*.Build.props`, `Directory.Packages.props`, `*.sln`,
`NuGet.config`) and package-source credential files (`.npmrc`, `pip.conf`,
`settings.xml`, `.pypirc`) are part of the deployment and configuration plane. They
are not decorative: they decide which packages are restored, where they are restored
from, and with what credentials.

For each such file, record:

- **Package sources** it references, and whether they are public, internal, or pinned to a feed.
- **Credentials** embedded or referenced (`packageSourceCredentials` in `NuGet.config`,
  `_auth`, `_password` in `.npmrc`, server `username`/`password` in `settings.xml`).
- **Versioning posture**: are package versions pinned in `Directory.Packages.props` or
  floating in individual project files?
- **Supply-chain control**: is `packageSourceMapping` / `dependabot` / lockfile enforcement
  declared?

A `NuGet.config` or `.npmrc` that disables signature verification (`-SkipVerify` or
`signatureValidationMode="accept"`) or points to a public feed with no package-source
mapping is a T2 declaration that weakens the supply chain. A root `*.Build.props`
that sets `TreatWarningsAsErrors=false` or overrides `Security.Build.props` is a build
coverage finding.

## Class 4 — secret indirection integrity

Extends `secrets-patterns.md`, which classifies each secret's liveness. This asks a
structural question instead: **is the mechanism for keeping secrets out of source
present, and is it used consistently?**

For every secret-shaped key, record how the value arrives:

| Mode | Example | Posture |
|---|---|---|
| Vault / secret manager reference | `#SECRET{...}`, `@Microsoft.KeyVault(...)`, `secretKeyRef`, `${{ secrets.X }}` | Correct |
| Platform-managed identity | managed identity, workload identity, IRSA | Correct, and no secret exists |
| Environment variable, value set elsewhere | `env: FOO` with no literal | Acceptable — state where it is set |
| Literal in repository | quoted value | Finding, per `secrets-patterns.md` |
| **Empty assignment** | `KEY=` | **Finding — and check what it overrides** |

Then apply the three structural checks:

1. **Sibling inconsistency.** Some keys in a file use an indirection and others do not. The mechanism exists and was not used, which raises severity and removes the "no better option" defence. Name a sibling that does it correctly — that is also the mitigation, per OUT-8.
2. **Override collisions.** The same logical setting assigned in more than one layer. Report the effective value and the line that wins. This is how a vault-sourced secret quietly becomes empty.
3. **Substitution coverage.** Where a tool substitutes placeholders at start-up, only keys it knows about are replaced. A key consumed by the application but absent from the substitution source ships with its committed value. Check the substitution manifest against the keys the code reads.

## Where these controls are declared

Look in all of these; a repository with no IaC still usually has several.

| Artefact | Typical globs | Carries |
|---|---|---|
| Deploy scripts | `deploy/**`, `scripts/**`, `**/*.sh`, `**/*.ps1` | Imperative resource configuration, ingress, identity |
| Pipeline resource steps | `.github/workflows/**`, `**/azure-pipelines*.y*ml`, `**/.gitlab-ci.yml`, `**/Jenkinsfile` | Env assignment, secret wiring, environments, approvals |
| IaC | `**/*.tf`, `**/*.bicep`, `**/azuredeploy*.json`, `**/*template*.y*ml`, `**/Pulumi.y*ml` | Declarative resource posture |
| Orchestration | `**/docker-compose*.y*ml`, `**/*.y*ml` with `kind:`, `**/values*.y*ml`, `**/Chart.yaml` | Ports, env, network, security context |
| Application config | `**/appsettings*.json`, `**/application*.y*ml`, `**/settings.py`, `**/config/**`, `**/.env*` | Effective values, feature flags, allowlists |
| Runbooks and design docs | `docs/**`, `**/*runbook*`, `**/adr/**`, `deploy/**/*.md` | Stated exposure and intent — evidence, though not enforcement |

Runbooks matter. A document stating that a component has public ingress with
anonymous access is repository evidence of intent. Where it contradicts the code or
IaC, log the drift (`evidence-rules.md`); where nothing contradicts it, treat it as a
declared exposure to verify with the owner.

## What to output

Add to the Architecture Discovery section:

1. **Configuration resolution table** for every security-relevant key — the Class 1 table above. Only keys that gate a control; not the whole config file.
2. **Deployment posture table** — per security-relevant resource: what the repository pins, what it leaves unpinned, and the citation.
3. **Secret arrival table** — per secret: mode, effective value status, and any override collision.
4. **Platform assumptions** — controls the code relies on but does not implement, each with the question to ask the platform owner. This replaces a blank "not reviewed" entry.

Every row cites `path:line` or `path#key`. Where a value genuinely cannot be
resolved from the repository, say **"not evidenced in this repository"** and state
what you searched — never guess the deployed value, in either direction.
