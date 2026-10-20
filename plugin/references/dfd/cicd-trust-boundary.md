# CI/CD as a Trust Boundary

Implements OUT-10. The pipeline is **its own trust boundary** and is in scope for
threat modelling, not documentation only.

Why this matters: the pipeline usually holds production credentials and can deploy
arbitrary code. In most repositories it is the single highest-privilege component,
and it is frequently the least reviewed. An attacker who can influence the
pipeline does not need to defeat the application's authorisation model at all.

## Pipeline discovery

| Platform | Files |
|---|---|
| GitHub Actions | `.github/workflows/*.y*ml`, `.github/actions/**` |
| Azure Pipelines | `azure-pipelines*.y*ml`, `**/*.pipeline.y*ml`, `**/templates/*.y*ml` |
| GitLab CI | `.gitlab-ci.yml`, `**/*.gitlab-ci.yml` |
| Jenkins | `Jenkinsfile`, `**/*.jenkinsfile` |
| CircleCI | `.circleci/config.yml` |
| Bitbucket | `bitbucket-pipelines.yml` |
| Argo / Flux | `**/argocd/**`, `**/flux/**`, `**/*application.y*ml` |

Also inspect: `**/Dockerfile*`, `**/*.dockerfile`, deployment scripts, and any
`Makefile` or `*.ps1`/`*.sh` invoked by the pipeline.

## Required analysis

### 1. Trigger conditions — who can start it

The question is what an *untrusted* actor can cause to run.

| Pattern | Risk |
|---|---|
| `pull_request_target` | **High risk.** Runs in the base-repo context with secret access, on code from a fork |
| `on:\s*pull_request` combined with secret usage | Fork PRs may reach secrets |
| `workflow_run` | Inherits privileged context; check what triggers it |
| `issue_comment`, `workflow_dispatch` with loose permissions | Comment-triggered execution |
| `schedule` | Runs unattended — no human in the loop to notice misuse |
| Wildcard branch triggers (`branches: ['*']`) | Any branch, including attacker-pushed |
| `paths-ignore` on security-relevant paths | Checks skippable by touching only ignored paths |

Also check for a `${{ github.event.* }}` value interpolated directly into a `run:`
block — a PR title or branch name containing shell metacharacters becomes command
injection in a privileged context.

### 2. Secret access — what the pipeline can reach

| Pattern | Check |
|---|---|
| `secrets\.\|\$\{\{ secrets` | Which secrets, in which jobs, on which triggers |
| `environment:` | Are production secrets gated behind a protected environment with required reviewers? |
| `azureSubscription:\|azure/login\|aws-actions/configure-aws-credentials` | Cloud credential scope — federated OIDC or long-lived key? |
| `id-token: write` | OIDC federation — check the trust policy's subject conditions are not over-broad |
| `permissions:` absent | Defaults may grant more than needed; `contents: write` allows repository modification |
| Secrets referenced in a job that also runs untrusted code | Direct exposure path |
| `echo`/`print` of a secret, or a secret in a URL | Leakage into logs |

Answer explicitly, per OUT-10: **can the pipeline reach production secrets?** If
yes, name them and cite the location.

### 3. Production write access

| Question | Evidence to find |
|---|---|
| What can deploy to production? | Deploy job, target environment, credential used |
| Is there an approval gate? | `environment` protection rules, manual approval stage |
| Can it be bypassed? | `workflow_dispatch` on the deploy job, direct-push permissions, force-push allowance |
| Are artefacts verified between build and deploy? | Signing, digest pinning, attestation |
| Can a pipeline deploy an unreviewed commit? | Branch protection, required reviews, required status checks |

An artefact built in one job and deployed in another without integrity
verification is `A08:2025` Software or Data Integrity Failures.

### 4. Supply chain within the pipeline

| Pattern | Risk |
|---|---|
| `uses:\s*\w+/\w+@(main\|master\|v\d+)` | Action pinned to a mutable ref, not a commit SHA (`A03:2025`) |
| `uses:` referencing a personal or low-reputation repository | Unvetted third-party code with pipeline privileges |
| `curl .* \| (bash\|sh)` | Remote script executed unverified |
| `FROM \w+:latest` or a mutable tag | Base image not digest-pinned |
| `npm install` without `ci`, `pip install` without hashes | Lockfile not enforced |
| Self-hosted runners | Persistent state between jobs; cross-job contamination |
| `--no-verify`, `--skip-tests`, `continue-on-error: true` on security steps | Controls bypassable |

### 5. Database migration flow

Migrations are a production write path, often with elevated database privileges.

- What runs migrations — pipeline, application startup, or manual?
- What credential do they use, and is it more privileged than the runtime credential? (A runtime identity that can `ALTER TABLE` is over-privileged.)
- Are destructive migrations (`DROP`, `TRUNCATE`, `DELETE`) reviewed and reversible?
- Is there a rollback path?
- Can a migration run against production from a non-production pipeline?

Locate: `**/migrations/**`, `grate`, `flyway`, `liquibase`, `dotnet ef database update`, `alembic upgrade`, `prisma migrate deploy`, `rake db:migrate`

### 6. Logging flow

Where do application logs go, who can read them, and what do they contain?

- Sink and transport: `Serilog.Sinks.*`, `winston.transports`, agent config, `ApplicationInsights`
- Does the pipeline itself log secrets? Are masking rules configured?
- Retention sufficient for investigation?
- Can the audited principal modify or delete logs? (`T1070`)
- Do logs contain classified data? (cross-reference the data classification)

## Required diagram

```mermaid
flowchart LR
    subgraph untrusted["Untrusted contributors"]
        F[Fork PR]
    end
    subgraph repo["Repository — branch protection: 1 review required"]
        M[main branch]
    end
    subgraph ci["CI/CD — TRUST BOUNDARY"]
        B[build job]
        D["deploy job — env: production, 2 approvers"]
    end
    subgraph prod["Production"]
        K[(key vault)]
        A[app service]
        DB[(database)]
    end
    F -->|"pull_request: no secrets"| B
    M -->|"push to main"| B
    B -->|"artefact — unsigned"| D
    D -->|"OIDC federated identity"| K
    D -->|"deploy"| A
    D -->|"migrations: elevated DDL credential"| DB
```

Label the boundary explicitly and annotate each edge with the credential or
control in play. Cite in accompanying prose.

## Reporting

State plainly, with citations:

1. Who or what can trigger a production deployment.
2. Whether the pipeline can reach production secrets, and which.
3. Whether an untrusted contributor can influence any privileged job.
4. Whether artefact integrity is verified between build and deploy.
5. Whether migrations run with elevated privileges, and from where.

Where the pipeline can reach production secrets **and** an untrusted actor can
influence a privileged job, that combination is a Critical finding in its own
right — report it as one chained finding, not two unrelated observations. The
chain is the risk.
