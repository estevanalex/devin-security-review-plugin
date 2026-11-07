# Secrets and Credential Material Detection

Implements OUT-10. For every finding record: file and line, apparent scope (what
system it authenticates to), and whether it appears **live** or **dead/orphaned**.

Liveness matters more than presence. A committed placeholder and a live production
database password both match a regex; only one is an incident. A report that
treats them identically wastes the reader's attention and erodes trust in the
rest of the register.

## High-confidence provider patterns

These have distinctive shapes and few false positives.

| Pattern | Credential type |
|---|---|
| `AKIA[0-9A-Z]{16}` | AWS access key ID |
| `ASIA[0-9A-Z]{16}` | AWS temporary access key |
| `aws_secret_access_key\s*=` | AWS secret key assignment |
| `ghp_[A-Za-z0-9]{36}` | GitHub personal access token |
| `github_pat_[A-Za-z0-9_]{22,}` | GitHub fine-grained PAT |
| `gho_\|ghu_\|ghs_\|ghr_` | GitHub OAuth/app/refresh tokens |
| `glpat-[A-Za-z0-9_-]{20}` | GitLab PAT |
| `sk-[A-Za-z0-9]{20,}` | OpenAI-style API key |
| `sk-ant-[A-Za-z0-9_-]{20,}` | Anthropic API key |
| `AIza[0-9A-Za-z_-]{35}` | Google API key |
| `xox[baprs]-[0-9A-Za-z-]{10,}` | Slack token |
| `sk_live_\|pk_live_\|rk_live_` | Stripe live key |
| `SG\.[A-Za-z0-9_-]{22}\.` | SendGrid |
| `npm_[A-Za-z0-9]{36}` | npm token |
| `dckr_pat_` | Docker Hub PAT |
| `eyJ[A-Za-z0-9_-]{10,}\.eyJ` | JWT — check whether it is a real signed token |

## Private key material

| Pattern | Type |
|---|---|
| `-----BEGIN (RSA \|EC \|DSA \|OPENSSH \|PGP )?PRIVATE KEY-----` | Private key block |
| `-----BEGIN ENCRYPTED PRIVATE KEY-----` | Encrypted private key — still a finding; passphrase may be nearby |
| `PuTTY-User-Key-File` | PuTTY key |
| Globs: `**/*.pem`, `**/*.key`, `**/*.pfx`, `**/*.p12`, `**/*.jks`, `**/*.keystore`, `**/id_rsa*`, `**/id_ed25519*` | Key files |

Any private key committed to version control is a finding regardless of apparent
liveness — key material in git history cannot be un-published, and rotation is the
only remedy.

## Connection strings

| Pattern | Notes |
|---|---|
| `(mongodb\|postgres\|postgresql\|mysql\|redis\|amqp\|amqps)://[^\\s\"']*:[^\\s\"'@]*@` | URI with inline credentials — the `:pass@` shape is the signal |
| `(Password\|Pwd)\s*=\s*[^;\"'\\s]{3,}` | ADO.NET-style connection string |
| `User Id\s*=\|Uid\s*=` | Paired with a password field |
| `AccountKey=[A-Za-z0-9+/=]{40,}` | Azure Storage account key |
| `DefaultEndpointsProtocol=.*AccountKey=` | Azure Storage connection string |
| `SharedAccessKey=` | Azure Service Bus / Event Hub |
| `InstrumentationKey=` | App Insights — low sensitivity, note but rarely a real risk |

## Generic assignment patterns

Higher false-positive rate. Always inspect the value before reporting.

| Pattern |
|---|
| `(?i)(password\|passwd\|pwd)\s*[=:]\s*[\"'][^\"']{4,}[\"']` |
| `(?i)(secret\|api[_-]?key\|apikey\|access[_-]?token\|auth[_-]?token)\s*[=:]\s*[\"'][^\"']{8,}[\"']` |
| `(?i)(client[_-]?secret\|private[_-]?key)\s*[=:]\s*[\"'][^\"']{8,}[\"']` |
| `(?i)bearer\s+[A-Za-z0-9._-]{20,}` |
| `(?i)basic\s+[A-Za-z0-9+/=]{16,}` |

## Package-source and build credential patterns

Package and dependency managers keep credentials in configuration files. Inspect
`NuGet.config`, `.npmrc`, `pip.conf`, `.pypirc`, `settings.xml`, and `gradle.properties`
targetedly for these patterns:

| Pattern | Context |
|---|---|
| `packageSourceCredentials` | `NuGet.config` — contains `add key`/`add value` pairs |
| `ClearTextPassword` | `NuGet.config` — plaintext password in package source credentials |
| `_auth`, `_authToken`, `_password` | `.npmrc` / `.yarnrc` — registry authentication |
| `username`, `password`, `server` | Maven `settings.xml` — repository server credentials |
| `index-url`, `extra-index-url` with `user:pass` | `pip.conf` / `.pypirc` — Python package feeds |
| `<password>`, `<passphrase>` | Any XML build config |
| URLs of the form `https?://user:pass@host` | Any feed declaration |

## File locations worth targeted inspection

The table below is a starter list, not an exhaustive catalogue. Enumerate the
equivalent files for every technology in the repository — package feeds, source
registries, dependency manifests, and build-tool configs often carry credentials
(`ClearTextPassword`, `_authToken`, `<password>`, `apiKey`, `pat`, `token`, or
URLs with embedded `user:pass`). Do not skip a technology just because it is not
named here.

| Glob / pattern | Note |
|---|---|
| `**/.env`, `**/.env.*` | `.env` committed is a finding; `.env.example` with placeholders is not |
| `**/appsettings*.json` | Check every environment variant, especially `*.Production.json` |
| `**/web.config`, `**/app.config` | Legacy .NET config |
| `**/application*.properties`, `**/application*.y*ml` | Spring |
| `**/settings.py`, `**/config.py`, `**/local_settings.py` | Django/Python |
| `**/secrets*.y*ml`, `**/*secret*` | Kubernetes secrets — base64 is encoding, not encryption |
| `**/terraform.tfvars`, `**/*.auto.tfvars` | Frequently committed with real values |
| `**/docker-compose*.y*ml` | Inline environment credentials |
| `.github/workflows/*.y*ml` | Hardcoded values instead of `secrets.*` references |
| `**/*.http`, `**/*.rest`, `**/*.postman_collection.json` | API test collections carrying real tokens |
| `**/*.tfstate`, `**/*.tfstate.backup` | **State files contain resolved secrets in plaintext** |
| `**/*.bak`, `**/*.old`, `**/*.orig`, `**/*.sql` | Backups and dumps |
| Package/source feeds and dependency manifests | Non-exhaustive examples: `NuGet.config`, `packages.config`, `.npmrc`, `.yarnrc`, `pubspec.yaml`, `composer.json`, `pip.conf`, `.pypirc`, `settings.xml`, `gradle.properties`. Search broadly for files declaring registries, feeds, or repositories and inspect them for embedded credentials or auth tokens. |

## Liveness triage

Classify every candidate. This is the step that makes the section useful.

| Classification | Criteria |
|---|---|
| **Live — likely active** | Referenced by an active code path; realistic value; environment name suggests production; no rotation evidence |
| **Live — unknown** | Real-looking value, but the consuming code path could not be traced. State the uncertainty; do not guess either way |
| **Dead — orphaned** | References a decommissioned system, or the consuming code is deleted/unreachable |
| **Placeholder** | `changeme`, `xxx`, `your-key-here`, `example`, `dummy`, `test`, `<...>`, `${...}`, `{{...}}`, all-zeros, obvious dummy values — **and** the value cannot reach a deployed environment (see scope resolution below) |
| **Reference, not secret** | Env var name, key vault reference, `secrets.NAME` in CI, managed identity — **not a finding**. Reporting these as secrets is a false positive that costs reader trust |

### Resolve the scope before judging the value

**A weak-looking value is not a placeholder if it applies to production.** What
matters is where the value is *used*, not how it looks. This is the single easiest
way to under-report a live credential, and it has happened: `P@ssword1` was filed as
"local/CI only — Placeholder" when the config actually shipped it to every deployed
environment.

Layered configuration files list a value per scope or environment. Work out the
**effective value for production** before classifying:

```json
{ "Name": "MessagingPassword",
  "Value": [ { "Scope": "local|ci", "Value": "guest" },
             { "Scope": "*",        "Value": "P@ssword1" } ] }
```

`local|ci` is overridden for those scopes only. `*` is the fallback for **everything
else**, and there is no `staging|prod` entry — so production authenticates with
`P@ssword1`. That is **Live**, and a weak shared credential reaching production is a
worse finding than a strong one, not a lesser one.

Rules:

- Enumerate the scopes a key defines. A wildcard (`*`, `default`, `all`) with **no** narrower production override applies to production.
- Never classify by value appearance alone. `Placeholder` requires that no deployed scope resolves to it.
- Where a sibling key in the same file *does* use a secret indirection (`#SECRET{...}`, key vault, env var) but this one does not, say so — the mechanism exists and was not used, which raises severity and removes the "no better option" defence.
- Where the effective scope genuinely cannot be determined, use **Live — unknown** and state what you checked. Never default to `Placeholder` to resolve doubt: the cost of over-reporting is a reader's minute, and the cost of under-reporting is an unrotated production credential.
- Cite the line of the **scope entry** you judged, not just the key name, so the reader can check the resolution themselves.

Distinguish carefully:

```
password = "P@ssw0rd123"                      -> candidate secret
password = os.environ["DB_PASSWORD"]          -> reference, not a finding
password = "${DB_PASSWORD}"                   -> reference, not a finding
password: ${{ secrets.DB_PASSWORD }}          -> reference, not a finding
value: <base64-of-real-password>              -> candidate secret (k8s Secret)
```

## Git history

If `exec` is unavailable to the subagent, note this limitation explicitly: a
secret removed from the working tree may remain in history, and a working-tree-only
review cannot see it. Record in the Appendix coverage notes:

> Git history was not scanned. A secret removed from the working tree may persist
> in history and remain exploitable. Recommend a dedicated history scan.

Being explicit here matters — a reader may otherwise conclude "no secrets found"
means "no secrets exist".

## Reporting format

Per finding:

```markdown
**`config/appsettings.Production.json:14`** — PostgreSQL connection string with
inline password, authenticating to the primary application database
(`Host=orders-db.internal`). **Live — likely active**: referenced by
`Startup.cs:52` in the default configuration path. No key vault reference
present in this environment file, unlike `appsettings.Staging.json:14`
which uses `@Microsoft.KeyVault(...)`.
```

That entry gives the reader the location, what it opens, why it is believed live,
and the internal precedent for the fix — enough to act without re-doing the
analysis.

## Mitigation guidance

Recommendations must be repo-state-aware (OUT-8):

- If the repository already uses a secret manager anywhere, cite that pattern and recommend extending it. Effort **S**.
- If it does not, flag **"greenfield control, no existing pattern to extend"** and recommend the smallest viable step. Effort **M** or **L**.
- Always recommend rotation for anything classified live: removing a secret from the tree does not revoke it.
