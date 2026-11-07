# Data Classification and Handling

Implements OUT-10. Every entry must map to a **concrete storage location and
control**, with citations. Vague "design principles" language is explicitly
prohibited by the requirement — statements like "data is protected in line with
best practice" carry no information and cannot be verified.

The classification produced here is what the threat model's impact scoring relies
on (`references/risk-matrix.md`). If a store is not classified, impact claims
about it are unsupported.

## Asset criticality — the complementary axis

Classification says *what* is lost; criticality says *how much the business
depends on it*. A user-owned `context.json` `fields.assets[]` entry may declare
`criticality` (`crown-jewel` | `standard` | `low`) alongside the asset's data
classes, and `identify_assets.py` carries a valid value onto the matching
`arch-graph.json` asset. Both signals feed the same Impact anchors in
`references/risk-matrix.md` ("Declared asset criticality") — but they answer
different questions, and neither substitutes for the other:

- A crown-jewel asset still needs its stores classified before any impact
  claim about it is supported; criticality cannot stand in for a missing
  data class.
- Conversely, a fully classified asset with no declared criticality scores
  exactly as before — criticality is optional human input, absent means
  current behaviour, and the report discloses when none was available.

Discovery never proposes `criticality` itself: it is user-declared business
judgement, not something inferred from repository evidence.

## Classes

| Class | Includes |
|---|---|
| **Credentials / secrets** | Passwords, hashes, API keys, tokens, private keys, connection strings, session identifiers |
| **PII** | Name, email, phone, address, DOB, government identifiers, IP address, device identifiers, precise location, photographs |
| **Financial** | Card data (PCI scope), bank accounts, transactions, invoices, payroll, balances, tax identifiers |
| **Health** | Medical records, diagnoses, prescriptions, insurance claims |
| **Business-confidential** | Contracts, pricing, margins, strategy, source code, customer lists |
| **Public / non-sensitive** | Reference data, published content, configuration with no sensitivity |

Assign the **highest** applicable class to a store. A table holding names and card
numbers is Financial *and* PII — record both.

## Detection patterns

### Schema-level

Search migrations and table definitions (`**/migrations/**`, `**/*.sql`, entity
classes) for column names:

| Class | Column patterns |
|---|---|
| PII | `(first\|last\|full\|given\|family)_?name`, `email`, `phone`, `mobile`, `address`, `postcode`, `zip`, `date_of_birth`, `dob`, `gender`, `nationality`, `passport`, `ssn`, `nino`, `tfn`, `abn`, `ip_address`, `latitude`, `longitude` |
| Credentials | `password`, `password_hash`, `salt`, `api_key`, `secret`, `token`, `refresh_token`, `private_key`, `mfa_secret`, `totp` |
| Financial | `card_number`, `pan`, `cvv`, `iban`, `bsb`, `account_number`, `sort_code`, `routing`, `amount`, `balance`, `salary`, `invoice`, `tax_id`, `vat` |
| Health | `diagnosis`, `medical`, `patient`, `prescription`, `icd`, `allergy` |

### Code-level

| Pattern | Indicates |
|---|---|
| `PersonalData\|\[PII\]\|@PII\|sensitive=True` | Explicit annotation — follow it |
| `Encrypt\(\|Decrypt\(\|AesGcm\|Cipher\|Fernet\|crypto\.` | Application-level encryption |
| `BCrypt\|Argon2\|PBKDF2\|scrypt` | Password hashing (correct family) |
| `MD5\|SHA1\|SHA256` used on a password | **Finding** — fast hash for credential storage (`A04:2025`) |
| `[Rr]edact\|[Mm]ask\|[Aa]nonymi[sz]e\|[Pp]seudonym` | Existing redaction pattern — cite it as the pattern to extend |

## Required mapping

For each class present, produce a row. Every cell needs evidence or an explicit
absence statement.

```markdown
| Class | Data | Storage location | Encryption at rest | Encryption in transit | Retention / deletion |
|---|---|---|---|---|---|
| PII | Contact name, email, phone | `tenant.contacts` (`data/schema/contacts.sql:8-14`) | Provider-managed disk encryption (`infra/postgres.tf:22`); no column-level encryption | TLS enforced by `sslmode=require` (`appsettings.json#ConnectionStrings.Default`) | **No retention or deletion mechanism identified** — searched for `purge`, `retention`, `DeleteAsync` across `lib/`, `src/`, `data/`; no match |
```

Rules:

- Name the **actual** store: table, collection, bucket, index, cache, queue, or vector namespace. "The database" is not a location.
- Encryption claims must cite the mechanism. "Encrypted at rest" with no citation is unverifiable — if the only basis is that the cloud provider encrypts by default, say exactly that and cite the provisioning resource.
- Retention absent is a legitimate and common finding. State the search performed.
- Do not overstate transit encryption: TLS between service and database says nothing about TLS from client to service. Record each hop.

## Secondary locations — the commonly-missed ones

Sensitive data rarely lives in only one place. For every class, check:

| Location | Question |
|---|---|
| **Logs** | Are request bodies, headers, tokens, or entities logged? Search log calls near sensitive handlers. Structured logging with whole-object serialisation is the usual culprit |
| **Caches** | Is classified data cached? Same protection as primary? Tenant-scoped keys? |
| **Message payloads** | Do queue or event messages carry classified data? Broker encryption? Retention? Dead-letter queues persist indefinitely |
| **Search indices** | Indexed copies with independent access control |
| **Vector stores / embeddings** | Embeddings of sensitive text are derived sensitive data (`LLM09:2026`). Often provisioned with weaker controls than the source database |
| **LLM prompts and completions** | Classified data sent to a model provider crosses an organisational boundary. Is it logged provider-side? Used for training? Check the endpoint and any data-processing terms referenced in config |
| **Backups and snapshots** | Same encryption standard? Same retention? Same access control? |
| **Exports and reports** | Generated files — where do they land, who can read them, are they cleaned up? |
| **Non-production environments** | Is production data copied to dev/test/staging? Is it masked? Search seed and fixture data for realistic values |
| **Client-side storage** | `localStorage`, `sessionStorage`, cookies, IndexedDB holding tokens or PII |
| **Telemetry / APM** | Traces and error reports capturing request payloads |

An LLM integration that sends classified data to a third-party model provider is a
data-flow finding (OUT-10) as well as a classification entry. Record the class
crossing the boundary, the destination, and the evidence.

## Cross-boundary summary

Conclude with an explicit statement of which classes leave the trust boundary,
where to, and under what control. This is the table a privacy or compliance
reviewer will read first:

```markdown
| Class | Leaves boundary to | Purpose | Control | Evidence |
|---|---|---|---|---|
| PII (email) | SendGrid | Transactional email | TLS; API key in env var | `src/services/EmailService.cs:34` |
| Business-confidential | Azure OpenAI | Document summarisation | TLS; regional endpoint; **no data-processing terms referenced in repo** | `src/ai/Summariser.cs:58`, `appsettings.json#AzureOpenAI.Endpoint` |
```

If no classified data crosses the boundary, state that explicitly and cite the
outbound-call enumeration that supports it.
