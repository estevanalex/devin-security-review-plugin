# Evidence and Citation Rules

This is the strictest rule in the plugin: the report informs
real risk decisions, so an ungrounded claim is worse than a missing one. A reader
must be able to verify any statement by opening the cited location.

## Citation grammar

Use exactly these forms.

| Form | When | Example |
|---|---|---|
| `path/to/file.ext:42` | A specific line | `src/api/orders.ts:118` |
| `path/to/file.ext:42-58` | A contiguous range | `lib/Infrastructure/OrderRepository.cs:64-79` |
| `path/to/file.ext#config.key` | A configuration key | `appsettings.json#ConnectionStrings.Default` |
| `path/to/file.ext` | Whole-file claims only (file exists, file absent) | `.github/workflows/deploy.yml` |
| `<framework-ref>` | Framework mapping only, never for repository facts | `LLM08:2026`, `AML.T0051` |

Rules:

- Paths are **relative to the repository root**, forward slashes, no leading `./`. Absolute local paths are prohibited — they break for every other reader.
- Line numbers must correspond to the file as reviewed. If a range exceeds ~20 lines, cite the specific lines that matter instead.
- Multiple citations for one claim are separated by commas. Three is usually enough **for illustrative evidence** — see the next section for when it is not.
- Never cite a line number you have not read. A plausible-looking citation that points at the wrong line is worse than no citation, because it defeats verification.
- Do not wrap a citation in emphasis markers. Write `(path/file.py:12)`, never `*(path/file.py:12)*` — the asterisks are parsed as part of the reference and corrupt downstream repair and validation. The same applies to prose that merely looks like a citation: `*word*` emphasis is fine, but never put a `path:line` inside it.

## Illustrative evidence vs exhaustive scope

Two different jobs, and the wrong choice silently breaks a finding.

| Mode | When | Requirement |
|---|---|---|
| **Illustrative** | The claim is about a *shared* pattern, and each additional occurrence tells the reader nothing new | Cite three, state the count: "and 12 further occurrences" |
| **Exhaustive** | The cited locations are the *scope of the work* — each one needs its own separate remediation | Cite **every** member. No "and 4 further" |

The test is one question: **would a reader have to re-do the analysis to act on this?**

Fifty endpoints sharing one working authorization control is illustrative — cite
three, because the other forty-seven behave identically and nobody will touch
them. Seven controllers that each need an attribute added is exhaustive — the
list of seven *is* the deliverable, and citing three leaves four unfindable.

A finding whose mitigation says "apply this to all seven" while naming three is
not a finding, it is a task to write a finding. Whenever a mitigation is phrased
as "apply X to all N", the count of distinct cited locations must be N.

Where the set is genuinely large (say 30+ locations each needing individual work),
still enumerate all of them — but put the full list in `findings.json` `evidence[]`
and in the section narrative, and keep the register table cell to two or three
plus "and 27 further, enumerated in <section>". The register table has a width
budget; the machine-readable register does not.

### State the sensitivity of each member

An exhaustive-scope finding carries one risk rating for the whole group, and that
rating is derived from the group's worst member. Say which member that is and what
the others hold, otherwise the reader cannot tell an understated finding from an
overstated one — and remediation gets prioritized on a number that may not apply
to five of the seven items in it.

Give each member its data classification and whether it reads or writes:

```markdown
| Location | Data class | Operation |
|---|---|---|
| `Controllers/GlReportingController.cs:19-27` | Financial | read |
| `Controllers/CompanyOptionsController.cs:52` | Configuration | write |
```

Where a member's classification does not support the group rating, say so
explicitly and score it separately if the difference changes its priority.
"Impact must follow the data classification" applies per member, not per group —
aggregating is how an unevidenced impact claim gets in through the back door.

## The three claim types

Every sentence in the report is one of these. Label types 2 and 3.

### 1. Grounded claim
Directly supported by cited code, config, or IaC. No label needed — the citation is the label.

> Tenant scoping is enforced in the repository layer via an `entity_id` predicate (`lib/Infra/OrderRepository.cs:71`).

### 2. Inferred claim
Follows reasonably from evidence but is not directly stated by it. **Must** carry the label **"Inferred, not confirmed"**, and should still cite the evidence the inference rests on.

> The service appears to run behind an API gateway that terminates TLS (`infra/main.tf:88`). **Inferred, not confirmed** — no gateway configuration is present in this repository.

### 2a. A control proven off is grounded, not inferred

A control that short-circuits on empty configuration, whose effective value resolves
to empty, is **disabled** — and that is a *grounded* claim, because two cited lines
prove it. Labeling it "Inferred, not confirmed" understates a confirmed weakness and
invites a reader to discount it.

> The ingress filter returns without checking when the expected header value is empty
> (`Auth/IngressMiddleware.cs:28`), and the production deployment sets that value to
> empty (`pipelines/deploy-prod.yaml:261`). The filter therefore never rejects a
> request in production.

Distinguish this from the case where the repository simply does not pin a property.
"The deploy script configures ingress but never sets its type, so exposure is
inherited from deployed state" is a grounded claim *about the repository*; asserting
that the service **is** internet-facing would not be. Report the drift, not a guess
about the live value.

### 3. Absence claim
A control was looked for and not found. State the search performed, so the reader can judge coverage. Absence claims are legitimate and often the most valuable findings — but they must be honest about method.

> No rate limiting was identified on the authentication endpoint. Searched for `RateLimit`, `Throttle`, `AddRateLimiter`, and gateway policy files across `src/` and `infra/`; no match.

An absence claim without a stated search is not verifiable. "There is no rate
limiting" could mean "I looked thoroughly" or "I didn't look" — the reader cannot
tell, so the claim is unusable.

### Labels and bounds are part of the claim

A claim's label — and any bound the evidence places on it — travels with the
claim through every merge, rewrite, and render. An inferred claim keeps its
**"Inferred, not confirmed"** marker in every downstream form; a claim the
evidence limits ("only from the internal network", "direct peers only", "if
deployed behind the documented ingress") carries that bound wherever it is
restated. A rewrite that drops the bound reports reachability the evidence
does not show; a rewrite that drops the label reports confirmation the review
never performed.

## Banned phrasing

These constructions assert something the evidence does not support. The QA
validator flags them.

| Banned | Why | Instead |
|---|---|---|
| "best practice dictates…" | Appeal to authority, not evidence about this system | Name the control and cite where it is missing |
| "industry-standard approach…" | Same | State the specific control |
| "it is likely that the system…" | Unlabelled speculation | Label **"Inferred, not confirmed"** or omit |
| "should be following zero trust…" | Architectural sermon, not a finding | Cite the specific boundary lacking a control |
| "may potentially possibly…" | Hedge stacking to avoid committing | Commit to a claim, or label the inference |
| "the application is secure/insecure" | Unfalsifiable global judgment | Scope to a component and a property |
| "robust", "comprehensive", "leverages" | Marketing register, carries no information | Delete, or replace with the specific mechanism |
| "appears to be well-architected" | Aesthetic judgment | Remove — not a security finding |

## Code over documentation

Where code, IaC, or configuration contradicts repository documentation (README,
ADRs, comments, and any `AGENTS.md` in the reviewed repository), **code and IaC
are authoritative**. Log the conflict as a
finding in its own right — architectural drift is security-relevant, because
operators making decisions from stale documentation will get them wrong.

Format:

> **Architectural drift.** `docs/architecture.md:34` states all writes go through the audit layer. `src/jobs/BulkImport.cs:52` writes directly to the data store, bypassing it. Code is authoritative.

## Evidence log

Every section ends with an evidence log: the distinct locations that section
relied on. This lets a reviewer reproduce the analysis, and makes coverage gaps
visible — an Architecture Discovery section citing four files in a 900-file
repository has a coverage problem worth stating openly.

The log is a list, not prose:

```
- src/api/orders.ts:118 — order lookup without tenant predicate
- appsettings.json#ConnectionStrings.Default — connection string with inline credential
- infra/main.tf:88 — API gateway TLS termination
```

## Scope honesty

State what was **not** covered, in the Appendix. Sampled mode
narrows coverage, and a reader who assumes full coverage will over-trust
the report.

Required statements when applicable:

- Which mode was used (full / sampled).
- Directories or file types not examined.
- Components identified but not analyzed in depth.
- Any analysis blocked by unreadable, generated, or binary content.
- Dependency-vulnerability scope (**every run**): the deprecated
  `reachable-vulnerable-dependency` and `known-exploited-dependency` defect
  classes are out of scope — the plugin performs no advisory lookups. The third-party package inventory is captured in
  `arch-graph.json`, and the SBOM export plus a downstream vulnerability
  scanner is the intended path; the absence of dependency findings must
  never read as the absence of vulnerable dependencies.
- Exec-call telemetry (**every run**): the report states how many `exec`
  tool calls the review session made — or that the count is unavailable on
  this surface — and that exec calls are counted and disclosed only, never
  blocked; target-code execution remains instruction-bound, not mechanically
  enforced. `finalize_report.py` inserts this mechanically; do not state a
  count the hook log does not support.

"No findings in this area" and "this area was not reviewed" mean entirely
different things to someone deciding whether to ship. Never let the report blur
them.

## Detection guidance

Every finding's mitigation guidance carries a **detection clause**: the signal
that would evidence exploitation or its recurrence — or an explicit statement
that no detection surface applies.

The clause lives in the finding's mitigation prose: `mitigation.recommendation`
in `findings.json`, rendered as the register's `Mitigation` cell, and carried
verbatim into the SARIF and work-item exports. Two acceptable forms:

- **A concrete detection signal**, grounded in the repository's actual logging
  and telemetry surfaces — the log line, metric, alert, or detection rule a
  blue-team consumer could wire up. "The denied-read audit row at
  `lib/audit.ts:88` gains a `tenant_mismatch` flag; alert on it." Name the
  surface the repository already runs — an audit log, a metric, an existing
  alert — not a generic "monitor for anomalies", which tells a reader nothing
  they can act on.
- **An explicit none-applicable statement with its justification**: "No
  detection surface applies — this is a build-time pin with no runtime
  observable." A bare "no detection" is an unevidenced absence claim and fails
  the same standard as any other (see "The three claim types").

Detection guidance is not the fix, and it is not `verification` — verification
proves the mitigation worked; the detection clause names what would have caught
the exploitation. Where the repository has no logging or telemetry surface to
anchor the signal to, say so and name the minimal signal that would have to be
added; that gap is itself worth a finding.

The clause's structured form is the optional `detection` object in
`findings-schema.json` (`status: names-signal` with `signal`, or
`status: declares-none-applicable` with `justification`). Emit it whenever you
write the clause — the deterministic coverage roll-up counts field-declared
findings as verified and falls back to prose classification only for findings
that lack it.

## Verification citations

`verification` — the optional field stating what proves the mitigation worked —
may cite a published-standard requirement when the check is a standard,
published condition. The bundled ASVS subset
(`references/frameworks/owasp-asvs.md`) maps each `defect_class` to the
requirement whose satisfaction verifies the remediation; cite it in the
version-qualified form `ASVS v5.0.0-<chapter>.<section>.<requirement>` (e.g.
`ASVS v5.0.0-8.2.2`). The bundled file is the sole authority — never invent,
approximate, or recall an ASVS ID, never use the superseded 4.x `V`-prefixed
form, and cite only requirements present in the file. `verification` is prose
inside the finding: ASVS is not a `categories[].framework` value — the
citation lives in `verification` only.

## Output hygiene: control characters

A section file is machine-assembled and machine-validated. C0 control characters
(U+0000–U+001F, except tab `\t`, line feed, and carriage return) have no place in
the output. They commonly appear as model-generation artifacts that replace the
first character of a file path or citation (`\x07` for `a`, `\x0b` for `v`,
`\x0c` for `f`), producing corrupted references like ` pp/...`,
` alidate_report.py`, and ` indings.json`.

All section files, manifests, and `findings.json` must contain only printable
characters, tab, and newline. `assemble_report.py` strips these bytes during
assembly, and `validate_report.py` fails the QA gate if any remain. Do not rely
on the sanitisers: write clean output from the start.
