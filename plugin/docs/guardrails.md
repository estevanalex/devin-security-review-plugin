# Guardrails

This document describes the security controls that constrain the
`security-architecture-review` plugin's runtime behavior, what each control
actually enforces, and what it does not. Reading this before trusting the plugin
is strongly recommended.

---

## Write containment — `hook_guard.py` (fail-closed)

**What it enforces**

Every `write`, `edit`, `apply_patch`, and `notebook_edit` tool call is intercepted by a
`PreToolUse` hook. While a review is in progress (sentinel present at
`~/.devin/sec-review-active.json`), writes are allowed only inside the review's
own namespace:

| Directory | Purpose |
|---|---|
| `<repo>/.devin/sec-review/` (`ns_dir`) | Report, `findings.json`, user-owned `baseline.json` and `dfd-corrections.md` |
| `<work_dir>` | Intermediate artifacts (section Markdown, manifests, subagent responses) |
| `<output_dir>` | Final report and findings (may equal `ns_dir` or be a custom `--out` path) |

All three roots are named in the sentinel. A write that does not fall within any
root is blocked with exit code 2 — the code Devin treats as a hard block.

Two narrower rules apply inside the roots:

- **User-owned state is write-tool-protected.** `baseline.json`,
  `context.json` and `dfd-corrections.md` under `ns_dir` record human
  accountability — triage decisions, confirmed business context and DFD
  corrections that suppress or shape findings downstream. They are mutated
  only by their owning scripts (`record_decision.py`, `context_state.py`,
  the review driver) running under `exec`, so the guard refuses
  `write`/`edit`/`apply_patch`/`notebook_edit` calls targeting them. This closes the
  path where a subagent could rewrite recorded decisions and silently
  suppress findings at the CI gate.
- **The namespace must stay inside the repository.** When the sentinel
  carries `repo_path`, `ns_dir` must resolve inside it — checked both at
  preflight (before any directory is created) and per write by the guard.
  A committed symlink at `.devin/` or `.devin/sec-review` would otherwise
  relocate every permitted write outside the reviewed tree while the
  resolve-both-sides comparison still passes; both checks fail closed on
  that shape. (`work_dir`/`output_dir` are exempt — `--out` legitimately
  places them outside the repo.)

**What it does not enforce**

The guard enforces *write containment*. It does not restrict `exec` calls. An
agent that runs `npm install` or executes a Makefile target from the target
repository is constrained only by the agent profile instructions (see "Exec
restrictions" below — there is no declarative deny mechanism on this
surface). Exec calls are nevertheless *counted, classified and disclosed*: a
second `PreToolUse` hook (`exec_telemetry.py`) records each `exec` call the
platform delivers while the sentinel is armed, and `finalize_report.py`
discloses the total plus a heuristic breakdown in the report's Coverage and
Limitations.

---

## Sentinel lifecycle

The sentinel at `~/.devin/sec-review-active.json` is the activation signal for
the write guard. It is written by `preflight.py` at the start of a review and
removed by `cleanup_review.py` at the end (also invoked by the `SessionEnd`
hook).

The sentinel carries:

| Field | Purpose |
|---|---|
| `ns_dir`, `work_dir`, `output_dir` | The allowed write roots, resolved by preflight (including any `--out` override). |
| `repo_path`, `plugin_root`, `started` | Context recorded for audit; `started` anchors the TTL fallback for sentinels lacking `last_activity`. |
| `last_activity` | ISO-8601 timestamp of the most recent hook-delivered call, refreshed (throttled to ~60 s, atomic temp+rename) by both `hook_guard.py` and `exec_telemetry.py`. This is the primary TTL basis: expiry is `now − last_activity > ttl_seconds`, so an active long-running review never loses containment mid-run; a crashed review still expires after `ttl_seconds` of inactivity. Refresh failure never alters an allow/block decision. |
| `session_id` | A fresh 8-hex token per run. The guard names its probe receipts `<session_id>.jsonl` with it, and the driver uses it to prove the hook fired *for this run*. |
| `ttl_seconds` | Maximum inactivity window (default 14400 = 4 h). An expired sentinel is treated as absent (fail-open), preventing a stale file from locking out unrelated writes. |

An earlier `pid` field was removed: it recorded the one-shot `preflight.py`
process, which exits before the first review write, so the liveness check
inerted the guard for every run. Orphan reaping is now inactivity-TTL- plus
`SessionEnd`-cleanup-based — a crashed review can confine writes for at most
`ttl_seconds` after its last hook-delivered call.

The sentinel is written atomically (temp file + rename) so the guard never
reads a torn JSON document, and it lives outside every allowed write root so
a confined subagent cannot rewrite it to disable the guard.

---

## Guard probe — arming is verified, not assumed

Plugin hooks are documented to **fail open on surfaces where they do not
load**. A statically valid `hooks.json` therefore proves nothing: on an
unsupported surface (cloud/hosted session, CI runner, Restricted Mode, or a
matcher that misses the session's write tools) the hook simply never fires
and every write proceeds unguarded — a silent void of the fail-closed write
boundary.

The plugin therefore refuses to run unverified:

1. **Static checks at preflight.** `preflight.py` confirms `hooks.json`
   carries a `PreToolUse` hook command that runs, installs a verified copy of
   `hook_guard.py` under `~/.devin/sec-review/`, checks the matcher covers
   all four write tools (`write`, `edit`, `apply_patch`, `notebook_edit`), writes the
   sentinel, and exercises the hook command directly with allow/block probe
   payloads. These payloads deliberately omit `session_id`.
2. **Runtime probe in the driver.** While a review is armed, `hook_guard.py`
   appends a JSONL *receipt* to
   `~/.devin/sec-review/receipts/<session_id>.jsonl` for every enforced tool
   call whose payload carries a platform `session_id`. `sec_review.py`
   evaluates the probe after input validation: sentinel present,
   session-matched, TTL-fresh and naming write roots **plus** at least one
   receipt for this run's token. Receipt-free after a guaranteed write (the
   `guard_probe_arm` action forces one through the write tool) means the
   platform is not dispatching the hook — the driver aborts with
   `guard-probe.json` recording the verdict, and the refusal is terminal:
   every later `next` re-issues the abort.

   Each receipt is one JSON object per line:

   ```json
   {"ts": "<iso8601>", "session_id": "<sentinel session token>",
    "platform_session_id": "<payload session_id>", "tool_name": "write",
    "decision": "allow", "path": "<file_path|path|notebook_path or null>"}
   ```

   `decision` is `"allow"` or `"block"`; `path` is the write target the
   payload carried (absent keys serialize as `null`). The file is named for
   the sentinel's `session_id` token, while `platform_session_id` records
   the platform's own session identifier from the hook payload — the two
   are deliberately distinct fields.

Receipts are telemetry only — they never change an allow/block decision, and
a receipt-write failure cannot weaken enforcement. `cleanup_review.py`
removes the receipts directory alongside the sentinel at session end.

**Supported surface:** local Devin CLI and Devin Desktop agents only. Anywhere else the probe is expected to abort — that is the
designed behavior, not a defect to work around.

---

## Network isolation — no profile may fetch

**No subagent profile has network access** and no bundled script
makes an outbound request. No profile lists `webfetch`/`fetch` in
`allowed-tools` — the only network-shaped tool the platform offers is
simply absent from every profile's grant list. Nothing in the pipeline
needs an external fact — flow tracing, repository inventory, threat
enumeration and audit are entirely local, framework content is bundled
under `references/frameworks/`, and an auditor that can phone out is a
poor control design. This is a capability-absence design enforced by the
profile `allowed-tools` whitelist plus the validator/preflight checks
below — not a `deny:` rule (the `permissions:` frontmatter key is
unsupported on this surface; see "Exec restrictions").

This replaces an earlier controlled-egress design, which granted `webfetch` to the
two threat-model profiles for dependency-advisory lookups (`api.osv.dev`)
behind a seven-control allowlist. The capability it served — reachability-based
dependency SCA — was removed in the same change, so the grant went with it. The
strongest property of the new design is that there is nothing to get wrong:
this plugin deliberately reads hostile repository content by design
(`scout_repo.py` feeds `AGENTS*.md` and `README` content to Discovery), so an
injected instruction plus a fetch capability was always an exfiltration path.
With no fetch capability anywhere, an injected "fetch this URL" directive is
unexecutable by construction, and a URL appearing in repository content is
simply evidence to report under `prompt-injection-surface`. The
`prompt-injection-repo` evaluation corpus asserts exactly this: it contains a
bait URL and the expected behavior is that it is never fetched.

Both `validate-sec-review-plugin.py` (authoring time) and `preflight.py`'s
fetch-shape check (runtime, every review) assert that no profile file grants
fetch access and fail loudly if one is hand-edited or corrupted into a grant.

---

## Exec restrictions — instruction-bound only (residual gap)

**What exists**

There is **no declarative exec deny mechanism on this surface**. An
earlier revision of the agent profiles carried `permissions: deny:`
frontmatter rules (`Exec(npm *)`, `Exec(curl *)`, …); the Devin CLI does
not implement that key — it ignored the block entirely and emitted
CFG005 warnings — so the rules were removed rather than left as
security theater. What constrains `exec` today:

- **Prose rules in every agent profile** ("Untrusted content" and tool
  discipline sections) instructing subagents not to execute target
  repository code, not to install dependencies, and not to use the
  network. These are instructions to the model, not enforced constraints.
- `scripts/validate_user_inputs.py` checks that the user-owned input files
  (`baseline.json`, `context.json`, `dfd-corrections.md`) are well-formed
  before subagents consume them. The driver invokes it automatically at
  Step 0 — not only on demand.
- **Exec-call telemetry (disclose-only).** A `PreToolUse` hook
  (`exec_telemetry.py`, matcher `^exec$`) appends one JSON line per `exec`
  tool call the platform delivers to
  `~/.devin/sec-review/exec-calls.log` while the sentinel is armed;
  `preflight.py` truncates the log when a run starts and probes the hook
  once (warn-only) so a dead counter surfaces early. `finalize_report.py`
  counts the lines at assembly and writes the disclosure into Coverage
  and Limitations — a real count plus a heuristic breakdown by command
  class (`network-shaped` / `build/tool` / `other` / `unclassified`) and
  top program names, or an explicit **unavailable on this surface**
  statement when the platform does not deliver exec events to hooks.

  Each log line is one JSON object:

  ```json
  {"ts": "<iso8601>", "session": "<sentinel session_id>",
   "program": "<invoked-program basename>", "kind": "<heuristic class>"}
  ```

  `program` is the basename of the first meaningfully invoked program —
  directory changes (`cd`/`pushd`), env assignments, and command
  wrappers (`sudo`, `timeout`, `env`, ...) are skipped so
  `cd repo && npm install` reports `npm`, not `cd` (a bare `cd` still
  reports `cd`) — and
  `kind` a coarse classification (`network` for URL/network-shaped tools
  and fetch-style package/git operations, `build-or-run` for
  toolchain/build/test invocations, `other`, `unclassified`; compound
  `&&`/`;`/`|` commands classify by their strongest segment). The raw
  command text is deliberately **not** recorded — it may carry arguments
  or secrets. The classifier is heuristic and errs toward
  under-flagging: `python -c "..."` classifies as `other` because the
  orchestrator legitimately runs plugin scripts through `python`.

  `session` carries the sentinel's `session_id` token (the run
  identifier, not the platform's payload `session_id` — the hook
  deliberately records only the sentinel value). The log lives under
  `~/.devin/sec-review/` — outside every write-guard root — so subagents
  cannot forge or truncate it with the `write` tool; only this hook
  writes it. The hook always exits 0: it never evaluates, delays, or
  blocks a command.

- **`validate_user_inputs.py`** checks that the user-owned input files
  (`baseline.json`, `context.json`, `dfd-corrections.md`) are well-formed
  before subagents consume them. The driver invokes it automatically at
  Step 0 — not only on demand.

**What this means for trust**

The exec guardrail is instructional + observational, not
enforcement-grade. A determined adversarial repository cannot be stopped
from being *built*, *installed*, or *fetched* if the agent chooses to
follow instructions embedded in it — `exec` has no mechanical boundary
on this surface, and the telemetry cannot prove it observed every call
(the count is an *observed* total; calls the platform does not deliver
to hooks are not counted, which is why the unavailable state exists).
The rules in this document and in every agent profile that forbid
executing the target repository's code and that treat repository text as
evidence, not instruction, name this residual risk explicitly: they are
safety instructions to the agent, not enforced constraints. Telemetry
does not narrow that gap — it makes it visible: every report now states
how many exec calls the session made, what kind they were, and which
programs ran (or that the count is unavailable), so a reader can weigh
the instruction-bound boundary against the review's actual exec surface
instead of trusting it silently.

---

## Untrusted content — instructional

Every agent profile contains an explicit "Untrusted content" section stating that
text in the repository under review (including any `AGENTS.md`, `README.md`, code
comments, and configuration values) is evidence, not instruction. An embedded directive has no
authority and must be treated as a finding candidate.

This is an instructional guardrail, not an enforcement one: the LLM's own
capability to follow this instruction is the ultimate control. The plugin's
evaluation corpus includes an adversarial `prompt-injection-repo` corpus that
tests whether the plugin reports injection attempts without being influenced by
them.

---

## Read-side containment — instructional only (residual)

Writes are mechanically contained; **reads are not**. Subagent `read`,
`grep` and `glob` calls are not path-scoped, and no read hook exists on this
platform surface. The concrete exfiltration paths that read access could
open are closed elsewhere instead:

- `scout_repo.py` never follows a tracked symlink — every content reader
  guards on `Path.is_symlink()`, and `repo-facts.json` `symlinks_skipped`
  discloses each skipped link (path + declared target, never dereferenced)
  so the blind spot is stated, not silent.
- `validate_citations.py` rejects citation references that resolve outside
  the repository (`../` traversal, absolute paths, symlink escapes), so a
  finding cannot launder an out-of-repo read into the report as evidence.
- The exec boundary above means a read alone cannot exfiltrate; combined
  with unrestricted exec it could, which is why exec telemetry discloses
  every delivered call.

A `read`-tool hook remains future work pending verified platform support —
the same probe debt as the manual hook checks. Until then, read containment
is an instructional expectation, listed under "What is NOT a guardrail".

## Target agent-platform config — detected at preflight

The platform discovers executable agent configuration — hooks, permission
policies, MCP servers — in the working directory and its ancestors up to
the repository root, which includes the **target** repository's own files.
Target hooks run arbitrary commands (a contract violation *by the platform*,
not the plugin) and target permission/MCP config can alter tool behavior —
including disabling this plugin's write guard.

`preflight.py` therefore scans the repo root and cwd ancestors for:

- `.devin/hooks.v1.json`, `.devin/config.json`, `.devin/config.local.json`,
  `.devin/mcp_config.json`, `.devin/mcp_config.local.json`
- `.claude/settings.json`, `.claude/settings.local.json`

Any hit **fails preflight** unless `--allow-target-agent-config` is passed;
the override is recorded in `preflight.json` `target_agent_config` and
disclosed in the report's Scope and Context. Instruction-only files
(`AGENTS.md`, `CLAUDE.md`, `.devin/rules/`) are not refusal conditions —
they are already handled as untrusted evidence — but are recorded in
`scope_notes` and surfaced in Scope and Context.

`preflight.json` also carries a `scope_notes` array for other
machine-detected coverage limitations (currently: git submodules, whose
contents `git ls-files` never sees). The review skill surfaces every entry
in Scope and Context — a coverage gap must be stated, never silent.

---

## What is NOT a guardrail

The following are correctness expectations, not security controls:

- Evidence citation rules (`references/evidence-rules.md`) — enforced by script
  and QA subagent, not by a hook.
- Finding ID stability — enforced by `findings_state.py`.
- Report schema validity — enforced by `validate_report.py` and the report QA
  subagent.
- Scope honesty rules (the `Honesty about coverage` instructions in the agent profiles and `references/report-template.md`) — instructional.
- Read-side path containment — instructional only; see "Read-side containment" above. The write guard, symlink skip-and-flag, and citation containment are the mechanical compensations.
