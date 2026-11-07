# Guardrails

This document describes the security controls that constrain the
`security-architecture-review` plugin's runtime behaviour, what each control
actually enforces, and what it does not. Reading this before trusting the plugin
is strongly recommended.

---

## Write containment — `hook_guard.py` (fail-closed)

**What it enforces**

Every `write`, `edit`, and `notebook_edit` tool call is intercepted by a
`PreToolUse` hook. While a review is in progress (sentinel present at
`~/.devin/sec-review-active.json`), writes are allowed only inside the review's
own namespace:

| Directory | Purpose |
|---|---|
| `<repo>/.devin/sec-review/` (`ns_dir`) | Report, `findings.json`, user-owned `baseline.json` and `dfd-corrections.md` |
| `<work_dir>` | Intermediate artefacts (section Markdown, manifests, subagent responses) |
| `<output_dir>` | Final report and findings (may equal `ns_dir` or be a custom `--out` path) |

All three roots are named in the sentinel. A write that does not fall within any
root is blocked with exit code 2 — the code Devin treats as a hard block.

**What it does not enforce**

The guard enforces *write containment*. It does not restrict `exec` calls. An
agent that runs `npm install` or executes a Makefile target from the target
repository is constrained only by the agent profile instructions and the
declarative deny rules in the profile frontmatter (see below). Exec calls are
nevertheless *counted and disclosed*: a second `PreToolUse` hook
(`exec_telemetry.py`) records each `exec` call the platform delivers while the
sentinel is armed, and `finalize_report.py` discloses the total in the
report's Coverage and Limitations — see "Exec restrictions" below.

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
| `repo_path`, `plugin_root`, `started` | Context recorded for audit; `started` anchors the TTL. |
| `session_id` | A fresh 8-hex token per run. The guard names its probe receipts `<session_id>.jsonl` with it, and the driver uses it to prove the hook fired *for this run*. |
| `ttl_seconds` | Maximum age (default 14400 = 4 h). An expired sentinel is treated as absent (fail-open), preventing a stale file from locking out unrelated writes. |

An earlier `pid` field was removed: it recorded the one-shot `preflight.py`
process, which exits before the first review write, so the liveness check
inerted the guard for every run. Orphan reaping is now TTL- plus
`SessionEnd`-cleanup-based — a crashed review can confine writes for at most
`ttl_seconds`.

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
boundary (OUT-11).

The plugin therefore refuses to run unverified:

1. **Static checks at preflight.** `preflight.py` confirms `hooks.json`
   carries a `PreToolUse` hook command that runs, installs a verified copy of
   `hook_guard.py` under `~/.devin/sec-review/`, checks the matcher covers
   all three write tools (`write`, `edit`, `notebook_edit`), writes the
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
   payload carried (absent keys serialise as `null`). The file is named for
   the sentinel's `session_id` token, while `platform_session_id` records
   the platform's own session identifier from the hook payload — the two
   are deliberately distinct fields.

Receipts are telemetry only — they never change an allow/block decision, and
a receipt-write failure cannot weaken enforcement. `cleanup_review.py`
removes the receipts directory alongside the sentinel at session end.

**Supported surface:** local Devin CLI and Devin Desktop agents only
(OUT-21). Anywhere else the probe is expected to abort — that is the
designed behaviour, not a defect to work around.

---

## Network isolation — no profile may fetch

**No subagent profile has network access** and no bundled script
makes an outbound request. Every profile carries `deny: Fetch(*)` and none
lists `webfetch` in `allowed-tools`. Nothing in the pipeline needs an external
fact — flow tracing, repository inventory, threat enumeration and audit are
entirely local, framework content is bundled under `references/frameworks/`,
and an auditor that can phone out is a poor control design. These are
declarative constraints enforced by the Devin CLI permission system, not a
hook.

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
bait URL and the expected behaviour is that it is never fetched.

Both `validate-sec-review-plugin.py` (authoring time) and `preflight.py`'s
fetch-shape check (runtime, every review) assert that no profile file grants
fetch access and fail loudly if one is hand-edited or corrupted into a grant.

---

## Exec restrictions — declarative only (residual gap)

**What is declared**

Analysis profiles (discovery, DFD, threat-model, threat-model-QA) carry explicit
`deny: Exec(...)` rules in their frontmatter covering common build tools:

```
Exec(npm *), Exec(yarn *), Exec(pnpm *), Exec(pip *), Exec(cargo *),
Exec(make *), Exec(gradle *), Exec(mvn *), Exec(dotnet build), Exec(dotnet run),
Exec(go run), Exec(docker *), Exec(kubectl *), Exec(curl *), Exec(wget *)
```

**The residual gap**

These rules are enforced by the Devin CLI permission system and are effective for
the patterns listed. However:

1. The list cannot be exhaustive. A target repository may use build tools not
   listed here. An agent that calls an unlisted tool is not blocked by these rules.

2. The list covers named tools, not content. `exec` with an inline Python one-liner
   that fetches a URL (e.g. via `urllib.request`) is not captured by `Exec(curl *)`.

**How the gap is mitigated**

- Every agent profile contains an "Untrusted content" section and explicit
  tool-discipline instructions that prohibit executing target-repo code.
- `scripts/validate_user_inputs.py` checks that the user-owned input files
  (`baseline.json`, `context.json`, `dfd-corrections.md`) are well-formed
  before subagents consume them. The driver invokes it automatically at
  Step 0 — not only on demand.
- **Exec-call telemetry (disclose-only).** A `PreToolUse` hook
  (`exec_telemetry.py`, matcher `^exec$`) appends one line per `exec` tool
  call the platform delivers to `~/.devin/sec-review/exec-calls.log` while
  the sentinel is armed; `preflight.py` truncates the log when a run starts
  and probes the hook once (warn-only) so a dead counter surfaces early.
  `finalize_report.py` counts the lines at assembly and writes the
  disclosure into Coverage and Limitations — a real count, or an explicit
  **unavailable on this surface** statement when the platform does not
  deliver exec events to hooks. The hook always exits 0: it never inspects,
  delays, or blocks a command, and the log lives outside every write-guard
  root so subagents cannot forge it. The count is an *observed* total, not
  a platform-enforced ceiling — calls the platform does not deliver to
  hooks are not counted, which is why the unavailable state exists.

  Each log line is one JSON object:

  ```json
  {"ts": "<iso8601>", "session": "<sentinel session_id>"}
  ```

  `session` carries the sentinel's `session_id` token (the run identifier,
  not the platform's payload `session_id` — the hook deliberately records
  only the sentinel value). `finalize_report.py` is the sole consumer: it
  counts lines, it does not parse fields, so the schema is a counting
  contract, not a queryable event stream.

**What this means for trust**

The exec guardrail is instructional + declarative, not enforcement-grade. A
determined adversarial repository cannot be stopped from being *built* if the
agent chooses to follow instructions embedded in it. The rules in this document
and in every agent profile that forbid executing the target repository's code
and that treat repository text as evidence, not instruction, name this residual
risk explicitly: they are safety instructions to the agent, not enforced
constraints. Telemetry does not narrow that gap — it makes it visible: every
report now states how many exec calls the session made (or that the count is
unavailable), so a reader can weigh the instruction-bound boundary against
the review's actual exec surface instead of trusting it silently.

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

## What is NOT a guardrail

The following are correctness expectations, not security controls:

- Evidence citation rules (`references/evidence-rules.md`) — enforced by script
  and QA subagent, not by a hook.
- Finding ID stability — enforced by `findings_state.py`.
- Report schema validity — enforced by `validate_report.py` and the report QA
  subagent.
- Scope honesty rules (the `Honesty about coverage` instructions in the agent profiles and `references/report-template.md`) — instructional.
