# Interactive DFD, repo scaling and portability

## Interactive DFD review and corrections

`--interactive` pauses after the DFD step. You can continue, re-run the step, or supply free-text corrections (or `file:<path>` to read them from a file).

Corrections are appended to `<repo>/.devin/sec-review/dfd-corrections.md` and applied on **every** subsequent run, so a correction is made once rather than repeated each review. Edit that file directly between runs if you prefer.

Where a correction contradicts the code evidence, the report says so rather than silently choosing a side — that tension often reveals a control that is not enforced the way the team believes it is.

## Repo scale triage

Above **150,000 files** or **20 deployable services**, the plugin switches to manifest-first sampled discovery: manifests, IaC, and Dockerfiles are parsed in full, while source is sampled by directory. The mode used and the triage counts are recorded in the report. A review can also request sampled coverage explicitly with `--sampled` regardless of scale; either way the report discloses the mode and its sampling basis.

To run the complete scan anyway — above the thresholds, or simply to lift the internal caps (bounded git-history scan, hygiene fact cap, subagent read/adjudication budgets) on a repository of any size — pass `--full`. It is the explicit-request uncapping: kept out of defaults and never self-selected by the orchestrator because the cost is significantly higher, and the run records `triage.forced_full` so the report shows the caps were lifted by request, not silently.

`service_count` counts **independently deployable units** — Dockerfiles, compose files, Terraform roots, executable `.csproj`, `package.json` with a runnable script (`start`, `serve`, `dev`, `preview`, `dev:prod`, `start:prod`, or a script named `oc` / `publish`), and self-contained manifests. It is deliberately not a count of project manifests. A .NET or npm monorepo has one manifest per library, so counting manifests reports hundreds of "services" and silently downgrades a reviewable repository to sampled coverage. On one 15,284-file repository the old heuristic reported **181 services** and forced sampled mode; the corrected count is **6**, and the review runs in full. MFE/OC modules (`package.json` with an `oc` field) are **not** counted as services; they are modules published into a shell. `project_count` is reported alongside for transparency.
