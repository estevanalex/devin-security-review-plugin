# Flow Extraction Patterns

A stack-agnostic guide for the DFD subagent to trace data flows directly from the repository. The `swe` model uses `grep` to find candidate files, then `read` to confirm the path an entry point takes to its destination. This file complements `references/dfd/flow-categories.md` by providing a common tracing method for any language or framework.

## How to use this file

1. For each flow category, locate one or more representative entry points.
2. `read` the entry point and any middleware, filter, guard, attribute, or interceptor that runs before it.
3. `read` the handler/body to find the first data access, service call, outbound client, queue publish, or realtime push.
4. `read` the data-access or client code to identify the destination store, topic, or endpoint.
5. Record the source, destination, protocol, data classification, and the control at each trust boundary.
6. Where the repository contains many conforming endpoints, sample one representative path and then `grep` for peers; name any deviating peer individually.

## Tracing a flow

### 1. Find the entry point

Look for the route, handler, subscription, or schedule that receives the request or event. In any stack this is usually declared in one of these places:

- A route file or controller class that maps URL paths to methods.
- A message/consumer handler file that subscribes to a topic or queue.
- A scheduled job or background worker entry.
- A webhook or realtime hub registration.
- A function/event handler definition.

Read the declaration to confirm the exact path/topic, accepted methods/events, and the first function or method invoked.

### 2. Identify the control at the boundary

Before the handler executes, what checks identity, authorisation, input validation, rate limiting, or size? Trace the middleware/decorator/interceptor/attribute chain:

- What runs before the handler?
- Does it prove identity or only read a token?
- Does it decide entitlement, or does it only set a principal and leave the decision to the handler?
- Can it be bypassed by a different path, method, header, or query?

Read the control code. A boundary is only `Enforced` if you can cite the implementation. `Unpinned`, `Disabled`, or `Absent` require the same rigour: cite the empty config, the missing check, or the search that found nothing.

### 3. Follow the data from handler to destination

Read the handler body and follow its service/use-case/repository/adapter calls:

- Does it call a database, cache, search index, vector store, or object store?
- Does it publish a message, enqueue a job, or push to a realtime channel?
- Does it call another internal service or a third-party API?
- Does it read a file, export data, or write logs/metrics?

Read the called code to confirm the destination and the data class crossing the boundary. Do not assume a function name tells you where data goes; read it.

### 4. Record the destination

For each destination, capture:

- **Data store:** engine and identifier (e.g., `orders` table, `user-sessions` Redis index).
- **Message or queue:** topic/exchange/queue name and whether it is encrypted or authenticated.
- **Realtime channel:** hub name and whether subscription is authorised per group.
- **Internal service:** service name and how it authenticates the caller.
- **Third-party:** hostname/purpose and what data classification is leaving.
- **File or stream:** path or bucket and access control.

Cite the line where the destination is configured or used.

### 5. Map candidates to the flow, but do not diagram them

When a `security_finding_candidate` from Discovery belongs to a flow, add its `candidate_id` to the flow's `candidate_ids` list and to the `**Candidates:**` section in the per-flow annotation. Do **not** add the `candidate_id` or control family to the Mermaid diagram; the diagram must show only source, destination, boundaries, and protocol.

A `security_finding_candidate` belongs to a flow when the candidate's `evidence` is on the entry point, the boundary control, the handler, or the destination of that flow.

### 6. Verify before recording

A flow is **verified** when:

- The entry point declaration has been `read`.
- At least one boundary control on the path has been `read`.
- The destination (or a direct call leading to it) has been `read`.

If one of these is missing, record the flow with `verified: false` and label it `Inferred, not confirmed`. An inferred flow is still valuable, but it must not be presented as ground-truth.

## Sampling and peer sweep

When many endpoints share the same pattern, do not trace every one. Trace one representative endpoint, then `grep` for peer handlers, controllers, or consumers in the same module or with the same naming convention. Use one of the following peer outcomes:

- **All conforming:** document the count and state the pattern you searched for.
- **Some deviate:** name each deviating endpoint and the deviation.
- **Could not search:** state which peers were not searched and that the count is a lower bound.

This is the same distinction as `illustrative` vs `exhaustive` scope in the findings register.

## Frontend shell, MFE, and shared runtime flows

Micro-frontend (MFE) and module-federation repositories have their own trust
boundaries. Do not treat the entire frontend as one component.

1. **Shell to MFE module** — the root application (shell) loads MFE bundles at
   runtime. Trace the manifest/registration (`oc` registry, `module-federation`
   `remotes` map, `vite` import-map, or `mfeResolve` configuration) and record:
   - where the shell resolves the MFE URL,
   - whether the MFE origin is pinned or can be influenced by config,
   - how the shell authenticates and passes tokens to the MFE,
   - whether the MFE communicates with the backend directly or through a shared
     broker.

2. **Shared runtime / common library** — packages under `_shared`, `shared`,
   `common`, `core`, or `lib` usually expose an API facade. Trace `lib/api.*` or
   `index.*` to find:
   - which backend endpoints or message contracts it calls,
   - how it handles tokens, tenant identifiers, and correlation IDs,
   - whether it exposes a wrapped or raw fetch/HTTP client to MFE modules.

3. **OC publish / build pipeline** — `package.json` scripts with `oc`,
   `build:oc`, or `publish:oc` indicate a component is published to an OC registry.
   Check `oc` configuration (version, repository, `entryFile`) and any CI/CD step
   that publishes it. The published bundle is an artifact with its own integrity
   boundary.

4. **Module-to-module flow** — MFEs that import from one another or from the
   shared runtime create cross-module data flows. Record the import path or
   `import()` map, the shared dependency, and any token/entitlement passed across.

Treat each of these as a separate flow or boundary where it carries a different
control pattern. A shared runtime that every MFE trusts is a central trust hinge.

## Common tracing mistakes

- **Trusting the file name.** A file called `AuthMiddleware` may not be in the pipeline, or the pipeline may not use it. `read` the pipeline to confirm.
- **Stopping at the attribute/decorator.** An `[Authorize]` attribute is a declaration; read the guard/interceptor it maps to, and whether the handler can be reached by a path that bypasses the attribute.
- **Confusing a service call with the destination.** A service method may call another, which calls the database. The DFD needs the final store or external endpoint, not every intermediate method.
- **Ignoring the response path.** A POST that writes data and then returns a projection is two data movements: in and out. Record the data class of the response as well when it differs from the request.
