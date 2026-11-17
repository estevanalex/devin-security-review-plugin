# Test Scope

What counts as test-only, and what to do with it. Enforcement lives in
`scripts/test_scope.py` (`TEST_MARKERS`, `has_test_marker`,
`is_test_component`) — the canonical implementation `group_components.py`
and `scope_group_facts.py` import; this file is the prose contract the
skills and agents apply on top of it.

## The rule

Test-only surfaces are inventoried but never assessed. A component is
test-only when:

- its manifest entry sets `test_only` or `is_test`, or
- its `service`/`type` is `test`, or
- its name or primary source path carries a test marker — `test`, `tests`,
  `testing`, `spec`, `specs`, `fixture`, `fixtures`, `mock`, `mocks`,
  `__tests__`, `.test.`, `.spec.`, `_test_`, `_spec_`, `unit-test`,
  `integration-test`, `e2e` — matched case-insensitively, including inside
  camelCase/PascalCase identifiers.

`group_components.py` applies this when building `component-groups.json`
(excluded components land in `excluded_test_components`), and the DFD/scout
scripts apply the same markers when classifying files. If a test-only
component still reaches a task file, do not name it in a finding's
`component`/`components[]` and do not score findings against it.

## The exception

A finding whose *evidence* sits in test code is still evaluated: reject it
unless it reveals a production defect (a hardcoded credential, a disabled
production control). When it does reveal one, attribute the finding to the
production component it affects — never to the test component.

## What "not assessed" means in output

- The Component and Technology Inventory counts test-only surfaces in one
  line beneath the table; they get no row.
- Flow categories do not trace or draw test-only flows.
- Rejected test-code candidates are recorded in `rejected_candidates`
  (class-level rollups permitted), not `coverage_gaps` and never silently
  dropped.
