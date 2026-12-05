---
type: API
title: API
description: The Alert CRD this controller owns, the Incident fields it writes, the RCA output contract and the HTTP surface.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# API

- **`Alert`** (`observability.krateo.io/v1alpha1`) — the inbound alert shape (see `helm/alert-provider-crds/templates/crd.alert.yaml`). `spec.where` is the ClickHouse SQL whose rows HyperDX counts. With `spec.value` (a SQL expression over each row) and `spec.aggregation`, it aggregates that value over the `where` rows instead of counting them. Instead of `where`, an Alert may aggregate a metric: `spec.metricRef` names a `Metric`, `spec.aggregation` (`avg`, `max`, `min`, `sum`, `p95`, `increase`) says how its points over `spec.interval` become the compared value, and `spec.labels` keep only the points whose attributes carry those values. With `spec.ratio`, a metric Alert compares a share instead: the aggregation of the points `spec.labels` keep divided by the aggregation of the points `spec.ratio.labels` keep, both from the same metric (aggregation `sum` or `increase` only; HyperDX evaluates the tile's two selects with `asRatio`). HyperDX evaluates a window with no traffic as 0, so a ratio whose condition holds at 0 (a success share `below 0.99`) would fire on every idle window and is refused: alert on the failing share `above` a threshold. With `spec.groupBy` (1 to 5 attribute keys, each read off the point or its resource), a metric Alert's tile groups by them and HyperDX evaluates each series on its own; `spec.consecutiveWindows` is HyperDX's `numConsecutiveWindows`, counted per group, and `status.groups` lists the series that are ALERT, computed by the provider (see [overview](overview.md#grouped-alerts)). An Alert has exactly one source; the CRD refuses `metricRef` with a non-empty `where`. An aggregated firing (a metric, or a log value) mirrors `ALERT` on the status and notifies through the webhook, but opens no Incident: incidents compare and root-cause counted log records (see [usage](usage.md#alert-on-a-metric)). `status.state` mirrors HyperDX; `status.okSince` is when it last turned OK, unset while it is anything else (display only). `status.stateObservedAt` is when the provider last observed a change of that state, or first set the field (the `Observed` column); a pass that re-reads the same state leaves the whole status untouched. It is not a heartbeat: a provider that stopped evaluating is caught by the observability alert `sre-alert-provider-stalled`, not by this stamp. It now duplicates `status.stateSince` (see the log); one of the two is a candidate for deprecation. `status.conditions` are provider-runtime's `Ready` and `Synced`. The annotation `krateo.io/paused: "true"` skips its firings (see [usage](usage.md#pause-an-alert)).
- **`Metric`** (`observability.krateo.io/v1alpha1`) — one collected metric an Alert can reference (see `helm/alert-provider-crds/templates/crd.metric.yaml`): `spec.metricName` as emitted, `spec.type` (`gauge`, `sum`, `histogram`), `unit`, `description`, `collectedBy`. A catalogue entry with no controller.
- **`Incident`** (`observability.krateo.io/v1alpha1`) — written here, owned by incident-controller, whose chart ships the CRD. The provider creates `<alert>-<yyyymmdd-hhmmss>` with the label `observability.krateo.io/alert` and `spec.alertRef`, `trigger`, `prompt`, `triggeredAt`, and writes status `state` (`Analyzing`, then `Open`), `howToFix`, `error`, `completedAt` and the analysis fields below. A firing an open incident covers writes no status: it stamps the annotation `observability.krateo.io/last-covered-at` (RFC 3339, at most once per 1/24 of `config.incidentCoverWindow`). A firing a `Resolved` one within one `spec.interval` after its `resolution.at` covers writes nothing. A new incident whose firing skipped stale open incidents (none opened or covered a firing within the window) names them in the annotation `observability.krateo.io/supersedes-stale`. An analysis that gives no scripts that can run closes its incident: `spec.closed: true` and the annotation `observability.krateo.io/closed-reason: analysis-failed`, with the analysis and `error` written without a state. Both are set in **one** merge patch, by the provider's one field manager. The provider never writes `resolution`: incident-provider sets `Closed`, and from the release carrying incident-provider#19 it records `resolution.by: analysis-failed` when one patch from one field manager set both `spec.closed: true` and that annotation. Older incident-provider versions record `resolution.by: user`. The annotation (name and value) and the single patch are the contract between the two. The alert's next incident names the failed analyses it supersedes in `observability.krateo.io/supersedes-failed`, and each gets `observability.krateo.io/superseded-by`. An incident whose RCA a restart interrupted counts its reruns in `observability.krateo.io/analysis-recoveries`. See [overview](overview.md#incidents).

HTTP: `POST /webhook` (acked 202); `GET /healthz`. The webhook body is
`{"alertName":"<emoji> <Alert metadata.name>","state":"ALERT|OK","source":"hyperdx-alert"}`, the
template the reconciler installs on its HyperDX webhook. The provider only logs it: the reconciler's
pass fires alerts.

## Comparison contract

`internal/compare` holds both sides of it. Each firing is one OpenAI chat-completions call
(`<baseUrl>/chat/completions`) on the model of the ModelConfig `config.compareModelConfig`, with
`compare.System` and the prompt. The answer is one object `{"match": <incident number> | null,
"reason": "<one sentence>"}`, the number in prompt order. Anything else, a failed call, a 429, or no record matching the alert is no verdict. See
[overview](overview.md#incident-comparison).

## RCA output contract

`internal/report` holds both sides of it: the instructions appended to every RCA prompt, and the
parser of the agent's answer. The answer ends with one `json` block. The parser keeps the
`report.StatusKeys` it finds there, sanitized, and falls back to a prose-only report when there is no
usable block.

[`rca-answer.schema.json`](rca-answer.schema.json) (JSON Schema 2020-12) is the contract for that
block: a router that checks an RCA answer validates it against the schema. It mirrors the
sanitizers (field names, enums, length limits, list caps), and each description says what the
parser does with an invalid value. Validating means the answer is **degraded**, never rejected:
the parser drops, coerces or falls back to an enum value and keeps the rest. The block must sit in
a `json` or a bare fence (bare JSON is not parsed), the last qualifying block wins, and no key is
mandatory. `internal/report/schema_test.go` holds the schema and the sanitizers in lockstep: what
the parser keeps validates, every enum and limit behaves the same on both sides, and the schema's
property set for each object equals the fields the sanitizer reads, so a field added to one side
alone fails the test. A change to the sanitizers is a change to the schema, in the same PR.

What the parser does with an invalid value is also machine-readable, with two keywords, because
one marker cannot describe both a value outside its limit and a value of the wrong type.

- `x-on-invalid` classifies a value of the right type that breaks the node's own limit, enum,
  pattern or range. It is on every node that carries such a constraint, wherever the constraint
  sits: a property, a list item, or a subschema of an `if`/`then`/`else` (`applyAction`'s
  `payload` and `resource` constraints, and its required `payload`, are under its conditional).
- `x-on-wrong-type` classifies a value of the wrong type (a list where a string is wanted, a
  string where an object is wanted, a boolean, null). It is on every property and list item the
  parser reads.

Both take one of: `drop` (the value or item is removed and the rest is kept; for a list, items
past the cap are never read), `coerce` (converted to a valid form: cut to its length limit,
clamped, a number written as a string, a step renumbered), `fallback` (replaced by the default in
the sibling `x-fallback`: `other`, `unknown`, `object`, `success`) or `drop-parent` (the value
makes its containing object unusable: an `ownerEvidence` item, an `applyAction`, a reasoning step
without a statement, a `rootCause` without one). The classes are per node, not general: most
nodes drop a wrong-typed value, but `rootCause.statement` drops `rootCause`; `sources[].type`,
`rootCause.owner`, `retrieval[].source` and `retrieval[].outcome` fall back to their default
whether the value is of the wrong type or outside the enum; `rootCause.confidence` clamps a
finite number outside [0,1] (`x-on-invalid`: `coerce`) and drops a non-numeric string, a boolean,
null, a list, an object, NaN and an infinity (`x-on-wrong-type`: `drop`). A number is not a wrong
type for a string field: it is written as its string. An empty string is dropped. A bad
`howToFix` script drops `howToFix` itself, the object that requires it. The keywords are
annotations, ignored by validators. `schema_test.go` walks every subschema (properties, items,
`prefixItems`, `additionalProperties`, `if`/`then`/`else`, `allOf`/`anyOf`/`oneOf`/`not`,
`$defs` and `$ref`), fails when a constrained node lacks `x-on-invalid` or a node the parser
reads lacks `x-on-wrong-type`, and for every node runs one wrong-type case and one out-of-limit
case against what the sanitizer does.

`howToFix` is the fix as four bash scripts:

| Script | Run by | Exit codes |
|---|---|---|
| `precondition` | the incident controller, in a read-only sandbox, first right after the analysis | `1` the incident holds, `0` it is gone; its first run must exit `1` |
| `apply` | a human, after reviewing it | none; it may write and is idempotent |
| `verify` | the incident controller, in the sandbox, after precondition `0` or an applied fix | `0` the fix worked, `1` the incident still holds |
| `rollback` | a human, to undo an applied fix | none; it restores what apply changed and is idempotent |

Any other exit code, or a timeout, is unknown and changes nothing. The sandbox has bash, kubectl
and jq, a ServiceAccount that reads but never writes and cannot read Secrets, egress to the API
server only, and a 60 s deadline. The precondition tests the root-cause object, never the alert's
rows, so it tells whether that cause is gone while the alert fires for another.

The parser keeps `howToFix` only when precondition, apply and verify are non-empty strings of at
most 16384 characters (a list of lines is joined). Otherwise it drops `howToFix` whole, keeps the
rest of the report and, when there is a root cause, appends to `missingContext` why there are no
scripts. A rollback that fails the same test is left out alone, and `missingContext` says so.

The writer then checks each script: it parses as bash, each literal jq program parses, a
precondition or verify reads the Alert CR only guarded (`--ignore-not-found`, then exit 0 on an
empty result), and no kind carries a `.core` suffix (see
[overview](overview.md#script-checks)). A refused precondition, apply or verify drops `howToFix`
the same way, after the answer went back to the agent once with the problems; a refused rollback is
left out alone.

`howToFix.applyAction` is optional: apply as one Kubernetes API write, when it is one. The portal's
Apply button sends it as the person who clicks, with their RBAC, then sets `spec.applied`.

| Field | Value |
|---|---|
| `verb` | `patch` (payload is a JSON merge patch), `create` (payload is the whole object) or `delete` (no payload) |
| `apiVersion`, `resource` | the target's `v1` or `<group>/<version>` (a Krateo composition's version is dashed, `v1-12-36`), and its lowercase plural |
| `namespace`, `name` | the target; `namespace` is absent for a cluster-scoped object |
| `payload` | an object; for `create` its apiVersion and metadata match the target |

The parser keeps it only alongside the three scripts. One that is malformed, deletes a Namespace,
Node or CustomResourceDefinition, or carries a payload over 16384 characters is left out alone,
and `missingContext` says so.

`rootCause` is `{statement, confidence, category, owner, ownerEvidence}`, fitted to the Incident CRD
of incident-provider 0.10.0 before the write, so one value the CRD would refuse never costs the
whole status write:

| Field | Kept as |
|---|---|
| `category` | one of `config`, `capacity`, `image`, `network`, `dependency`, `permission`, `other` (case-insensitive); any other value is written `other` |
| `owner` | `customer`, `krateo` or `unknown` (case-insensitive); any other value, the empty string included, is written `unknown` (assessed, unusable). Missing or null: `owner` and `ownerEvidence` are both left out, which the CRD reads as not assessed (an incident-agent older than the owner contract) |
| `ownerEvidence[]` | at most 8 `{kind, ref, note}`: an item whose `kind` is not `component`, `config`, `trace` or `log`, or whose `ref` is empty or over 512 characters, is dropped; a `note` over 300 characters is cut to 300 |

Each coercion is logged at info (`[a2a] <ns>/<name>: rootCause fitted to the Incident CRD: ...`),
quoting the coerced value cut at 64 characters and nothing else the model wrote. An older Incident
CRD has no `owner` or `ownerEvidence`; the apiserver prunes them from the write, and the provider
never reads them back.

The provider writes the `report.StatusKeys` onto the Incident. The parser's `evidence` (the
retrieval ledger behind the confidence cap) is not stored; its sentence is already in the report
and `missingContext`.
