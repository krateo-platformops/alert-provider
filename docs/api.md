---
type: API
title: API
description: The Alert CRD this controller owns, the Incident fields it writes, the RCA output contract and the HTTP surface.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# API

- **`Alert`** (`observability.krateo.io/v1alpha1`) — the inbound alert shape (see `helm/alert-provider-crds/templates/crd.alert.yaml`). `spec.where` is the ClickHouse SQL whose rows HyperDX counts. With `spec.value` (a SQL expression over each row) and `spec.aggregation`, it aggregates that value over the `where` rows instead of counting them. Instead of `where`, an Alert may aggregate a metric: `spec.metricRef` names a `Metric`, `spec.aggregation` (`avg`, `max`, `min`, `sum`, `p95`, `increase`) says how its points over `spec.interval` become the compared value, and `spec.labels` keep only the points whose attributes carry those values. With `spec.ratio`, a metric Alert compares a share instead: the aggregation of the points `spec.labels` keep divided by the aggregation of the points `spec.ratio.labels` keep, both from the same metric (aggregation `sum` or `increase` only; HyperDX evaluates the tile's two selects with `asRatio`). HyperDX evaluates a window with no traffic as 0, so a ratio whose condition holds at 0 (a success share `below 0.99`) would fire on every idle window and is refused: alert on the failing share `above` a threshold. With `spec.groupBy` (1 to 5 attribute keys, each read off the point or its resource), a metric Alert's tile groups by them and HyperDX evaluates each series on its own; `spec.consecutiveWindows` is HyperDX's `numConsecutiveWindows`, counted per group, and `status.groups` lists the series that are ALERT, computed by the provider (see [overview](overview.md#grouped-alerts)). `spec.severity` (optional, `Critical`, `High`, `Medium` or `Low`; the CRD refuses anything else and sets no default) says how serious a firing is: the provider mirrors it on `status.severity` (absent while the spec has none), and the Incident an Alert opens takes it once, as `status.severity` and the label `observability.krateo.io/severity`, written when the Incident is created and never again: not on a reanalysis, not when the Alert's severity is edited, and not when a later firing attaches to the Incident. An Incident of an Alert without a severity has neither the field nor the label, and Incidents opened before this existed are not backfilled. The `Incident` CRD that must carry `status.severity` (the same enum) is incident-provider's, not shipped here. An Alert has exactly one source; the CRD refuses `metricRef` with a non-empty `where`. An aggregated firing (a metric, or a log value) mirrors `ALERT` on the status and notifies through the webhook, but opens no Incident: incidents compare and root-cause counted log records (see [usage](usage.md#alert-on-a-metric)). `status.state` mirrors HyperDX; `status.okSince` is when it last turned OK, unset while it is anything else (display only). `status.stateObservedAt` is when the provider last observed a change of that state, or first set the field (the `Observed` column); a pass that re-reads the same state leaves the whole status untouched. It is not a heartbeat: a provider that stopped evaluating is caught by the observability alert `sre-alert-provider-stalled`, not by this stamp. It now duplicates `status.stateSince` (see the log); one of the two is a candidate for deprecation. `status.conditions` are provider-runtime's `Ready` and `Synced`, and the provider's own `OpensIncidents`, `Evaluating` (False, reason `QueryFailing`, from a failed database query of the Alert until an evaluation finishes; Unknown, reason `NotReported`, `EvaluationNotFinished` or `HyperDXUnreachable`; see [overview](overview.md#alerts-hyperdx-cannot-evaluate)) and `EmptyWindowSafe`, and `MaintenanceWindowsRead`, present only while the windows cannot be read (`False`, reason `KindNotServed` or `ReadFailed`; then no window suppresses and a firing opens its incident). `OpensIncidents` is `True` (reason `CountsRecords`) when a firing opens an incident, else `False` with the first reason that holds: `AggregatedValue`, `Paused`, `MaintenanceWindow` (a declared window explains the firing; the message is `suppressed for maintenance: <window name>`), then `WarmingUp` (an absence alert, one whose comparison holds on a window with no rows, has not yet had one full evaluation span, `interval` times `consecutiveWindows`, plus one more `interval` and a short slack (one pass and HyperDX's run), since `status.firstSyncedAt`; the message names until when; the firing itself stays visible in `status.state`); an unchanged condition keeps its `lastTransitionTime`. `EmptyWindowSafe` is on a metric Alert whose rule is `below` or `below_or_equal`: `True` (reason `ShortfallEvaluated`) when the rule is pushed as its shortfall, so a window with no data stays OK, `False` with reason `HyperDXTooOld` (HyperDX older than 2.39) or `HyperDXVersionUnknown` when the rule is pushed as written and an empty window may fire it (see [overview](overview.md#a-window-with-no-data)). `spec.maintenancePolicy` (`Suppress` or `Ignore`; not defaulted by the CRD, and an Alert that sets none is `Suppress`) says whether a `MaintenanceWindow` is consulted. `status.suppressedBy` is `{window, until}`, the suppression in force now: present only while `OpensIncidents` is `False` with reason `MaintenanceWindow`, `window` the one the message names, `until` the window's end plus settle plus the Alert's interval, rounded up to the second (absent while the window is open); the message format `suppressed for maintenance: <window name>` remains stable. `status.firstSyncedAt` is when the Alert was first synced to HyperDX, set once and never moved (an Alert synced before the field existed gets its `metadata.creationTimestamp`, so an upgrade does not warm it up again). `spec.evidenceWhere` (optional, log and span alerts; refused with `metricRef`) is the SQL filter, over the same source, for the rows that prove the thing the alert watches is being collected: an incident closes as recovered only when such rows arrived in every piece of the recovery time (every row of the source when it is empty, which lets a stream that still arrives vouch for one that stopped; if only one node's collector fails, the other nodes' rows still match). It is never taken from `where`. `status.lastPushedAt` is when the provider last made the HyperDX alert what the spec says: its creation, or a later push of a changed spec, webhook or tile (an Alert that had a HyperDX alert before the field existed gets the time of its first pass); an incident closes as recovered only after it plus one evaluation span, one more interval and the slack. `status.lastSuppressed` is `{window, at}`, the last firing a window suppressed, written when one is observed and at most once per `spec.interval` (see [usage](usage.md#planned-maintenance)). `status.observedGeneration` is the `metadata.generation` the last pass observed, stamped by provider-runtime (v1.30.0) through the Alert's own status field: it is set when the pass left `Ready` not True (a refused Alert is `Ready=False`, reason `BlockedUntilSpecChange`, and reads as current, not stale), when the Alert was up to date, or when the spec was withheld by policy; a deferred pass (a HyperDX `429`) does not set it, and after an update it lags until the next pass. `status.observedAnnotationsDigest` is the digest of the judged annotations (`krateo.io/paused`, `krateo.io/management-policy`, ...) the `Ready` condition was decided with, stamped by provider-runtime (v1.31.0) through the Alert's own status field: a reader compares it with plumbing's `conditions.JudgedAnnotationsDigest` of the live annotations, and a different value means the verdict is still to come; it needs core-provider 2.13.162 or later on the cluster. The annotation `krateo.io/paused: "true"` skips its firings (see [usage](usage.md#pause-an-alert)).
- **`Metric`** (`observability.krateo.io/v1alpha1`) — one collected metric an Alert can reference (see `helm/alert-provider-crds/templates/crd.metric.yaml`): `spec.metricName` as emitted, `spec.type` (`gauge`, `sum`, `histogram`), `unit`, `description`, `collectedBy`. A catalogue entry with no controller.
- **`MaintenanceWindow`** (`observability.krateo.io/v1alpha1`, cluster-scoped) — a declared period of planned downtime of the whole cluster (see `helm/alert-provider-crds/templates/crd.maintenancewindow.yaml`). `spec.start` (RFC 3339, required, immutable; a start in the past is allowed), `spec.end` (optional; absent means the window is open; later than `start`; set when absent, then it can only move earlier, never later and never be removed, so a mistyped one is corrected by patching the right, earlier time, an open window of any age can be closed, and nobody can extend a window afterwards), `spec.settle` (a Go duration from `0s` to `24h`, `10m` when omitted; fixed once `end` is set) and `spec.reason` (1 to 256 characters, no control characters, immutable). The name is a DNS label. The rules are CRD validation rules, so the API server refuses a window that breaks them. `status.phase` is `Scheduled`, `Active`, `Settling` or `Ended`, and `status.declaredLate` is `true` when the object was created after `spec.start`; the provider writes both at the window's edges only, with one condition, `InEffect` (`True` while `Active` or `Settling`). What a window costs: a real fault that begins inside it is seen `settle` plus the Alert's interval after `end` at the earliest, and an Alert with a long interval is suppressed for that long after each window, so with a window every night a `1d` Alert never opens an incident. The provider reads windows and writes their status; who declares one is Kubernetes RBAC on the kind, which the chart grants to no one (see [usage](usage.md#planned-maintenance)).
- **`Incident`** (`observability.krateo.io/v1alpha1`) — written here, owned by incident-controller, whose chart ships the CRD. The provider creates `<alert>-<yyyymmdd-hhmmss>` with the label `observability.krateo.io/alert` and `spec.alertRef`, `trigger`, `prompt`, `triggeredAt`, and writes status `state` (`Analyzing`, then `Open`), `howToFix`, `error`, `completedAt` and the analysis fields below. A firing an open incident covers writes no status: it stamps the annotation `observability.krateo.io/last-covered-at` (RFC 3339, at most once per 1/24 of `config.incidentCoverWindow`). A firing a `Resolved` one within one `spec.interval` after its `resolution.at` covers writes nothing. A new incident whose firing skipped stale open incidents (none opened or covered a firing within the window) names them in the annotation `observability.krateo.io/supersedes-stale`. An analysis that gives no scripts that can run closes its incident: `spec.closed: true` and the annotation `observability.krateo.io/closed-reason: analysis-failed`, with the analysis and `error` written without a state. Both are set in **one** merge patch, by the provider's one field manager. The provider never writes `resolution`: incident-provider sets `Closed`, and from the release carrying incident-provider#19 it records `resolution.by: analysis-failed` when one patch from one field manager set both `spec.closed: true` and that annotation. Older incident-provider versions record `resolution.by: user`. The annotation (name and value) and the single patch are the contract between the two. The alert's next incident names the failed analyses it supersedes in `observability.krateo.io/supersedes-failed`, and each gets `observability.krateo.io/superseded-by`. An incident whose RCA a restart interrupted counts its reruns in `observability.krateo.io/analysis-recoveries`. The provider also opens incidents that are not of a firing. They have no `observability.krateo.io/alert` label, carry `observability.krateo.io/analysis: human`, and go straight to `Open`: `hyperdx-not-evaluating`, with the label `observability.krateo.io/platform` (see [overview](overview.md#alerts-hyperdx-cannot-evaluate)), and `<alert>-not-evaluated` or `alerts-not-evaluated`, in the Alert's namespace, with the label `observability.krateo.io/not-evaluated` (`alert` or `alerts`) and, for one Alert, `observability.krateo.io/not-evaluated-alert` (see [overview](overview.md#an-alert-whose-query-keeps-failing)). `spec.alertRef` names the Alert in all of them. See [overview](overview.md#incidents).

HTTP: `POST /webhook` (acked 202; 413, 408, 400 or 503 outside [its limits](configuration.md#what-a-notification-may-use));
`GET /healthz`. The webhook body is
`{"alertName":"<emoji> <Alert metadata.name>","state":"ALERT|OK","source":"hyperdx-alert"}`, the
template the reconciler installs on its HyperDX webhook. The provider only logs it: the reconciler's
pass fires alerts.

## Comparison contract

`internal/compare` holds both sides of it. Each firing is one OpenAI chat-completions call
(`<baseUrl>/chat/completions`) on the model of the ModelConfig `config.compareModelConfig`
(in the release namespace, or in `config.compareModelNamespace`), with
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
finite number, or a string that parses as a finite number, outside [0,1] (`coerce`) and drops a
string that is not a finite number ("high", "nan", "inf", "1e999": the string branch's own
`x-on-invalid`: `drop`), a boolean, null, a list, an object, and a number too large for a double
(`x-on-wrong-type`: `drop`). A number is not a wrong type for a string field: the parser writes it
as its string, and the field's `anyOf` has a number branch that marks it `coerce` (a boolean is a
wrong type). An empty string is dropped. A bad
`howToFix` script drops `howToFix` itself, the object that requires it. The keywords are
annotations, ignored by validators.

### Classifying a violation

This is THE algorithm a consumer runs to turn a schema violation into a class; the schema's
top-level description carries the same text.

1. Validate the chosen block against the schema. For each violation, find the node it occurs at:
   the failing subschema with every subschema on the way to it (the property or list item, the
   `$defs` entry a `$ref` names, an `anyOf`, `oneOf` or `allOf` branch, a `then` or `else`).
2. If the violation is a `type` failure, or the value is an empty string (blank counts: the parser strips first), or the node is an
   `anyOf`/`oneOf` in which no branch accepts the JSON type, the class is the node's
   `x-on-wrong-type`.
3. Otherwise the class is the node's `x-on-invalid`.
4. The marker a node gives is the deepest one on the way to the failing subschema: within an
   `anyOf`, `oneOf` or `allOf`, a branch's own marker takes precedence over its parent's.
5. A value that breaks several constraints gets the most severe class: `drop-parent`, then `drop`,
   `fallback`, `coerce`.

A missing required property is classified at the object that holds it (the holder's marker applies), not at the property.

A class acts on the value (`drop`, `coerce`, `fallback`) or on the object it sits in
(`drop-parent`; for a `then` or `else`, the `applyAction` itself). A `maxItems` violation cuts the
list to its cap. Every enum node has a `type`, so a null, boolean, list or object is a type
failure (`x-on-wrong-type`) and a string outside the enum is `x-on-invalid`; `rootCause.category`
also takes a number, which is outside the enum (`fallback`), and `rootCause.owner` also a null,
which is "not assessed" and validates. Two divergences cannot be expressed and stay: a value that
differs from an enum member only by case is kept lowercased by the parser, and a numeric string
whose digits alone overflow a double (over 300 digits) is dropped though its pattern passes.

`schema_test.go` implements this algorithm and, for every boundary case and every violation in the
golden inputs' chosen blocks, asserts that the derived class is what the sanitizer did to the
value: dropped, replaced by the fallback, converted, or its containing object removed. A violation
under another that removes its ancestor is checked through that one. `schema_test.go` also walks every subschema (properties, items,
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

### The correction patch

With `config.correctionPatch` (default `true`) the answer to that correction is not a report but one
fenced `json` object with the `howToFix` fields that change: `precondition`, `apply`, `verify`,
`rollback` (each the whole script as one string), `applyAction` (the whole object, or `null` to
remove it). The writer merges it into the first report's block and parses and checks the result as
any answer. It is not used, and the whole report is asked for once, when it:

- is not exactly one fenced block (`json` or no language) holding a non-empty JSON object;
- holds any other key (a `howToFix` wrapper included);
- changes a field no problem is about (a problem with `apply` is about `applyAction` and `rollback`
  too, one with `howToFix` as a whole about every field). A field repeated as it is changes nothing;
- gives a script that is not a non-empty string of at most 16384 characters, or an `applyAction`
  that the parser would leave out;
- changes `apply`, and leaves out the `applyAction` (an object or `null`) or the `rollback` that the
  report has; or changes `applyAction` to another object and leaves out `apply`. The field that stays
  as it is is then repeated;
- leaves the merged report without scripts that run.

The writer checks that the fields come together, not that `applyAction` makes the change `apply`
makes: `apply` is a free script. When a patch changed `apply`, `missingContext` says that the scripts
were corrected after the report was written.

The whole report is also asked for when the patch call is answered with an HTTP error status. A router
in front of the agent that holds every answer to `rca-answer.schema.json` may refuse a patch that way:
each correction then costs one call more, and `config.correctionPatch: false` saves it. A patch call
that fails in any other way (no answer in time, no connection) ends the correction.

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
naming the field, the rule and the length of the value, and quoting nothing the model wrote. An older Incident
CRD has no `owner` or `ownerEvidence`; the apiserver prunes them from the write, and the provider
never reads them back.

The provider writes the `report.StatusKeys` onto the Incident. The parser's `evidence` (the
retrieval ledger behind the confidence cap) is not stored; its sentence is already in the report
and `missingContext`.
