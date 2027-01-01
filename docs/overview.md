---
type: Architecture
title: alert-provider — architecture
description: How a firing alert becomes Incidents, one per problem, each with an incident-agent root-cause analysis.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# alert-provider

A controller (not an agent), on Krateo's provider-runtime. The reconciler mirrors each `Alert`'s HyperDX state about every
60 s (`config.reconcileInterval`), and each pass that finds it ALERT is one firing. A firing is
recorded on an `Incident` (`observability.krateo.io/v1alpha1`, the CRD incident-controller ships):
an open incident of the same problem counts it, or a new incident opens and **incident-agent**
root-causes it over A2A. One LLM call, on the fleet's model, names the open incident it belongs
to; a firing with the same incidents and no record the last answered call did not see keeps that
call's verdict. Firings
and analyses run off the reconcile thread. HyperDX's webhook (`POST /webhook`) is acked 202 and
only logged: a HyperDX alert needs a channel, and the reconciler already fires it.

It lives in `krateo-platformops` (not `krateo-agentiko`) because it is observability
plumbing keyed on the platform `observability.krateo.io` API group and rendered by the
portal — it *calls* an agent, it is not one.

## Controller

Each `Alert` is a provider-runtime managed resource whose external resource is its HyperDX alert
and dashboard. A reconcile is one pass, every `config.reconcileInterval`:

- Connect reads the HyperDX sources and ensures the shared webhook, at most once per interval for
  all Alerts. A recreated webhook resets every Alert, which rebuilds its HyperDX alert on it.
- Observe finds the HyperDX alert by `status.hyperdxAlertId`, else by name, mirrors its state and
  plans the push. It never reports the alert missing: provider-runtime's create handshake would
  then block an Alert whose create was cut short until a person clears an annotation. Update
  creates a missing alert, or pushes the spec.
- The Observes of one interval share one read of HyperDX's alerts list (`GET /api/v2/alerts`),
  not one per Alert, so a mirrored `state` is at most one interval old, the poll's own
  granularity. Every write the controller makes to the alerts or dashboards drops the list, so the
  next pass reads its own write.
- HyperDX rate-limits its API. A `429` is reported to provider-runtime's rate-limit governor,
  which holds every Alert's calls until the `Retry-After` HyperDX sent (a poll interval when it
  sent none, 10 minutes at most): the pass is deferred, with `Synced=False` reason
  `ReconcileDeferred` naming the time, and `status.phase` and `Ready` are left as they were. A
  `429` on an Update (a push or a create) is still that pass's error; the passes after it are
  deferred.
- A pass that finds the alert ALERT fires it, once per interval: reconciles the poll did not
  schedule (a spec edit, an error's retry) fire nothing.
- A pass judges every Alert at one instant against the declared `MaintenanceWindow`s, read from the
  manager's cache (see [Planned maintenance](#planned-maintenance)); a window's creation, end or
  deletion reconciles every Alert at once.
- `krateo.io/paused` is also provider-runtime's annotation for skipping a whole reconcile. An
  Alert hides it from provider-runtime, so a paused Alert is still pushed and mirrored and only
  its firings stop.
- The finalizer `observability.krateo.io/hyperdx-cleanup` removes the HyperDX alert and dashboard
  before the Alert goes. While HyperDX does not delete them the Alert is kept, for a limited time
  (see [A deleted Alert](#a-deleted-alert)), so a delete is never wedged on HyperDX.
- `status.conditions` carries provider-runtime's `Ready` and `Synced`, and the provider's
  `OpensIncidents` (see [Alert status](#alert-status)), on a metric `below` rule
  `EmptyWindowSafe`, and `MaintenanceWindowsRead` only while the windows cannot be read; `status.phase` keeps its meaning. The controller emits no warning Events: the
  seeded reconcile-error alert counts `CannotObserveExternalResource` Events, and a HyperDX outage
  would make it fire on itself. Its one Event of its own is a normal one, `SuppressedForMaintenance`,
  for a firing a maintenance window suppressed.

## Alert sources

An Alert reads rows or a metric. A row Alert's `where` (and `value`) read the source
`spec.source` names: `logs`, the default when it is omitted, or `traces`, one row per span
(`ServiceName`, `SpanName`, `StatusCode`, `StatusMessage`, `Duration` in nanoseconds,
`SpanAttributes`). A traces Alert counts the spans `where` matches, e.g. `ServiceName =
'snowplow' AND StatusCode = 'Error'`, or aggregates a value read from them, e.g. the p95 of
`Duration / 1e6` in milliseconds. A metric Alert (`metricRef`) reads the metrics source.

- Each source is picked by its HyperDX kind (`log`, `trace`, `metric`), never by its position in
  HyperDX's list.
- Admission refuses `source` with `metricRef` (and so with `labels` and `ratio`, which need
  `metricRef`), and a traces Alert with an empty `where`: counting every span measures traffic,
  not a fault.
- An install without a traces source fails a traces Alert's pass with phase `Error`: the spec is
  valid, the install cannot evaluate it.
- Changing `source` with the same `where` rewrites the dashboard tile in place and keeps the
  HyperDX alert.

## A window with no data

HyperDX has no no-data option. Its alert checker (`checkAlerts`) reads an evaluation window with no
rows as the value 0 and compares that 0 with the threshold, so a `below` rule on a metric that has
not arrived yet (a ClickHouse disk gauge on a cluster created a minute ago) fires on no evidence.
It does skip a value that is NULL, and an `above` rule never fires at 0.

So a metric Alert whose `thresholdType` is `below` or `below_or_equal` is pushed turned around, and
`spec` keeps what its author wrote: the tile evaluates a formula over its one select, the shortfall
under the threshold, and the HyperDX alert fires on a positive shortfall.

| spec | tile formula | HyperDX alert | empty window |
|---|---|---|---|
| `below T` | `T - A` | `above_exclusive 0` | 0, not above 0: OK |
| `below_or_equal T` | `T - A + 1` | `above 1` | 0, not at 1: OK |

A metric really at or under the threshold, 0 included (a full disk), still fires. The pushed message
says the notification's value is the shortfall. A ratio is not turned around: it has no value over
an empty window, and a ratio whose condition holds at 0 is refused. `status.groups` still compares
the metric itself with `spec.threshold`, and skips an interval with no value. The formula needs
HyperDX 2.39 or later (ClickStack chart 3.5); the 2.35 alert checker ignores formulas.

## Grouped alerts

A metric Alert with `spec.groupBy` is evaluated per series: one series per distinct tuple of the
keys' values, and HyperDX alerts on each on its own. Without it, an aggregation over every series
lets a healthy one mask an unhealthy one (`max` of a readiness gauge is 1 while one container is 0).

- Each key is read off the point, or off its resource when the point lacks it, as `labels` match:
  per key, the expression is `if(notEmpty(arrayElement(Attributes, 'k')),
  arrayElement(Attributes, 'k'), arrayElement(ResourceAttributes, 'k'))`. No `[` and no `=`:
  `/api/v2/charts/series` looks a group's value up by its column name, and ClickHouse names those
  columns `arrayElement(...)` and `equals(...)`, so either would come back null.
- The tile's `config.groupBy` carries each expression aliased as its key, `` <expr> AS `k` ``,
  comma-separated: backtick-quoted, so a key's dots are part of the name, and admission admits no
  backtick or backslash in a key. HyperDX's alert evaluation names a firing group after
  the result's column names, `<column>:<value>, …`, and renders the tile's groupBy raw into
  `SELECT` and `GROUP BY`, so the notification reads `k8s.namespace.name:<ns>,
  k8s.pod.name:<pod>, k8s.container.name:<c>` rather than repeating each expression.
- The `status.groups` query to `/api/v2/charts/series` sends the same expressions **unaliased**:
  charts/series takes `expr AS alias` (the SQL runs) but then looks each group's value up by the
  expression's text, so aliased it answers every group null. Probed on HyperDX 2.35, the aliased
  query collapsed 641 rows into 3. Both come from one per-key expression; only the tile adds the
  alias.
- The tile stays a line chart: the v2 API takes no groupBy on a number tile. Adding, changing or
  removing `groupBy` rewrites the tile in place and keeps the HyperDX alert. So does the upgrade
  from 0.2.64, whose tiles carry the expressions unaliased: one dashboard update, same alert.
- **What can be grouped.** HyperDX 2.35 renders a tile's groupBy as a plain select list only for a
  gauge (any aggregation) and for a sum with `avg`, `max`, `min`, `sum` or `p95`. Two other paths
  are refused until each is proven live (references are to `@hyperdx/api@2.35.0`,
  `packages/common-utils/src/core/`):
  - `aggregation: increase` with `groupBy` is refused at admission, and again by the reconciler.
    HyperDX pastes a grouped increase's groupBy, as one string, into its TopGroups ranking's
    `tuple(...)` and a `toString(...)` null filter (`renderChartConfig.ts:1949-2007`). HyperDX's
    own comment there calls an alias a syntax error, and several keys do not render. On a counter,
    `aggregation: sum` totals the same per-interval deltas (`sum(Rate)`,
    `renderChartConfig.ts:2017-2030`) without that ranking, and it groups.
  - `groupBy` on a histogram Metric is refused by the reconciler, with `phase: Invalid` and nothing
    pushed. Admission cannot see it, because the type is the Metric's. HyperDX packs a histogram's
    groups into one array column, `[groupBy] AS group` (`histogram.ts:191`), so the notification
    would name a single `group` column, and the alias would sit inside an array literal.
- Admission refuses `groupBy` without `metricRef`, with `ratio`, and with more than 5 keys, a
  duplicate key, or a key that is not an attribute name.
- Admission also refuses a key that is a column name of HyperDX's metric query. Examples are
  `Attributes`, `ResourceAttributes`, `ServiceName`, `MetricName`, `TimeUnix`, `Value`,
  `LastValue`, `AttributesHash`, `__hdx_time_bucket` and `group`. ClickHouse resolves an alias
  before a column of the same name, so the tile's alias would replace that column. A key named
  `Attributes` would even alias over the map its own expression reads.
  - The list is case-sensitive, as ClickHouse identifiers are: `value` and `values` are admitted.
  - It was derived from HyperDX 2.35's gauge, sum and histogram query paths, and each name is
    cited next to the rule in `crd.alert.yaml`.
- The notification names the group without help: HyperDX 2.35 opens a grouped tile alert's
  notification body with its own `Group: "<group>"` line (`{{#if group}}Group: "{{{group}}}"{{/if}}`),
  on a firing and a resolve alike, and the Alert's `spec.description` follows it as written,
  then a blank line and `spec.runbook` when there is one; the webhook log reads HyperDX's line.
- `spec.consecutiveWindows` (1 to 60, 1 when omitted) is pushed as HyperDX's
  `numConsecutiveWindows`, on any Alert; HyperDX counts it per group.

HyperDX's semantics, read in the source of 2.35.0 and measured again on 2.46.0 (24 December, 140 of 140 silent cells gave no row):

- A gauge's value in one interval is each series' last sample in it; `aggregation` then combines the
  series that share a group. With a key that identifies one series (a container), `max` and `min`
  agree.
- A group breaching for fewer than `consecutiveWindows` intervals is PENDING and notifies nothing;
  one interval within the threshold resolves it (and notifies, if it had fired).
- An interval with no data is skipped, and a skip restarts the count.
- The alert's state is a roll-up, ALERT while any group is. A series that stops reporting (its pod
  deleted) is never resolved: its last state stays. The v2 API exposes only the roll-up, so the
  provider computes `status.groups` itself (see [Alert status](#alert-status)).
- `status.groups` is judged one interval late: the newest completed interval may not be ingested
  yet, and judging it would drop a breaching series for a pass and list it again on the next. So
  `status.groups` may trail HyperDX's own state by one interval, on purpose.
- HyperDX judges an interval the moment it closes (about half a second after), with no delay for
  ingestion, and 2.35 has none to configure (`scheduleOffsetMinutes` only shifts the alignment and
  must be shorter than the interval). So **the metric must be sampled more often than the
  interval**, or the interval's only point is still in flight and HyperDX sees no data. A `below`
  rule pushed as its shortfall reads such an interval as OK (see
  [A window with no data](#a-window-with-no-data)). One pushed as written (`EmptyWindowSafe` False:
  a HyperDX older than 2.39, or a version that could not be read) breaches on it, since 0 is below
  the threshold, and HyperDX fires one alert with no group (`group: ""`, no `Group:` line) every
  interval. Seen live: `k8s.container.ready` from `k8sclusterreceiver` at its 60 s default stamps
  every point at second :59, ingested a few seconds
  later, so a `1m` alert on it read nothing in every interval. At a 30 s collection interval each
  minute holds a mid-minute point by the time HyperDX looks. `status.groups` is unaffected, since it
  is judged one interval late.
- For the same reason, a `below` metric alert pushed as its shortfall does not fire when its metric
  stops arriving (a collector down): it reads OK, and its state does not say that the data is missing.
  Pushed as written it fires, ungrouped, for as long as the metric is missing.

## Alert identity

One `Alert` CR is one HyperDX alert and its own incidents, keyed on the CR's namespace and `metadata.name`.
`spec.displayName` is only a label and may repeat.

- The reconciler names each HyperDX alert after its CR (`HyperDXName`): its `metadata.name` in the
  home namespace, `<namespace>/<name>` in any other, on a single-tile dashboard
  `krateo-alert-<that name>` that no other alert evaluates. An alert claimed by several CRs, in
  any namespaces, stays with the CR it is named after; the others create their own.
- HyperDX's webhook template has no alert id. The shared webhook body is
  `{"alertName":"{{title}}","state":"{{state}}","body":"{{body}}","eventId":"{{eventId}}","source":"hyperdx-alert"}`,
  and the title is a state emoji plus the HyperDX alert name. `{{body}}` is the rendered
  notification and `{{eventId}}` a hash of the alert, channel and group; HyperDX escapes body and
  title into the JSON string. The reconciler updates an existing webhook whose body differs in
  place (PUT, same id), so an install converges without recreating any alert.
- HyperDX sends to private addresses only when the host is on `WEBHOOK_HOSTNAME_ALLOWLIST`; without it the notification to this provider is refused (a WEBHOOK_ERROR on the alert and an ERROR history row after a firing). The provider reads the polled state, never HyperDX's history rows, so no firing is lost, but the log line below does not appear.
- The provider only logs a notification, one line, e.g. `[webhook] '🚨 sre-pod-not-ready' ALERT
  group="k8s.namespace.name:<ns>, k8s.pod.name:<pod>, k8s.container.name:<c>" eventId=<hash>: the
  reconciler evaluates it on its next pass` (each `<key>:<value>`, the key being the tile's alias). Of
  the body it logs only the group line of a grouped alert (`group=…`: HyperDX's quoted
  `Group: "…"` line, else the first unquoted `Group:` line), never the rest, which can quote the
  records an alert counted; an ungrouped alert's line has no `group=`.
- A firing is the CR the reconciler just mirrored, so it is never matched to an `Alert` by name.
- Its incidents carry the label `observability.krateo.io/alert: <metadata.name>` and
  `spec.alertRef {name, namespace}`. A name over 63 characters cannot be a label value, so such an
  `Alert` opens no incident.

## Namespaces

The provider reconciles the `Alert`s of every namespace, and reads the `Metric` a `metricRef`
names in the Alert's own namespace. A tenant's Alerts live in its namespace, created by the
platform, and Kubernetes RBAC decides who reads them: a tenant gets read-only access to the Alerts
of its own namespace (see [usage](usage.md#who-can-see-alerts)). Platform-wide Alerts stay in the
home namespace, the release namespace (`NAMESPACE`).

- **Names.** HyperDX has one namespace of names. A home Alert keeps its bare `metadata.name`, as
  every earlier release named it, so a live install's HyperDX alerts and dashboards are adopted as
  they are. Any other Alert is `<namespace>/<name>`: neither a namespace nor an object name holds
  `/`, so two namespaces' `llm-budget` are `team-a/llm-budget` and `team-b/llm-budget` and never
  a home Alert's name. The longest is 63 + 1 + 253 = 317 characters, under HyperDX's 512.
- **A tenant's incident opens in the tenant's namespace.** A firing of an Alert outside the home
  namespace runs the same comparison and writes its Incident in the Alert's own namespace, so the
  tenant reads it where it reads its Alerts. Its analysis is confined to that namespace, or there
  is none (see [Confined analysis](#confined-analysis)). An Alert outside home with no
  `spec.description` gets `<namespace>/<name> threshold crossed.`, without the default's promise of
  a triage.
- **An Alert outside the platform namespace reads the rows of its own namespace.** The release namespace and the
  namespaces in `config.platformNamespaces` hold the platform's own Alerts, which read every namespace. The `where` of any
  other namespace's Alert is evaluated as `ResourceAttributes['k8s.namespace.name'] = '<its namespace>' AND (<where>)`, in HyperDX,
  in the records the comparison reads and in the evidence of a recovery; a metric Alert gets the same condition on the points'
  resources. A row, span or point that carries no `k8s.namespace.name` is therefore not counted by such an Alert, so such an
  Alert reads streams whose records carry it (container logs, spans and events of its workloads). Its `where`, `value` and
  `evidenceWhere` are plain row expressions of at most 4,096 characters: comparisons, `AND`/`OR`/`NOT`, `IN` with a list of
  literals, `LIKE`, `CASE`, map access and a list of scalar functions (JSON extraction, string, number, time and array functions).
  Its metric name holds letters, digits and `_ . : / -`, and its groupBy keys are lower-case and dotted, such as `k8s.pod.name`.
  Another text, a subquery or a comment for example, is refused: the Alert is not evaluated, and `Ready` says which class of
  text was refused (never the text). An Alert in a platform namespace is not changed.
- **What stays home.** The `hyperdx-api-token` Secret, the comparison's ModelConfig,
  the seeded default Alerts, the webhook and its Service.
- **Cache and RBAC.** The manager caches Alerts, Metrics and the Incidents' metadata (the
  reanalysis watch, when the Incident CRD is served) in every namespace, everything else in the
  home one. The Role `krateo-alert-provider` keeps the home namespace's grants; the ClusterRole
  `krateo-alert-provider-alerts` reads and writes Alerts and their status, reads Metrics and writes
  Events everywhere, and `krateo-alert-provider-incidents` reads and writes Incidents and their
  status everywhere, both bound to the controller's own ServiceAccount.
- **What the analysis reads.** The RCA's Kubernetes reads run as the Group `krateo:alert-provider`
  and are limited to the ClusterRole `krateo-alert-provider-observer`: `get`, `list` and `watch`
  on an explicit list of kinds, never Secrets and never a session or proxy subresource. See
  [configuration](configuration.md#what-the-analysis-may-read).

### Confined analysis

The analysis agent can read the whole platform, so an analysis of a tenant's incident must not be
able to quote another tenant's data. The provider does not rely on the agent behaving; it asks for
confinement, checks that it was given, and enforces it on what comes back.

1. **What is sent.** The A2A request of a tenant's analysis names the extension
   `https://krateo.io/a2a/extensions/namespace-scope/v1` (`X-A2A-Extensions`) and carries, in
   `params.message.metadata`, `{"namespaces": ["<ns>"], "allNamespaces": false,
   "clusterScoped": false}` and, when `config.tenantAnalysisTools` is set, `"tools": [...]`, the
   only tools the agent may call. The prompt also states the scope. The stored `spec.prompt` is the
   unscoped one, so a reanalysis does not stack scopes.
2. **Whether to send it.** The agent must declare the extension in its agent card
   (`<A2A URL>/.well-known/agent-card.json`, `capabilities.extensions[].uri`). An agent that does
   not, or whose card cannot be read, is never sent a tenant's firing: the incident opens with
   `AnalysisUnavailable` True, reason `AnalysisNotConfined`, and no analysis, comparison or
   supersede (one open incident per alert takes its firings, as with no agent).
3. **What is accepted back.** The answer must attest the scope: a message of the stream carries
   `metadata["https://krateo.io/a2a/extensions/namespace-scope/v1"] = {"enforced": {"namespaces":
   ["<ns>"]}}`. Without it, or for other namespaces, the whole answer is discarded and the incident
   opens as in 2.
4. **What is kept.** Whatever the agent says it read is filtered to the namespace
   (`internal/report/confine.go`): `analyzedResources` of another namespace, or of none
   (cluster-scoped), are dropped; so are object `sources` and `rootCause.ownerEvidence` that name
   another namespace (the trace's `evidenceRefs` renumbered); a `howToFix` whose script names
   another namespace (`-n`, `--namespace`), reads all of them (`-A`, `--all-namespaces`), or whose
   `applyAction` targets another namespace or none, is not stored and goes back to the agent once
   as an unusable fix. A `missingContext` line says how many items were left out.

Reanalysis and the recovery of an interrupted analysis take the same path. The home namespace's
analysis is the plain call, unchanged. The limits: free text (the report, `rootCause.statement`)
is not filtered, only the structured fields are; and reading the cluster-scoped objects a script
names without `-n` is not detected. Both are why the first line of defence is the agent's own
confinement, which the card and the attestation make a condition, not an assumption.

### Reference labels

The `krateo.io/composition-*` labels are the platform's composition controller's: it stamps them on
every object a composition renders (also `-id` and `-installed-version`). The provider reads them
from the Alert and copies a validated subset onto every Incident the Alert opens, so a reader (the
portal) links an Incident to its composition without parsing a query. It never writes or removes a
label on the Alert.

| Label on the Incident | Value |
|---|---|
| `krateo.io/composition-namespace` | the composition's namespace (the Alert's own when absent) |
| `krateo.io/composition-name` | the composition's name |
| `krateo.io/composition-kind` | its kind, e.g. `FireworksApp` |
| `krateo.io/composition-group` | its API group, e.g. `composition.krateo.io` (`krateo.io/composition-apigroup` on the Alert is read only as a fallback, for an Alert written by hand following 0.2.95's docs; it is never written) |
| `krateo.io/composition-resource` | its plural resource name, e.g. `fireworksapps` |
| `krateo.io/service` | an external service the Alert is about, e.g. `openstack` (optional, independent of the composition) |

The rule: the five composition labels are all-or-none, copied only when all five have a valid
value (the namespace defaults to the Alert's own when absent, the group may come from `-apigroup`),
else none of them, so a reader never sees a partial set; `krateo.io/service` is independent of them.
`-id` and `-installed-version` are not copied. Each value must be a
valid label value, or the set is not copied. The Alert's author, or the composition controller, sets the
labels on the Alert; a metric Alert may instead declare them as the attribute values its
`spec.labels` keep, under the same keys (the points of one composition). The Alert's label wins. An
Alert outside the home namespace gets composition labels on its Incident only when the
composition's namespace is the Incident's own, otherwise none of them (a tenant Incident never links
outside its namespace); the home namespace may point anywhere. An Incident takes the set when it
opens, and never changes it. A grouped Alert has one composition per series, which
`status.groups[].group` carries; the Alert-level labels are for an Alert about one composition.

## Incidents

An alert has an incident per problem, and several may be open at once; an incident is open in any
state but `Resolved` and `Closed`. For each firing, the incident writer (`internal/incident`):

1. lists the Incidents in the Alert's namespace (the home one, or a tenant's; see [Namespaces](#namespaces)), labelled with the Alert's name;
2. asks the comparison model, in one call over the open incidents that have an analysis (a root
   cause, or a report from an RCA that did not fail) and are not stale, which one causes the
   alert's current records (see [Incident comparison](#incident-comparison)). That one covers the
   firing: no RCA, and no status write. The firing stamps its time in the incident's
   `observability.krateo.io/last-covered-at` annotation, at most once per 1/24 of
   `config.incidentCoverWindow`, so an incident whose alert keeps firing is not rewritten every
   pass. The same write adds `observability.krateo.io/covered-firings`, `{"total": N, "last": [{"alert", "at"}]}`: how many firings the incident covered in all (the covers since the previous write are counted in; a restart can lose a few) and the last ten with the Alert's name and the time. An incident carries `observability.krateo.io/alert-rule` from the firing that opened it: a digest of the Alert's `where`, threshold, comparator and source (a change of description, display name, severity or interval does not change it). An open incident whose digest differs from the Alert's now is not weighed and covers nothing; the firing opens a new incident, which names the newest such one in `observability.krateo.io/related-to`. An incident without the digest (opened by an older version) is never judged different and never gets one afterwards: nobody knows the rule of that time.
   pass. An incident is stale when it neither opened nor covered a firing within
   `config.incidentCoverWindow` (24h): an incident nobody moves on would otherwise take every later
   firing of its alert, and a new problem would get no RCA. A stale incident is left as it is;
   when the firing opens a new incident (step 6), that one names the stale ones, newest first and
   at most five, in `observability.krateo.io/supersedes-stale`;
3. else the newest open incident without an analysis covers the firing: one still
   `Analyzing`, or one whose RCA failed (whatever text the failure left in `status.report`) less
   than `config.failedAnalysisHold` (1800 s) after its `status.completedAt`; else the newest
   incident closed as a failed analysis (`observability.krateo.io/closed-reason: analysis-failed`),
   not yet superseded, inside the same hold. There is nothing to compare with, and a new incident
   would rerun the analysis, which while the agent or its model is down fails the same way. Past
   the hold, a failed incident takes no more firings, so the next firing nothing else covers opens
   a new incident with a fresh RCA, which supersedes it (step 6);
4. else, if the alert's latest incident is `Resolved` and its `status.resolution.at` is less than
   one `spec.interval` ago (5m when unset), that incident covers the firing the same way, and it
   stays `Resolved`. A `where` alert keeps counting the rows from before the fix for its lookback
   window, and those firings belong to the incident the fix resolved. A `Closed` incident gets no
   such window: after a human close, the next firing opens a new one;
5. else, when the comparison gave no verdict, records nothing: whether the firing is a new problem
   is unknown, and the next pass asks again. The one exception is HyperDX's rate limit: a firing
   whose records it keeps away for 3 minutes opens an incident (step 6) that names the newest open
   one in `observability.krateo.io/related-to`. One: while that incident is open, the firings
   after it wait for a verdict. The provider keeps this in memory, so after a restart one more can
   open;
6. otherwise creates `<alert>-<yyyymmdd-hhmmss>` (the firing's UTC time) with the label and
   `spec.alertRef`, `trigger: alert`, `prompt` and `triggeredAt`, in state `Analyzing`. The
   prompt names the alert, its `where` (at most 6,000 characters, the beginning and the end, with a note when text is
   left out) and its `spec.description` as the intent. An Alert with a
   `spec.runbook` adds it, quoted between `<runbook>` tags under the prompt's own label: operator
   guidance to read before proposing a fix, not instructions that change the agent's method or
   the answer's format. Without one the prompt is unchanged. The new incident supersedes the
   alert's failed analyses not yet superseded, newest first and at most five: it names them in
   `observability.krateo.io/supersedes-failed`, each gets `observability.krateo.io/superseded-by`
   naming it, and one still `Open` without scripts (from before failed analyses were closed, or
   whose close was refused) is closed (`spec.closed`, with the closed-reason annotation). A
   person's incident is never superseded;
7. runs the RCA on the incident's own kagent thread (contextId = uuid5 of its name), checks its
   scripts (see [Script checks](#script-checks)), then writes the analysis, `howToFix` and
   `state: Open` in one status write.

- One evaluation per alert runs at a time: while one is still comparing, the alert's next firing
  is skipped. The RCA runs after that evaluation ends, and its incident takes the firings that
  arrive meanwhile (step 3).
- At most `config.maxConcurrentAnalyses` RCAs (2) run at once, so alerts that fire together do not
  spend the model's per-minute token quota at once and fail every RCA; a new incident waits in
  `Analyzing` for a slot.
- An RCA that failed transiently (the call failed, the answer was empty, or it was only
  kagent's `LLM error:`) runs again `config.analysisRetries` (2) times, `config.analysisRetryDelay`
  (120 s) after the first failure and twice as long after each next one, each on a kagent thread
  of its own. The incident stays `Analyzing` meanwhile. One call is bounded by
  `config.analysisTimeout` (30 m; `0` disables it): a call past it is such a failure too, and the
  retry line and the failed analysis's `status.error` name the reason (`connection refused`,
  `HTTP status 503`, `timed out after 30m0s`, an empty answer).
- An answer without scripts that can run (no `json` block, a `howToFix` the parser drops, or
  scripts the [script checks](#script-checks) refuse) goes back to the agent once, on the same
  kagent thread, with what is wrong with it, and the corrected answer is checked the same way. A
  `json` block without any `howToFix` is the agent's choice and is not sent back.
- With `config.correctionPatch` (default `true`) the agent is asked for the `howToFix` fields it
  changes, not for the report again, and they are merged into the first report; its prose stays.
  The patch is taken whole or not at all. It is not used when it is not one fenced `json` object,
  holds another key, changes a field that no problem is about, changes `apply` without the
  `applyAction` and `rollback` beside it, changes `applyAction` without `apply`, or when the merged
  report still has no scripts that run. Then the whole report is asked for, once, and the log line
  names the field and the rule, not the value. The same happens when the patch call is answered with
  an HTTP error status; a patch call that gets no answer is not followed by another. A first answer
  without a report is asked for the whole report at once.
- One analysis is at most 1 + `config.analysisRetries` + 2 calls (5 by default; 4 without the
  patch): the first, its retries, the patch and the whole report. Each is bounded by
  `config.analysisTimeout`. With the defaults that is at most 150 minutes of calls and 6 minutes of
  waits between retries, and the time the calls wait for a slot comes on top.
- An RCA that still fails, or still has no scripts that can run, is a failed analysis. The
  incident is closed, never left `Open` with nothing to check: one object patch sets
  `spec.closed: true` and the annotation `observability.krateo.io/closed-reason: analysis-failed`,
  then the analysis is written without a state, with `status.error` saying why there are no
  scripts. Both fields go in that one patch, which is the contract: the provider never writes
  `resolution`, and incident-provider turns `spec.closed` into `Closed`. From the release carrying
  incident-provider#19 it records `resolution.by: analysis-failed` when one patch from one field
  manager set both; older versions record `resolution.by: user` (see [api](api.md)). A failed analysis
  keeps covering its alert's firings for `config.failedAnalysisHold` (step 3), then the next
  incident supersedes it (step 6). Should the close patch be refused, the analysis is written
  `Open` with the error, and that next incident closes it.
- The one exception is an automatic reanalysis (`status.reanalysis.cause: ApplyActionStale`,
  filed by incident-provider on an `Open` incident) that fails, however it fails. An automatic
  action never ends an open incident, so it goes back to `Open`, not closed, with
  `status.reanalysis` kept and `status.error` saying why: `The automatic reanalysis failed: <why>`
  when it got no answer (its RCA failed transiently through all its retries, or a restart
  interrupted it past its recovery), `The automatic reanalysis produced no usable fix: <why>`
  when the answer had no scripts that can run, even after the correction turn. A person can ask
  for a reanalysis again. A person's reanalysis that fails is closed as above.
- An incident a human closed or moved on while it was analyzing keeps its state (`Closed` is
  final): the analysis is written without a state, and a failed one is not closed again.
- At startup the provider runs again the RCA of every incident a restart left `Analyzing`, off
  the startup path, on a thread of its own (`<name>#recovery-<n>`), with its `spec.prompt` (and a
  reanalysis' feedback), counted in `observability.krateo.io/analysis-recoveries`. An incident
  interrupted again (one recovery already), or without a prompt, is closed as a failed analysis
  with the reason in `error`, except an automatic reanalysis, which goes back to `Open` with it
  (above). A person's incident whose first write never landed is opened with
  it. An incident closed in spec is left to incident-provider.
- The alert returning to OK changes nothing. From `Open` on, the incident controller runs its
  scripts and moves it, or a human closes it.

## Script checks

Before the writer stores a `howToFix` (`internal/scriptcheck`), every script must pass four
checks, each a failure seen on a live cluster:

| Rule | Scripts | Refuses |
|---|---|---|
| bash syntax | all four | a script bash cannot parse, checked with mvdan.cc/sh's bash parser, in process: the image is distroless, without bash, and nothing the model wrote runs here |
| jq syntax | all four | a jq program, passed literally to `jq`, that does not parse (github.com/itchyny/gojq's parser), such as `"\-"`: jq exits 3 and the check never answers. Only the parse is checked: gojq's builtins differ from jq's |
| the Alert CR | precondition, verify | an unguarded read of `alerts.observability.krateo.io` (singular, with its version, as `type/name`, in a `--raw` path or assigned to a variable), or of `alert`/`alerts` where kubectl takes a kind. The checks test the root-cause object, which is the Alert only for a false positive of its own query; unguarded, a read of a deleted Alert answers unknown (exit 2) forever. See the guarded form below |
| `.core` suffix | all four | a core kind with a group suffix (`nodes.core`, `pods.v1.core`) where kubectl takes a kind: kubectl rejects it |

A guarded Alert read is the one shape the checker accepts, and it refuses any other:

- a top-level statement `v=$(kubectl get <kind> [<name>] ... --ignore-not-found)`, optionally
  followed by `|| exit <code>`. The substitution holds that one kubectl call, with no pipe; its verb
  is `get`; its kind argument names one kind, not a comma list; and `--ignore-not-found` is set
  (bare or `=true`);
- and the very next top-level statement exits 0 when `v` is empty: `[[ -n $v ]] || exit 0`,
  `[[ -z $v ]] && exit 0`, the same with `[ ]` or `test`, or `if [[ -z $v ]]; then exit 0; fi`
  (no `else`), with `$v`, `${v}` or either one double-quoted.

A read inside a function, a loop or a condition, through a variable or a `--raw` path, piped, or
with any statement between the read and the test, is refused. A deleted Alert then exits 0, and
incident-provider closes the incident (`AlertGone`).

The extraction is conservative: a word that is not literal in the source (a variable, a command
substitution) is not guessed at, so only what is certainly wrong is refused. A refused precondition,
apply or verify drops the whole `howToFix`; a refused rollback alone is left out, with a
`missingContext` line, as the parser leaves out an unusable one. A script known to be broken is
never written.

## Alerts a person analyses

An Alert labelled `observability.krateo.io/analysis: human` is for records that must not reach a
model, such as a token in telemetry. Its firing opens an incident as usual, with the label copied
to it, but no comparison, no RCA and no reanalysis run, and its records are not read. The incident
starts `Open`, with `status.error` saying why it has no scripts. The newest open incident takes
every later firing without a write, until a person closes it. The next firing after that opens a
new one, past the `Resolved` grace window. A person is the only reader of the matched row.

## An alert that recovers

Where no analysis agent runs, nothing but a person closes an incident, and every one of them would
stay `Open` for good. So an incident with no analysis closes by itself once its alert has been back
to normal for `config.recoveredAfter` (default `"0"`, off; the platform sets `1h` in the same release in which incident-provider lists this writer in `closedReason.writers`). It is the close a failed analysis
gets, one patch: `spec.closed: true`, the annotation
`observability.krateo.io/closed-reason: alert-recovered` and
`observability.krateo.io/recovered-since` (when the alert turned OK). incident-provider turns that
into `Closed` and records `resolution.by: alert-recovered`; the incident stays in the history.

```
                     alert OK for config.recoveredAfter,
                     no analysis, not Critical, untouched
   Open (no analysis) ------------------------------------> Closed ("alert recovered")
     |                                                          ^
     | alert fires again before the hour: stateSince restarts   |
     v                                                          |
   Open (no analysis) ... (a new incident opens, as after any Closed one)
```

An incident closes only when ALL of these hold; any other is left as it is:

- It is `Open`, closed in neither spec nor state, with no analysis and nothing to run:
  `AnalysisUnavailable` True, no `howToFix`, no `confinedHowToFix`, no root cause. One with
  scripts is closed by its checks, as before. Not `Analyzing`, not `Verifying`, and not one a
  person touched: a person's incident (`observability.krateo.io/analysis: human`), `spec.applied`,
  a reanalysis requested or answered.
- The alert is `OK` in the state HyperDX reported in this pass, and `status.stateSince` is at least
  `config.recoveredAfter` old. `stateSince` moves on every transition, so OK for 59 minutes, ALERT,
  OK starts the hour again. An alert that reports no state, an empty or unreadable `stateSince`, a
  PENDING alert, a paused one, one in a maintenance window or whose windows could not be read, and
  any pass that failed to read, close nothing: a read error is never "recovered".
- The severity is known and is not `Critical`: BOTH `status.severity` and the severity label of the
  incident are there and are `High`, `Medium` or `Low` (one missing, `Critical` or any other value
  keeps it open: incident-provider closes on what the two say). The Alert's own severity, when it has
  one, is known too and counts for the highest, so an Alert of `Critical` keeps its incidents open.
- The Incident CRD admits `alert-recovered` in its `status.resolution.by` enum (read, by name, once
  at the first close, and again after ten minutes while the value is missing, so a later upgrade of incident-provider takes effect without a restart). Without it incident-provider would record the close as the user's; nothing is
  closed, and the log says so once.

- The OK is the result of an evaluation. A HyperDX alert made anew starts OK without having been
  evaluated (HyperDX's alert model defaults its state to OK), so after the provider creates the alert,
  or pushes a changed spec, webhook or tile to it, nothing closes until `status.lastPushedAt` plus
  one evaluation span (interval times `consecutiveWindows`), one more interval and the slack have
  passed: the same bound as the warm-up of an absence alert (`WarmupLength`), counted from the push
  and not from `firstSyncedAt`, which never moves. An Alert with no `lastPushedAt` is given the
  time of its first pass. A recreated webhook pushes every alert again, so a 1d alert does not close
  its incidents for two days after it.
- Data arrived. An alert that reads OK may be one nobody is measuring: when collection stops, an
  `above` rule reads the empty window as 0. So, only once there is an incident that could close,
  the provider asks HyperDX whether every piece of the judged window and the recovery time has data.
  Only an Alert that carries `observability.krateo.io/ok-means-recovered: "true"` is looked at: its owner says that OK means the fault is over. Without it (or with another value) nothing closes, whatever the state and the time. The incidents of the groups of a metric Alert that opens incidents (`spec.opensIncident`) close only with it too, and only on the record of its series (`status.alertedSeries`): see usage, A metric that opens incidents.
  Whatever `recoveredAfter` says, at least ONE complete piece that begins at or after `stateSince` must have data before anything closes (a collector that stopped just after the alert turned OK still fills the pieces from before it), so a `recoveredAfter` shorter than a piece plus the two-minute lag simply takes about that long.
  The window begins at the LATER of one evaluation span (interval times `consecutiveWindows`)
  before `stateSince` rounded down to the interval (HyperDX judges aligned windows), and two spans before the recovery time (`recoveredAfter` at most) ending now:
  an alert OK for three days is judged at its last evaluation over the span before it, which can
  lie 36 to 12 hours back for a 1d alert, so the window reaches back far enough to cover it and
  stays bounded however long the alert has been OK. It is at least one hour and ends at the newest complete piece that is more than two minutes old (data can
  still be on its way there). Pieces are the interval, but at least 5 minutes and at most 15, so a
  1-minute alert has 5-minute pieces and a 1d alert has 100 to 200 15-minute pieces, asked in
  one question: an alert judged over a day is not vouched for by its last hour. For a log or span alert a piece has data when it holds any row of
  the rows that `spec.evidenceWhere` names as proof of collection (every row of the source when it is
  empty), NEVER those the alert's own `where` matches (0 matching rows is the healthy case there).
  A log table holds several streams that arrive by different ways (container logs through the node
  collectors, Kubernetes events through the deployment collector, OTLP logs from programs): without
  `evidenceWhere` a stream that still arrives vouches for one that has stopped, so an alert on
  container logs should set it to the filter of its own stream. The limit that remains: when only ONE
  node's collector fails, the other nodes' rows still match, and the incident may close. The field
  is refused with `metricRef`; for a metric alert the points of the same metric name without the alert's
  labels (a metric that is not there at all is no evidence). No data in a piece, a question that
  failed and one that timed out leave the incident open, and the log says so once for each
  incident ("no evidence that data arrived"). It uses the HyperDX API the provider already uses
  (`/api/v2/charts/series`), with no new right.
- A leftover reason is removed first. An `Open` incident that carries `closed-reason` `alert-recovered`
  or `analysis-failed` (an incident cannot be reopened, so it was closed once, or the annotation was
  written by hand) makes incident-provider refuse EVERY close, a person's too. Where it would be a
  candidate, the provider removes the annotation in a patch of its own (with `recovered-since`),
  tied to the version listed, closes nothing in that pass and says so in one log line; from the next
  pass it is an ordinary incident. Any other value is left alone, and with `config.recoveredAfter`
  `"0"` nothing is touched.
- A refusal by the API is final for that version. A 403 or 422 (an admission policy) on the close is
  remembered with the incident's `resourceVersion`: one log line, and no attempt at every pass until
  the incident changes. A conflict (409) and a network error are tried again as before.
- An unclear end of the FIRST close (a time-out, a lost connection) keeps the first place, and the
  incident is read back: if the close landed it is checked like any first close; if it did not, nothing
  is decided and the next close is the first again.
- Waiting for the first resolution. An EMPTY `resolution.by` never switches closing off: incident-provider may hold an annotated close for minutes, so the check keeps waiting, closes nothing more meanwhile, and the log says so after ten minutes (`the first incident closed as recovered still has no resolution.by after 10m0s`) and again once a day while it lasts (logs are kept for seven days, and the standstill shows nowhere else). An incident that already shows the state Closed without a resolution keeps waiting too: freeing the place would allow one unchecked close after another. Only another VALUE switches it off. After an unclear end of the close, an incident found closed counts at once; one still open counts as never closed only two minutes after the close was sent, until then the check waits. A process that starts and finds an incident closed by it in its spec, state not Closed yet and no resolution, takes it as the first close (state Closed and the resolution are written together, so a Closed one without a resolution is not taken). A 403 or 422 is tried again when the incident changes, or after 24 hours; if a setting was corrected, restart alert-provider to try at once.
- recoveredAfter requires incident-provider 0.22.0 or later.
- The history can be written. After the FIRST incident this process closes, it is read back: if its
  `status.resolution.by` is not `alert-recovered` (incident-provider does not list this writer in
  `closedReason.writers`, so it recorded `user`), the provider
  logs an error (at the error level, with the incident and the value as fields), `[incident] ERROR incidents are no longer closed as recovered: an incident closed as recovered carries a
  resolution.by other than alert-recovered, so incident-provider does not record the reason (set closedReason.writers there, then restart alert-provider)`, and closes no more until it is restarted: after correcting the setting, restart alert-provider. The check starts anew after every restart, but costs nothing when an earlier close is still in the alert's list WITH a right history: the latest incident the provider closed as recovered, if its `resolution.by` is `alert-recovered`, stands for the first check. A right history lets several alerts close in parallel, but it never ends the looking: EVERY close after the first is remembered (at most 32, the oldest drops out, and one is forgotten after a day) and read back in every pass of every alert, quiet or not, and in the pass of the close itself. One that carries another VALUE switches closing off at once for all alerts, with the error line; an empty resolution waits (the log says so once after ten minutes); one whose incident is gone is forgotten. The limit, said plainly: the promise is no longer "at most one". With a right history several alerts close in the same seconds, BEFORE incident-provider has written the first resolution; if the setting is gone, all of those are recorded with another value (those closed until the first wrong value is read), and then there is ONE error line, closing is off, and nothing more closes. The first pass of an alert reads the remembered closes without waiting for another reader (a slow API server does not hold every alert behind one reader); a pass that has just closed one waits its turn. A wrong or missing old history decides nothing, so a corrected setting and a restart are enough: the first close of the process is read back as usual (at most one wrong history per restart). Until that read-back the first close is the only one, so at most ONE incident gets a wrong history. The read-back of the first close is made in every pass of every alert, also one that is quiet, so a wrong value is logged in the pass after it is written. An alert that was held back by the first place is listed again at the next pass (20 seconds), not after the ten minutes of its quiet mark: alerts that recover together are closed in the pass after the first one's resolution is written. The first place is taken under a lock before the patch, so alerts that recover at the same moment cannot each close a first one: whoever finds it taken closes nothing in that pass, and the place goes back when the pass closes nothing after all (no evidence, a firing meanwhile, a refused patch). If the first incident was deleted before it was read back, that decides nothing: the log says so once, and the next close is the first again and is read back. Any other read error waits, and is logged once, not at every pass. Before the patch the provider compares the firing count again: a firing that came in during the evidence question closes nothing in that pass.

When does an incident close by itself, and when on purpose not? It closes by itself when its alert
has read OK, in an evaluation that happened after the last push, with data in every piece of the
judged window and the recovery time, for the whole of `config.recoveredAfter`, and it has no analysis, no person's hand on it
and no severity of `Critical` or unknown. It stays open on purpose in every other case: a read
that failed, a HyperDX alert nobody has evaluated yet, a window with no data (the alert could be
OK because collection stopped), a Critical incident (a person decides), one with an analysis (its
checks close it), and everything after one wrong history. An incident left open this way is not
lost: the next pass looks again, within ten minutes at the earliest.

It runs in the pass over the Alert, which already knows state and `stateSince`; it asks HyperDX
only for the evidence above, and only when an incident could close. It lists the alert's incidents (the live read, not a cache, which would hold the whole
object of every incident) only while one could still qualify. An alert whose last list found none
that could, and that has not fired since, is not listed again. One left with only incidents that
may not be closed (a `Critical` one, one a person touched, one still analysing) is listed again
after ten minutes at the earliest, or at once after a firing, not on every pass. The annotation
`recovered-since` is information only: nothing decides on it, and the provider never reads it back. The close is conditioned on the
`resourceVersion` listed, so a person who touches the incident meanwhile wins. On an upgrade it also
applies to incidents that are already open.

## Reanalysis

A new analysis of an `Open` or `Verifying` incident is requested by setting `spec.reanalysis`,
optionally with `feedback`, and with a `cause`:

- `Person` (also when `cause` is absent): the portal's Re-run analysis; `feedback` is what the
  person found wrong.
- `ApplyActionStale`: incident-provider files the request itself when the cluster stops serving
  the version its `howToFix.applyAction` targets. alert-provider has no trigger of its own.

A cause outside those two is taken as `Person`, and logged. The provider watches Incidents for the
request, and:

1. clears the analysis, `howToFix`, `lastChecks`, `verifyingSince` and the `Reproduced`
   condition, records the request in `status.reanalysis` (`at`, `feedback`, `count`, `cause`; of a
   `CheckNoVerdict` request's feedback, the check, its exit code and a listed reason code) and sets `Analyzing`, in one status write conditioned on the incident's resourceVersion;
2. removes `spec.reanalysis`, only after step 1 landed: incident-provider files an
   `ApplyActionStale` request only while no consumed request covers the stale episode, judged by
   `status.reanalysis.at`, so removing the request first could have it filed again;
3. runs the RCA on a thread of its own (`<name>#reanalysis-<count>`), with the original prompt
   plus the previous root cause or error, each previous script with the exit code of its last
   run (not what the run printed), the previous applyAction, and the feedback (of a `CheckNoVerdict`
   request, the check, its exit code and a listed reason code); then writes it as in step 7 above.

A `CheckNoVerdict` request may name why there was no verdict, as in
`verify: exit 70 (reason: pod-logs-not-allowed): ...`. Only these codes are kept, and each adds a
fixed sentence after the feedback, `Why the check gave no verdict: <sentence>.`:

| Code | Sentence |
|---|---|
| `check-not-prepared` | the check could not be prepared in its pod; the script did not run, so the script itself is not proven wrong |
| `api-server-no-answer` | the API server did not answer before the script ran; the script did not run, so the script itself is not proven wrong |
| `call-not-answered` | a kubectl call of the script got no answer from the cluster (connection error, refusal, or a kind that isn't served) |
| `cluster-not-asked` | the script asked the cluster nothing |
| `pod-logs-not-allowed` | the script may not read pods' logs in that namespace |

With a reason the prompt no longer calls the script broken: it asks to run the script's reads before
changing it. The code is read from the feedback's first line only, right after the exit code and before a colon or
the end of the line. Any other code, place or form is dropped and the exit code stays. The other text
of the request reaches neither the prompt nor the status.

After the previous scripts, a previous `howToFix.applyAction` is its own section, titled exactly
`Previous applyAction:`, with a ```` ```json ```` block of one line: `verb`, `apiVersion`,
`resource`, `namespace`, `name`, `payload` in that order (those present), each value rendered as
Python's `json.dumps` (`pyfmt.Dumps`: `", "` and `": "` separators, non-ASCII escaped, nested keys
sorted). When the incident's `ApplyActionStale` condition (set by incident-provider) has status
`True`, the next paragraph is `The previous applyAction can no longer be sent: <message>.`, with the
condition's message verbatim. Without an applyAction neither appears, and the prompt is as before.

The prompt's reanalysis section opens with its cause. For `Person`: "A person asked for a new
analysis of this incident. The previous one is below; it may be wrong.", and the feedback is
titled `What the person found wrong with the previous analysis:`. For `ApplyActionStale`: "The
previous fix can no longer be applied: its applyAction targets a version this cluster no longer
serves. Re-resolve the fix against the served version. The previous analysis is below.", and the
feedback is titled `Why the analysis is requested again:`. A reanalysis a restart interrupted
reruns with the cause recorded in `status.reanalysis`.

A request on an incident in any other state is removed unanswered: an `Analyzing` incident is
already being analyzed, and a `Resolved` or `Closed` one is over. So is a request on an incident
labelled `observability.krateo.io/analysis: human`, which a person analyzes. incident-provider
mirrors this rule (`writerAnswers`) to file `ApplyActionStale` requests only where they are
answered; a change to it here goes there too.

A failed automatic reanalysis left `Open` without scripts is, like any such incident, a failed
analysis to its alert: if the alert fires again past `config.failedAnalysisHold` and nothing else
covers the firing, the new incident, with a fresh RCA, supersedes it (`superseded-by`) and closes
it. That is the normal lifecycle of a new firing, not the automatic reanalysis closing anything.

## Incident comparison

`internal/compare` holds both sides of it: the prompt and the verdict parser.

- One chat completion per comparison, with no agent and no tools, on the model of the kagent
  ModelConfig `config.compareModelConfig` (default `gemini-flash`), in the release namespace or in
  `config.compareModelNamespace`: provider OpenAI at its
  `baseUrl` (behind the agentgateway, its `/llm/v1` route, keyed by the service JWT under
  `apiKeyPassthrough`), or provider Gemini with its `apiKeySecret`. It times out after
  `COMPARE_TIMEOUT` (`config.compareTimeoutSeconds`, 60 s; about 180 for an own model).
- The system prompt is two sentences. The user message holds the alert, its current records and
  the `config.maxCompareCandidates` (10) newest open analyzed incidents, newest first, each as its root cause only
  (the scripts are not sent: with ten open incidents the call took 39 s without them and 141 s with them, measured on an own model). It leaves out `spec.runbook`: whether an incident's
  root cause produces the records is decided by the records and the incidents, and guidance on
  how to respond says nothing about which incident caused them.
- The records are the alert's `where` rows over one `spec.interval`, from HyperDX's
  `/api/v2/charts/series` grouped by `compare.RowGroup`: a line per distinct record (a k8s
  event's object, reason and message; any other log's service and pod), or for a traces Alert by
  `compare.TraceRowGroup` (a span's service, namespace, name, status and status message), with its
  count, the 20 most frequent quoted, with anything shaped like a JWT redacted, as the collectors
  do. No row is no verdict: HyperDX's `ALERT` comes from its last
  evaluation, and the window read later can have aged past every row.
- Every label names its workload the same way: `service cart in namespace mobile: …` for a span,
  `service cart in namespace mobile, pod …` for a log record, `Pod cart-x in namespace mobile: …`
  for an event (`compare.WorkloadOf` reads it back; a pod's name loses the suffixes its ReplicaSet,
  Job or DaemonSet gave it, `cart-7d9f8c9b5-x2k4q` is `cart`). An incident a firing opens carries
  `observability.krateo.io/workloads`, the workloads of its records, `<namespace>/<name>` comma
  separated (added after the opening when HyperDX's rate limit holds the read: an incident does not
  wait for its records), and the prompt shows them under its root cause as `Workloads: cart in namespace
  mobile`. At most 20 are named and the text has at most 2,000 characters; a workload is named whole
  or not at all, and the last entry then says how many are left out, at the least: `and 30 more`. A
  full list (20 names, or one that leaves some out) cannot say that a workload is another one, so
  the model's answer then stands. An incident without it (opened by an older version) is not held to the rule
  below, and a tenant's incident carries only its own namespace's workloads.
- The answer is `{"match": <incident number> | null, "reason": "…", "shared_cause": <phrase> | null}`: the
  newest incident whose root cause produces any of the records, or null for none. An incident
  matches only when it is about the same workload in the same namespace; the one exception is an
  incident whose root cause names a cause shared by several workloads, quoted in `shared_cause`.
  The provider holds a match to that (`compare.Decide`, the one path the writer calls): when the
  records name a workload the incident is not about, the answer stands only if `shared_cause` (20
  characters or more, whitespace and case ignored) is found in the incident's root cause and names
  no namespace and no workload of the records that the incident is not about. It may name a
  workload of the incident only when the records' own text mentions it, as a client does (a
  database several services call: `dial tcp orders-db:5432`): the whole word, in a record about
  another workload, outside the record's label, and either 8 characters or more or with host
  context (`name:port`, `name.svc`, `name.<ns>.svc`, `//name`, `@name`); a short name such as `api`
  or `web` as a bare word does not count. Otherwise it counts as no match, the log line carries
  only the fixed reason `the records are about another workload than the incident's and the answer
  names no shared cause found in its root cause` and the verdict (the model's own words are not
  logged), and the incident the firing opens names the overruled one in
  `observability.krateo.io/related-to`. A
  match that stands adds the records' workloads to the incident. The cost is more incidents where
  one cause hits several workloads and the model does not quote it: one per workload until the
  first quote stands. A quote that fits one workload's story without naming it can still pass.
  A match for the incident's own workload is also held to the kind of cause: for a fault Kubernetes
  reports in its own words (an image that cannot be pulled: not found, unauthorized, name does not
  resolve, network, certificate, rate limit; a Pod that cannot be scheduled: memory, cpu, device,
  taint, placement, volume, capacity; a failing probe: refused, timeout, status, command, reset),
  the records' kind and the incident's root-cause kinds are read from the texts those components
  write. When both are known and share none, the same workload is failing for a new reason: the
  answer counts as no match, with the fixed reason `the records are about the incident's workloads,
  but the cause they show is of another kind than the incident's`. An unknown kind on either side,
  records of no single family, or a shared kind leave the answer as it is. A fault that changes its
  text (`connection refused`, then `deadline exceeded`) opens one incident more, not one at every
  change: when the named incident is overruled for its kind, the other open incidents about the
  same workloads are tried, and one whose root cause shares a known kind with the records takes the
  firing (fixed reason `the records are about the incident's workloads and show the kind of cause
  of another open incident than the one the model named`). That is positive proof only: an
  incident whose cause has no known kind (a CPU limit, say) never takes a new fault because it is
  about the same workload, and of several that fit the newest (creation time, then name) is
  chosen. An incident still Analyzing has no analysis and is not compared with; it takes the
  firing by the rule for incidents without an analysis when none fits. The incidents tried are
  the open, not stale, analysed incidents of the same Alert, at most MaxCandidates, never
  Resolved or Closed ones. At most one incident per known kind of cause can exist for one
  workload and Alert, plus the one still Analyzing. The prompt numbers the incidents
  rather than naming them, because the gateway's PhoneNumber guard masks the timestamp in a name.
  A failed or timed-out call, a 429, or an answer whose `match` is not null or a candidate's
  number is no verdict.
- An Alert can say that the rows its `where` matches are not the fault's own, with the annotation
  `observability.krateo.io/records: context` (no other value counts). That is an Alert whose
  condition is one question about other rows, a subquery: while the answer is yes, every row of the
  interval matches, whatever it is about. Its firings are not compared and no model is called for
  them: the newest open incident that is analysed and not stale takes the firing, or one whose
  analysis runs or failed within `config.failedAnalysisHold`; without one a new incident opens, and
  it carries no list of workloads. The price: two different faults behind one such Alert share one
  incident until it is closed or stale.
- A fault that spreads slowly over many workloads, a failing node for example, can still open
  several incidents for an Alert without that annotation, until the list of workloads is full or an
  answer names the shared cause.
- A firing alert costs at most one call per pass, whatever the number of its open incidents.

## Planned maintenance

A `MaintenanceWindow` (cluster-scoped, declared by an administrator, see
[usage](usage.md#planned-maintenance)) is a period during which what alerts report is expected. The
rule, for every Alert of every namespace, judged on each pass at one instant `now`, for an Alert
whose `spec.interval` is L: the Alert is suppressed when some window has started and is open, or
has not been over (its end plus its settle) for L. In symbols, `start <= now` and (open or
`now - L < end + settle`). The HyperDX alert evaluates the last L, so while that interval still
holds the downtime, a firing is the downtime's.

- **One function decides.** `OpensIncidents` computes the condition and the firing gate reads the
  same function with the same windows and the same instant, so the status and the behaviour never
  disagree. `Ignore` Alerts never read windows. Precedence: `AggregatedValue`, `Paused`,
  `MaintenanceWindow`.
- **Edges only.** The condition depends on the instant only through the window's two edges, so it is
  rewritten at them and a quiet pass leaves the status unchanged, with a window active too.
- **A suppressed firing is recorded, not opened.** The firing gate returns before any Incident
  call, as for `Paused`. It writes an Event on the Alert and `status.lastSuppressed`, at most once
  per `spec.interval` (the status holds when the last one was, so a restart does not repeat it).
- **Where the windows come from.** The manager's cache: the cluster-scoped kind is cached without
  namespaces when its CRD is served, and the pass reads that cache, never the API server. A window's
  creation, end or deletion reconciles every Alert. A second controller writes each window's
  `status.phase`, `status.declaredLate` and `InEffect` condition at the window's edges and asks to
  be woken at the next one.
- **Windows that cannot be read suppress nothing.** The direction of the failure is fixed: if the
  kind is not served or the read fails, no window applies, a firing opens its incident, and the
  Alert carries the condition `MaintenanceWindowsRead` (`False`, reason `KindNotServed` or
  `ReadFailed`), only while that holds, so there is no per-pass write. A provider that started
  before the CRD chart logs it each poll and exits when the kind appears (a deliberate restart: the
  cache and the controllers that read windows are decided at start). Nothing is silent.
- **What it costs.** A real fault that begins inside a window is seen `settle + L` after the window
  ends at the earliest, and an Alert with a long interval is suppressed for that long after each
  window: with a window every night, a `1d` Alert never opens an incident. An `end` can only move
  earlier once set (never later, never removed), so a mistyped one is corrected by patching the
  right, earlier time, and an open window of any age can be closed; the Alerts re-evaluate at once.
- **What it cannot see.** The reach counts one interval, so an Alert with `consecutiveWindows`
  above 1, which evaluates over several, can open an incident a little early. A long-interval Alert
  with a window every night never opens one, by design. Undeclared downtime is not detected and is
  never suppressed.

## Refused Alerts

An Alert is refused by the provider, when its spec cannot work (a threshold with only one outcome, a Metric that does not exist), or by HyperDX, when it answers 400 or 422 to what the provider sends (a `where` over its limit of 10,000 characters, for example). Either way the provider writes one line:

```
[reconciler] Alert NAMESPACE/NAME refused: WHY
```

It is written at the first refusal, when the reason changes, and every 23 hours while the refusal stands, so an alert that looks back 24 hours over the provider's log stays on until the Alert is corrected, and for at most a day after that. A restarted provider says each standing refusal once more.

| Refused | `status.phase` | `Ready` | Evaluated |
|---|---|---|---|
| by the provider | `Invalid` | False, `BlockedUntilSpecChange`, with the reason | no |
| by HyperDX, a new Alert | `Invalid` | False, `BlockedUntilSpecChange`, with the reason | no |
| by HyperDX, a change | `SpecDrift` | True | as before the change; the change is not, or not fully, in force |

`status.error` holds the reason in all three. What HyperDX refused is tried again with backoff and needs no action once HyperDX accepts it. The reason names the field and the rule, as in `HyperDX answered 400: thresholdType: Invalid enum value`, in at most 300 characters; an answer in words the provider does not know is named by its length. A login error, a rate limit, a timeout or a 5xx is no refusal: the pass fails or is deferred, and `Synced` says why.

## A deleted Alert

- A deleted Alert takes its HyperDX alert and dashboard with it, in that order. An object HyperDX does
  not know (404) counts as deleted.
- While HyperDX does not delete them (it does not answer, or answers with any other error) the Alert is
  kept, `Synced=False` with the reason and the time the wait ends, and the deletion is tried again with
  pauses that grow to a minute. As soon as HyperDX deletes them, the Alert goes.
- The wait ends `config.deleteWait` (1 h) after the deletion, and not before the provider that runs now
  has tried for 5 minutes, or for the whole wait when that is shorter. A restarted provider goes on
  with the same end.
- An Alert whose wait has ended is let go, and the provider writes one line:
  `[reconciler] Alert NAME let go, HyperDX may keep its alert: alert "ID", dashboard "ID": <last error>`.
  A HyperDX that comes back still has that alert: delete it there by its id.
- An Alert that waits keeps what waits for it: its namespace while that is being deleted, and a new
  Alert of the same name.
- While the provider's own namespace is being deleted nothing waits: an Alert whose HyperDX objects
  cannot be deleted is let go at the first failure. A provider that is uninstalled frees no Alert, with
  or without a wait: delete the Alerts first, while the provider runs.

## Alerts HyperDX cannot evaluate

HyperDX evaluates an Alert by querying ClickHouse. When the query fails it does not touch the alert's state: the state stays what it was, the failure is recorded as `executionErrors` on the alert (type, time, message) and as an ERROR history row, and the failed windows are evaluated again once the database answers. So an Alert that reads OK during such an outage may not have been looked at, and nothing that is itself a HyperDX alert over ClickHouse rows can say so.

The provider reads the type and the time of those errors in the list it already fetches each pass (never the message, which quotes the database's text):

- The condition `Evaluating` on every Alert is False, reason `QueryFailing`, while there is a QUERY_ERROR or QUERY_TIMEOUT newer than two of the Alert's intervals (at least 5 minutes), and from then on until an evaluation finishes. HyperDX replaces the whole list at the end of every evaluation, so an old failure that still stands in it says that the Alert has not been evaluated since, also after a pass that could not reach HyperDX. It is True otherwise. It is Unknown, reason `EvaluationNotFinished`, when the list holds no failed query but an `UNKNOWN` or `INVALID_ALERT` error (an evaluation that broke off) and the condition was not False before: the Alert is not counted as failing. It is Unknown, reason `NotReported`, when the response carries no `executionErrors` field at all (an older HyperDX): nothing is known, the Alert is not counted as failing, and a recovery is not blocked by it. It is Unknown, reason `HyperDXUnreachable`, when the pass could not reach HyperDX (network, timeout, a 5xx): then no Alert can read its own errors, so such an Alert counts as unevaluated for the incident below. A rate-limit refusal (the pass is deferred and the last reading stays) and a refused call (a 4xx, a refused access key) are not counted; the refused key has no message of its own beyond the pass's error.
- A recovery (`recoveredAfter`) needs `Evaluating` not False, so a blind time cannot close an incident.
- When more than half of the Alerts seen, and at least `config.notEvaluatingMinAlerts`, are False for `config.notEvaluatingAfter`, on a first pass and a later one that long after it, the provider opens one incident, `hyperdx-not-evaluating` (label `observability.krateo.io/platform`, severity Critical, analysed by a person: the agent would need ClickHouse too). It is written from Kubernetes alone. Its `spec.alertRef` is required and incident-provider closes an incident whose Alert does not exist after its alert-gone grace, so it names one of the Alerts that read as not evaluated (a real one); it carries no `observability.krateo.io/alert` label, which the writer reads as "this Alert's own incident". An Alert whose failure only gets older stays False and stays counted, so the incident closes when most Alerts have been evaluated, not when their failures are old. If it is closed from outside while most Alerts are still blind, the next pass opens it again. One that was created without its status (the write failed) gets the status on the next pass. It closes by itself after two passes, at least half a poll interval apart, with most Alerts evaluated; after a restart those passes count once `config.notEvaluatingMinAlerts` Alerts have been seen again, or a full poll interval has passed since the start. An Alert that a declared maintenance window explains is not counted as failing but stays in the total, so a majority has to be unexplained. The delay is longer than a planned update that restarts the database; `"0"` turns the incident off and keeps the condition. A restart of the provider forgets how long it has been blind and waits again; it finds an open incident by its label, so it never opens a second, and closes it once most Alerts are evaluated.
- Measured (HyperDX 2.46.0, a test): with the database stopped for 5 minutes the alerts kept their OK state, each recorded one QUERY_TIMEOUT about 2.5 minutes after the stop and one about every 2 minutes after that, and the list was empty again within 25 seconds of the database answering; so the five-minute window covers the gap between two retries, and `Evaluating` goes back to True without waiting.
- Not covered: a HyperDX whose scheduler stopped with no error recorded. Nothing in the list says when an alert was last evaluated, so that case needs a canary Alert and a way to read its history; it is left open.

### An Alert whose query keeps failing

An Alert whose query keeps failing is reported on its own: a column that its condition names and the table does not have, or a query that takes longer than HyperDX waits. Once the query has been failing for `config.alertNotEvaluatingAfter` (default `30m`, at least 5m), an incident opens in the Alert's namespace, where its other incidents are. `"0"` turns it off and keeps the condition.

- The incident is named `<alert>-not-evaluated` (with the time after it when that name is taken) and carries the labels `observability.krateo.io/not-evaluated: alert` and `observability.krateo.io/not-evaluated-alert: <alert>`. It names the Alert, its severity and the type of the failure, `QUERY_ERROR` or `QUERY_TIMEOUT`. The database's text stays in HyperDX. Its severity is the Alert's. No analysis runs for it, since the analysis would query the same database. Like the platform incident it carries no `observability.krateo.io/alert` label, so it covers no firing of the Alert.
- The start is the `lastTransitionTime` of `Evaluating` (the status change, whichever type the failure has), so a restart of the provider does not lose it. After its start the provider opens none for 5 minutes, or two poll intervals when that is longer: it has to see every Alert first.
- The wait starts again when a pass finds the Alert evaluated (HyperDX then evaluates the failed windows too), when a changed spec is pushed, when the Alert is paused or a declared maintenance window explains it, and while the platform incident is open. An outage of most Alerts is therefore one incident, and an Alert that still fails after it is reported `config.alertNotEvaluatingAfter` later. While the majority is counting towards the platform incident none opens, and the wait goes on: if the majority ends before that incident opened, an Alert that has waited long enough is reported at its next pass. Of these, a restart keeps the push and the evaluated pass. A single failed query is not enough: a failure newer than the start is needed, which matters for an Alert with a long interval.
- At most 3 Alerts of a namespace have an incident each. When more fail at the same time, as when a column is gone that many of them read, one incident, `alerts-not-evaluated`, stands for those without one of their own. It names up to 10 of them, all of its own namespace, and carries the highest of their severities. While it is open no other opens in that namespace.
- It closes by itself as the platform incident does, after two passes, at least half a poll interval apart, with the query working; the one for several needs that of every Alert it stands for, except those that are paused. If it is closed from outside while the query still fails, the wait starts again and the next one opens at its end. Pausing the Alert stops that.
- The incident of a deleted Alert is closed by incident-provider, which closes an incident whose Alert does not exist. An Alert that is refused after a change keeps its incident until it is evaluated again.
- A pass that learns nothing opens nothing, closes nothing and leaves the wait as it is: HyperDX does not answer, or the newest error in its list is a failed query older than two intervals, `UNKNOWN` or `INVALID_ALERT`.
- An Alert whose `Evaluating` is Unknown is not reported: on a HyperDX that does not list `executionErrors` no such incident opens, and neither does one for an Alert whose every evaluation ends in `UNKNOWN` or `INVALID_ALERT`.

## Alert status

The reconciler mirrors the HyperDX alert's `state` onto `status.state` every cycle, and writes
`status.okSince` in the same patch: the time the alert last turned OK, kept while it stays OK and
unset in any other state. It is for display ("OK for 13 min") and never closes anything.

`status.stateSince` is the transition time of `status.state`, whatever the state: written when a
pass reads a different state than the one last written (OK ↔ ALERT, → PENDING, → empty), and kept
on every re-read of the same one. So "ALERT since 09:12" is when this firing began, while
`status.stateObservedAt` is the time the provider last observed a change of state (or first set the
field), not a heartbeat: a pass that re-reads the same state writes nothing. It moves with `stateSince`
except for an Alert that was ALERT or PENDING before `stateSince` existed, whose `stateSince` stays
empty while `stateObservedAt` is set at the first pass. For an OK alert `stateSince` equals `okSince`. An Alert that
was already ALERT or PENDING before the provider wrote the field has it empty until its next
transition: the provider never saw that state begin and does not claim the upgrade time. Display
only, like `okSince`.

Every pass also writes what the Alert evaluates and whether its firings open incidents, both
derived from the spec, the pause annotation and the namespace, so a reader of the CR needs no rule
to tell them apart. `kubectl get alerts` shows both, as the `Type` and `Incidents` columns.

- `status.type` is `Logs` or `Traces` for an Alert that counts log rows or spans, `Metric` for one
  that aggregates a metric, and `LogValue` or `TraceValue` for one that aggregates a value read
  from log rows or spans.
- The `OpensIncidents` condition is `True` (reason `CountsRecords`) when a firing opens an
  incident, else `False` with the first reason that holds: `AggregatedValue` (a metric or a value has no records to compare and
  root-cause), `Paused` (`krateo.io/paused`), `MaintenanceWindow` (a declared window explains the
  firing: see [Planned maintenance](#planned-maintenance); the message is
  `suppressed for maintenance: <window name>`). The reasons a person cannot lift come first, so a
  paused metric Alert reads `AggregatedValue`: resuming it would open no incident either. Its
  message says why in a sentence.
- `status.suppressedBy` is `{window, until}`, the suppression in force now, computed in the same
  `describe` call and from the same window choice as the condition, so the two never disagree: it
  is present only while the condition reads `MaintenanceWindow` and goes in the same update; `until`
  (end + settle + the Alert's interval) is absent while the window is open. It moves only at the
  condition's edges, when the window's end is set or moved earlier, or when another window becomes
  the latest: no per-pass write.
- `status.lastSuppressed` is `{window, at}`: the last firing a window suppressed, which stays after
  the condition is `True` again.
- `EmptyWindowSafe` is on a metric Alert whose rule is `below` or `below_or_equal` (see
  [A window with no data](#a-window-with-no-data)): `True` (reason `ShortfallEvaluated`) when the
  rule is pushed as its shortfall, `False` with reason `HyperDXTooOld` or `HyperDXVersionUnknown`
  when it is pushed as written.
- The firing gate reads the same condition, so the status and what the provider does never
  disagree. An unchanged condition keeps its `lastTransitionTime`.

A grouped Alert's `status.groups` lists its series that are ALERT, computed by the provider each
pass, since HyperDX's API carries only the roll-up and never resolves a series that is gone. The
pass queries `/api/v2/charts/series` with the tile's select and groupBy, at the Alert's interval,
over `consecutiveWindows` completed intervals aligned as HyperDX aligns its buckets, judged one
interval late: the window ends at the start of the newest completed interval, which may not be
ingested yet (with `1m` and 5, at 12:07:30 it reads 12:01 to 12:05 and leaves 12:06 out). The
list may therefore trail HyperDX's state by one interval, on purpose, and never flaps on a minute
still being ingested. A series is listed only when each of those intervals has a value
that breaches the threshold, compared as HyperDX's `doesExceedThreshold` compares; a missing
interval is no breach, as in HyperDX. Each entry is `{group: {<key>: <value>}, value: <last
interval's value>, since: <RFC 3339>}`, `since` kept from the previous pass for a series already
listed and otherwise the start of the window. A series that recovers or disappears drops out. The
list is sorted by group and holds at most 50 entries; `status.groupsTruncated` counts the rest. A
failed query leaves `status.groups` as it was and is the pass's error (in the `Synced` condition;
an HTTP error leaves `status.phase`, any other sets `Error`); a pass with a push reads the groups
after pushing, so a failed read never holds a push back.
