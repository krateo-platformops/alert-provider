---
type: Usage
title: Install and use
description: Install the chart, point HyperDX alerts at the webhook, read incidents in the portal.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# Usage

```sh
helm install alert-provider \
  oci://ghcr.io/krateo-platformops/charts/alert-provider --version <tag> \
  --namespace krateo-system
```

Apply `Alert` CRs (see [`examples/alerts/`](../examples/alerts/)). The reconciler creates one
HyperDX alert per CR, named after its `metadata.name` (`<namespace>/<name>` outside the release
namespace), and the shared webhook that posts to
`http://krateo-alert-provider.krateo-system.svc:8080/webhook`, which only acknowledges. Every
pass (60 s) that finds a HyperDX alert ALERT is a firing of its CR. Each firing is recorded on an
`Incident`, so incident-controller's CRD chart must be installed first; without it a firing is
logged and lost. Comparing a firing with the alert's open incidents is one call to the model of the kagent
ModelConfig `config.compareModelConfig`.

## Operator guidance

`spec.description` is one plain sentence: the portal shows it, HyperDX sends it, and the RCA reads
it as the alert's intent. Guidance for whoever answers the alert goes in the optional
`spec.runbook` (markdown), for example the constraint a fix must respect:

```yaml
spec:
  description: The ClickHouse data disk is almost full.
  runbook: |
    Free space by dropping expired telemetry partitions.
    Never drop audit partitions: they are the audit trail.
```

- HyperDX sends the description, a blank line, then the runbook. Changing the runbook updates the
  HyperDX alert once.
- The RCA prompt quotes the runbook in a labelled operator-guidance section, which the agent reads
  before it proposes a fix. It is not shown in the portal.
- At most 3072 characters, and at most 4094 with the description (HyperDX's limit for the text is
  4096). Do not write `{{` or a word starting with `@`: HyperDX reads them as template syntax and
  notification channels.

## Alert on a value from log rows

An Alert can aggregate a value read from each log row instead of counting the rows: set `value`
(a ClickHouse SQL expression over the row) and `aggregation` (`avg`, `max`, `min`, `sum`, `p95`).
For example, a tenant's daily LLM spend, from the agentgateway access log (exported over OTLP to
`default.otel_logs`), whose rows carry the cost and the tenant as attributes:

```yaml
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata:
  name: llm-budget-acme
  namespace: krateo-system
spec:
  displayName: LLM spend of tenant acme
  where: >-
    ScopeName = 'agentgateway.access' AND ServiceName = 'krateo-gateway'
    AND LogAttributes['tenant'] = 'acme'
  value: toFloat64OrNull(LogAttributes['cost_usd'])
  aggregation: sum
  interval: 1d
  threshold: 5
  thresholdType: above
  description: Tenant acme spent more than $5 on LLM calls in a day.
```

- `value` requires `aggregation`, and `increase` is refused (it is a counter metric's).
- `ServiceName` is the Gateway whose proxy served the request: `krateo-gateway` for the public LLM
  route, `krateo-agent-gateway` for agent traffic. `LogAttributes['cost_usd']` is a string, and it
  is absent when the model is unpriced, so read it with `toFloat64OrNull`: an absent cost means
  unpriced, not free, and `sum`, `avg`, `max` and `min` skip the NULL rows instead of counting them
  as 0 (`toFloat64OrZero` would drag `avg` and `min` down).
- The count rules under `threshold` do not apply, and the firing opens no Incident, as for a
  metric.

## Alert on a metric

An Alert can aggregate a collected metric instead of counting log rows. Name the metric once as a
`Metric`, then reference it:

```yaml
apiVersion: observability.krateo.io/v1alpha1
kind: Metric
metadata:
  name: llm-cost-usd
  namespace: krateo-system
spec:
  metricName: agentgateway_gen_ai_client_cost_usd_total
  type: sum
  unit: USD
  description: Cumulative LLM spend per tenant, priced by the agentgateway catalog.
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata:
  name: llm-budget-acme
  namespace: krateo-system
spec:
  displayName: LLM spend of tenant acme
  metricRef: {name: llm-cost-usd}
  aggregation: increase        # a counter's increase over the interval
  labels: {tenant: acme}       # only this tenant's points
  interval: 1d
  threshold: 5
  thresholdType: above
  description: Tenant acme spent more than $5 on LLM calls in a day.
```

- `aggregation` is how the points over `interval` become the compared value: `avg`, `max`, `min`,
  `sum`, `p95`, or `increase`. For a gauge, each series counts with its LAST sample in the interval,
  and the aggregation combines the series that share a group: `max` is the highest of the series'
  last samples, not the highest sample in the interval, so a peak or a dip inside one interval is
  not seen (a guard against a single odd sample is `consecutiveWindows`, which asks for several
  intervals in a row). `increase` is a counter's (`type: sum`) increase over the window,
  with counter resets clamped, so a restarted process neither spikes nor goes negative; it is
  refused on any other type.
- `labels` are ANDed attribute matches; keys are attribute names, values are quoted for you.
- The Metric is read from the Alert's namespace. A missing one, or an aggregation that cannot
  apply to it, sets `phase: Invalid` and says why.
- The window is `interval`, at most `1d`: HyperDX evaluates an alert over its interval, so a
  budget over a longer period is expressed per day.
- The count rules under `threshold` do not apply: a metric's value can be anything.
- A metric firing opens no Incident unless `spec.opensIncident` is set (see
  [A metric that opens incidents](#a-metric-that-opens-incidents)); its `status.state` is `ALERT`
  and HyperDX notifies through the webhook. Its `status.type` is `Metric`, and its
  `OpensIncidents` condition is `False` with reason `AggregatedValue`.
- `groupBy` evaluates one series per group, e.g. per container, so a healthy series cannot mask
  an unhealthy one, and `consecutiveWindows` waits that many intervals before firing; the series
  that are ALERT are listed in `status.groups` (see [the readiness example](../examples/alerts/README.md#alerting-per-container)).
  It groups a gauge, or a sum with any aggregation but `increase`. Grouped `increase` and grouped
  histograms are refused for now (see [Grouped alerts](overview.md#grouped-alerts)).

## A metric that opens incidents

An Alert that compares an aggregated value (a metric, or a value read from log rows) opens no
incident by default: there are no rows to compare or to root-cause. For a condition that needs a
person (a disk filling, a volume almost full, a relay that drops records), set
`spec.opensIncident: true`:

```yaml
spec:
  metricRef: {name: volume-used-percent}
  aggregation: min
  groupBy: [k8s.namespace.name, k8s.persistentvolumeclaim.name]
  interval: 15m
  threshold: 90
  thresholdType: above
  opensIncident: true
  runbook: |
    Which claim is it, what writes to it, can it be expanded?
```

- The field is false by default and only for an Alert that compares an aggregated value; the CRD
  refuses it on one that counts rows (those always open incidents). `OpensIncidents` is then `True`
  with reason `AggregatedEvidence`, and `Paused` and `MaintenanceWindow` apply as for any alert.
- One incident per Alert **and group** (`groupBy`; one for an ungrouped Alert). The incident carries the
  label `observability.krateo.io/alert-group`, the first 16 hex digits of a SHA-256 of the group (a label
  value holds 63 characters), and the readable group, `key=value, key=value`, in the annotation
  `observability.krateo.io/group`. The group is read from `status.groups` (see
  [Grouped alerts](overview.md#grouped-alerts)), which lists at most 50 groups and is one interval late.
  **At most 50 groups of an alert get an incident**: when more are in ALERT, each pass logs
  `[incident] alert <ns>/<name>: N groups in ALERT, status.groups lists 50: M groups get no incident
  (at most 50 groups of an alert do)`.
- A second claim that fills opens its own incident; the first never hides it. The open incident of a
  group always covers a new firing of it, however long ago it was last covered: the cover window
  (`incidentCoverWindow`, default 24h) does NOT apply to group incidents, because nothing here closes
  them, and a new incident beside an open one would give two open incidents for the same alert and
  group. So there is never more than one open incident per alert and group; the cover time is
  stamped on it at each firing. One a person closed does not cover: the next firing opens a new one.
- A group that disappears (a claim deleted) is not a recovery and closes nothing. Without the
  marker `observability.krateo.io/ok-means-recovered: "true"` on the Alert, a person closes the
  incidents of its groups. With the marker, `recoveredAfter` closes them by itself, all of the
  Alert's incidents in one pass (a process reads its very first close back before it closes another), and only when the Alert has been OK for that time AND every series
  that breached (listed in `status.alertedSeries`, with when each last breached) has data again,
  with the Alert's labels and group, in every piece of the recovery time and in at least one complete
  piece after its last breach. A series that stopped reporting keeps them open. Nothing is closed
  when the record cannot vouch for it: an Alert CRD that predates `status.alertedSeries` (the fields
  are pruned), an incident opened before `status.seriesTrackedSince`, more than 50 series that
  breached (`status.alertedSeriesFull`), or an incident whose series is not in the record (its status
  write was lost). One such incident holds back all the others of its Alert. Never a `Critical` incident. Each close carries the
  annotation `observability.krateo.io/closed-because`, one sentence of times and counts, and the log
  says once per incident why one stays open. The record is dropped when the Alert has no open
  incident and reads OK. A changed meaning of the Alert (its metric, source, labels, aggregation or
  `groupBy`) drops the record and starts `status.seriesTrackedSince` again, so the incidents open
  before stay for a person; a changed interval or text does not, and neither does a changed threshold, except on a `below` or `below_or_equal` Alert, whose threshold is part of its evaluated formula (the formula is in the digest). A comparator that flips above and below does start it again, since it turns "OK" around. After the threshold of an `above` Alert is raised, a series between the old and the new threshold counts as OK, and its incident can close. Switching the shortfall setting, or a provider version that builds the query differently, starts every Alert's record again once; the incidents open at that moment stay for a person. The judgement compares the digest itself, so a change the pass that pushed it did not get to record is refused too.

  **Limit, planned for 0.2.113:** an Alert whose series is gone for good (a claim deleted) or whose
  list is full keeps ALL of its group incidents open until a person closes them: the provider never
  gives a series up, and one incident it cannot vouch for holds back the others.
- At most 20 new incidents open per Alert and pass. A pass that has more groups in ALERT logs
  `[incident] alert <ns>/<name>: N groups in ALERT, K new incidents opened in this pass, the limit is
  20: M groups wait for the next pass` and the rest follow in the next passes: 200 claims do not
  become 200 incidents at once. A grouped Alert in ALERT while `status.groups` is still empty (the
  first pass) opens nothing and retries.
- The incident has no rows. Its prompt names the rule (the aggregation, the metric, the window, the
  threshold), the group and its latest value and when it started, then the runbook. Without an
  analysis agent, the incident opens for a person and the runbook is the guide.

## A silent analysis is bounded

An incident's root-cause analysis is one call to the analysis agent. `config.analysisTimeout` (a Go duration, default `30m`) bounds each such call; an answer whose scripts cannot run is followed by up to two more (see [overview](overview.md)). A call that runs past it is cancelled and counts as a transient failure, like a refused connection or a 5xx: it is retried `config.analysisRetries` times (2 by default), waiting `config.analysisRetryDelay` seconds before the first retry and twice as long before each next one. When the retries are used up the incident is closed as a failed analysis, its `status.error` says `timed out after <d>`, and the analysis slot is free for the next incident.

The retry line in the provider's log says why the call failed: `connection refused`, `DNS lookup failed`, `HTTP status <code>`, `timed out after <d>`, an empty answer, or an answer that was only the model's error. It never carries the prompt or the answer.

The assistants' log lines and incidents name the field and the rule, not the value: `rootCause.category (4 characters) is not one of ...`, `verify, line 2: a jq program of 31 characters does not parse (jq-syntax)`, `the API answered 422 Invalid: status.rootCause.category FieldValueNotSupported`. The script itself, with the parser's message, goes only to the assistant that corrects it. A correction patch that is not used is logged the same way: `[a2a] NS/NAME: correction patch not used (applyAction: not given although apply changes); asking for the whole report`. A patch call that fails is logged by its class: `[a2a] NS/NAME: correction patch call failed (HTTP status 422); asking for the whole report`.

The prompt for a new analysis names the checks' results: the script, its exit code and since when. When the request names a listed reason code, the prompt also holds the provider's sentence for it. What a check printed is not in it, nor in `status.reanalysis`.

Raise the value when the model is slow (a CPU-only model can take longer than 30 minutes). `"0"` removes the bound: an agent that never answers then keeps its incident `Analyzing`, holding a slot, until the provider restarts. Quote it in a values file, or pass `--set-string config.analysisTimeout=0`.

## Pause an alert

`krateo.io/paused: "true"` on an `Alert` skips its firings: no incident opens, so no comparison
or RCA runs. The reconciler still pushes the spec to HyperDX and mirrors
its state, so a paused alert can be corrected and watched before it is resumed. Incidents already
open keep their checks, and an RCA already running finishes. Any other value, or no annotation,
resumes it on the next pass. A paused alert's `OpensIncidents` condition is `False` with reason
`Paused`, unless another reason already keeps it from opening incidents.

```sh
kubectl annotate alert <name> -n krateo-system krateo.io/paused=true --overwrite
kubectl annotate alert <name> -n krateo-system krateo.io/paused-
```

The portal's Pause and Resume buttons write the same annotation with the user's token, so they need
`patch` on `alerts.observability.krateo.io`.

## Planned maintenance

A `MaintenanceWindow` declares a period of planned downtime of the whole cluster, so that the
alerts it makes fire are not taken for incidents. It is declared, never detected: by the person or
the process that plans the downtime (a scaler, a change pipeline). It is cluster-scoped, and only a
cluster administrator can create or patch one: the chart grants that to no one, and
`krateo-alert-viewer` reads windows. See [`examples/maintenance/`](../examples/maintenance/).

Before the downtime, create the window with its start and a reason, and no end. It is open, and
lasts until the end is set:

```yaml
apiVersion: observability.krateo.io/v1alpha1
kind: MaintenanceWindow
metadata:
  name: nightly-scale-down        # a DNS label
spec:
  start: "2026-12-18T01:49:00Z"   # RFC 3339; immutable
  reason: nightly scale-down      # 1 to 256 characters, one line; immutable
```

When the cluster is ready again, set the end:

```sh
kubectl patch maintenancewindow nightly-scale-down --type merge \
  -p "{\"spec\":{\"end\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}"
```

The API server refuses an end that is not later than the start, an end moved later or removed once
set, and any change to the start or the reason. **An end can only move earlier**: it can be set when
absent, an open window of any age can be closed, and once set it can be moved to an earlier time
(patching the same value is a no-op and is allowed), never later and never removed, so nobody can
extend a window after the fact. A mistyped end, even one far in the future that would silence every
Alert until then, is corrected by patching the right, earlier time: the window goes to Settling or
Ended at once and the Alerts are re-evaluated at once. Only a wrong `start` or `reason`, which are
immutable, is corrected by deleting the window and declaring it again (the deletion stops its
effect at once); a window that really happened is not deleted, so its record stays. `spec.settle` (a Go duration, `0s` to `24h`,
`10m` when omitted) is how long after the end the window still counts, for what the downtime
disturbed to settle; it cannot change once the end is set. Creating and patching are the only
calls a scaler needs, on `maintenancewindows.observability.krateo.io`.

**Backfilling a past window.** A start in the past is allowed: create one object per recorded
window with both times. The object says it was declared late (`status.declaredLate: true`: it was
created after `spec.start`, by the API server's clock to the second). A backfilled window changes
what an Alert says from then on; it does not close an incident that a firing already opened.

`kubectl get maintenancewindows` shows each window's phase: `Scheduled` before the start,
`Active` from the start until the end (or without an end), `Settling` for the settle period, and
`Ended` after. The provider writes the phase at those edges only.

**What an Alert shows.** An Alert is suppressed while a window reaches it: from `spec.start` until
the end, plus the settle period, plus the Alert's own `spec.interval`, because the alerting
backend evaluates the last interval and that interval still holds the downtime. In that time:

- the `OpensIncidents` condition is `False`, reason `MaintenanceWindow`, message
  `suppressed for maintenance: <window name>`. With several windows the one that ends (settle
  included) last is named, an open window being the latest, and equal ends go by name. The
  condition changes at two instants only, the start and the end of the reach, and never between
  them; `AggregatedValue` and `Paused` come before it.
- a firing opens no incident. It is recorded: an Event on the Alert, reason
  `SuppressedForMaintenance`, message `fired; suppressed for maintenance: <window name>`, and
  `status.lastSuppressed` (`{window, at}`), which stays after the condition is `True` again. Both are
  written at most once per Alert interval, or at once when another window is the one named.
- `status.suppressedBy` is the suppression in force now, structured so that nobody parses the
  message: `{window: <name>, until: <RFC 3339>}`. It is present only while the condition is
  `False` with reason `MaintenanceWindow`, and removed in the same status update in which the
  condition leaves it. `window` is always the one the message names; `until` is that window's end
  plus its settle plus the Alert's interval, the moment this Alert stops being suppressed by it (rounded up to the second), and
  is absent while the window is open. It changes only when the condition does, when the suppressing
  window's end is set or moved earlier, and when another window becomes the latest, never per pass.
  `Ignore` Alerts never carry it, nor does an Alert that cannot read the windows. The message
  format `suppressed for maintenance: <window name>` remains stable.
- nothing else about the Alert changes: its `status.state` is still what HyperDX reports.

Declaring, closing or deleting a window reconciles every Alert at once, and not at the next poll.
Deleting a window ends its effect from then on.

**Opting out.** An Alert that downtime cannot cause, such as a budget or a cost threshold, sets
`spec.maintenancePolicy: Ignore`: windows are not consulted, its condition is what it would be with
no window, and its firing opens its incident. `Suppress` is what an Alert that sets none does.

**What it costs.** Say these wherever a window is shown:

- A real fault that begins inside a window is seen `settle + interval` after the window ends, at the
  earliest, for an Alert with that interval.
- An Alert with a long interval is suppressed for that long after each window. With a window every
  night, a `1d` Alert never opens an incident: a day that holds planned downtime cannot be judged by
  a daily rule, and the condition says so. Set `Ignore`, or a shorter interval, for a rule that must
  still be heard.
- An Alert with `spec.consecutiveWindows` above 1 evaluates over that many intervals, and the reach
  counts one: it can open an incident a little before the evidence of the downtime has left the
  backend's lookback.
- **Windows that cannot be read suppress nothing.** If the provider cannot read the windows, a firing
  opens its incident exactly as if no window had been declared: never the other way, an unreadable
  window does not silence an Alert. Every affected Alert says so with a `MaintenanceWindowsRead`
  condition, `False`, reason `KindNotServed` (the CRD is not installed) or `ReadFailed` (logged once when it starts or changes, not per pass; either way a firing opens its incident, so a failure errs toward opening, never toward silencing). An Alert
  that can read them carries no such condition, and the condition is written when the state
  changes, not on every pass. The provider reads the kind's presence when it starts; one that
  started before the CRD chart was installed logs it every poll and exits by itself, to be
  restarted and read windows, when the kind appears (so the provider restarts once when the CRD chart is first installed after it). Alerts with `maintenancePolicy: Ignore` do not
  carry it.

## A new absence alert warms up

An alert whose firing means too few rows is true by construction on a fresh install: its first
windows reach back to a time when the rows it counts could not exist, and HyperDX reads a window
with no rows as 0. So an **absence alert** opens no incident until one full evaluation span,
`spec.interval` times `spec.consecutiveWindows` (1 when unset), plus one more `spec.interval` and a
slack of one pass and HyperDX's run (`config.reconcileInterval` plus a minute), has passed since
the Alert was first synced to HyperDX (`status.firstSyncedAt`). The extra interval is needed
because HyperDX judges aligned windows (full clock hours for `1h`) and keeps the state it reached
until the next window closes: an alert synced at 07:29 with a 1h interval is judged at 08:00 over
07:00 to 08:00, a window that began before the sync, reads ALERT, and holds it until 09:00; a
warm-up of one span would end at 08:29 on that stale state. The end is a safe upper bound, not the
alignment computed exactly. It is the comparison that decides, evaluated at 0:
`below` a positive threshold, `below_or_equal` a non-negative one, `equal 0`, `not_equal` a
non-zero one, `not_between` whose lower bound is above 0, and `between` only when its range
contains 0. `above` and `above_exclusive` alerts, and a `between` over a positive range (it fires
on rows that are there), are not absence alerts and are unchanged.

While it warms up, the `OpensIncidents` condition is `False`, reason `WarmingUp`, and its message
names until when (rounded up to the second); a firing that reads ALERT from a window that began before the sync opens nothing. The firing is not hidden: `status.state` mirrors
HyperDX, and a firing is logged, but no incident opens. `MaintenanceWindow` comes before it in
precedence, `AggregatedValue` and `Paused` before both. Nothing is armed by a healthy sample: a
component that never comes up fires, and opens its incident, once the span has passed. The anchor
is set once and never moves, not when the HyperDX alert is recreated; an Alert that was synced
before the field existed gets its `metadata.creationTimestamp`, so an upgrade does not warm it up.

## Who can see alerts

The portal reads `Alert` CRs with the signed-in user's own token. The chart ships the ClusterRole
`krateo-alert-viewer` (get/list/watch on `alerts.observability.krateo.io`) with no binding and no
aggregation labels, so no user sees alerts until an admin binds it to a group. A RoleBinding
limits it to the Alerts' namespace:

```sh
kubectl create rolebinding krateo-alert-viewer-devs -n krateo-system --clusterrole=krateo-alert-viewer --group=devs
```

A ClusterRoleBinding (`kubectl create clusterrolebinding … --clusterrole=krateo-alert-viewer`)
grants it in every namespace.

## Who can open the alert edit drawer

The portal's alert edit drawer builds its form from the `Alert` CRD itself (RESTActions
`alert-editdef` and `alert-formdef`), read with the signed-in user's token, so an editor also needs
`get` on `customresourcedefinitions/alerts.observability.krateo.io`. The chart grants exactly that,
by `resourceNames`, to the groups in `crdReaderGroups`:

```yaml
crdReaderGroups: [sre]
```

renders the ClusterRole `krateo-alert-crd-reader` (one rule: `get` on that single CRD) and a
ClusterRoleBinding to those groups. Empty (the default) renders nothing. It is a cluster-scoped
grant, so it is for operator groups; a tenant never receives one.

## Who can approve a fix (patch Alerts)

Approving a remediation in the portal patches the `Alert` with the signed-in user's token. The chart
grants `patch` on `alerts.observability.krateo.io`, in the release namespace only, to the groups in
`alertPatcherGroups`:

```yaml
alertPatcherGroups: [sre]
```

renders the Role `krateo-alert-patcher` (one rule: `patch` on `alerts`) and a RoleBinding to those
groups, both in the release namespace. No `update`, `create` or `delete`, and never a ClusterRole:
Alerts in tenant namespaces stay out of reach. Empty (the default) renders nothing.

## Alerts in a tenant namespace

An `Alert` may live in any namespace; the provider reconciles them all. Put a tenant's alerts in
its namespace and bind the viewer role there, so the tenant reads only its own:

```sh
kubectl create rolebinding krateo-alert-viewer -n team-a --clusterrole=krateo-alert-viewer --group=team-a
```

Only the platform creates them: the tenant needs no write on Alerts. An Alert outside the platform namespace reads the rows of its own
namespace, and its `where` is a plain row expression (see [Namespaces](overview.md#namespaces)). A tenant's Alert is pushed to
HyperDX as `<namespace>/<name>` and mirrors its state (`status.state`, `status.phase`). A firing
opens its Incident in the tenant's namespace, so the tenant reads it where it reads its Alerts
(the incident-provider's `krateo-incident-viewer`, bound in the namespace). The analysis is
confined to that namespace: see [Confined analysis](overview.md#confined-analysis). Where the
analysis agent cannot confine it, the Incident opens without an analysis (`AnalysisUnavailable`,
reason `AnalysisNotConfined`). Its `metricRef` names a Metric in its own namespace.

### Linking an Alert to a composition or a service

An Alert made by the composition controller already carries the composition's labels. For one
written by hand, label it with what it is about; the provider validates the labels and copies them
onto every Incident it opens, leaving the Alert's own untouched (see
[Reference labels](overview.md#reference-labels)):

```yaml
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata:
  name: shop-not-ready
  namespace: team-a
  labels:
    krateo.io/composition-name: shop
    krateo.io/composition-kind: FireworksApp
    krateo.io/composition-group: composition.krateo.io
    krateo.io/composition-resource: fireworksapps
    # krateo.io/composition-namespace defaults to the Alert's namespace; a tenant's Alert may name no other
    krateo.io/service: openstack        # optional: an external service, for a console link
spec:
  where: "ServiceName = 'shop' AND SeverityText = 'error'"
  threshold: 1
```

A metric Alert may put the same keys in `spec.labels`, the attribute values its points carry.
The portal links `/compositions/<namespace>/<name>?apiVersion=<group>/<version>&kind=<kind>` from
them, and a service's console from `krateo.io/service`.
