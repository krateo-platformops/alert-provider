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
  `sum`, `p95`, or `increase`. `increase` is a counter's (`type: sum`) increase over the window,
  with counter resets clamped, so a restarted process neither spikes nor goes negative; it is
  refused on any other type.
- `labels` are ANDed attribute matches; keys are attribute names, values are quoted for you.
- The Metric is read from the Alert's namespace. A missing one, or an aggregation that cannot
  apply to it, sets `phase: Invalid` and says why.
- The window is `interval`, at most `1d`: HyperDX evaluates an alert over its interval, so a
  budget over a longer period is expressed per day.
- The count rules under `threshold` do not apply: a metric's value can be anything.
- A metric firing opens no Incident (incidents read log records); its `status.state` is `ALERT`
  and HyperDX notifies through the webhook. Its `status.type` is `Metric`, and its
  `OpensIncidents` condition is `False` with reason `AggregatedValue`.
- `groupBy` evaluates one series per group, e.g. per container, so a healthy series cannot mask
  an unhealthy one, and `consecutiveWindows` waits that many intervals before firing; the series
  that are ALERT are listed in `status.groups` (see [the readiness example](../examples/alerts/README.md#alerting-per-container)).
  It groups a gauge, or a sum with any aggregation but `increase`. Grouped `increase` and grouped
  histograms are refused for now (see [Grouped alerts](overview.md#grouped-alerts)).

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

Only the platform creates them: the tenant needs no write on Alerts. A tenant's Alert is pushed to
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
