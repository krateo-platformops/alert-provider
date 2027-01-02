---
type: Configuration
title: Configuration
description: Environment and values that tune the controller.
tags: [observability, alerts]
timestamp: 2026-08-20T00:00:00Z
---

# Configuration

| key | default | meaning |
|---|---|---|
| `image.repository` | `ghcr.io/krateo-platformops/alert-provider` | controller image |
| `image.tag` | chart appVersion | image tag; pin to override |
| `config.autopilotA2aUrl` | `http://incident-agent.krateo-system.svc:8080/` | the RCA agent's A2A endpoint; empty: there is no agent, so each alert has at most one open incident, for a person, and nothing is analysed |
| `config.compareModelConfig` | `gemini-flash` | the kagent ModelConfig whose model names the open incident that covers a firing; provider OpenAI or Gemini |
| `config.compareModelNamespace` | `""` | `COMPARE_MODEL_NAMESPACE`: the namespace of that ModelConfig and of the key Secret it names; empty is the release namespace. See [The comparison model in another namespace](#the-comparison-model-in-another-namespace) |
| `config.compareModelSecretName` | `""` | without effect when `config.compareModelNamespace` names another namespace. The Secret (release namespace) that holds the comparison ModelConfig's key, its `apiKeySecret`: the one Secret the pod may read, by name, `get` only. Empty grants no Secret, which is right for a ModelConfig with `apiKeyPassthrough`; a ModelConfig that names an `apiKeySecret` while this is empty gives the comparison no verdict, with the reason "no access to the key Secret <name>: set config.compareModelSecretName" |
| `config.platformNamespaces` | `[]` | `PLATFORM_NAMESPACES` (comma separated): namespaces, besides the release namespace, whose Alerts read the rows of every namespace; the Alerts of any other namespace read the rows of their own namespace only (see [Namespaces](overview.md#namespaces)) |
| `config.compareTimeoutSeconds` | `60` | `COMPARE_TIMEOUT`: seconds one comparison call may take; about 180 for an own model with ten incidents |
| `config.maxCompareCandidates` | `10` | how many of an alert's newest open, analyzed incidents one comparison weighs |
| `config.incidentCoverWindow` | `24h` | Go duration an open, analyzed incident stays a comparison candidate after it opened or last covered a firing; past it, a firing it would have covered opens a new incident with a fresh RCA. `"0"` disables it |
| `config.recoveredAfter` | `"0"` | Go duration an Alert must have been back to normal (OK) before an incident of it with no analysis closes by itself, marked `observability.krateo.io/closed-reason: alert-recovered` (`RECOVERED_AFTER`); `"0"`, the default, disables it: the platform sets `1h` in the release in which incident-provider lists this writer in `closedReason.writers`. The provider closes ONE incident, reads its history back, and stops closing for the process when `resolution.by` is not `alert-recovered`. It closes the incident of an Alert ONLY if that Alert carries the annotation `observability.krateo.io/ok-means-recovered: "true"` (any other value, or none, closes nothing): for most alerts OK is no proof of recovery (a row written once at the fault, a row that thins out while the fault stands, a counter), so the owner of the Alert declares it. It closes nothing without evidence that data arrived and an evaluation after the last push (see overview). Never an incident of `Critical` or unknown severity (an Alert with no severity included), one a person touched, or one with scripts. It needs an Incident CRD that admits `alert-recovered` in `status.resolution.by`; without it nothing is closed and the log says so once. The provider reads that one CRD, by name (`get` only), at the first close and again after ten minutes while the value is missing. On an upgrade it also applies to incidents already open. See [overview](overview.md#an-alert-that-recovers) Requires incident-provider 0.22.0 or later. |
| `config.tenantAnalysisTools` | `""` | comma-separated tools the agent may call when it analyses a tenant namespace's incident (`TENANT_ANALYSIS_TOOLS`), sent as `tools` in the namespace-scope extension; empty sends no list |
| `config.failedAnalysisHold` | `1800` | seconds an incident whose RCA failed keeps taking its alert's firings, though it is closed; past it, a new incident gets a fresh RCA and supersedes it |
| `config.maxConcurrentAnalyses` | `2` | how many RCAs run at once; more wait, `Analyzing`, for a free slot (`MAX_CONCURRENT_ANALYSES`) |
| `config.analysisRetries` | `2` | how many more times an RCA that failed transiently runs |
| `config.analysisRetryDelay` | `120` | seconds before the first RCA retry; each next one waits twice as long |
| `config.analysisTimeout` | `30m` | Go duration that bounds one RCA call (`ANALYSIS_TIMEOUT`), not one analysis, which is up to `analysisRetries` + 3 calls; a call past it is a transient failure, retried like any other, then the incident is closed as a failed analysis. `"0"` disables it |
| `config.correctionPatch` | `true` | `CORRECTION_PATCH`: an answer without scripts that can run is sent back once; `true` asks for the changed `howToFix` fields alone and merges them into the first report, asking for the whole report only when the patch cannot be used; `false` always asks for the whole report. The whole report is also asked for when the patch call is answered with an HTTP error status, as by a router in front of the agent that holds every answer to the report contract: set `false` behind one, which saves that call. A patch call that gets no answer ends the correction, and the incident is closed as a failed analysis |
| `config.notEvaluatingAfter` | `15m` | `NOT_EVALUATING_AFTER`: how long most Alerts must read as not evaluated (the `Evaluating` condition False) before the platform incident `hyperdx-not-evaluating` opens; at least 5m, longer than a planned update that restarts the database. `"0"` leaves only the condition |
| `config.notEvaluatingMinAlerts` | `3` | `NOT_EVALUATING_MIN_ALERTS`: the incident needs more than half of the Alerts seen, and at least this many |
| `config.alertNotEvaluatingAfter` | `30m` | `ALERT_NOT_EVALUATING_AFTER`: how long the query of one Alert must keep failing before the Alert is reported on its own, in an incident in its namespace (see the overview, "An Alert whose query keeps failing"); a Go duration, at least 5m. `"0"` leaves only the condition |
| `config.deleteWait` | `1h` | `DELETE_WAIT`: Go duration a deleted Alert is kept while HyperDX does not delete its alert; then it is let go and the log says so (see the overview, "A deleted Alert"). `"0"` lets it go at the first failure |
| `config.authnUrl` | `""` | authn, for the service JWT on both A2A calls; empty = unauthenticated. A cached JWT is reused only if it outlives the call (`analysisTimeout` for an analysis, `COMPARE_TIMEOUT` for the comparison) plus a minute; otherwise a new one is exchanged |
| `config.reconcileInterval` | `60` | seconds between reconciler passes; each pass that finds an alert ALERT is one firing |
| `crdReaderGroups` | `[]` | groups granted `get` on `customresourcedefinitions/alerts.observability.krateo.io` only (the alert edit drawer's read); empty renders nothing |
| `alertPatcherGroups` | `[]` | groups granted `patch` on `alerts` in the release namespace only (Role + RoleBinding; approving a fix in the portal); empty renders nothing |
| `networkPolicy.enabled` | `false` | a NetworkPolicy (ingress only) for the alert-provider pod: port 8080 takes connections only from HyperDX's pods and what `networkPolicy.extraIngress` adds. See [Who reaches the pod](#who-reaches-the-pod) |
| `networkPolicy.hyperdx.namespace` | `krateo-system` | the namespace of HyperDX's pods; not empty while the policy is on |
| `networkPolicy.hyperdx.podLabels` | `{}` | the labels of HyperDX's pods, all of them; empty is `app: krateo-clickstack`, and labels set here take its place |
| `networkPolicy.extraPorts` | `[]` | more TCP ports (numbers) that take connections from the same pods |
| `networkPolicy.extraIngress` | `[]` | more NetworkPolicy ingress rules (`from`, and `ports` as numbers), added as written beside the one for HyperDX's pods |
| `observer.apiGroups` | the built-in, Krateo and platform groups listed in `values.yaml` | API groups the analysis reads in full (`get`, `list`, `watch` on every resource); setting it replaces the whole list. See "What the analysis may read" |
| `observer.allowSensitiveRules` | `false` | lets `extraRules` carry Secrets, sessions, proxies, wildcards, writes and `resourceNames`; refused at render otherwise |
| `observer.extraRules` | `[]` | raw ClusterRole rules appended as written, for what an installation needs beyond the list |
| `otel.enabled` | `false` | export OpenTelemetry traces (see Tracing) |
| `otel.tracesSampler` | `parentbased_always_on` | `OTEL_TRACES_SAMPLER` |
| `otel.serviceName` | `krateo-alert-provider` | `OTEL_SERVICE_NAME`, the spans' `service.name` |

The key-bootstrap Job runs as its own ServiceAccount, which may only `patch` the Secret `hyperdx-api-token` by name. It cannot read it. An operator who tries `kubectl patch secret hyperdx-api-token` with that ServiceAccount will be refused, because `kubectl patch` reads the object first; send the PATCH request directly, as the Job does.

The release namespace is the home namespace (`NAMESPACE`): its Alerts keep their bare names in
HyperDX, and it holds the `hyperdx-api-token` Secret and the ModelConfig. An Alert in any other
namespace is named `<namespace>/<name>` in HyperDX and opens its Incident in its own namespace,
with an analysis confined to it (see the overview, "Namespaces"). The provider reconciles the
Alerts, and reads the Metrics, of every namespace: the Role `krateo-alert-provider` covers the
release namespace, the ClusterRole `krateo-alert-provider-alerts` (bound to the
`krateo-alert-provider` ServiceAccount) the Alerts, their status, Metrics and Events everywhere,
and the cluster-scoped MaintenanceWindows (read, and the status of each written). The provider
decides at start whether the MaintenanceWindow kind is served. Started before `alert-provider-crds`,
it reads no window, says so on every Alert (condition `MaintenanceWindowsRead`) and in its log each
poll, and exits by itself when the kind appears, to be restarted. No value of the chart is added
for windows.

## The comparison model in another namespace

The assistants can run in a namespace of their own. The ModelConfig `config.compareModelConfig` and
the key Secret it names (its `apiKeySecret`) are then there too, and
`config.compareModelNamespace` names that namespace, for example `krateo-assistants`. The provider
itself stays in the release namespace.

- This chart renders nothing in that namespace, and its own Role leaves out the two rules for the
  ModelConfig and the Secret. The chart that brings the ModelConfig also brings a Role and a
  RoleBinding there, for the ServiceAccount `krateo-alert-provider` in `krateo-system`: `get` on
  that one ModelConfig and on that one Secret, by name, and no `list`.
- `config.compareModelConfig` must be the name that Role grants. `config.compareModelSecretName`
  has no effect: the Secret is the one the ModelConfig names.
- Order: first the ModelConfig with its Role, then this value. The other way round the comparison
  gives no verdict until both are there, and a firing that no open incident covers opens a new one.
- The address of the assistant that writes the analysis is a value of its own,
  `config.autopilotA2aUrl`.

What the log says when something is missing (the comparison then has no verdict):

| reason | what is missing |
|---|---|
| `the call failed: ModelConfig <namespace>/<name>: ... not found` | the ModelConfig, or the value names another namespace |
| `the call failed: no access to ModelConfig "<name>" in the namespace <namespace>: ...` | the Role there, its binding, or the name in it |
| `the call failed: no access to the key Secret "<name>" in the namespace <namespace>: ...` | the same for the Secret |

To check the rights (the first two answers must be `yes`, the last `no`):

```sh
SA=system:serviceaccount:krateo-system:krateo-alert-provider
kubectl auth can-i get modelconfigs.kagent.dev/<name> -n <namespace> --as $SA
kubectl auth can-i get secrets/<key Secret> -n <namespace> --as $SA
kubectl auth can-i list secrets -n <namespace> --as $SA
```

## Who reaches the pod

The pod listens on one port, 8080: `POST` for HyperDX's notifications and `GET /healthz` for the
readiness probe. It serves no metrics port.

The notifications come from HyperDX's app pod, where the alert checks run beside the API and the UI.
With the `krateo-observability` chart that pod is in the chart's namespace (`krateo-system` by default)
and carries the label `app: krateo-clickstack`, whatever the release's name. To see it:

```sh
kubectl get pods -A -l app=krateo-clickstack --show-labels
```

`networkPolicy.enabled: true` renders the NetworkPolicy `krateo-alert-provider`: port 8080 and the
ports of `networkPolicy.extraPorts` take connections from the pods `networkPolicy.hyperdx` names, and
from no other pod unless `networkPolicy.extraIngress` adds it. The policy needs a network plugin that
enforces it where the pod runs. Without a mesh the kubelet's probe comes from the pod's node and needs
no entry. What the pod opens itself is not limited.

- It is off by default, because the chart cannot see where HyperDX runs. Look at the pod first, then
  switch it on. Switching it does not restart the pod.
- `networkPolicy.hyperdx` has to match. HyperDX sends a notification within its round of alert checks and
  waits for it. One that cannot connect is tried three times, about half a minute in all, and the next
  round of all alerts starts only after that. No incident is opened by a notification, since the provider
  reads the alerts' state from HyperDX, but with late checks that state, and so every incident, is late.
- HyperDX with other labels or in another namespace, or a HyperDX that runs its checks in a CronJob
  (`clickstack.tasks.enabled` of the upstream chart, whose pods carry no `app` label):

  ```yaml
  networkPolicy:
    enabled: true
    hyperdx:
      namespace: monitoring
      podLabels:
        app.kubernetes.io/name: clickstack
  ```

- To check right after switching it on, ask for the probe's answer from HyperDX's pod. It prints `200`
  when that pod reaches the provider. On a timeout look at `networkPolicy.hyperdx` first, on another error at
  whether the provider's pod is ready. With `podLabels` of your own, put them in the place of the label
  here. `200` does not show that the policy is enforced: that is up to the network plugin:

  ```sh
  kubectl -n <namespace> exec "$(kubectl -n <namespace> get pod -l app=krateo-clickstack -o name)" -- \
    node -e "fetch('http://krateo-alert-provider.krateo-system.svc:8080/healthz',{signal:AbortSignal.timeout(5000)}).then(r=>console.log(r.status),e=>console.log(e.message))"
  ```

- To check that notifications arrive, look for their lines. An alert notifies when it changes its state,
  and at every evaluation while it fires, so without such an alert there is no line yet:

  ```sh
  kubectl -n krateo-system logs deployment/krateo-alert-provider --since=1h | grep -F '[webhook]'
  ```

  When one does not arrive, HyperDX records a `WEBHOOK_ERROR` on the alert.
- `networkPolicy.enabled: false` removes the policy. Before going back to a version below 0.2.126,
  switch it off and take `networkPolicy` out of the values: the schema of those versions refuses a value
  it does not know.

### With a mesh

A mesh can change the port, the address and the pod a connection comes from. `networkPolicy.extraPorts`
covers the port only, for the pods `networkPolicy.hyperdx` names. `networkPolicy.extraIngress` takes whole
rules, for the rest. A rule without `ports` opens every port of the pod to its senders. An empty selector
(`podSelector: {}`, `namespaceSelector: {}`) names every pod or namespace, and of several elements under
`from` one is enough.

As an example, this is what Istio's public documentation says about its ambient mode
([NetworkPolicy](https://istio.io/latest/docs/ambient/usage/networkpolicy/),
[Cilium](https://istio.io/latest/docs/ambient/install/platform-prerequisites/#cilium)). It was not tested
with this chart:

- Connections between pods arrive on port 15008.
- The kubelet's probe arrives from 169.254.7.127 (IPv6 fd16:9254:7127:1337:ffff:ffff:ffff:ffff). When the
  policy does not admit that address, the pod may not become ready, and then no notification arrives
  either. For Cilium the page gives a policy of Cilium's own.

Those two pages do not speak of a waypoint proxy. With one for the provider's Service, connections should
come from the waypoint's pod; check that in your mesh.

```yaml
networkPolicy:
  enabled: true
  extraPorts: [15008]
  extraIngress:
    - from:
        - ipBlock: {cidr: 169.254.7.127/32}
      ports:
        - {protocol: TCP, port: 8080}
    - from:   # only with a waypoint
        - podSelector:
            matchLabels: {gateway.networking.k8s.io/gateway-name: waypoint}
      ports:
        - {protocol: TCP, port: 15008}
```

## What a notification may use

These limits are fixed. A notification of HyperDX takes a few KiB as a rule, and about 50 KiB with a
message of 4,096 characters and a group's name of 1,000.

| limit | value | above it |
|---|---|---|
| body | 256 KiB | `413`; HyperDX does not send it again and goes on using the webhook |
| time to read the head of a request | 30 s | the connection is closed |
| time to read a body, from its turn on | 5 s | `408`; HyperDX does not send it again |
| bodies read at once | 32; the others wait for their turn, up to 10 s | `503`; HyperDX tries again, three times in all |
| a line of the log | the name and the group 1,000 characters each, the state and the event id 100 | cut |

HyperDX does not limit a group's name, and a message can repeat it. An Alert grouped by a field with very
long values can therefore send a body above 256 KiB. That notification is refused and not logged by name,
and HyperDX records a `WEBHOOK_ERROR` on the alert. The alert's incident is opened all the same, and the
next notification is read as usual. Grouping by a shorter field avoids it.

A body that does not arrive gives its turn back after 5 seconds, half of the time the others wait.

Refused requests are logged as `[webhook] a request was refused: <status> (<n> more since the last such
line)`, at most once a minute and without anything of the request.

## What the analysis may read

The root-cause analysis reads the cluster through the Kubernetes tools of the RCA agent, which run
as the Group `krateo:alert-provider` (the identity `config.authnUrl` maps the provider's
ServiceAccount to). The ClusterRole `krateo-alert-provider-observer`, bound to that Group, grants
`get`, `list` and `watch` on an explicit list and nothing else:

- the core group's named resources: `pods`, `pods/log`, `pods/status`, `services`, `endpoints`,
  `events`, `configmaps`, `namespaces`, `nodes`, `persistentvolumes`, `persistentvolumeclaims`,
  `replicationcontrollers`, `resourcequotas`, `limitranges`, `serviceaccounts`, `podtemplates`,
  `componentstatuses`, and the `status` of those that have one;
- every resource of each group in `observer.apiGroups`: the Kubernetes groups (apps, batch,
  networking, storage, apiextensions, metrics, and the rest of the list in `values.yaml`),
  Krateo's own kinds (`observability`, `core`, `templates`, `widgets.templates`,
  `resourcetrees`, `eventrouter`, `events.agentiko`), and what the platform's workloads run on
  (cert-manager, Kyverno);
- the external-secrets kinds that say whether a sync works, by name and not by group:
  `externalsecrets`, `clusterexternalsecrets` and `pushsecrets`, with their `status`;
- the four kinds of `rbac.authorization.k8s.io`, by name too: `roles`, `rolebindings`, `clusterroles` and
  `clusterrolebindings`;
- whatever `observer.extraRules` adds.

It grants no `nonResourceURLs`: discovery and the version belong to `system:discovery`, which
every authenticated caller holds, and no tool of the agent reads any other raw URL.

**Never granted by default:** Secrets, and every subresource that opens a session or carries a
credential: `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers`,
`pods/proxy`, `nodes/proxy`, `services/proxy`, `serviceaccounts/token`. Groups left out of the
list because a kind in them carries credentials or opens a session: `generators.external-secrets.io`
(generator kinds and their state), `krateo.io` (the installer's own kind, whose spec holds the
platform's values), `api.kagent.dev` (model providers and tool servers, whose headers can be
inline), `agentgateway.dev` (backends, whose provider keys can be inline), `breakglass.krateo.io`
(grants), `certificates.k8s.io`, the external-secrets stores (`secretstores` and `clustersecretstores`,
whose provider blocks can carry a literal credential; no setting of `observer.apiGroups` reads them) and `composition.krateo.io` (the compositions' own kinds: an older
tenant's SelfserviceKrateo or Vcluster can carry a password or a key in its spec, and what the
analysis reads goes to a language model; to read one on purpose, name it, see "Widening it"). A ConfigMap, a pod's environment and a composition's values can still
hold a credential somebody put there in clear, and so can a pod's log; the list cannot solve that, it
only keeps out the kinds that are made to hold one. In `templates.krateo.io` a RESTAction's request
headers belong in a Secret behind its `endpointRef`, never literally in the spec.

**What the analysis loses:** it cannot read Helm releases (Helm keeps each one in a Secret), so it
cannot compare a release's rendered manifest with its chart, and it cannot check a key or a value
inside a Secret. A Secret that is missing, or lacks a key a pod mounts, still shows in the pod's
events (`CreateContainerConfigError`, `FailedMount`), and the analysis says so from there. A read
outside the list comes back Forbidden; the analysis records it in `missingContext` and in its
retrieval ledger, the evidence policy lowers its confidence to at most 0.4 when a source it
depended on was denied, and the report carries a degraded-analysis banner. An analysis that could
not read something must say so; it never fills the gap.

A chart upgrade narrows an existing install: the earlier role granted `get`, `list` and `watch` on
every resource of every group, Secrets included. 0.2.105 also takes `composition.krateo.io` out of
`observer.apiGroups`: an analysis of a composition's own kind now records a refused read in
`missingContext` unless the kind is named in `observer.extraRules`.

**Widening it, on purpose.** `observer.apiGroups` replaces the list (copy the default and edit it;
a wildcard is refused). `observer.extraRules` takes ClusterRole rules, so it is cluster-wide. To
add a group whose kinds are safe to read:

```yaml
observer:
  extraRules:
    - apiGroups: [argoproj.io]
      resources: [applications, appprojects]
      verbs: [get, list, watch]
```

To read a composition kind on purpose, name the kind (placeholder names here), never the group:

```yaml
observer:
  extraRules:
    - apiGroups: [composition.krateo.io]
      resources: [exampleapps, examplesites]   # the plural names of the kinds you want read
      verbs: [get, list, watch]
```

**Do not name a kind whose spec can carry credentials** (a composition that creates a cluster, a
database or an installation takes passwords, tokens or kubeconfigs as values, and an older tenant's
kind may hold them in clear). Everything the analysis reads goes into a prompt to a language model
and into the analysis it writes, which is stored on the Incident. The guard does not stop
`resources: ["*"]` on `composition.krateo.io`, since it judges the core group, wildcard groups,
sessions, writes and `resourceNames`, not a named group: that is allowed and it opens every kind of
the group, the ones with credentials included.

`extraRules` is guarded. While `observer.allowSensitiveRules` is false (the default), the render
refuses an entry that covers Secrets (`secrets`, `secrets/*`, or a wildcard resource, in the core
group or in `*`), a session, proxy or token subresource (`pods/exec`, `*/proxy`, `pods/*`,
`serviceaccounts/token` and the like), every API group, the core group's `*`, every non-resource
URL, any verb other than `get`, `list` and `watch`, or that is limited by `resourceNames`, and an
empty or incomplete entry. It judges what the entry covers, not how it is spelled. The message names
the entry and what it covers. Set `observer.allowSensitiveRules: true` to render `extraRules` as
written.

To let the analysis read Secrets, which includes Helm releases, grant them in the named
namespaces only, with a Role and RoleBinding of your own. That goes around `extraRules`, so it needs
no switch:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: alert-provider-observer-secrets, namespace: shop }
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: alert-provider-observer-secrets, namespace: shop }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: alert-provider-observer-secrets }
subjects:
  - { apiGroup: rbac.authorization.k8s.io, kind: Group, name: "krateo:alert-provider" }
```

What this exposes: every Secret in `shop`, in clear, to the agent and to the model behind it, and
into the analysis it writes (a root cause, sources and scripts are stored on the Incident). Secrets
read this way are not masked by anything in this chart.

Runtime env (set on the Deployment) carries these, plus `A2A_TIMEOUT` (900 s, the longest silence on the RCA stream) and
`COMPARE_TIMEOUT` (60 s by default, one comparison, `config.compareTimeoutSeconds`). See `helm/alert-provider/templates/deployment.yaml`.

## Tracing

Off by default. With `otel.enabled: false` the chart renders no OTel variable and the binary
registers no tracer: the pod is what it was before tracing. With `otel.enabled: true` the
Deployment gets `OTEL_ENABLED`, `OTEL_TRACING_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT=http://$(HOST_IP):4318`
(the node-local collector agent; `HOST_IP` is the `status.hostIP` fieldRef, declared first so it
expands), `OTEL_TRACES_SAMPLER`, `OTEL_SERVICE_NAME`, `SERVICE_VERSION` (the image tag, recorded
as `service.version`) and `DEPLOYMENT_NAME` (`krateo-alert-provider`, the Deployment's own name,
recorded as `k8s.deployment.name` and `service.instance.id`, as provider-runtime's design-tracing §5
has every provider record them; `OTEL_RESOURCE_ATTRIBUTES` wins over both). An `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` set on the pod wins over the base
URL and is used as-is; the base URL gets `/v1/traces`. The `hyperdx-key-bootstrap` Job gets none of them: its pod template is
immutable within a release, so the switch must not change it.

One pipeline: the provider hands its TracerProvider (the redacting exporter, its resource) to
provider-runtime, whose reconciler spans every Alert pass (provider-runtime v1.15.0,
design-tracing §4, §11.3 and D8). The Alert controller starts no span of its own; it sets its
attributes on provider-runtime's.

The spans, by trace:

| span | kind | parent | attributes |
|---|---|---|---|
| `reconcile` | server | new root, one per Alert pass (provider-runtime), never a child of the Alert's `krateo.io/traceparent`: **linked** to it when the Alert has one, and to the `update` or `delete` that joined it | `k8s.object.kind` (`Alert`), `k8s.object.name`, `k8s.object.namespace`; `provider_runtime.acted` (bool `true`) on a pass that starts an `update` or `delete`, absent on an observe-only pass |
| `connect` | internal | `reconcile` | none; the webhook and source calls are under it |
| `observe` | internal | `reconcile` | `alert.namespace`, `alert.name`, `alert.hyperdx_id`, `alert.state`, `hyperdx.alerts_list.cached`, `hyperdx.throttled` |
| `update` | internal | `reconcile`, on a pass that creates the HyperDX dashboard and alert or pushes the spec; on the first such pass after a new `krateo.io/traceparent`, that value instead (below) | as `observe`, without the HyperDX flags, plus `alert.action` (`create` or `update`) |
| `delete` | internal | `reconcile`, on the finalizing pass; a new `krateo.io/traceparent`'s value instead, as `update` | `alert.namespace`, `alert.name`, `alert.hyperdx_id`, `alert.state` |
| `incident.fire` | internal | new root, **linked** to the `observe` (or creating `update`) that fired it | `alert.namespace`, `alert.name`, `incident.opened`, `incident.name`, `incident.stale_skipped` |
| `incident.compare` | internal | `incident.fire` | `incident.compare.candidates`, `incident.compare.cached`, `incident.compare.match` |
| `incident.analyze` | internal | `incident.fire`, or a new root linked to `incident.reanalyze` | `incident.namespace`, `incident.name`, `incident.analysis.attempts` |
| `incident.reanalyze` | internal | root, one per reanalysis request | `incident.namespace`, `incident.name`, `incident.reanalysis.count` |
| `<METHOD> /webhook` | server | root, or the caller's `traceparent` | otelhttp's; no span for `GET /healthz` |
| `HTTP GET`, `HTTP POST`, … | client | the span that made the call | otelhttp's; HyperDX, A2A, authn, the comparison model, the bootstrap session |

provider-runtime never calls the Alert's `Create`: Observe never reports the HyperDX alert missing,
so the creating pass is an `update` span with `alert.action=create`. provider-runtime marks
`observe`, `update` and `delete` Error when the call fails, and `reconcile` when the pass does.

An Alert stamped with `krateo.io/traceparent` (the composition-dynamic-controller stamps what it
applies) keeps its passes in traces of their own: each `reconcile` links to the stamp and none is
its child, so an observe-only pass never enters the stamper's trace. Only the first pass that acts
on a new value joins it, and only its act: that `update` (or `delete`) is the stamp's child, with
the HyperDX calls under it, carries the `k8s.object.*` attributes as well as the Alert's, and links
back to its `reconcile`, which links to it. provider-runtime records the value in
`krateo.io/traceparent-continued` just before that act, or when its 10-minute window closes with
none, and no later act joins it.

The `incident.` span names are a contract: observability's tail sampler keeps whole every trace
holding a span named `incident.*` and samples the routine Alert loop at about 5%, so a rename must
be coordinated with observability (pinned by `TestTheIncidentSpanNamesAreTheSamplerContract`).
From otel-collector-tailsampling 0.1.11 it also keeps every trace whose `reconcile` carries
`provider_runtime.acted=true`, so every pass that changes HyperDX keeps its reconcile
(provider-runtime#74; pinned by `wantActed` in the Alert controller's tracing tests).

The Incidents carry the trace on to incident-provider, which reconciles them with provider-runtime
(design-tracing §6.2, §6.5, §11.3 step 5, D8). From provider-runtime v1.14.1 its reconciles link to
the Incident's `krateo.io/traceparent`, and only the act of its first pass that acts on a new value
(the `update` that persists the status or starts a check Pod) is that value's child:

- the create, in `Analyzing`, carries `krateo.io/traceparent` (and `krateo.io/tracestate` when there
  is one) from `incident.fire`;
- before the status write that sets `Open` with the `howToFix` scripts, a merge patch of the
  annotations alone writes a fresh value from the current `incident.analyze` (a missing tracestate
  is written as null, so a stale one never stays). The status subresource drops metadata, so it
  cannot carry it, and the patch goes first: incident-provider's pass that sees the scripts sees
  the new value, and its `update`, which starts the check Pod, is a child of the analysis, in the
  trace the tail sampler keeps whole. A reanalysis does the same from its own `incident.analyze`. A failed patch
  is logged and the analysis is still written.

With tracing off neither is written.

A firing and a reanalysis outlive the reconcile that starts them (an RCA takes minutes), so they
run under the process's context, not the reconcile's: the reconcile timeout never cuts them short
and a shutdown still stops them. Their span is therefore a new trace linked to the reconcile's
span, not a child of a span that ended minutes earlier, and each reconcile trace stays as long as
the reconcile.

No span records a header, a body, a prompt, a completion or a token. Every URL attribute is
exported without its query string, fragment or userinfo, and a Server span without its raw path.
`traceparent` and `baggage` go only to in-cluster hosts (a bare Service name, `*.svc`,
`*.cluster.local`, a loopback or private IP): a comparison sent straight to Gemini or OpenAI still
gets its client span, with no trace header. The Kubernetes client is not instrumented, so watches
and cache reads make no spans.

A log record written inside traced work carries `trace_id` and `span_id`, the span it ran in
(provider-runtime v1.13.0's `logging.WithContext`). It names the innermost span open when it was
written: a line logged during `observe` names `observe`, not `reconcile`, a recreated webhook's
line names `connect`, and a firing's or an RCA's lines name their own `incident.fire` or
`incident.analyze`, in their own trace, not the reconcile that started them. provider-runtime's own
per-reconcile lines name `reconcile`. Lines written outside any span carry neither: startup, the default-Alert
seeding, the sweep of incidents a restart left `Analyzing`, controller-runtime's own lines (logr
carries no context), and the `hyperdx-key-bootstrap` Job, which prints plain text with tracing
off. With tracing off no record carries either.

