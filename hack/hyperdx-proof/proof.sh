#!/bin/bash
# Ratio alerts against a REAL HyperDX (default 2.35.0 = ClickStack 3.2.0, as the CMP ships it), on a
# disposable kind cluster: locally, or in CI (.github/workflows/hyperdx-proof.yaml, one leg per version). alert-provider runs from its source tree (go run), its bootstrap
# provisions HyperDX's admin and keys exactly as the installer's Job does.
#
# Data: OTLP DELTA sums of traces.span.metrics.calls, posted through the real ClickHouse exporter,
# every 20s: 97 rows' worth with krateo.sli.error="false" and 3 with "true", so any window's error
# share is exactly 3/100. Checks:
#   - HyperDX's own ratio (charts/series, seriesReturnType ratio) over a fixed window equals K/N
#     counted straight from ClickHouse for that window, and equals 0.03;
#   - threshold 0.01 fires (ALERT), 0.05 does not (OK), with sum and with increase;
#   - an idle series (no rows at all) does not fire on 0/0;
#   - the tiles alert-provider wrote carry two selects and asRatio.
# Test values only; nothing is printed that authenticates.
#
#   hack/hyperdx-proof/proof.sh          (KEEP=1 keeps the kind cluster; WORK=dir keeps the run's files)
#   Versions, through env (defaults = what the CMP ships today):
#     CLICKSTACK_VERSION  the ClickStack chart release            [3.2.0]
#     CLICKSTACK_SHA256   its release asset's sha256 (verified)   [the 3.2.0 digest]
#     HYPERDX_IMAGE       the image the chart must render         [docker.hyperdx.io/hyperdx/hyperdx:2.35.0]
#     KIND_NODE_IMAGE     the kind node (the CRDs need >= 1.36)   [kindest/node:v1.36.4]
set -uo pipefail
CLICKSTACK_VERSION=${CLICKSTACK_VERSION:-3.2.0}
CLICKSTACK_SHA256=${CLICKSTACK_SHA256:-f92d4a22c950e672981c6caa8d106e63a71fc88441cdb054a7cfef13fa17be95}
HYPERDX_IMAGE=${HYPERDX_IMAGE:-docker.hyperdx.io/hyperdx/hyperdx:2.35.0}
KIND_NODE_IMAGE=${KIND_NODE_IMAGE:-kindest/node:v1.36.4}
# sha256 on macOS (shasum) and Linux CI (sha256sum).
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
P=$(cd "$(dirname "$0")" && pwd)
AP=$(cd "$P/../.." && pwd)
W=${WORK:-$(mktemp -d)}; mkdir -p $W; echo "work dir: $W"
KC=$W/kubeconfig; NS=hdx-proof; FAILS=0; N=0
k() { kubectl --kubeconfig $KC "$@"; }
pass() { N=$((N+1)); echo "PASS  $*"; }; fail() { N=$((N+1)); FAILS=$((FAILS+1)); echo "FAIL  $*"; }
ts() { date -u +%H:%M:%SZ; }
PIDS=(); cleanup() { for p in "${PIDS[@]:-}"; do kill $p 2>/dev/null; done; }; trap cleanup EXIT

echo "== cluster ($(ts))"
if kind get clusters | grep -qx hdx-proof; then kind export kubeconfig --name hdx-proof --kubeconfig $KC >/dev/null 2>&1
else kind create cluster --name hdx-proof --image "$KIND_NODE_IMAGE" --kubeconfig $KC --wait 300s >/dev/null 2>&1 || { echo "kind create failed"; exit 2; }; fi
[ "$(k config current-context)" = kind-hdx-proof ] || { echo "wrong context"; exit 2; }

echo "== data stack ($(ts))"
k apply -f $P/stack.yaml >/dev/null
k -n $NS rollout status deploy/clickhouse deploy/mongo deploy/otel-collector --timeout 900s >/dev/null || { echo "stack not ready"; exit 2; }

echo "== HyperDX ${HYPERDX_IMAGE##*:} (ClickStack $CLICKSTACK_VERSION) ($(ts))"
# The ClickStack chart krateo-observability wraps, pinned by digest.
CS_TGZ=$W/clickstack-$CLICKSTACK_VERSION.tgz
curl -sfL -o $CS_TGZ "https://github.com/ClickHouse/ClickStack-helm-charts/releases/download/clickstack-$CLICKSTACK_VERSION/clickstack-$CLICKSTACK_VERSION.tgz" \
  || { echo "clickstack $CLICKSTACK_VERSION download failed"; exit 2; }
[ "$(sha256 $CS_TGZ)" = "$CLICKSTACK_SHA256" ] || { echo "clickstack chart digest mismatch"; exit 2; }
rm -rf $W/charts && mkdir -p $W/charts && tar xzf $CS_TGZ -C $W/charts
helm --kubeconfig $KC upgrade --install hdx $W/charts/clickstack -n $NS -f $P/clickstack-values.yaml --wait --timeout 20m >/dev/null \
  || { echo "HyperDX not ready"; k -n $NS get pods; exit 2; }
img=$(k -n $NS get deploy hdx-clickstack-app -o jsonpath='{.spec.template.spec.containers[0].image}')
[ "$img" = "$HYPERDX_IMAGE" ] && pass "HyperDX image is $img (expected for ClickStack $CLICKSTACK_VERSION)" || fail "HyperDX image $img, expected $HYPERDX_IMAGE"

echo "== CRDs ($(ts))"
rm -rf $W/.crds && cp -R $AP/helm/alert-provider-crds $W/.crds
perl -pi -e 's/^(version|appVersion): .*/$1: 0.0.0-proof/' $W/.crds/Chart.yaml   # CHART_VERSION is stamped at release
helm template c $W/.crds | k apply --server-side -f - >/dev/null
HELM_CACHE_HOME=$W/.helm/c HELM_CONFIG_HOME=$W/.helm/f HELM_DATA_HOME=$W/.helm/d \
  helm template x oci://ghcr.io/krateo-platformops/charts/incident-provider-crds --version 0.6.0 2>/dev/null \
  | python3 -I $P/crds-only.py \
  | k apply --server-side -f - >/dev/null
k wait --for condition=Established crd --all --timeout 120s >/dev/null && k get crd incidents.observability.krateo.io alerts.observability.krateo.io metrics.observability.krateo.io >/dev/null 2>&1 \
  && pass "Alert, Metric and Incident CRDs established" || fail "CRDs"

# CEL rules of the new field, at the real apiserver.
bad=$(cat <<'EOF'
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: cel-ratio-without-metric, namespace: hdx-proof}
spec: {where: "1=1", interval: 5m, threshold: 1, thresholdType: above, ratio: {labels: {a: b}}}
EOF
)
cel() { local out; for i in $(seq 1 20); do out=$(echo "$1" | k apply --dry-run=server -f - 2>&1); case "$out" in *"$2"*) return 0;; esac; sleep 3; done; return 1; }
cel "$bad" 'requires metricRef' && pass "CRD refuses ratio without metricRef" || fail "CEL: ratio without metricRef admitted"
bad2=$(cat <<'EOF'
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: cel-ratio-p95, namespace: hdx-proof}
spec: {metricRef: {name: span-calls}, aggregation: p95, interval: 5m, threshold: 1, thresholdType: above, ratio: {labels: {a: b}}}
EOF
)
cel "$bad2" 'sum or increase' && pass "CRD refuses a ratio of p95" || fail "CEL: ratio of p95 admitted"
bad3=$(printf '%s\n' 'apiVersion: observability.krateo.io/v1alpha1' 'kind: Alert' 'metadata: {name: cel-between-no-max, namespace: hdx-proof}' \
  'spec: {where: "1=1", interval: 5m, threshold: 1, thresholdType: between}')
cel "$bad3" 'thresholdMax is the upper bound' && pass "CRD refuses between without thresholdMax" || fail "CEL: between without thresholdMax admitted"
bad4=$(printf '%s\n' 'apiVersion: observability.krateo.io/v1alpha1' 'kind: Alert' 'metadata: {name: cel-max-below-min, namespace: hdx-proof}' \
  'spec: {where: "1=1", interval: 5m, threshold: 5, thresholdMax: 1, thresholdType: between}')
cel "$bad4" 'at least threshold' && pass "CRD refuses thresholdMax below threshold" || fail "CEL: thresholdMax < threshold admitted"

echo "== port-forwards ($(ts))"
pf_app() { k -n $NS port-forward deploy/hdx-clickstack-app 13000:3000 18000:8000 >/dev/null 2>&1 & PF_APP=$!; PIDS+=($PF_APP); }
pf_app
k -n $NS port-forward svc/otel-collector 14318:4318 >/dev/null 2>&1 & PIDS+=($!)
k -n $NS port-forward svc/clickhouse 18123:8123 >/dev/null 2>&1 & PIDS+=($!)
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:18000/health && curl -s -o /dev/null http://127.0.0.1:18123/ping && break; sleep 2; done

echo "== feed: 97 ok + 3 failing per post, DELTA, every 20s ($(ts))"
feed() {
  while true; do
    now=$(python3 -I -c 'import time; print(time.time_ns())'); start=$((now - 20000000000))
    python3 -I - "$start" "$now" <<'PY' | curl -s -o /dev/null -X POST -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:14318/v1/metrics
import json, sys
start, now = sys.argv[1:3]
def a(k, v): return {"key": k, "value": {"stringValue": v}}
def dp(err, n): return {"attributes": [a("service.name", "snowplow"), a("span.name", "GET /call"), a("status.code", "STATUS_CODE_UNSET"),
                                       a("http.route", "/call"), a("krateo.sli.error", err)],
                        "startTimeUnixNano": start, "timeUnixNano": now, "asInt": str(n)}
print(json.dumps({"resourceMetrics": [{"resource": {"attributes": [a("service.name", "snowplow")]},
  "scopeMetrics": [{"scope": {"name": "spanmetricsconnector"}, "metrics": [{"name": "traces.span.metrics.calls", "unit": "",
    "sum": {"aggregationTemporality": 1, "isMonotonic": True, "dataPoints": [dp("false", 97), dp("true", 3)]}}]}]}]}))
PY
    sleep 20
  done
}
feed & PIDS+=($!)
sleep 45
rows=$(curl -s "http://127.0.0.1:18123/?query=SELECT%20count()%20FROM%20otel_metrics_sum%20WHERE%20MetricName%3D'traces.span.metrics.calls'%20AND%20AggregationTemporality%3D1")
[ "${rows:-0}" -gt 0 ] && pass "the exporter wrote $rows DELTA rows (AggregationTemporality=1)" || fail "no rows written"

echo "== bootstrap HyperDX keys with alert-provider's own bootstrap ($(ts))"
# The chart makes the Secret empty and the Job only patches it (no `create`): the same here.
k -n $NS get secret hyperdx-api-token >/dev/null 2>&1 || k -n $NS create secret generic hyperdx-api-token >/dev/null
[ -n "$(k -n $NS get secret hyperdx-api-token -o jsonpath='{.data.accessKey}')" ] || {
  PW=$(python3 -I -c 'import secrets; print("Kp9!" + secrets.token_urlsafe(18))')
  ( cd $AP && env KUBECONFIG=$KC HYPERDX_URL=http://127.0.0.1:13000 HYPERDX_ADMIN_EMAIL=admin@hdx-proof.test \
      HYPERDX_ADMIN_PASSWORD="$PW" NAMESPACE=$NS SECRET_NAME=hyperdx-api-token go run . bootstrap >/dev/null 2>&1 )
  unset PW; }
k -n $NS get secret hyperdx-api-token -o jsonpath='{.data}' | python3 -I -c 'import json,sys; print(sorted(json.load(sys.stdin)))' | grep -q accessKey \
  && pass "bootstrap wrote hyperdx-api-token (keys only checked)" || { fail "bootstrap"; exit 1; }
key() { k -n $NS get secret hyperdx-api-token -o jsonpath='{.data.accessKey}' | base64 -d; }

echo "== alert-provider reconciler from source ($(git -C $AP rev-parse --short HEAD)) ($(ts))"
for old in $(lsof -nP -t -iTCP:18080 -sTCP:LISTEN 2>/dev/null); do kill $old; done
( cd $AP && go build -o $W/.bin/alert-provider . ) || { fail "build the test binary"; exit 1; }
env KUBECONFIG=$KC NAMESPACE=$NS HYPERDX_API_URL=http://127.0.0.1:18000 HYPERDX_ACCESS_KEY="$(key)" \
    RECONCILE_INTERVAL=15 WEBHOOK_TARGET_URL=http://krateo-alert-provider.hdx-proof.svc:8080/webhook PORT=18080 DEFAULT_ALERTS_JSON='[]' \
    $W/.bin/alert-provider > $W/alert-provider.log 2>&1 & APID=$!; PIDS+=($APID)
sleep 5; kill -0 $APID 2>/dev/null && pass "alert-provider ($(git -C $AP rev-parse --short HEAD)) is running" || { fail "alert-provider exited: $(tail -1 $W/alert-provider.log | cut -c1-200)"; exit 1; }

cat <<EOF | k apply -f - >/dev/null
apiVersion: observability.krateo.io/v1alpha1
kind: Metric
metadata: {name: span-calls, namespace: $NS}
spec: {metricName: traces.span.metrics.calls, type: sum, description: span-metrics calls (DELTA)}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-fires-sum, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 0.029, thresholdType: above,
       labels: {service.name: snowplow, krateo.sli.error: "true"}, ratio: {labels: {service.name: snowplow}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-fires-increase, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: increase, interval: 5m, threshold: 0.029, thresholdType: above,
       labels: {service.name: snowplow, krateo.sli.error: "true"}, ratio: {labels: {service.name: snowplow}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-ok, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 0.031, thresholdType: above,
       labels: {service.name: snowplow, krateo.sli.error: "true"}, ratio: {labels: {service.name: snowplow}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-idle, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 0.01, thresholdType: above,
       labels: {service.name: ghost, krateo.sli.error: "true"}, ratio: {labels: {service.name: ghost}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-between-fires, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 0.02, thresholdMax: 0.04, thresholdType: between,
       labels: {service.name: snowplow, krateo.sli.error: "true"}, ratio: {labels: {service.name: snowplow}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-between-ok, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 0.04, thresholdMax: 0.05, thresholdType: between,
       labels: {service.name: snowplow, krateo.sli.error: "true"}, ratio: {labels: {service.name: snowplow}}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: ratio-idle-below, namespace: $NS}
spec: {metricRef: {name: span-calls}, aggregation: sum, interval: 5m, threshold: 1, thresholdType: below,
       labels: {service.name: ghost, krateo.sli.error: "true"}, ratio: {labels: {service.name: ghost}}}
EOF
# METRIC `below` RULES, in the two shapes of krateo-observability's default alerts: the disk headroom
# (max, below T, no groupBy) and sre-container-not-ready (max per container, below 1, grouped). HyperDX
# reads a window with no rows as 0, so a plain `below` fires on it; alert-provider pushes the rule as
# its shortfall (a tile formula) when HyperDX is 2.39 or later, and as written before that.
# FORMULAS=1: the HyperDX under test is 2.39 or later. FORMULAS=0: older (the as-written form).
SHORTFALL=${FORMULAS:-0}
feed_gauges() {
  while true; do
    now=$(python3 -I -c 'import time; print(time.time_ns())')
    python3 -I - "$now" <<'PY' | curl -s -o /dev/null -X POST -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:14318/v1/metrics
import json, sys
now = sys.argv[1]
def a(k, v): return {"key": k, "value": {"stringValue": v}}
def gauge(name, res, pt, v):
    return {"resource": {"attributes": [a(k, x) for k, x in res.items()]},
            "scopeMetrics": [{"scope": {"name": "proof"}, "metrics": [{"name": name, "unit": "", "gauge": {"dataPoints": [
                {"attributes": [a(k, x) for k, x in pt.items()], "timeUnixNano": now, "asDouble": v}]}}]}]}
rm = [gauge("proof.disk.available", {"service.name": "proof"}, {"disk": d}, v)
      for d, v in (("ok", 8589934592.0), ("low", 5.0), ("zero", 0.0))]
for pod, v in (("pod-a", 1.0), ("pod-b", 0.0)):
    rm.append(gauge("proof.container.ready", {"service.name": "proof", "k8s.namespace.name": "proof-ns",
                                              "k8s.pod.name": pod, "k8s.container.name": "c"}, {}, v))
print(json.dumps({"resourceMetrics": rm}))
PY
    sleep 20
  done
}
feed_gauges & PIDS+=($!)
sleep 40
cat <<EOF | k apply -f - >/dev/null
apiVersion: observability.krateo.io/v1alpha1
kind: Metric
metadata: {name: disk-avail, namespace: $NS}
spec: {metricName: proof.disk.available, type: gauge, description: a disk gauge}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Metric
metadata: {name: container-ready, namespace: $NS}
spec: {metricName: proof.container.ready, type: gauge, description: a readiness gauge}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: disk-empty, namespace: $NS}
spec: {metricRef: {name: disk-avail}, aggregation: max, interval: 1m, threshold: 3221225472, thresholdType: below, labels: {disk: ghost}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: disk-ok, namespace: $NS}
spec: {metricRef: {name: disk-avail}, aggregation: max, interval: 1m, threshold: 3221225472, thresholdType: below, labels: {disk: ok}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: disk-low, namespace: $NS}
spec: {metricRef: {name: disk-avail}, aggregation: max, interval: 1m, threshold: 3221225472, thresholdType: below, labels: {disk: low}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: disk-zero, namespace: $NS}
spec: {metricRef: {name: disk-avail}, aggregation: max, interval: 1m, threshold: 3221225472, thresholdType: below, labels: {disk: zero}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: cnr-empty, namespace: $NS}
spec: {metricRef: {name: container-ready}, aggregation: max, interval: 1m, consecutiveWindows: 2, threshold: 1, thresholdType: below,
       groupBy: [k8s.namespace.name, k8s.pod.name, k8s.container.name], labels: {k8s.namespace.name: ghost-ns}}
---
apiVersion: observability.krateo.io/v1alpha1
kind: Alert
metadata: {name: cnr-real, namespace: $NS}
spec: {metricRef: {name: container-ready}, aggregation: max, interval: 1m, consecutiveWindows: 2, threshold: 1, thresholdType: below,
       groupBy: [k8s.namespace.name, k8s.pod.name, k8s.container.name]}
EOF
state() { k -n $NS get alerts.observability.krateo.io $1 -o jsonpath='{.status.state}' 2>/dev/null; }
phase() { k -n $NS get alerts.observability.krateo.io $1 -o jsonpath='{.status.phase}' 2>/dev/null; }

echo "== waiting for HyperDX to evaluate (up to 15 min) ($(ts))"
START=$(date +%s); prev=""
while [ $(( $(date +%s) - START )) -lt 900 ]; do
  line="fires-sum=$(state ratio-fires-sum)/$(phase ratio-fires-sum) fires-increase=$(state ratio-fires-increase) ok=$(state ratio-ok) idle=$(state ratio-idle)"
  [ "$line" != "$prev" ] && { echo "+$(( $(date +%s)-START ))s $line"; prev="$line"; }
  [ "$(state ratio-fires-sum)" = ALERT ] && [ "$(state ratio-fires-increase)" = ALERT ] && [ "$(state ratio-between-fires)" = ALERT ] && break
  sleep 15
done
sleep 90   # at least one more evaluation of every alert after the firing ones turned
[ "$(state ratio-fires-sum)" = ALERT ] && pass "3% failing, threshold 2.9% (sum): ALERT" || fail "ratio-fires-sum: $(state ratio-fires-sum)/$(phase ratio-fires-sum)"
[ "$(state ratio-fires-increase)" = ALERT ] && pass "3% failing, threshold 2.9% (increase on DELTA): ALERT" || fail "ratio-fires-increase: $(state ratio-fires-increase)"
[ "$(state ratio-ok)" = OK ] && pass "3% failing, threshold 3.1%: OK, so the evaluated value is in [0.029, 0.031): a ratio, not the error count" || fail "ratio-ok: $(state ratio-ok)"
[ "$(state ratio-between-fires)" = ALERT ] && pass "3% failing, between [2%, 4%] (thresholdMax reaches HyperDX): ALERT" || fail "ratio-between-fires: $(state ratio-between-fires)/$(phase ratio-between-fires)"
[ "$(state ratio-between-ok)" = OK ] && pass "3% failing, between [4%, 5%]: OK" || fail "ratio-between-ok: $(state ratio-between-ok)/$(phase ratio-between-ok)"
s=$(state ratio-idle); [ "$s" = OK ] && pass "idle series, 'above 0.01': evaluated and OK (an idle window reads 0, which is not above)" || fail "ratio-idle (above): state '${s:-none}'"
[ "$(phase ratio-idle-below)" = Invalid ] && k -n $NS get alerts.observability.krateo.io ratio-idle-below -o jsonpath='{.status.error}' | grep -q 'no traffic as 0' \
  && [ -z "$(k -n $NS get alerts.observability.krateo.io ratio-idle-below -o jsonpath='{.status.hyperdxAlertId}')" ] \
  && pass "idle series, 'below 1': refused (phase Invalid, idle reason), nothing pushed to HyperDX" || fail "ratio-idle-below: phase '$(phase ratio-idle-below)'"

echo "== metric below rules ($(ts)), FORMULAS=$SHORTFALL"
hv=$(curl -s http://127.0.0.1:18000/health | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("version",""))')
echo "HyperDX /health version: '$hv'"
[ -n "$hv" ] && pass "alert-provider can read HyperDX's version from /health ('$hv', image ${HYPERDX_IMAGE##*:})" || fail "/health answers no version"
cond() { k -n $NS get alerts.observability.krateo.io $1 -o jsonpath="{.status.conditions[?(@.type=='EmptyWindowSafe')].$2}" 2>/dev/null; }
aid() { k -n $NS get alerts.observability.krateo.io $1 -o jsonpath='{.status.hyperdxAlertId}' 2>/dev/null; }
# HyperDX's own per-evaluation log lines: "Received alert metric" is one evaluation of an alert, and
# "No data returned from ClickHouse for time bucket" is one empty window it then reads as 0 or skips.
hdxlog() { k -n $NS logs deploy/hdx-clickstack-app --all-containers --tail=-1 > $W/hdx.log 2>/dev/null; }
evals() { grep -F "\"alertId\":\"$1\"" $W/hdx.log | grep -c 'Received alert metric'; }
empties() { grep -F "\"alertId\":\"$1\"" $W/hdx.log | grep -c 'No data returned from ClickHouse for time bucket'; }
# HyperDX's /api/v2 allows 100 requests a minute per access key, shared with alert-provider, and
# answers 429 (Retry-After: 60) beyond it. The harness's own calls therefore go through hdx_curl, which
# lets curl wait Retry-After and retry, and the alerts list is read once per poll (alerts_refresh,
# called from watch) instead of once per state asked of it.
hdx_curl() { printf 'header = "Authorization: Bearer %s"\n' "$(key)" | curl -s -K - --retry 5 --retry-max-time 300 "$@"; }
# alerts_refresh replaces alerts.json only with a good answer: HTTP 200 and a list of alerts. curl exits 0
# on a 429 (or a 5xx) once its retries run out, and that body ({"message": ...}) used to replace the list,
# after which astate read '' for every alert, a control that had reached ALERT included.
alerts_refresh() { code=$(hdx_curl -o $W/alerts.json.new -w '%{http_code}' http://127.0.0.1:18000/api/v2/alerts)
  if [ "$code" = 200 ] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("data",d) if isinstance(d,dict) else d; sys.exit(0 if isinstance(d,list) else 1)' $W/alerts.json.new 2>/dev/null; then
    mv $W/alerts.json.new $W/alerts.json
  else echo "alerts_refresh: HTTP $code, keeping the last good list" >&2; return 1; fi; }
astate() { [ -s $W/alerts.json ] || alerts_refresh
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[2])); d=d.get("data",d); print(next((a.get("state","") for a in d if isinstance(a,dict) and a.get("id")==sys.argv[1]),""))' "$1" $W/alerts.json 2>/dev/null; }
# ctl_alert waits, up to 180s, for a control's state to read ALERT, refreshing the list on each try.
ctl_alert() { end=$(( $(date +%s) + 180 ))
  while :; do alerts_refresh || true; [ "$(astate $1)" = ALERT ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 10; done; }
CTL_DISK=""; CTL_CNR=""
if [ "$SHORTFALL" = 1 ]; then
  # The old form, pushed in this run straight to HyperDX: it must reach ALERT on the empty window.
  CTL_DISK=$(HDX_KEY="$(key)" python3 -I $P/old-form.py http://127.0.0.1:18000 ctl-disk-empty disk) || fail "old-form control (disk) not created"
  CTL_CNR=$(HDX_KEY="$(key)" python3 -I $P/old-form.py http://127.0.0.1:18000 ctl-cnr-empty container) || fail "old-form control (container) not created"
fi
NAMES="disk-empty disk-ok disk-low disk-zero cnr-empty cnr-real"
: > $W/states.log
watch() { [ -z "$CTL_DISK$CTL_CNR" ] || alerts_refresh; for n in $NAMES; do echo "$n $(state $n)" >> $W/states.log; done
  for c in $CTL_DISK $CTL_CNR; do echo "ctl-$c $(astate $c)" >> $W/states.log; done; }
if [ "$SHORTFALL" = 1 ]; then
  want() { [ "$(state disk-low)" = ALERT ] && [ "$(state disk-zero)" = ALERT ] && [ "$(state cnr-real)" = ALERT ] \
    && [ "$(astate $CTL_DISK)" = ALERT ] && [ "$(astate $CTL_CNR)" = ALERT ]; }
else
  want() { [ "$(state disk-low)" = ALERT ] && [ "$(state disk-zero)" = ALERT ] && [ "$(state cnr-real)" = ALERT ] \
    && [ "$(state disk-empty)" = ALERT ] && [ "$(state cnr-empty)" = ALERT ]; }
fi
WAIT_FROM=$(date +%s)
while [ $(( $(date +%s) - WAIT_FROM )) -lt 900 ]; do
  watch; hdxlog
  ok=1; for n in $NAMES; do [ "$(evals "$(aid $n)")" -ge 4 ] || ok=0; done
  want && [ $ok = 1 ] && break
  sleep 15
done
watch; hdxlog; sleep 60; watch; hdxlog
N_MIN=4
for n in $NAMES; do
  i=$(aid $n); e=$(evals "$i"); m=$(empties "$i")
  echo "$n: state=$(state $n) alertId=$i evaluations=$e emptyWindows=$m"
done
# What the rules should do, and the evidence the OKs are evaluated OKs: at least N_MIN completed
# evaluations in HyperDX's own log, the empty ones with an empty window logged each time, and no ALERT
# state seen at any poll.
never_alert() { ! grep -q "^$1 ALERT" $W/states.log; }
evidence() { # name, needs-empty-windows
  i=$(aid $1); e=$(evals "$i"); m=$(empties "$i")
  [ "$e" -ge $N_MIN ] && { [ "$2" = no ] || [ "$m" -ge $N_MIN ]; }
}
if [ "$SHORTFALL" = 1 ]; then
  [ "$(cond disk-empty status)" = True ] && [ "$(cond disk-empty reason)" = ShortfallEvaluated ] \
    && pass "disk-empty carries EmptyWindowSafe=True (ShortfallEvaluated)" || fail "disk-empty condition: '$(cond disk-empty status)/$(cond disk-empty reason)'"
  [ "$(state disk-empty)" = OK ] && never_alert disk-empty && evidence disk-empty yes \
    && pass "disk shape, empty window: OK at every poll, with $(evals "$(aid disk-empty)") evaluations and $(empties "$(aid disk-empty)") empty windows in HyperDX's log" \
    || fail "disk-empty: state $(state disk-empty), evaluations $(evals "$(aid disk-empty)"), empty windows $(empties "$(aid disk-empty)")"
  [ "$(state cnr-empty)" = OK ] && never_alert cnr-empty && evidence cnr-empty yes \
    && pass "container-not-ready shape (grouped), empty window: OK at every poll, with $(evals "$(aid cnr-empty)") evaluations and $(empties "$(aid cnr-empty)") empty windows" \
    || fail "cnr-empty: state $(state cnr-empty), evaluations $(evals "$(aid cnr-empty)"), empty windows $(empties "$(aid cnr-empty)")"
  ctl_alert $CTL_DISK && pass "control: the same disk rule in the old form (plain below) reaches ALERT on the empty window, so it was empty and evaluated" || fail "old-form disk control: '$(astate $CTL_DISK)'"
  ctl_alert $CTL_CNR && pass "control: the same grouped rule in the old form reaches ALERT on the empty window" || fail "old-form grouped control: '$(astate $CTL_CNR)'"
  did=$(k -n $NS get alerts.observability.krateo.io disk-empty -o jsonpath='{.status.hyperdxDashboardId}')
  hdx_curl http://127.0.0.1:18000/api/v2/dashboards/$did \
    | python3 -I -c 'import json,sys; d=json.load(sys.stdin); d=d.get("data",d); d=d if isinstance(d,dict) else {}; c=(d.get("tiles") or [{}])[0].get("config",{}); sys.exit(0 if [f.get("expression") for f in c.get("formulas",[])]==["3221225472 - A"] else 1)' \
    && pass "the disk tile carries the shortfall formula '3221225472 - A'" || fail "disk tile formula"
else
  [ "$(cond disk-empty status)" = False ] && [ "$(cond disk-empty reason)" = HyperDXTooOld ] \
    && pass "disk-empty carries EmptyWindowSafe=False (HyperDXTooOld): the limitation is in the status" || fail "disk-empty condition: '$(cond disk-empty status)/$(cond disk-empty reason)'"
  [ "$(state disk-empty)" = ALERT ] && [ "$(state cnr-empty)" = ALERT ] \
    && pass "older HyperDX, rule pushed as written: an empty window fires it, as the condition says (disk and grouped)" || fail "as-written empty windows: disk '$(state disk-empty)', grouped '$(state cnr-empty)'"
fi
# The misread case: on a HyperDX that would read the shortfall form as the metric, a below alert on a
# real value ABOVE the threshold would fire for ever. Here it must stay OK on every HyperDX.
[ "$(state disk-ok)" = OK ] && never_alert disk-ok && evidence disk-ok no \
  && pass "below 3 GiB on a real value of 8 GiB (above the threshold): OK at every poll, $(evals "$(aid disk-ok)") evaluations in HyperDX's log" \
  || fail "disk-ok: state $(state disk-ok), evaluations $(evals "$(aid disk-ok)")"
[ "$(state disk-low)" = ALERT ] && pass "below 3 GiB on a real near-zero value (5 bytes): ALERT" || fail "disk-low: '$(state disk-low)'"
[ "$(state disk-zero)" = ALERT ] && pass "below 3 GiB on a real 0 (a full disk): ALERT" || fail "disk-zero: '$(state disk-zero)'"
[ "$(state cnr-real)" = ALERT ] && pass "container-not-ready shape on a series with one container at 0: ALERT" || fail "cnr-real: '$(state cnr-real)'"
g=$(k -n $NS get alerts.observability.krateo.io cnr-real -o jsonpath='{.status.groups[*].group}' 2>/dev/null)
echo "cnr-real status.groups: $g"
{ echo "$g" | grep -q pod-b && ! echo "$g" | grep -q pod-a; } && pass "cnr-real status.groups names the container at 0 (pod-b) and not the ready one (pod-a)" || fail "cnr-real status.groups: '$g'"

echo "== HyperDX's totals vs ClickHouse's K and N over one fixed 5m window ($(ts))"
# HyperDX 2.35.0's external charts/series API ignores seriesReturnType (it returns both series), so
# the ratio itself is proven by the alerts above; here, that the two totals HyperDX divides are
# exactly ClickHouse's K and N for the same window (DELTA rows summed as-is).
END=$(( ($(date +%s) / 300) * 300 )); START=$((END - 300))
kn=$(curl -s "http://127.0.0.1:18123/" --data-binary "SELECT sumIf(Value, Attributes['krateo.sli.error']='true'), sum(Value) FROM otel_metrics_sum WHERE MetricName='traces.span.metrics.calls' AND Attributes['service.name']='snowplow' AND TimeUnix >= toDateTime64($START,9) AND TimeUnix < toDateTime64($END,9) FORMAT TSV")
K=$(echo "$kn" | cut -f1); NN=$(echo "$kn" | cut -f2)
# hdx_json reads one HyperDX answer into $2 only when it is HTTP 200 and has the shape asked for ($3, a
# python expression over d, the parsed body). curl exits 0 on a 429 or 5xx once its retries run out, and
# prints nothing when the last retry's connection is dropped, so the exit status, the HTTP code and the shape
# are all checked. Anything else prints the code and the first 300 bytes of the body (the access key is only
# in the header), restarts the app port-forward if it died, waits for the 100-a-minute window and tries
# again, at most 5 times; then it fails the harness with that diagnostic. $4 is a POST body, if any.
hdx_json() { local path=$1 out=$2 shape=$3 body=${4:-} code rc n
  for n in 1 2 3 4 5; do
    kill -0 $PF_APP 2>/dev/null || { echo "hdx_json: the app port-forward (pid $PF_APP) has exited, restarting it" >&2; pf_app; sleep 3; }
    if [ -n "$body" ]; then
      code=$(printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$(key)" \
        | curl -s -K - --retry 5 --retry-max-time 300 -o $out -w '%{http_code}' -X POST --data-binary "$body" http://127.0.0.1:18000$path); rc=$?
    else code=$(hdx_curl -o $out -w '%{http_code}' http://127.0.0.1:18000$path); rc=$?; fi
    if [ "$code" = 200 ] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if ('"$shape"') else 1)' $out 2>/dev/null; then return 0; fi
    echo "hdx_json: $path attempt $n: curl exit $rc, HTTP $code, body ($(wc -c < $out 2>/dev/null || echo 0) bytes): $(head -c 300 $out 2>/dev/null | tr '\n' ' ')" >&2
    sleep 20
  done
  echo "hdx_json: $path: no HTTP 200 with the expected shape after 5 attempts (last: HTTP $code)" >&2; return 1; }
hdx_json /api/v2/sources $W/sources.json 'any(isinstance(s, dict) and s.get("kind") == "metric" for s in (d.get("data", d) if isinstance(d, dict) else d))' \
  && src=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("data",d) if isinstance(d,dict) else d; print([s["id"] for s in d if isinstance(s,dict) and s.get("kind")=="metric"][0])' $W/sources.json) || src=""
body=$(python3 -I $P/series-body.py "$src" "$START" "$END")
got=""
if [ -n "$src" ] && hdx_json /api/v2/charts/series $W/series.json 'isinstance(d, dict) and isinstance(d.get("data"), list)' "$body"; then
  got=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[2]))["data"]; b=[r for r in d if r.get("ts_bucket")==int(sys.argv[1])*1000]; print(b[0].get("series_0.data"), b[0].get("series_1.data")) if b else print("no-bucket")' "$START" $W/series.json)
fi
echo "window [$START,$END): ClickHouse K=$K N=$NN; HyperDX K,N=$got"
[ "$got" = "$K $NN" ] && python3 -I -c "import sys; K,N=float(sys.argv[1]),float(sys.argv[2]); sys.exit(0 if N>0 and abs(K/N-0.03)<1e-12 else 1)" "$K" "$NN" \
  && pass "HyperDX's totals are exactly ClickHouse's K=$K, N=$NN (K/N = 0.03)" || fail "HyperDX totals '$got' vs ClickHouse '$K $NN'"

echo "== the tiles alert-provider wrote ($(ts))"
did=$(k -n $NS get alerts.observability.krateo.io ratio-fires-sum -o jsonpath='{.status.hyperdxDashboardId}')
hdx_curl http://127.0.0.1:18000/api/v2/dashboards/$did \
  | python3 -I -c 'import json,sys; d=json.load(sys.stdin); d=d.get("data",d); d=d if isinstance(d,dict) else {}; c=(d.get("tiles") or [{}])[0].get("config",{}); sys.exit(0 if c.get("asRatio") is True and len(c.get("select",[]))==2 else 1)' \
  && pass "the tile carries two selects with asRatio: true" || fail "tile shape"
grep -c -i 'error' $W/alert-provider.log | xargs -I{} echo "alert-provider log: {} error line(s) (see alert-provider.log)"

[ "${KEEP:-0}" = 1 ] || kind delete cluster --name hdx-proof >/dev/null 2>&1
echo; echo "$((N-FAILS)) of $N checks passed"; [ $FAILS = 0 ]
