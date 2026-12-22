#!/bin/bash
# The hyperdx-api-token Secret, on a REAL cluster (kind, in CI: .github/workflows/secret-proof.yaml).
# The chart makes the Secret EMPTY (templates/hyperdx-token-secret.yaml) so that the key-bootstrap Job
# needs only `patch` on that one name. What has to hold, with a real Helm:
#   A  fresh install: the Secret is Helm's, empty; the Job's ServiceAccount fills it; two upgrades and
#      an uninstall leave the token byte for byte; the manifest of every revision holds the same Secret
#      document, with no data and no copy of the token; a reinstall of the same release adopts the kept
#      Secret and leaves the token as it was. The pod waits (CreateContainerConfigError) while the Secret
#      is empty and starts to pull its image once it is filled: no worse than a missing Secret.
#   B  a Secret that existed before (made by the Job through the API, no Helm metadata: every earlier
#      installation): install, two upgrades and an uninstall leave it as it was, and the release does not
#      own it.
#   C  a Secret that another release owns is left alone the same way.
#   M  mutations of the template, run through the same check: `data: {}` and a key with an empty value.
#      The check must see the second one wipe the token, or it proves nothing; what `data: {}` does is
#      printed (it is the answer to "does an empty data wipe the token").
# Test values only, made here; nothing printed authenticates.
set -uo pipefail
NS=krateo-system
P=$(cd "$(dirname "$0")" && pwd)
AP=$(cd "$P/../.." && pwd)
W=${WORK:-$(mktemp -d)}; mkdir -p "$W"
FAILS=0; N=0
pass() { N=$((N+1)); echo "PASS  $*"; }; fail() { N=$((N+1)); FAILS=$((FAILS+1)); echo "FAIL  $*"; }
k() { kubectl -n "$NS" "$@"; }
rand() { python3 -I -c 'import secrets; print(secrets.token_hex(12))'; }
BOOT="--as=system:serviceaccount:$NS:krateo-alert-provider-bootstrap"
SECRET=hyperdx-api-token
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

chart() { # chart <dir> [emptydata|emptykey]
  rm -rf "$1"; cp -R "$AP/helm/alert-provider" "$1"
  sed -i 's/CHART_VERSION/0.0.0/g' "$1/Chart.yaml"
  case "${2:-}" in
    emptydata) sed -i 's/^type: Opaque$/type: Opaque\ndata: {}/' "$1/templates/hyperdx-token-secret.yaml" ;;
    emptykey)  sed -i 's/^type: Opaque$/type: Opaque\ndata:\n  accessKey: ""/' "$1/templates/hyperdx-token-secret.yaml" ;;
  esac
}
# The pod runs the pause image: it pulls, so the kubelet gets to the Secret reference (it resolves the
# environment only after the image is there); with no Secret key it waits in CreateContainerConfigError,
# and with the key it runs.
install() { helm upgrade --install "$1" "$2" -n "$NS" --create-namespace --set image.repository=registry.k8s.io/pause --set image.tag=3.10 "${@:3}" >/dev/null; }
data() { k get secret "$SECRET" -o jsonpath='{.data}' 2>/dev/null; }
APISERVER=$(kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$W/ca.crt"
fill() { # as the Job does: a merge patch of stringData, with the bootstrap ServiceAccount's own token (kubectl patch would GET first)
  local tok; tok=$(k create token krateo-alert-provider-bootstrap)
  curl -sS --fail-with-body --cacert "$W/ca.crt" -X PATCH -H "Authorization: Bearer $tok" -H 'Content-Type: application/merge-patch+json' \
    -d "{\"stringData\":{\"token\":\"T-$(rand)\",\"accessKey\":\"A-$(rand)\"}}" "$APISERVER/api/v1/namespaces/$NS/secrets/$SECRET" >/dev/null
}
manifest_secret() { # the Secret document of a release revision, "" when there is none
  helm get manifest "$1" -n "$NS" --revision "$2" | python3 -I -c '
import sys
docs = sys.stdin.read().split("\n---")
print("\n".join(d.strip() for d in docs if "kind: Secret" in d and "name: hyperdx-api-token" in d))'
}
clean() { helm uninstall "$@" -n "$NS" >/dev/null 2>&1; k delete secret "$SECRET" --ignore-not-found >/dev/null 2>&1; true; }

# lifecycle <label> <chart dir> : the token survives two upgrades and an uninstall; prints KEPT or WIPED
lifecycle() {
  local rel=$1 dir=$2 before after i
  install "$rel" "$dir"
  fill; before=$(data)
  [ -n "$before" ] || { echo "NO-DATA"; return 2; }
  for i in 61 62; do install "$rel" "$dir" --set config.reconcileInterval=$i; done
  after=$(data)
  if [ "$before" = "$after" ]; then echo KEPT; else echo WIPED; fi
}

echo "== A: fresh install ($(date -u +%H:%M:%SZ))"
chart "$W/a"
clean a
install a "$W/a"
own=$(k get secret "$SECRET" -o jsonpath='{.metadata.annotations.meta\.helm\.sh/release-name}|{.metadata.labels.app\.kubernetes\.io/managed-by}|{.metadata.annotations.helm\.sh/resource-policy}')
[ "$own" = "a|Helm|keep" ] && pass "A: the Secret is Helm's (release a), managed-by Helm, resource-policy keep" || fail "A: ownership/keep is '$own'"
[ -z "$(data)" ] && pass "A: the Secret is empty after the install" || fail "A: the Secret holds data right after the install"
# the pod waits while the Secret is empty
reason=""
for _ in $(seq 1 40); do
  reason=$(k get pods -l app=krateo-alert-provider -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}' 2>/dev/null)
  case "$reason" in ""|ContainerCreating|PodInitializing) ;; *) break;; esac; sleep 3
done
[ "$reason" = "CreateContainerConfigError" ] && pass "A: with the Secret empty the pod waits in CreateContainerConfigError" || fail "A: the pod's waiting reason with the Secret empty is '$reason'"
# the Job's ServiceAccount fills it; and can do nothing else
fill; t0=$(data)
[ -n "$t0" ] && pass "A: the bootstrap ServiceAccount patched the token in" || fail "A: the patch as the bootstrap ServiceAccount left no data"
for v in get list update delete; do
  [ "$(k auth can-i $v secret/$SECRET "$BOOT")" = no ] && pass "A: the bootstrap ServiceAccount cannot $v the Secret" || fail "A: the bootstrap ServiceAccount can $v the Secret"
done
[ "$(k auth can-i patch secret/other "$BOOT")" = no ] && pass "A: ... nor patch another Secret" || fail "A: the bootstrap ServiceAccount can patch another Secret"
[ "$(k auth can-i create secret "$BOOT")" = no ] && pass "A: ... nor create one" || fail "A: the bootstrap ServiceAccount can create a Secret"
run=""
for _ in $(seq 1 40); do
  run=$(k get pods -l app=krateo-alert-provider -o jsonpath='{.items[0].status.containerStatuses[0].state.running.startedAt}' 2>/dev/null)
  [ -n "$run" ] && break; sleep 3
done
[ -n "$run" ] && pass "A: once the Secret is filled the pod's container starts" || fail "A: after the fill the container did not start"
for i in 61 62; do install a "$W/a" --set config.reconcileInterval=$i; done
[ "$(data)" = "$t0" ] && pass "A: after two upgrades the token is byte for byte the same" || fail "A: the token changed across two upgrades"
m1=$(manifest_secret a 1); m2=$(manifest_secret a 2); m3=$(manifest_secret a 3)
[ -n "$m1" ] && [ "$m1" = "$m2" ] && [ "$m2" = "$m3" ] && pass "A: the Secret document is the same in revisions 1, 2 and 3 (the manifest does not flip)" || fail "A: the Secret document differs between revisions"
printf '%s\n' "$m1" | grep -Eq '^(data|stringData|binaryData):' && fail "A: the manifest carries data" || pass "A: the manifest holds no data and no stringData"
tokval=$(k get secret "$SECRET" -o jsonpath='{.data.accessKey}' | base64 -d)
[ -n "$tokval" ] || fail "A: control: the accessKey is empty, the release check proves nothing"
if helm get all a -n "$NS" | grep -qF "$tokval"; then fail "A: a copy of the token is in the Helm release"; else pass "A: no copy of the token is in the Helm release"; fi
helm uninstall a -n "$NS" >/dev/null
[ "$(data)" = "$t0" ] && pass "A: after the uninstall the Secret is still there, byte for byte" || fail "A: the uninstall removed or changed the Secret"
install a "$W/a"
[ "$(data)" = "$t0" ] && pass "A: a reinstall of the release adopts the kept Secret and leaves the token as it was" || fail "A: the reinstall changed the token"
install a "$W/a" --set config.reconcileInterval=63
[ "$(data)" = "$t0" ] && pass "A: ... and so does an upgrade after it" || fail "A: an upgrade after the reinstall changed the token"
clean a

echo "== B: a Secret from before (no Helm metadata)"
k create secret generic "$SECRET" --from-literal=token="T-$(rand)" --from-literal=accessKey="A-$(rand)" >/dev/null
b0=$(data); chart "$W/b"
install b "$W/b" && pass "B: the install succeeds beside a Secret Helm does not own" || fail "B: the install failed"
for i in 61 62; do install b "$W/b" --set config.reconcileInterval=$i; done
[ "$(data)" = "$b0" ] && pass "B: after the install and two upgrades the token is byte for byte the same" || fail "B: the token changed"
[ -z "$(manifest_secret b 1)" ] && [ -z "$(manifest_secret b 3)" ] && pass "B: the release's manifest does not hold the Secret in any revision (not owned, not adopted)" || fail "B: the manifest holds the Secret"
helm uninstall b -n "$NS" >/dev/null
[ "$(data)" = "$b0" ] && pass "B: after the uninstall it is still there, byte for byte" || fail "B: the uninstall changed it"
clean b

echo "== C: a Secret another release owns"
k create secret generic "$SECRET" --from-literal=token="T-$(rand)" >/dev/null
k label secret "$SECRET" app.kubernetes.io/managed-by=Helm >/dev/null
k annotate secret "$SECRET" meta.helm.sh/release-name=someone-else meta.helm.sh/release-namespace="$NS" >/dev/null
c0=$(data); chart "$W/c"
install c "$W/c" && pass "C: the install succeeds beside a Secret another release owns" || fail "C: the install failed"
for i in 61 62; do install c "$W/c" --set config.reconcileInterval=$i; done
[ "$(data)" = "$c0" ] && [ -z "$(manifest_secret c 3)" ] && pass "C: it is left as it was and is not in the manifest" || fail "C: the Secret changed or entered the manifest"
clean c

echo "== M: the template with an empty data, run through the same check"
chart "$W/m1" emptydata; clean m1
r1=$(lifecycle m1 "$W/m1")
echo "NOTE  M1 'data: {}' in the template: the token is $r1 after two upgrades"
clean m1
chart "$W/m2" emptykey
r2=$(lifecycle m2 "$W/m2")
echo "NOTE  M2 'data: {accessKey: \"\"}' in the template: the token is $r2 after two upgrades"
[ "$r2" = WIPED ] && pass "M: the check sees a key with an empty value wipe the token (so a KEPT above means something)" || fail "M: a key with an empty value left the token ($r2): the check cannot tell"
clean m2
chart "$W/ok"; clean ok
r0=$(lifecycle ok "$W/ok")
[ "$r0" = KEPT ] && pass "M: the shipped template keeps the token in the same check" || fail "M: the shipped template gave $r0 in the same check"
clean ok

echo "== $N checks, $FAILS failed"
[ "$FAILS" -eq 0 ]
