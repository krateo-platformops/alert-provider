package compare

import "testing"

// Pairs the lists were not written from: the texts are those of the Kubernetes scheduler, kubelet and probes, containerd, Go's net
// and crypto packages and the OCI distribution error codes, each row naming the file (and line) that writes it. The statement is
// an incident's root cause quoting one text; the record is the other. Half are the same kind (false: stands), half another
// (true: overruled), and some have no known text (false: nothing is judged).
// MUTATION: reading the kind from a record's label, or judging on an unknown kind, fails rows of it.
func TestTextsFromTheSourcesAreToldApartByKind(t *testing.T) {
	for _, c := range []struct {
		name, statement, record string
		differ                  bool
	}{
		// pkg/probe/http/http.go:147 + Go net
		{"probe refused vs 503", "Readiness probe failed: dial tcp 10.1.2.3:8080: connect: connection refused", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Readiness probe failed: HTTP probe failed with statuscode: 503", true},
		// pkg/probe/http/http.go:147
		{"probe 500 vs 503", "HTTP probe failed with statuscode: 500", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Readiness probe failed: HTTP probe failed with statuscode: 503", false},
		// pkg/probe/grpc/grpc.go:115 + Go net/http
		{"probe grpc timeout vs http client timeout", "timeout: health rpc did not complete within 1s", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Liveness probe failed: Get \"http://10.0.0.1:80/healthz\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)", false},
		// pkg/probe/grpc/grpc.go:115 + Go net
		{"probe grpc timeout vs refused", "timeout: health rpc did not complete within 1s", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Liveness probe failed: dial tcp 10.0.0.1:50051: connect: connection refused", true},
		// pkg/probe/grpc/grpc.go:112, http.go:147
		{"probe grpc not implemented vs 404", "error: this server does not implement the grpc health protocol (grpc.health.v1.Health): unknown service", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Readiness probe failed: HTTP probe failed with statuscode: 404", false},
		// pkg/kubelet/prober/prober.go:114,130 + Go net
		{"probe errored vs refused", "Startup probe errored and resulted in unknown state: dial tcp 10.0.0.1:80: connect: connection refused", "Pod a-lk98k75gb8-kww4d in namespace x: Unhealthy Startup probe failed: dial tcp 10.0.0.1:80: connect: connection refused", false},
		// core/remotes/docker/resolver.go:394,376 (containerd)
		{"pull not found vs private repo", "docker.io/library/foo:1.0: not found", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": pull access denied, repository does not exist or may require authorization: authorization failed", false},
		// core/remotes/docker/resolver.go:53; core/remotes/errors/errors.go:43
		{"pull authorization failed vs 401", "authorization failed", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": unexpected status from GET request to https://registry.example/token: 401 Unauthorized", false},
		// pkg/kubelet/images/image_manager.go:356
		{"pull backoff has no cause vs not found", "Back-off pulling image \"foo:1.0\"", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": rpc error: code = NotFound desc = foo:1.0: not found", false},
		// core/remotes/errors/errors.go:43 (429); distribution error codes
		{"pull rate limit vs not found", "unexpected status from GET request to https://registry-1.docker.io/v2/x/manifests/1: 429 Too Many Requests - Server message: toomanyrequests: You have reached your pull rate limit", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": foo:1.0: not found", true},
		// Go net/dnsclient.go, net/http
		{"pull i/o timeout vs no such host", "dial tcp 10.0.0.5:443: i/o timeout", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": Get \"https://registry.example/v2/\": dial tcp: lookup registry.example on 10.96.0.10:53: no such host", true},
		// Go net/http transport.go
		{"pull tls handshake timeout vs i/o timeout", "net/http: TLS handshake timeout", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": dial tcp 10.0.0.5:443: i/o timeout", false},
		// Go crypto/x509 verify.go
		{"pull x509 unknown authority vs expired", "x509: certificate signed by unknown authority", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": tls: failed to verify certificate: x509: certificate has expired or is not yet valid", false},
		// Go crypto/x509 verify.go; errors.go:43
		{"pull x509 vs 401", "x509: certificate signed by unknown authority", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": unexpected status from GET request to https://registry.example/token: 401 Unauthorized", true},
		// OCI distribution spec error codes
		{"pull name unknown vs not found", "name unknown: repository name not known to registry", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": foo:1.0: not found", false},
		// OCI distribution spec error codes
		{"pull denied vs authentication required", "denied: requested access to the resource is denied", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": unauthorized: authentication required", false},
		// pkg/kubelet/images/types.go:42
		{"pull invalid name vs not found", "InvalidImageName: Failed to apply default image tag", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": foo:1.0: not found", false},
		// docker/cli credential helpers, AWS ECR
		{"pull ecr credentials vs not found", "no basic auth credentials", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": foo:1.0: not found", true},
		// Go net/dnsclient_unix.go
		{"pull dns server misbehaving vs i/o timeout", "dial tcp: lookup registry.example on 10.96.0.10:53: server misbehaving", "Pod a-lk98k75gb8-kww4d in namespace x: Failed Failed to pull image \"foo:1.0\": dial tcp 10.0.0.5:443: i/o timeout", true},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go:162
		{"sched cpu vs memory", "0/5 nodes are available: 5 Insufficient cpu.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", true},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go:162, tainttoleration/taint_toleration.go:114
		{"sched cpu vs cpu and taint", "0/5 nodes are available: 5 Insufficient cpu.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 2 Insufficient cpu, 3 node(s) had untolerated taint(s).", false},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go:140, nodeports/node_ports.go:49
		{"sched too many pods vs free ports", "0/5 nodes are available: 5 Too many pods.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 node(s) didn't have free ports for the requested pod ports.", false},
		// pkg/scheduler/framework/plugins/tainttoleration/taint_toleration.go:114, nodeaffinity/node_affinity.go:63
		{"sched taint vs affinity", "0/5 nodes are available: 5 node(s) had untolerated taint(s).", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 node(s) didn't match Pod's node affinity/selector.", true},
		// pkg/scheduler/framework/plugins/interpodaffinity/filtering.go:41, podtopologyspread/plugin.go:41
		{"sched anti-affinity vs topology spread", "0/5 nodes are available: 5 node(s) didn't match pod anti-affinity rules.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 node(s) didn't match pod topology spread constraints.", false},
		// pkg/scheduler/framework/plugins/volumebinding/volume_binding.go:374, binder.go:67
		{"sched unbound pvc vs pv node affinity", "0/5 nodes are available: pod has unbound immediate PersistentVolumeClaims.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 node(s) didn't match PersistentVolume's node affinity.", false},
		// pkg/scheduler/framework/plugins/volumebinding/binder.go:65, helper/resource_fit.go
		{"sched no pv to bind vs memory", "0/5 nodes are available: 5 node(s) didn't find available persistent volumes to bind.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", true},
		// pkg/scheduler/framework/plugins/volumebinding/binder.go:69
		{"sched not enough free storage vs memory", "0/5 nodes are available: 5 node(s) did not have enough free storage.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", true},
		// pkg/scheduler/framework/plugins/nodeunschedulable/node_unschedulable.go:47
		{"sched unschedulable node has no kind", "0/5 nodes are available: 5 node(s) were unschedulable.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", false},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go (extended resource)
		{"sched gpu vs memory", "0/5 nodes are available: 5 Insufficient nvidia.com/gpu.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", true},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go (ephemeral-storage)
		{"sched ephemeral storage vs memory", "0/5 nodes are available: 5 Insufficient ephemeral-storage.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 Insufficient memory.", true},
		// pkg/scheduler/framework/plugins/helper/resource_fit.go
		{"sched memory vs memory and cpu", "0/5 nodes are available: 5 Insufficient memory.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 3 Insufficient cpu, 2 Insufficient memory.", false},
		// pkg/scheduler/framework/plugins/interpodaffinity/filtering.go:39, nodeaffinity/node_affinity.go:63
		{"sched pod affinity vs node affinity", "0/5 nodes are available: 5 node(s) didn't match pod affinity rules.", "Pod a-lk98k75gb8-kww4d in namespace x: FailedScheduling 0/5 nodes are available: 5 node(s) didn't match Pod's node affinity/selector.", false},
	} {
		if got := KindsDiffer(c.statement, recs(c.record)); got != c.differ {
			t.Errorf("%s: KindsDiffer = %v, want %v", c.name, got, c.differ)
		}
	}
}
