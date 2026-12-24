package incident

import (
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/krateo-platformops/alert-provider/internal/compare"
)

// TestWriteIncidentExamples writes, when EXAMPLES_OUT is set, three incidents of one grouped alert as
// the writer creates them (no analysis agent): two for pods, one for a volume claim. Made-up names.
func TestWriteIncidentExamples(t *testing.T) {
	out := os.Getenv("EXAMPLES_OUT")
	if out == "" {
		t.Skip("EXAMPLES_OUT is not set")
	}
	c := newCaseNoAgent(t)
	t0, ticks := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), 0
	c.w.now = func() time.Time { ticks++; return t0.Add(time.Duration(ticks) * time.Second) }
	keys := []string{"k8s.namespace.name", "k8s.pod.name", "k8s.persistentvolumeclaim.name"}
	g := func(m map[string]string) FiringGroup {
		return FiringGroup{Key: m, Value: "96.2", Since: "2026-12-23T11:40:00Z"}
	}
	c.fireAgg(Alert{Namespace: ns, Severity: "Critical", Alert: compare.Alert{Name: "example-grouped-alert", DisplayName: "Example: a volume or pod is in trouble",
		Interval: "15m", Threshold: "90", ThresholdType: "above", Description: "An example alert with groups.", Runbook: "Find the workload and its volume."},
		Aggregated: &Aggregated{Metric: "example-metric", Aggregation: "max", GroupBy: keys, Windows: 1, Groups: []FiringGroup{
			g(map[string]string{"k8s.namespace.name": "example-team", "k8s.pod.name": "shop-web-7d9f-abcde"}),
			g(map[string]string{"k8s.namespace.name": "example-team", "k8s.pod.name": "shop-worker-5c4b-fghij"}),
			g(map[string]string{"k8s.namespace.name": "example-data", "k8s.persistentvolumeclaim.name": "data-example-0"})}}})
	c.kube.mu.Lock()
	var names []string
	for k := range c.kube.incidents {
		names = append(names, k)
	}
	sort.Strings(names)
	var doc []byte
	for i, k := range names {
		inc := clone(c.kube.incidents[k])
		meta := inc["metadata"].(map[string]any)
		for _, f := range []string{"resourceVersion", "generation", "uid"} {
			delete(meta, f)
		}
		// The answer-format instructions every prompt ends with are cut: they are long and the same as today's.
		sp := inc["spec"].(map[string]any)
		if pr, ok := sp["prompt"].(string); ok {
			if i := strings.Index(pr, "\n\nAfter the markdown analysis"); i > 0 {
				sp["prompt"] = pr[:i] + "\n\n[the answer-format instructions are left out of this example]"
			}
		}
		meta["creationTimestamp"] = t0.Add(time.Duration(i+1) * time.Second).Format(time.RFC3339)
		b, err := yaml.Marshal(inc)
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			doc = append(doc, []byte("---\n")...)
		}
		doc = append(doc, b...)
	}
	c.kube.mu.Unlock()
	if err := os.WriteFile(out, doc, 0o644); err != nil {
		t.Fatal(err)
	}
}
