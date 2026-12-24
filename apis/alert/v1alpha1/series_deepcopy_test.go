package v1alpha1

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The copy of a status shares nothing with it: the record of the series is a slice of maps, and a
// shallow copy would let one pass change the record another reads.
func TestTheCopyOfAStatusSharesNoSeries(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC))
	in := &AlertStatus{
		AlertedSeries:      []AlertedSeries{{Group: map[string]string{"pvc": "a"}, LastBreachAt: at}},
		AlertedSeriesFull:  true,
		SeriesTrackedSince: &at,
		Value:              "93.5",
	}
	out := in.DeepCopy()
	if len(out.AlertedSeries) != 1 || out.AlertedSeries[0].Group["pvc"] != "a" || !out.AlertedSeriesFull || out.SeriesTrackedSince == nil || out.Value != "93.5" {
		t.Fatalf("the copy lacks a field: %+v", out)
	}
	out.AlertedSeries[0].Group["pvc"] = "changed"
	later := metav1.NewTime(at.Add(time.Hour))
	*out.SeriesTrackedSince = later
	if in.AlertedSeries[0].Group["pvc"] != "a" {
		t.Error("the copy shares the group map")
	}
	if !in.SeriesTrackedSince.Equal(&at) {
		t.Error("the copy shares seriesTrackedSince")
	}
}
