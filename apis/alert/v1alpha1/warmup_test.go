package v1alpha1

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// HyperDX judges ALIGNED windows (full clock hours for 1h, midnight to midnight for 1d) about a
// minute after each closes, and keeps the state it reached until the next window closes. The model
// here is that: at time t the state comes from the windows that closed at or before t minus the run
// delay, the latest consecutiveWindows of them, and a window that began before the first sync
// counts rows that could not exist, so it reads as absence.
const hyperdxRun = time.Minute

// closedAt is the end of the latest aligned window HyperDX has judged at t.
func closedAt(t time.Time, interval time.Duration) time.Time {
	return t.Add(-hyperdxRun).Truncate(interval)
}

// stateIsClean says the state HyperDX holds at t comes only from windows that began at or after the
// sync, all consecutiveWindows of them.
func stateIsClean(t, sync time.Time, interval time.Duration, windows int) bool {
	first := closedAt(t, interval).Add(-time.Duration(windows) * interval)
	return !first.Before(sync)
}

func absenceAt(sync time.Time, interval string, windows int32) *Alert {
	a := &Alert{Spec: AlertSpec{Interval: interval, ConsecutiveWindows: windows, Threshold: "100", ThresholdType: "below"}}
	ft := metav1.NewTime(sync)
	a.Status.FirstSyncedAt = &ft
	return a
}

// No incident opens from a window that began before the sync, and a real absence is not held back
// longer than one interval past the first moment the state can be trusted.
// MUTATION: a warm-up of one span from the sync (the old WarmupSpan alone) fails the 07:29 row of 1h.
func TestTheWarmupEndsOnlyOnceAWindowAfterTheSyncHasBeenJudged(t *testing.T) {
	day := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for _, hour := range []int{0, 7, 23} {
		for _, minute := range []int{0, 1, 29, 59} {
			sync := day.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute)
			for _, interval := range []string{"5m", "15m", "1h", "1d"} {
				for _, windows := range []int32{1, 3} {
					a := absenceAt(sync, interval, windows)
					d := intervalDurations[interval]
					until, ok := a.WarmingUntil()
					if !ok {
						t.Fatalf("%s %s x%d: not warming", sync.Format("15:04"), interval, windows)
					}
					name := sync.Format("15:04") + " " + interval + " x" + string(rune('0'+windows))
					// from the end of the warm-up on, the state is built from windows that began after the sync
					for _, at := range []time.Time{until, until.Add(time.Second), until.Add(d)} {
						if !stateIsClean(at, sync, d, int(windows)) {
							t.Errorf("%s: at %s the state still comes from a window that began before the sync", name, at.Format("15:04:05"))
						}
					}
					// the first moment it is trusted: the next aligned boundary at or after sync + span, plus the run
					tc := sync.Add(time.Duration(windows) * d)
					if r := tc.Truncate(d); r.Before(tc) {
						tc = r.Add(d)
					}
					tc = tc.Add(hyperdxRun)
					if !stateIsClean(tc, sync, d, int(windows)) || stateIsClean(tc.Add(-time.Second), sync, d, int(windows)) {
						t.Fatalf("%s: the model's first clean moment %s is wrong", name, tc.Format("15:04:05"))
					}
					// a real absence is ALERT by tc, so it opens its incident at the first pass after until;
					// the warm-up costs at most one interval and the slack beyond tc
					if until.Before(tc) {
						t.Errorf("%s: warm-up ends %s, before the first clean moment %s", name, until.Format("15:04:05"), tc.Format("15:04:05"))
					}
					if late := until.Sub(tc); late > d+WarmupSlack {
						t.Errorf("%s: warm-up ends %s after the first clean moment, more than an interval and the slack", name, late)
					}
				}
			}
		}
	}
}

// The example: first sync 07:29, interval 1h. HyperDX judges 07:00-08:00 at 08:00 and keeps ALERT
// until 09:00; a warm-up of one span would end at 08:29 on that state.
func TestTheWarmupOfAnHourlyAlertSyncedAt0729(t *testing.T) {
	sync := time.Date(2026, 12, 19, 7, 29, 0, 0, time.UTC)
	a := absenceAt(sync, "1h", 1)
	until, _ := a.WarmingUntil()
	if want := time.Date(2026, 12, 19, 9, 31, 0, 0, time.UTC); !until.Equal(want) {
		t.Errorf("warm-up ends %s, want %s (07:29 + 1h + 1h + 2m)", until, want)
	}
	if stateIsClean(sync.Add(a.WarmupSpan()), sync, time.Hour, 1) {
		t.Error("control: the state at 08:29 is not stale in the model, so this test proves nothing")
	}
}

// An Alert older than its warm-up on an upgrade does not go back into it: the anchor is its
// creation, long ago.
func TestAnOldAlertIsNotWarming(t *testing.T) {
	a := absenceAt(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "1d", 3)
	if a.warmingAtForTest(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)) {
		t.Error("an Alert synced 18 days ago is warming up")
	}
	if !a.warmingAtForTest(time.Date(2026, 12, 4, 0, 1, 0, 0, time.UTC)) {
		t.Error("control: an Alert synced 3 days and a minute ago (span 3d, one more interval 1d) is not warming")
	}
}

func (mg *Alert) warmingAtForTest(now time.Time) bool { return warmingAt(mg, now) }

// The platform's real times: firstSyncedAt 07:29:18Z, interval 1h, below 1. The incident was created
// at 08:29:19Z (the old end, one span and the requeue slack after the sync) from the ALERT HyperDX
// held for the window 07:00-08:00, which began before the sync; the alert read OK from 09:00:19Z, the
// next full window. The first window that began after the sync is 08:00-09:00, judged at 09:00 and
// seen at 09:00:19: the warm-up must cover the false incident's time and end after that.
// MUTATION: a warm-up of one span (end 08:29:18) fails this.
func TestTheWarmupCoversTheRealFalseIncident(t *testing.T) {
	sync := time.Date(2026, 12, 21, 7, 29, 18, 0, time.UTC)
	a := absenceAt(sync, "1h", 1)
	falseIncident := time.Date(2026, 12, 21, 8, 29, 19, 0, time.UTC)
	cleanSeen := time.Date(2026, 12, 21, 9, 0, 19, 0, time.UTC)
	if !warmingAt(a, falseIncident) {
		t.Error("an incident at 08:29:19 is not held back: it would come from the window 07:00-08:00")
	}
	until, _ := a.WarmingUntil()
	if until.Before(cleanSeen) {
		t.Errorf("the warm-up ends %s, before the clean window was seen at %s", until, cleanSeen)
	}
	if want := time.Date(2026, 12, 21, 9, 31, 18, 0, time.UTC); !until.Equal(want) {
		t.Errorf("the warm-up ends %s, want %s", until, want)
	}
	if warmingAt(a, until) {
		t.Error("control: still warming at its own end")
	}
}
