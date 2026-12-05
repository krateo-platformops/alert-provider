package hyperdx_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/alert-provider/internal/compare"
	"github.com/krateo-platformops/alert-provider/internal/golden"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx"
	"github.com/krateo-platformops/alert-provider/internal/hyperdx/hyperdxtest"
)

var ctx = context.Background()

func client(t *testing.T) (*hyperdx.Client, *hyperdxtest.API) {
	api := hyperdxtest.New()
	t.Cleanup(api.Close)
	return hyperdx.New(api.URL, "k"), api
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if d := golden.Diff(want, got); d != "" {
		t.Errorf("%s (-want +got):\n%s", what, d)
	}
}

func writes(api *hyperdxtest.API, methods ...string) []hyperdxtest.Write {
	out := []hyperdxtest.Write{}
	for _, w := range api.Writes() {
		for _, m := range methods {
			if w.Method == m {
				out = append(out, w)
			}
		}
	}
	return out
}

var fields = hyperdx.AlertFields{Interval: "5m", Threshold: json.Number("1"), ThresholdType: "above", Message: "m"}

func TestTheWebhookBodyCarriesTheTitleAndTheRealState(t *testing.T) {
	for _, want := range []string{`"alertName":"{{title}}"`, `"state":"{{state}}"`} {
		if !strings.Contains(hyperdx.DefaultWebhookBody, want) {
			t.Errorf("body lacks %s", want)
		}
	}
}

func TestAnExistingWebhookWithAnOldBodyIsUpdatedInPlace(t *testing.T) {
	c, api := client(t)
	api.Put("webhooks", map[string]any{"id": "w1", "name": "krateo-alert-provider", "service": "generic", "url": "http://x/****",
		"body": `{"alertName":"{{title}}","state":"ALERT","source":"hyperdx-alert"}`})
	id, created, err := c.EnsureWebhook(ctx, "krateo-alert-provider", "http://x/webhook", "")
	eq(t, "ensure", []any{id, created, err}, []any{"w1", false, nil})
	eq(t, "body", api.Get("webhooks", "w1")["body"], hyperdx.DefaultWebhookBody)
	eq(t, "writes", api.Writes(), []hyperdxtest.Write{hyperdxtest.W("PUT", "webhooks", "w1")})
	api.ClearWrites()
	id, created, _ = c.EnsureWebhook(ctx, "krateo-alert-provider", "http://x/webhook", "")
	eq(t, "again", []any{id, created, len(api.Writes())}, []any{"w1", false, 0})
}

func TestAMissingWebhookIsCreated(t *testing.T) {
	c, api := client(t)
	id, created, err := c.EnsureWebhook(ctx, "krateo-alert-provider", "http://x/webhook", "d")
	if err != nil || !created {
		t.Fatalf("created %v err %v", created, err)
	}
	w := api.Get("webhooks", id)
	eq(t, "webhook", w, map[string]any{"id": id, "name": "krateo-alert-provider", "service": "generic",
		"url": "http://x/webhook", "description": "d", "body": hyperdx.DefaultWebhookBody})
}

func TestUpdatesANameMatchedAlertWhoseThresholdDrifted(t *testing.T) {
	c, api := client(t)
	api.Put("alerts", map[string]any{"id": "h1", "name": "my-alert", "state": "ALERT", "interval": "5m", "threshold": 0,
		"thresholdType": "above", "message": "m"})
	out, err := c.EnsureAlert(ctx, "my-alert", "d1", "count", "hook", fields)
	eq(t, "out", []any{out["id"], err}, []any{"h1", nil})
	eq(t, "writes", api.Writes(), []hyperdxtest.Write{hyperdxtest.W("PUT", "alerts", "h1")})
	eq(t, "threshold", api.Get("alerts", "h1")["threshold"], 1)
}

func TestDoesNotWriteWhenTheNameMatchAlreadyAgrees(t *testing.T) {
	c, api := client(t)
	api.Put("alerts", map[string]any{"id": "h1", "name": "my-alert", "state": "OK", "interval": "5m", "threshold": 1,
		"thresholdType": "above", "message": "m"})
	_, _ = c.EnsureAlert(ctx, "my-alert", "d1", "count", "hook", fields)
	eq(t, "writes", len(api.Writes()), 0)
}

func TestComparesAsStringsSo1AndQuoted1AreNotPerpetualDrift(t *testing.T) {
	c, api := client(t)
	api.Put("alerts", map[string]any{"id": "h1", "name": "my-alert", "state": "OK", "interval": "5m", "threshold": 1,
		"thresholdType": "above", "message": "m"})
	f := fields
	f.Threshold = "1"
	_, _ = c.EnsureAlert(ctx, "my-alert", "d1", "count", "hook", f)
	eq(t, "writes", len(api.Writes()), 0)
}

func TestStillCreatesWhenNoAlertCarriesTheName(t *testing.T) {
	c, api := client(t)
	out, err := c.EnsureAlert(ctx, "my-alert", "d1", "count", "hook", fields)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "writes", api.Writes(), []hyperdxtest.Write{hyperdxtest.W("POST", "alerts", "")})
	a := api.Get("alerts", out["id"].(string))
	eq(t, "alert", a, map[string]any{"id": out["id"], "name": "my-alert", "source": "tile", "dashboardId": "d1",
		"tileId": "count", "interval": "5m", "threshold": 1, "thresholdType": "above",
		"channel": map[string]any{"type": "webhook", "webhookId": "hook"}, "message": "m", "state": "OK"})
}

func TestAnEmptyMessageIsTheDefault(t *testing.T) {
	c, api := client(t)
	f := fields
	f.Message = ""
	out, _ := c.EnsureAlert(ctx, "my-alert", "d1", "count", "hook", f)
	eq(t, "message", api.Get("alerts", out["id"].(string))["message"], "my-alert threshold crossed — incident-agent will auto-triage.")
}

func TestCreatesTheDashboardWhenNoneCarriesTheName(t *testing.T) {
	c, api := client(t)
	dash, tile, err := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "ServiceName = 'x'", nil)
	if err != nil {
		t.Fatal(err)
	}
	d := api.Get("dashboards", dash)
	eq(t, "dashboard", d, map[string]any{"id": dash, "name": "krateo-alert-x", "tags": []any{}, "tiles": []any{map[string]any{
		"id": tile, "x": 0, "y": 0, "w": 6, "h": 3, "name": "krateo-alert-x",
		"config": map[string]any{"displayType": "line", "sourceId": "src-1", "asRatio": false, "fillNulls": true,
			// whereLanguage sql is load-bearing: omitted, the SQL filter becomes a full-text search
			"select": []any{map[string]any{"aggFn": "count", "where": "ServiceName = 'x'", "whereLanguage": "sql"}}}}}})
}

func TestReusesAnExistingDashboardWithoutPosting(t *testing.T) {
	c, api := client(t)
	api.Put("dashboards", map[string]any{"id": "d1", "name": "krateo-alert-x", "tiles": []any{map[string]any{"id": "t1"}}})
	dash, tile, _ := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "", nil)
	eq(t, "ids", []any{dash, tile}, []any{"d1", "t1"})
	eq(t, "writes", len(api.Writes()), 0)
}

func TestATakenTileIsNeverReused(t *testing.T) {
	c, api := client(t)
	api.Put("dashboards", map[string]any{"id": "d1", "name": "krateo-alert-x", "tiles": []any{map[string]any{"id": "t1"}}})
	dash, _, _ := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "", map[string]bool{"t1": true})
	if dash == "d1" {
		t.Error("reused a taken tile")
	}
}

func TestCreateAndUpdateBuildTheSameTile(t *testing.T) {
	c, api := client(t)
	dash, tile, _ := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "a = 1", nil)
	created := api.Get("dashboards", dash)
	if err := c.UpdateDashboardTile(ctx, dash, "krateo-alert-x", map[string]any{"id": "src-1"}, "a = 1", tile); err != nil {
		t.Fatal(err)
	}
	eq(t, "tile", api.Get("dashboards", dash), created)
}

func TestTileWhereReadsTheTileAndMissesAGoneDashboard(t *testing.T) {
	c, _ := client(t)
	dash, _, _ := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "a = 1", nil)
	w, found, err := c.TileWhere(ctx, dash)
	eq(t, "live", []any{w, found, err}, []any{"a = 1", true, nil})
	_, found, _ = c.TileWhere(ctx, "nope")
	eq(t, "gone", found, false)
}

func TestBucketsAreSummedPerGroupMostFrequentFirst(t *testing.T) {
	c, api := client(t)
	api.SetSeries([]any{map[string]any{"group": []any{"b"}, "series_0.data": "2"}, map[string]any{"group": []any{"a"}, "series_0.data": "1"},
		map[string]any{"group": []any{"a"}, "series_0.data": 4}})
	rows, err := c.RecordCounts(ctx, "src", "x = 1", 300, "g")
	eq(t, "rows", []any{rows, err}, []any{[]compare.Row{{Record: "a", Count: 5}, {Record: "b", Count: 2}}, nil})
	body := api.SeriesRequests()[0]
	end, _ := body["endTime"].(float64)
	start, _ := body["startTime"].(float64)
	eq(t, "window", end-start, 300000)
	eq(t, "granularity", body["granularity"], "5m")
	eq(t, "series", body["series"], []any{map[string]any{"sourceId": "src", "aggFn": "count", "where": "x = 1",
		"whereLanguage": "sql", "groupBy": []any{"g"}}})
}

func TestAnHTTPErrorSaysWhatRequestsSaid(t *testing.T) {
	c, api := client(t)
	api.Fail = func(string, string, string) int { return 400 }
	_, err := c.ListAlerts(ctx)
	if err == nil || err.Error() != "400 Client Error: Bad Request for url: "+api.URL+"/api/v2/alerts" {
		t.Fatalf("err %v", err)
	}
}

func TestMetricSourceIsTheSourceOfKindMetric(t *testing.T) {
	c, _ := client(t)
	src, err := c.MetricSource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "id", hyperdx.ID(src), "src-m")
}

// A source is picked by kind, not position: an install that lists its traces first still has its
// row alerts read the logs they were written for.
func TestASourceIsPickedByKindNotPosition(t *testing.T) {
	c, api := client(t)
	api.Sources = []any{map[string]any{"id": "src-t", "kind": "trace"}, map[string]any{"id": "src-1", "kind": "log"}}
	srcs, err := c.Sources(ctx)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := hyperdx.OfKind(srcs, hyperdx.KindLog)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "logs", hyperdx.ID(logs), "src-1")
	traces, err := hyperdx.OfKind(srcs, hyperdx.KindTrace)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "traces", hyperdx.ID(traces), "src-t")
	if _, err := hyperdx.OfKind(srcs, hyperdx.KindMetric); err == nil || err.Error() != "no HyperDX metric source configured" {
		t.Fatalf("err %v", err)
	}
}

func TestNoMetricSourceIsAnError(t *testing.T) {
	c, api := client(t)
	api.Sources = []any{map[string]any{"id": "src-1", "kind": "log"}, map[string]any{"id": "src-t", "kind": "trace"}}
	_, err := c.MetricSource(ctx)
	if err == nil || !strings.Contains(err.Error(), "no HyperDX metric source") {
		t.Fatalf("err %v", err)
	}
}

func TestATileCarriesItsMetricSelect(t *testing.T) {
	c, api := client(t)
	sel := hyperdx.Select{AggFn: "quantile", Level: 0.95, MetricName: "http.server.duration", MetricType: "histogram", Where: "Attributes['route'] = '/x'"}
	dash, tile, err := c.EnsureTile(ctx, "krateo-alert-m", map[string]any{"id": "src-m"}, sel, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := api.Get("dashboards", dash)
	cfg := d["tiles"].([]any)[0].(map[string]any)["config"].(map[string]any)
	eq(t, "source", cfg["sourceId"], "src-m")
	eq(t, "select", cfg["select"], []any{map[string]any{"aggFn": "quantile", "level": 0.95, "metricName": "http.server.duration",
		"metricType": "histogram", "valueExpression": "Value", "where": "Attributes['route'] = '/x'", "whereLanguage": "sql"}})

	live, src, found, err := c.TileSelect(ctx, dash)
	if err != nil || !found {
		t.Fatalf("TileSelect: %v %v", found, err)
	}
	eq(t, "tile id", tile != "", true)
	eq(t, "no drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, sel), false)
	other := sel
	other.AggFn, other.Level = "max", 0
	eq(t, "aggFn drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, other), true)
	eq(t, "source drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-1"}, sel), true)
	_, _, found, _ = c.TileSelect(ctx, "nope")
	eq(t, "gone", found, false)
}

func TestGroupBucketsReadEachSeriesIntervalInTheRange(t *testing.T) {
	c, api := client(t)
	start := time.Date(2026, 11, 8, 15, 35, 0, 0, time.UTC)
	end := start.Add(5 * time.Minute)
	ms := func(m int) int64 { return start.Add(time.Duration(m) * time.Minute).UnixMilli() }
	api.SetSeries([]any{
		map[string]any{"ts_bucket": ms(0), "group": []any{"ns", "a"}, "series_0.data": 0},
		map[string]any{"ts_bucket": ms(1), "group": []any{"ns", "a"}, "series_0.data": "1"},
		map[string]any{"ts_bucket": ms(2), "group": []any{"ns", nil}, "series_0.data": nil},
		map[string]any{"ts_bucket": ms(3), "group": []any{"ns", "b"}, "series_0.data": "nan"},
		map[string]any{"ts_bucket": ms(5), "group": []any{"ns", "a"}, "series_0.data": 1}, // the interval under way
		map[string]any{"ts_bucket": ms(-1), "group": []any{"ns", "a"}, "series_0.data": 1},
	})
	sel := hyperdx.Select{AggFn: "quantile", Level: 0.95, Where: "w", MetricName: "m", MetricType: "gauge",
		GroupBy: []hyperdx.GroupKey{{Alias: "k1", Expr: "g1"}, {Alias: "k2", Expr: "g2"}}}
	got, err := c.GroupBuckets(ctx, map[string]any{"id": "src-m"}, sel, "1m", start, end)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "buckets", got, []hyperdx.Bucket{
		{Start: start, Group: []string{"ns", "a"}, Value: 0, Has: true},
		{Start: start.Add(time.Minute), Group: []string{"ns", "a"}, Value: 1, Has: true},
		{Start: start.Add(2 * time.Minute), Group: []string{"ns", ""}},
		{Start: start.Add(3 * time.Minute), Group: []string{"ns", "b"}},
	})
	body := api.SeriesRequests()[0]
	eq(t, "range", []any{body["startTime"], body["endTime"], body["granularity"]}, []any{float64(start.UnixMilli()), float64(end.UnixMilli()), "1m"})
	eq(t, "series", body["series"], []any{map[string]any{"sourceId": "src-m", "aggFn": "quantile", "level": 0.95, "where": "w",
		"whereLanguage": "sql", "metricName": "m", "metricDataType": "gauge", "groupBy": []any{"g1", "g2"}}})

	api.SetSeries([]any{map[string]any{"group": []any{"x"}, "series_0.data": 1}})
	if _, err := c.GroupBuckets(ctx, map[string]any{"id": "src-m"}, sel, "1m", start, end); err == nil {
		t.Error("a bucket without ts_bucket was read")
	}
}

func TestTileSelectReadsTheGroupBy(t *testing.T) {
	c, _ := client(t)
	sel := hyperdx.Select{AggFn: "max", MetricName: "m", MetricType: "gauge",
		GroupBy: []hyperdx.GroupKey{{Alias: "k.a", Expr: "a"}, {Alias: "k.b", Expr: "b"}}}
	dash, _, _ := c.EnsureTile(ctx, "krateo-alert-g", map[string]any{"id": "src-m"}, sel, nil)
	live, src, found, err := c.TileSelect(ctx, dash)
	eq(t, "read", []any{live.GroupBy, src, found, err}, []any{"a AS `k.a`, b AS `k.b`", "src-m", true, nil})
	eq(t, "no drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, sel), false)
	// The same expressions unaliased, as 0.2.64 wrote them, are a drift.
	unaliased := live
	unaliased.GroupBy = "a, b"
	eq(t, "unaliased drift", hyperdx.SelectDrift(unaliased, src, map[string]any{"id": "src-m"}, sel), true)
	// Another alias is too.
	sel.GroupBy[1].Alias = "k.c"
	eq(t, "alias drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, sel), true)
	sel.GroupBy = sel.GroupBy[:1]
	eq(t, "drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, sel), true)
	sel.GroupBy = nil
	eq(t, "ungrouped drift", hyperdx.SelectDrift(live, src, map[string]any{"id": "src-m"}, sel), true)
}

// An alias is a quoted identifier that no name can close; the CRD admits neither a backtick nor a
// backslash in a key, so this is the last line, not the first.
func TestAGroupAliasIsAQuotedIdentifier(t *testing.T) {
	c, _ := client(t)
	sel := hyperdx.Select{AggFn: "max", MetricName: "m", MetricType: "gauge",
		GroupBy: []hyperdx.GroupKey{{Alias: "a`b\\c", Expr: "e"}}}
	dash, _, _ := c.EnsureTile(ctx, "krateo-alert-q", map[string]any{"id": "src-m"}, sel, nil)
	live, _, _, _ := c.TileSelect(ctx, dash)
	eq(t, "quoted", live.GroupBy, "e AS `a\\`b\\\\c`")
}

func TestTheWebhookBodyIsJSONCarryingTheNotificationBodyAndEventID(t *testing.T) {
	var body map[string]any
	if err := json.Unmarshal([]byte(hyperdx.DefaultWebhookBody), &body); err != nil {
		t.Fatal(err)
	}
	eq(t, "body", body, map[string]any{"alertName": "{{title}}", "state": "{{state}}", "body": "{{body}}",
		"eventId": "{{eventId}}", "source": "hyperdx-alert"})
}

// An install's webhook carries the body before body and eventId: it is PUT in place, keeping its
// id, so its alerts keep notifying it and none is recreated.
func TestThePreviousDefaultBodyConvergesInPlace(t *testing.T) {
	c, api := client(t)
	api.Put("webhooks", map[string]any{"id": "w1", "name": "krateo-alert-provider", "service": "generic", "url": "http://x/****",
		"body": `{"alertName":"{{title}}","state":"{{state}}","source":"hyperdx-alert"}`})
	id, created, err := c.EnsureWebhook(ctx, "krateo-alert-provider", "http://x/webhook", "")
	eq(t, "ensure", []any{id, created, err}, []any{"w1", false, nil})
	eq(t, "body", api.Get("webhooks", "w1")["body"], hyperdx.DefaultWebhookBody)
	eq(t, "writes", api.Writes(), []hyperdxtest.Write{hyperdxtest.W("PUT", "webhooks", "w1")})
}

func TestSupportsFormulasFromHyperDX239(t *testing.T) {
	for v, want := range map[string][2]bool{
		"2.35.0": {false, true}, "2.38.9": {false, true}, "1.9.0": {false, true},
		"2.39.0": {true, true}, "2.39.1": {true, true}, "2.46.0": {true, true}, "v2.46.0-rc1": {true, true},
		"2.40.0+abc": {true, true}, "3.0.0": {true, true}, "10.0.0": {true, true},
		"": {false, false}, "latest": {false, false}, "2.x": {false, false}, "2.39": {false, false},
	} {
		got, known := hyperdx.SupportsFormulas(v)
		if got != want[0] || known != want[1] {
			t.Errorf("%q: supports %v known %v, want %v %v", v, got, known, want[0], want[1])
		}
	}
}

func TestVersionIsReadFromHealth(t *testing.T) {
	api := hyperdxtest.New()
	defer api.Close()
	c := hyperdx.New(api.URL, "k")
	if v, err := c.Version(context.Background()); err != nil || v != "2.46.0" {
		t.Errorf("version %q, %v", v, err)
	}
	api.NoVersion = true
	if _, err := c.Version(context.Background()); err == nil {
		t.Error("an answer with no version is no version")
	}
	api.NoVersion, api.HealthFail = false, true
	if _, err := c.Version(context.Background()); err == nil {
		t.Error("a refused /health is an error")
	}
}

func TestTileReadsAreOneGetByIdPerClientAndNeverAList(t *testing.T) {
	c, api := client(t)
	dash, tile, _ := c.EnsureDashboardTile(ctx, "krateo-alert-x", map[string]any{"id": "src-1"}, "a = 1", nil)
	api.ClearLists()
	for i := 0; i < 3; i++ {
		_, _, _ = c.TileWhere(ctx, dash)
		_, _, _, _ = c.TileSelect(ctx, dash)
	}
	eq(t, "lists", api.Lists("dashboards"), 0)
	eq(t, "gets", api.Gets("dashboards"), 1)
	// A write drops what was read: the next read sees the new where.
	if err := c.UpdateDashboardTile(ctx, dash, "krateo-alert-x", map[string]any{"id": "src-1"}, "b = 2", tile); err != nil {
		t.Fatal(err)
	}
	w, _, _ := c.TileWhere(ctx, dash)
	eq(t, "where after the write", w, "b = 2")
	eq(t, "gets after the write", api.Gets("dashboards"), 2)
	// A gone dashboard is not an error, and is read once.
	_, found, err := c.TileWhere(ctx, "nope")
	eq(t, "gone", []any{found, err}, []any{false, nil})
}
