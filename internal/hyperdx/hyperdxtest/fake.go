// Package hyperdxtest is an in-memory HyperDX /api/v2 for tests. It keeps the two behaviours the
// alert reconcile hinges on: a dashboard PUT keeps a tile id only if it already exists, and
// deletes the alerts on a replaced tile.
package hyperdxtest

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Write is one write the API took: its method, the resource kind and the id, if any.
type Write struct{ Method, Kind, ID string }

// API is the fake HyperDX.
type API struct {
	*httptest.Server

	mu         sync.Mutex
	stores     map[string]*store // webhooks, dashboards, alerts
	writes     []Write
	lists      map[string]int // GETs of each collection
	gets       map[string]int // GETs of one document, by kind
	n          int
	series     []any
	seriesReqs []map[string]any
	// Fail, when it returns a status code, answers the request with it, and with FailHeader.
	Fail func(method, kind, id string) int
	// FailHeader are the headers of a Fail answer, a 429's Retry-After say.
	FailHeader http.Header
	// FailBody is the body of a Fail answer: what HyperDX says about the refusal.
	FailBody string
	// Gate, when set, is called before each request is served, outside the fake's lock: a test
	// holds a request in flight by blocking in it.
	Gate func(method, kind, id string)
	// Sources, when set, is what /api/v2/sources lists instead of a log and a metric source.
	Sources []any
	// Version is what /health answers as the HyperDX version ("2.46.0" when empty); NoVersion
	// leaves the field out, and HealthFail answers /health with a 503.
	Version               string
	NoVersion, HealthFail bool
}

type store struct {
	order []string
	docs  map[string]map[string]any
}

func (s *store) put(id string, doc map[string]any) {
	if _, ok := s.docs[id]; !ok {
		s.order = append(s.order, id)
	}
	s.docs[id] = doc
}

func (s *store) del(id string) {
	delete(s.docs, id)
	for i, o := range s.order {
		if o == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

// New starts the fake.
func New() *API {
	a := &API{stores: map[string]*store{}, lists: map[string]int{}, gets: map[string]int{}}
	for _, k := range []string{"webhooks", "dashboards", "alerts"} {
		a.stores[k] = &store{docs: map[string]map[string]any{}}
	}
	a.Server = httptest.NewServer(http.HandlerFunc(a.serve))
	return a
}

func clone(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func (a *API) id() string {
	a.n++
	return fmt.Sprintf("oid%04d", a.n)
}

func (a *API) newTiles(tiles any, existing map[string]bool) []any {
	var out []any
	l, _ := tiles.([]any)
	for _, t := range l {
		tm := clone(t).(map[string]any)
		if id, _ := tm["id"].(string); !existing[id] {
			tm["id"] = a.id()
		}
		out = append(out, tm)
	}
	return out
}

func (a *API) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		a.mu.Lock()
		v, none, fail := a.Version, a.NoVersion, a.HealthFail
		a.mu.Unlock()
		if v == "" {
			v = "2.46.0"
		}
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		out := map[string]any{"data": "OK"}
		if !none {
			out["version"] = v
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api, v2, kind[, id]
	kind, id := parts[2], ""
	if len(parts) > 3 {
		id = parts[3]
	}
	a.mu.Lock()
	gate := a.Gate
	a.mu.Unlock()
	if gate != nil {
		gate(r.Method, kind, id)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// A charts/series POST is a query, not a write.
	if r.Method != http.MethodGet && kind != "charts" {
		a.writes = append(a.writes, Write{r.Method, kind, id})
	}
	if r.Method == http.MethodGet && id == "" {
		a.lists[kind]++
	}
	if r.Method == http.MethodGet && id != "" {
		a.gets[kind]++
	}
	if a.Fail != nil {
		if code := a.Fail(r.Method, kind, id); code != 0 {
			for k, v := range a.FailHeader {
				w.Header()[k] = v
			}
			w.WriteHeader(code)
			_, _ = io.WriteString(w, a.FailBody)
			return
		}
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch kind {
	case "sources":
		// Logs, traces, then metrics, as HyperDX lists a ClickStack install's sources.
		if a.Sources != nil {
			reply(a.Sources)
			return
		}
		reply([]any{map[string]any{"id": "src-1", "kind": "log"}, map[string]any{"id": "src-t", "kind": "trace"},
			map[string]any{"id": "src-m", "kind": "metric"}})
		return
	case "charts":
		a.seriesReqs = append(a.seriesReqs, body)
		reply(map[string]any{"data": a.series})
		return
	}
	s := a.stores[kind]
	switch {
	case r.Method == http.MethodGet && id != "":
		// GET /api/v2/<kind>/{id}: the one document in the data envelope, 404 when absent.
		if s.docs[id] == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		reply(map[string]any{"data": clone(s.docs[id])})
	case r.Method == http.MethodGet:
		out := []any{}
		for _, o := range s.order {
			out = append(out, clone(s.docs[o]))
		}
		reply(map[string]any{"data": out})
	case r.Method == http.MethodPost:
		doc := clone(body).(map[string]any)
		doc["id"] = a.id()
		if kind == "dashboards" {
			doc["tiles"] = a.newTiles(doc["tiles"], nil)
		}
		if kind == "alerts" {
			doc["state"] = "OK"
		}
		s.put(doc["id"].(string), doc)
		reply(map[string]any{"data": clone(doc)})
	case s.docs[id] == nil:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodDelete:
		s.del(id)
	case r.Method == http.MethodPut:
		doc := clone(body).(map[string]any)
		doc["id"] = id
		if kind == "dashboards" {
			old := map[string]bool{}
			for _, t := range s.docs[id]["tiles"].([]any) {
				old[t.(map[string]any)["id"].(string)] = true
			}
			doc["tiles"] = a.newTiles(doc["tiles"], old)
			kept := map[string]bool{}
			for _, t := range doc["tiles"].([]any) {
				kept[t.(map[string]any)["id"].(string)] = true
			}
			alerts := a.stores["alerts"]
			for _, aid := range append([]string{}, alerts.order...) {
				al := alerts.docs[aid]
				if al["dashboardId"] == id && old[fmt.Sprint(al["tileId"])] && !kept[fmt.Sprint(al["tileId"])] {
					alerts.del(aid)
				}
			}
		}
		if kind == "alerts" {
			state, ok := s.docs[id]["state"]
			if !ok {
				state = "OK"
			}
			doc["state"] = state
		}
		s.put(id, doc)
		reply(map[string]any{"data": clone(doc)})
	}
}

// Writes are the writes so far; ClearWrites forgets them.
func (a *API) Writes() []Write {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Write{}, a.writes...)
}

func (a *API) ClearWrites() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writes = nil
}

// Lists is how many times kind's collection was listed (GET /api/v2/<kind>), failed answers
// included; ClearLists forgets them.
func (a *API) Lists(kind string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lists[kind]
}

func (a *API) ClearLists() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lists = map[string]int{}
	a.gets = map[string]int{}
}

// Gets is how many times one document of kind was read (GET /api/v2/<kind>/{id}), failed answers
// included; ClearLists forgets them with the lists.
func (a *API) Gets(kind string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gets[kind]
}

// SetGate sets Gate under the fake's lock, so a test can change it while requests are served.
func (a *API) SetGate(gate func(method, kind, id string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Gate = gate
}

// Get is a copy of a stored document, nil when absent.
func (a *API) Get(kind, id string) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if d := a.stores[kind].docs[id]; d != nil {
		return clone(d).(map[string]any)
	}
	return nil
}

// All are the stored documents of kind, in creation order.
func (a *API) All(kind string) []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []map[string]any
	for _, id := range a.stores[kind].order {
		out = append(out, clone(a.stores[kind].docs[id]).(map[string]any))
	}
	return out
}

// Set changes fields of a stored document, as HyperDX itself or a person would.
func (a *API) Set(kind, id string, fields map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, v := range fields {
		a.stores[kind].docs[id][k] = v
	}
}

// Put stores a document as is.
func (a *API) Put(kind string, doc map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stores[kind].put(doc["id"].(string), clone(doc).(map[string]any))
}

// Delete removes a stored document.
func (a *API) Delete(kind, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stores[kind].del(id)
}

// SetSeries is what /api/v2/charts/series answers; SeriesRequests are the bodies it was sent.
func (a *API) SetSeries(buckets []any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.series = buckets
}

func (a *API) SeriesRequests() []map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seriesReqs
}

// WhereOf is the `where` the tile an alert evaluates holds.
func (a *API) WhereOf(alert map[string]any) string {
	d := a.Get("dashboards", alert["dashboardId"].(string))
	for _, t := range d["tiles"].([]any) {
		tm := t.(map[string]any)
		if tm["id"] == alert["tileId"] {
			return tm["config"].(map[string]any)["select"].([]any)[0].(map[string]any)["where"].(string)
		}
	}
	return ""
}

// TileOf is the config of the tile an alert evaluates: its sourceId and select.
func (a *API) TileOf(alert map[string]any) map[string]any {
	d := a.Get("dashboards", alert["dashboardId"].(string))
	for _, t := range d["tiles"].([]any) {
		tm := t.(map[string]any)
		if tm["id"] == alert["tileId"] {
			return tm["config"].(map[string]any)
		}
	}
	return nil
}

// W is a Write.
func W(method, kind, id string) Write { return Write{Method: method, Kind: kind, ID: id} }
