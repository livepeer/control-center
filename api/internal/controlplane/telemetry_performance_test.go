package controlplane

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPerformanceQueryAndFilters(t *testing.T) {
	got := performanceQuery(performanceMeasures[0], "", time.Hour)
	want := `label_set(sum (increase(livepeer_app_calls_total[3600s])), "period", "current") or label_set(sum (increase(livepeer_app_calls_total[3600s] offset 3600s)), "period", "previous")`
	if got != want {
		t.Fatalf("total calls query\n%s\n%s", got, want)
	}
	got = performanceQuery(performanceMeasures[2], "app", 6*time.Hour)
	if !strings.Contains(got, `histogram_quantile(0.95, sum by (app, le) (increase(livepeer_app_response_header_duration_seconds_bucket[21600s] offset 21600s)))`) ||
		strings.ContainsAny(got, "{}") {
		t.Fatal("quantile query by app", got)
	}
	for _, measure := range performanceMeasures {
		for _, group := range []string{"", "app", "node_id"} {
			if q := performanceQuery(measure, group, time.Hour); strings.Contains(strings.ReplaceAll(q, "{"+failedCallOutcomes+"}", ""), "{") {
				t.Fatal("placeholder left in", q)
			}
		}
	}

	a, b := strings.Repeat("a", 26), strings.Repeat("b", 26)
	if got := fleetMetricsFilter(orchA, []string{a, `x"} or {`, b}, `we"ird\app`); got != `{orchestrator="`+orchA+`",node_id=~"`+a+`|`+b+`",app="we\"ird\\app"}` {
		t.Fatal("metrics filter", got)
	}
	if got := fleetLogsFilters(orchA, []string{a, b}); got.Get("extra_stream_filters") != `{node_id=~"`+a+`|`+b+`"}` || got.Get("extra_filters") != `orchestrator:="`+orchA+`"` {
		t.Fatal("logs filters", got)
	}

	app := func(value string) (string, error) {
		return telemetryApp(httptest.NewRequest("GET", "/?app="+url.QueryEscape(value), nil))
	}
	for _, ok := range []string{"", "alpha", `we"ird\app`, "héllo wörld", strings.Repeat("x", telemetryMaxAppRunes)} {
		if got, err := app(ok); err != nil || got != ok {
			t.Errorf("app %q: %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"two\nlines", "tab\there", "\u202eflip", "nul\x00", string([]byte{0xff}), strings.Repeat("x", telemetryMaxAppRunes+1)} {
		if _, err := app(bad); errorDetails(err).reason != "invalid_app" {
			t.Errorf("app %q accepted: %v", bad, err)
		}
	}

	// Calls without a failure series had no failures; a missing call count stays unknown.
	values := emptyPerformanceValues()
	values[0] = 10
	if stat := values.stat(); stat.Failed != 0 || !math.IsNaN(float64(stat.FailedPrevious)) || !math.IsNaN(float64(stat.CallsPrevious)) {
		t.Fatalf("stat %+v", stat)
	}
}

// performanceUpstream stands in for VictoriaMetrics and VictoriaLogs behind
// the performance, event and session reads. It answers with other tenants'
// and machine-controlled text that the API must drop or clean.
type performanceUpstream struct {
	mu       sync.Mutex
	requests []url.URL
	fail     string
	nodes    []string
	appIDs   []string // app IDs answered for an app; a default list when nil
	slow     string   // queries containing this are answered late
	delay    time.Duration
	inflight int
	peak     int
}

func (u *performanceUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.requests = append(u.requests, *r.URL)
	fail, nodes, delay, appIDs, slow := u.fail, u.nodes, u.delay, u.appIDs, u.slow
	u.inflight++
	u.peak = max(u.peak, u.inflight)
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.inflight--
		u.mu.Unlock()
	}()
	time.Sleep(delay)
	query := r.URL.Query().Get("query")
	if slow != "" && strings.Contains(query, slow) {
		time.Sleep(400 * time.Millisecond)
	}
	if fail != "" && (r.URL.Path == fail || strings.Contains(query, fail)) {
		http.Error(w, "storage detail "+r.URL.RawQuery, http.StatusInternalServerError)
		return
	}
	switch r.URL.Path {
	case "/api/v1/query":
		var results []string
		add := func(labels string, value float64) {
			results = append(results, fmt.Sprintf(`{"metric":{%s},"value":[%s,"%g"]}`, labels, r.URL.Query().Get("time"), value))
		}
		current, previous := 100.0, 80.0
		switch {
		case strings.Contains(query, "livepeer_runner_registered") && appIDs != nil:
			for _, id := range appIDs {
				add(fmt.Sprintf(`"app_id":%q`, id), 1)
			}
		case strings.Contains(query, "livepeer_runner_registered"):
			add(`"app_id":"id-2"`, 1)
			add(`"app_id":"id-1"`, 1)
			add(`"app_id":"bad\u0000id"`, 1)
			add(`"app_id":""`, 1)
		case strings.Contains(query, "response_header"):
			current, previous = 0.25, 0.2
		case strings.Contains(query, "call_duration"):
			current, previous = 4, 2
		case strings.Contains(query, failedCallOutcomes):
			current, previous = 3, 1
		}
		switch {
		case strings.Contains(query, "livepeer_runner_registered"):
		case strings.Contains(query, "by (app"):
			add(`"app":"alpha","period":"current"`, current)
			add(`"app":"alpha","period":"previous"`, previous)
			add(`"app":"beta\u001b[31m","period":"current","orchestrator":"0xleak"`, current*2)
			add(`"app":"gone","period":"previous"`, previous)
			add(`"app":"ghost","period":"other"`, 999)
		case strings.Contains(query, "by (node_id"):
			for _, node := range nodes {
				add(fmt.Sprintf(`"node_id":%q,"period":"current"`, node), current)
			}
		default:
			add(`"period":"current"`, current)
			add(`"period":"previous"`, previous)
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[%s]}}`, strings.Join(results, ","))
	case "/api/v1/query_range":
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"app":"alpha\u001b[2J","quantile":"p95","outcome":"error","direction":"in","destination":"runner","reason":"released","protocol":"http","operation":"charge","node_id":"leak","orchestrator":"0xleak"},"values":[[%s,"0.5"]]}]}}`, r.URL.Query().Get("start"))
	case "/select/logsql/query":
		if strings.HasPrefix(query, nodeEventStream) {
			for i, node := range nodes {
				fmt.Fprintf(w, `{"_time":"2026-12-01T10:0%d:00.5Z","node_id":%q,"level":"WARN","msg":"runner \u001b[31mproxy\u001b[0m failed","event":"proxy_failed","operation":"proxy","outcome":"error","error_kind":"upstream_failure","app_id":"id-1","runner_id":"r1","session_id":"session_abc123","orchestrator":"0xleak"}`+"\n", 9-i, node)
			}
			return
		}
		for i, node := range nodes {
			fmt.Fprintf(w, `{"_time":"2026-12-01T10:0%d:00Z","_msg":"line %d \u202eevil","node_id":%q,"source":"app","namespace":"ns","pod":"web","container":"c","orchestrator":"0xleak"}`+"\n", 9-i, i, node)
		}
	default:
		http.NotFound(w, r)
	}
}

func (u *performanceUpstream) take() []url.URL {
	u.mu.Lock()
	defer u.mu.Unlock()
	requests := u.requests
	u.requests = nil
	return requests
}

func (u *performanceUpstream) set(change func(*performanceUpstream)) {
	u.mu.Lock()
	change(u)
	u.mu.Unlock()
}

func performanceFixture(t *testing.T) (*Server, *performanceUpstream, *lockedBuffer) {
	t.Helper()
	s := newTestServer(t)
	upstream := &performanceUpstream{}
	storage := httptest.NewServer(upstream)
	t.Cleanup(storage.Close)
	s.params.TelemetryParams = enabledTelemetry(storage.URL, storage.URL+"/")
	logs := &lockedBuffer{}
	s.logger = slog.New(slog.NewTextHandler(logs, nil))
	return s, upstream, logs
}

// sameNodes reports whether a node pattern names exactly the given machines.
func sameNodes(pattern string, nodes ...string) bool {
	got := strings.Split(pattern, "|")
	slices.Sort(got)
	slices.Sort(nodes)
	return slices.Equal(got, nodes)
}

func TestFleetPerformanceReadBoundaries(t *testing.T) {
	s, upstream, logs := performanceFixture(t)
	a1 := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	a2 := enroll(t, s, ownerA, strings.Repeat("c", 64))["node_id"]
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))["node_id"]
	upstream.set(func(u *performanceUpstream) { u.nodes = []string{a1, a2, b, "leak"} })
	performance := func(orchestrator, query string) string {
		return "/api/machines/telemetry/performance?orchestrator_address=" + orchestrator + query
	}
	// scoped reports whether a storage filter names the orchestrator, exactly
	// its two machines and the given app.
	scoped := func(filter, app string) bool {
		rest, ok := strings.CutPrefix(filter, `{orchestrator="`+orchA+`",node_id=~"`)
		if !ok {
			return false
		}
		pattern, tail, _ := strings.Cut(rest, `"`)
		wantTail := "}"
		if app != "" {
			wantTail = ",app=" + strconv.Quote(app) + "}"
		}
		return sameNodes(pattern, a1, a2) && tail == wantTail
	}

	// A member reads its orchestrator's performance. Storage is scoped to the
	// orchestrator and its machines, and the request cannot change that.
	now := time.Unix(1796184000+100, 0)
	s.now = func() time.Time { return now }
	w := request(t, s, "GET", performance(orchA, "&range=24h&node_id="+b+"&extra_filters[]="+url.QueryEscape(`{orchestrator="`+orchB+`"}`)), "session-a", nil)
	requireStatus(t, w, 200)
	var view telemetryPerformanceView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.OrchestratorAddress != orchA || view.Step != 360 || view.End != 1796184000 ||
		len(view.Panels) != len(performancePanels) || view.SummaryError != "" || view.App != "" {
		t.Fatal(err, w.Body.String())
	}
	for _, leak := range []string{b, "leak", `\u001b`, "ghost"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("response contains %q: %s", leak, w.Body.String())
		}
	}
	if view.Total.Calls != 100 || view.Total.CallsPrevious != 80 || view.Total.Failed != 3 || view.Total.FailedPrevious != 1 ||
		view.Total.FirstResponseP95 != 0.25 || view.Total.FirstResponseP95Previous != 0.2 || view.Total.DurationP95 != 4 || view.Total.DurationP95Previous != 2 {
		t.Fatalf("total %+v", view.Total)
	}
	// Busiest app first; an app seen only in the period before comes last.
	// Values that storage did not return are null, not zero.
	if len(view.Apps) != 3 || view.Apps[0].App != "beta" || view.Apps[0].Calls != 200 || view.Apps[1].App != "alpha" || view.Apps[1].CallsPrevious != 80 ||
		!strings.Contains(w.Body.String(), `{"app":"gone","calls":null,"calls_previous":80,"failed":null,"failed_previous":1,"first_response_p95_seconds":null,`) {
		t.Fatalf("apps %s", w.Body.String())
	}
	// An app whose name had to be cleaned is shown, but cannot be chosen:
	// the cleaned text is not the name it is stored under.
	if view.Apps[0].Selectable || !view.Apps[1].Selectable || !view.Apps[2].Selectable || view.MachinesTruncated {
		t.Fatalf("selectable apps %s", w.Body.String())
	}
	if len(view.Machines) != 2 || !sameNodes(view.Machines[0].NodeID+"|"+view.Machines[1].NodeID, a1, a2) ||
		strings.Count(w.Body.String(), `,"calls":100,"calls_previous":null,"failed":3,"failed_previous":null,`) != 2 {
		t.Fatalf("machines %s", w.Body.String())
	}
	for _, p := range view.Panels {
		if len(p.Series) != 1 || p.Error != "" {
			t.Fatalf("panel %+v", p)
		}
	}
	requests := upstream.take()
	if len(requests) != len(performancePanels)+3*len(performanceMeasures) {
		t.Fatal("queries", len(requests))
	}
	for _, r := range requests {
		q := r.Query()
		if len(q["extra_filters[]"]) != 1 || !scoped(q.Get("extra_filters[]"), "") ||
			(r.Path == "/api/v1/query_range" && (q.Get("step") != "360s" || q.Get("end") != "1796184000" || strings.Contains(q.Get("query"), "{window}") || strings.Contains(q.Get("query"), "{seconds}"))) ||
			(r.Path == "/api/v1/query" && (q.Get("time") != "1796184100" || !strings.Contains(q.Get("query"), "[86400s] offset 86400s"))) {
			t.Fatalf("unscoped or mistimed query %s %v", r.Path, q)
		}
	}
	if !strings.Contains(logs.String(), "view=performance user_id="+ownerA+" orchestrator="+orchA+" range=24h app_filter=false") {
		t.Fatal("missing read audit", logs.String())
	}

	// An app filter scopes the totals, machines and charts, while the app
	// table still lists every app. The name is quoted and stays out of logs.
	name := `we"ird\app`
	w = request(t, s, "GET", performance(orchA, "&app="+url.QueryEscape(name)), "session-a", nil)
	requireStatus(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.App != name || len(view.Apps) != 3 || view.Step != 90 {
		t.Fatal(err, w.Body.String())
	}
	everyApp := 0
	for _, r := range upstream.take() {
		q := r.Query()
		byApp := r.Path == "/api/v1/query" && strings.Contains(q.Get("query"), "by (app")
		if byApp {
			everyApp++
		}
		if want := map[bool]string{true: "", false: name}[byApp]; !scoped(q.Get("extra_filters[]"), want) {
			t.Fatalf("app scope of %s: %v", r.Path, q)
		}
	}
	if everyApp != len(performanceMeasures) || strings.Contains(logs.String(), "ird") || !strings.Contains(logs.String(), "app_filter=true") {
		t.Fatal("app filter", everyApp, logs.String())
	}

	// Summary and chart queries share the read's upstream concurrency.
	upstream.set(func(u *performanceUpstream) { u.delay, u.peak = 20*time.Millisecond, 0 })
	requireStatus(t, request(t, s, "GET", performance(orchA, ""), "session-a", nil), 200)
	upstream.set(func(u *performanceUpstream) {
		if u.peak > telemetryReadParallel || u.peak < 2 {
			t.Error("performance read upstream concurrency", u.peak)
		}
		u.delay = 0
	})
	upstream.take()
	s.now = nil

	// Only members read it; administrators who are not members do not.
	requireCode(t, request(t, s, "GET", performance(orchA, ""), "session-b", nil), 403, "orchestrator_access_required")
	requireCode(t, request(t, s, "GET", "/api/machines/telemetry/performance", "session-a", nil), 400, "invalid_orchestrator")
	requireStatus(t, request(t, s, "GET", performance(orchA, ""), "", nil), 401)
	requireCode(t, request(t, s, "GET", performance(orchA, "&range=30d"), "session-a", nil), 400, "invalid_range")
	requireCode(t, request(t, s, "GET", performance(orchA, "&app="+url.QueryEscape("two\nlines")), "session-a", nil), 400, "invalid_app")
	adminA(t, s)
	requireCode(t, request(t, s, "GET", performance(orchB, ""), "session-a", nil), 403, "orchestrator_access_required")
	if n := len(upstream.take()); n != 0 {
		t.Fatal("storage queried for a refused read", n)
	}

	// A failed summary query leaves the summary empty; a failed chart fails alone.
	upstream.set(func(u *performanceUpstream) { u.fail = "response_header" })
	w = request(t, s, "GET", performance(orchA, ""), "session-a", nil)
	requireStatus(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.SummaryError != "unavailable" || len(view.Apps) != 0 || len(view.Machines) != 0 ||
		!strings.Contains(w.Body.String(), `"calls":null`) || strings.Contains(w.Body.String(), `"apps":null`) {
		t.Fatal(err, w.Body.String())
	}
	for _, p := range view.Panels {
		if (p.ID == "first_response") != (p.Error == "unavailable") {
			t.Fatalf("panel %+v", p)
		}
	}
	if strings.Contains(logs.String(), "storage detail") || !strings.Contains(logs.String(), "kind=performance_read reason=status_500") {
		t.Fatal("storage failure logging", logs.String())
	}
	upstream.set(func(u *performanceUpstream) { u.fail = "" })

	// An orchestrator without machines needs no storage query.
	upstream.take()
	empty := s.readPerformance(t.Context(), orchB, nil, "1h", time.Hour, "")
	if len(empty.Panels) != len(performancePanels) || len(empty.Apps) != 0 || len(upstream.take()) != 0 {
		t.Fatalf("empty performance %+v", empty)
	}

	s.params.TelemetryEnabled = false
	requireCode(t, request(t, s, "GET", performance(orchA, ""), "session-a", nil), 404, "telemetry_disabled")
}

func TestFleetEventsAndSessionReadBoundaries(t *testing.T) {
	s, upstream, logs := performanceFixture(t)
	a1 := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	a2 := enroll(t, s, ownerA, strings.Repeat("c", 64))["node_id"]
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))["node_id"]
	upstream.set(func(u *performanceUpstream) { u.nodes = []string{a1, b, a2} })
	events := func(orchestrator, query string) string {
		return "/api/machines/telemetry/events?orchestrator_address=" + orchestrator + query
	}
	session := func(orchestrator, query string) string {
		return "/api/machines/telemetry/session?orchestrator_address=" + orchestrator + query
	}
	scoped := func(q url.Values) bool {
		pattern, ok := strings.CutPrefix(q.Get("extra_stream_filters"), `{node_id=~"`)
		pattern, closed := strings.CutSuffix(pattern, `"}`)
		return ok && closed && sameNodes(pattern, a1, a2) && q.Get("extra_filters") == `orchestrator:="`+orchA+`"` && len(q["extra_filters"]) == 1
	}
	now := time.Unix(1796184000, 0)
	s.now = func() time.Time { return now }
	defer func() { s.now = nil }()
	tail := " | sort by (_time desc) | limit 200 | fields " + nodeEventFields

	// Events: the newest of the orchestrator's machines, cleaned, and never
	// another orchestrator's even when storage returns them.
	w := request(t, s, "GET", events(orchA, "&range=6h&extra_filters="+url.QueryEscape(`orchestrator:="`+orchB+`"`)), "session-a", nil)
	requireStatus(t, w, 200)
	var ev telemetryEventsView
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil || len(ev.Events) != 2 || ev.LimitReached || ev.Start != now.Unix()-21600 || ev.End != now.Unix() ||
		ev.Range != "6h" || ev.App != "" || ev.Problems {
		t.Fatal(err, w.Body.String())
	}
	if first := ev.Events[0]; first.NodeID != a1 || first.Message != "runner proxy failed" || first.Time != "2026-12-01T10:09:00.5Z" || first.Event != "proxy_failed" ||
		first.SessionID != "session_abc123" || first.AppID != "id-1" || first.ErrorKind != "upstream_failure" || ev.Events[1].NodeID != a2 {
		t.Fatalf("events %+v", ev.Events)
	}
	if strings.Contains(w.Body.String(), b) || strings.Contains(w.Body.String(), "leak") {
		t.Fatal("another orchestrator's event", w.Body.String())
	}
	requests := upstream.take()
	if len(requests) != 1 || requests[0].Path != "/select/logsql/query" || !scoped(requests[0].Query()) ||
		requests[0].Query().Get("query") != nodeEventStream+" | "+nodeEventUnpack+" | filter "+nodeEventFilter+tail ||
		requests[0].Query().Get("start") != strconv.FormatInt(now.Unix()-21600, 10) {
		t.Fatalf("event query %v", requests)
	}

	// An app is matched by its name and by the IDs its runners registered
	// under; unusable IDs are left out. Only warnings and errors on request.
	name := `we"ird\app`
	w = request(t, s, "GET", events(orchA, "&problems=true&app="+url.QueryEscape(name)), "session-a", nil)
	requireStatus(t, w, 200)
	requests = upstream.take()
	if len(requests) != 2 || requests[0].Path != "/api/v1/query" || requests[0].Query().Get("query") != `count by (app_id) (last_over_time(livepeer_runner_registered[3600s]))` ||
		!strings.HasSuffix(requests[0].Query().Get("extra_filters[]"), `",app="we\"ird\\app"}`) || !strings.HasPrefix(requests[0].Query().Get("extra_filters[]"), `{orchestrator="`+orchA+`",node_id=~"`) {
		t.Fatalf("app ID query %v", requests)
	}
	// One of the app's IDs was unusable, and the view says so. It also says
	// what was asked for, so the page can label the events it shows.
	if !strings.Contains(w.Body.String(), `"app_ids_incomplete":true`) || !strings.Contains(w.Body.String(), `"problems":true`) ||
		!strings.Contains(w.Body.String(), `"app":"we\"ird\\app"`) || !strings.Contains(w.Body.String(), `"range":"1h"`) {
		t.Fatal("an unusable app ID was left out without saying so, or the view does not say what it holds", w.Body.String())
	}
	if got, want := requests[1].Query().Get("query"), nodeEventStream+" | "+nodeEventUnpack+" | filter "+nodeEventFilter+
		` level:in("WARN", "ERROR") (app:="we\"ird\\app" or app_id:in("id-1", "id-2"))`+tail; got != want || !scoped(requests[1].Query()) {
		t.Fatalf("app event query\n%s\n%s", got, want)
	}
	// Without the IDs, events that carry the app's name are still read.
	upstream.set(func(u *performanceUpstream) { u.fail = "livepeer_runner_registered" })
	w = request(t, s, "GET", events(orchA, "&app=alpha"), "session-a", nil)
	requireStatus(t, w, 200)
	// The view says that events naming only an app ID are missing.
	if !strings.Contains(w.Body.String(), `"app_ids_incomplete":true`) {
		t.Fatal("missing app IDs not reported", w.Body.String())
	}
	requests = upstream.take()
	if got := requests[len(requests)-1].Query().Get("query"); got != nodeEventStream+" | "+nodeEventUnpack+" | filter "+nodeEventFilter+` app:="alpha"`+tail {
		t.Fatal("event query without app IDs", got)
	}
	upstream.set(func(u *performanceUpstream) { u.fail = "" })
	// With every ID usable the view is complete; past the limit it is not,
	// and only the first hundred IDs are matched.
	upstream.set(func(u *performanceUpstream) { u.appIDs = []string{"id-1", "id-2", ""} })
	w = request(t, s, "GET", events(orchA, "&app=alpha"), "session-a", nil)
	requireStatus(t, w, 200)
	if strings.Contains(w.Body.String(), "app_ids_incomplete") {
		t.Fatal("app IDs reported incomplete although all were used", w.Body.String())
	}
	many := make([]string, telemetryMaxAppIDs+1)
	for i := range many {
		many[i] = fmt.Sprintf("id-%03d", i)
	}
	upstream.set(func(u *performanceUpstream) { u.appIDs = many })
	upstream.take()
	w = request(t, s, "GET", events(orchA, "&app=alpha"), "session-a", nil)
	requireStatus(t, w, 200)
	requests = upstream.take()
	if got := requests[len(requests)-1].Query().Get("query"); !strings.Contains(w.Body.String(), `"app_ids_incomplete":true`) ||
		strings.Count(got, `"id-`) != telemetryMaxAppIDs || strings.Contains(got, `"id-100"`) {
		t.Fatal("app IDs past the limit", w.Body.String(), got)
	}
	upstream.set(func(u *performanceUpstream) { u.appIDs = nil })
	// A slow lookup of the app's IDs gets only a share of the read's time:
	// the events are still read, matched by name, and the view says so.
	telemetryAppIDTimeout = 50 * time.Millisecond
	upstream.set(func(u *performanceUpstream) { u.slow = "livepeer_runner_registered" })
	started := time.Now()
	w = request(t, s, "GET", events(orchA, "&app=alpha"), "session-a", nil)
	telemetryAppIDTimeout = telemetryReadTimeout / 4
	upstream.set(func(u *performanceUpstream) { u.slow = "" })
	requireStatus(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &ev); err != nil || len(ev.Events) != 2 || !ev.AppIDsIncomplete || time.Since(started) > 350*time.Millisecond {
		t.Fatal("slow app ID lookup", err, time.Since(started), w.Body.String())
	}
	upstream.take()
	// The clock is fixed, so the read budget does not refill by itself.
	now = now.Add(time.Minute)
	if !strings.Contains(logs.String(), "view=node_events user_id="+ownerA+" orchestrator="+orchA+" range=1h app_filter=true problems=true") || strings.Contains(logs.String(), "ird") {
		t.Fatal("event read audit", logs.String())
	}

	// A session lookup matches the ID as a quoted phrase, in the six hours
	// around the given time, and answers oldest first.
	at := now.Unix() - 86400
	w = request(t, s, "GET", session(orchA, "&session_id=session_abc123&at="+strconv.FormatInt(at, 10)), "session-a", nil)
	requireStatus(t, w, 200)
	var sv telemetrySessionView
	if err := json.Unmarshal(w.Body.Bytes(), &sv); err != nil || sv.SessionID != "session_abc123" || sv.Start != at-10800 || sv.End != at+10800 || sv.LimitReached || len(sv.Lines) != 2 {
		t.Fatal(err, w.Body.String())
	}
	if sv.Lines[0].NodeID != a2 || sv.Lines[0].Message != "line 2 evil" || sv.Lines[1].NodeID != a1 || sv.Lines[1].Time != "2026-12-01T10:09:00Z" || sv.Lines[1].Source != "app" ||
		strings.Contains(w.Body.String(), b) || strings.Contains(w.Body.String(), "leak") {
		t.Fatalf("session lines %s", w.Body.String())
	}
	requests = upstream.take()
	if len(requests) != 1 || !scoped(requests[0].Query()) || requests[0].Query().Get("start") != strconv.FormatInt(at-10800, 10) || requests[0].Query().Get("end") != strconv.FormatInt(at+10800, 10) ||
		requests[0].Query().Get("query") != `"session_abc123" | sort by (_time desc) | limit 500 | fields _time, _msg, node_id, source, namespace, pod, container` {
		t.Fatalf("session query %v", requests)
	}
	// Any ID the Node accepts can be looked up, however short.
	requireStatus(t, request(t, s, "GET", session(orchA, "&session_id=a"), "session-a", nil), 200)
	if q := upstream.take()[0].Query().Get("query"); !strings.HasPrefix(q, `"a" | sort by`) {
		t.Fatal("short session ID query", q)
	}
	// Without a time it covers the six hours up to now.
	requireStatus(t, request(t, s, "GET", session(orchA, "&session_id=abc-DEF_123"), "session-a", nil), 200)
	if q := upstream.take()[0].Query(); q.Get("start") != strconv.FormatInt(now.Unix()-21600, 10) || q.Get("end") != strconv.FormatInt(now.Unix(), 10) {
		t.Fatal("default session window", q)
	}
	if strings.Contains(logs.String(), "session_abc123") || !strings.Contains(logs.String(), "view=session_lookup user_id="+ownerA+" orchestrator="+orchA) {
		t.Fatal("session read audit", logs.String())
	}

	for query, code := range map[string]string{
		"&session_id=" + url.QueryEscape("two words"):   "invalid_session",
		"&session_id=" + url.QueryEscape(`a" or * | x`): "invalid_session",
		"&session_id=" + strings.Repeat("x", 129):       "invalid_session",
		"":                                       "invalid_session",
		"&session_id=session_abc123&at=tomorrow": "invalid_time",
		"&session_id=session_abc123&at=" + strconv.FormatInt(now.Unix()+1, 10):                             "invalid_time",
		"&session_id=session_abc123&at=" + strconv.FormatInt(now.Add(-telemetrySessionReach).Unix()-1, 10): "invalid_time",
	} {
		requireCode(t, request(t, s, "GET", session(orchA, query), "session-a", nil), 400, code)
	}
	requireCode(t, request(t, s, "GET", events(orchA, "&range=7d"), "session-a", nil), 400, "invalid_range")
	requireCode(t, request(t, s, "GET", events(orchA, "&problems=some"), "session-a", nil), 400, "invalid_filter")
	requireCode(t, request(t, s, "GET", events(orchA, "&app="+url.QueryEscape("a\x00b")), "session-a", nil), 400, "invalid_app")
	requireCode(t, request(t, s, "GET", events(orchA, ""), "session-b", nil), 403, "orchestrator_access_required")
	requireCode(t, request(t, s, "GET", session(orchA, "&session_id=session_abc123"), "session-b", nil), 403, "orchestrator_access_required")
	requireStatus(t, request(t, s, "GET", events(orchA, ""), "", nil), 401)
	requireStatus(t, request(t, s, "GET", session(orchA, "&session_id=session_abc123"), "", nil), 401)
	if n := len(upstream.take()); n != 0 {
		t.Fatal("storage queried for a refused read", n)
	}

	// Failed storage fails the read without leaking its error text.
	now = now.Add(time.Minute)
	upstream.set(func(u *performanceUpstream) { u.fail = "/select/logsql/query" })
	requireCode(t, request(t, s, "GET", events(orchA, ""), "session-a", nil), 503, "telemetry_unavailable")
	requireCode(t, request(t, s, "GET", session(orchA, "&session_id=session_abc123"), "session-a", nil), 503, "telemetry_unavailable")
	if strings.Contains(logs.String(), "storage detail") || !strings.Contains(logs.String(), "kind=events_read reason=status_500") || !strings.Contains(logs.String(), "kind=session_read reason=status_500") {
		t.Fatal("storage failure logging", logs.String())
	}
	upstream.set(func(u *performanceUpstream) { u.fail = "" })

	// An orchestrator without machines needs no storage query.
	upstream.take()
	noEvents, err := s.readNodeEvents(t.Context(), orchB, nil, "1h", time.Hour, "alpha", false)
	noLines, err2 := s.readSession(t.Context(), orchB, nil, "session_abc123", now, now)
	if err != nil || err2 != nil || len(noEvents.Events) != 0 || len(noLines.Lines) != 0 || len(upstream.take()) != 0 {
		t.Fatal("empty fleet", err, err2)
	}
}

// TestPerformanceReadsRealStorage runs the performance, event and session
// queries against the pinned VictoriaMetrics and VictoriaLogs releases, with
// another orchestrator's data, an unenrolled machine's data and spoofed data
// present.
func TestPerformanceReadsRealStorage(t *testing.T) {
	vmBinary, vlBinary := os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmBinary == "" || vlBinary == "" {
		t.Skip("set VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned v1.158.0 and v1.55.0 releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	p := testParams()
	p.TelemetryParams = enabledTelemetry(metricsURL, logsURL)
	s := New(nil, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now().Truncate(time.Second)
	s.now = func() time.Time { return now }
	nodes := []string{telemetryNode}
	weird := `we"ird\app`
	crowdedNode := strings.Repeat("c", 26)

	// Counters sampled every 30 seconds over the last two hours, ending two
	// minutes ago so that VictoriaMetrics' latency offset does not hide them.
	// Each grows by `before` per sample until an hour ago and by `after` since.
	const samples = 237
	var text strings.Builder
	counter := func(name, labels string, before, after float64) {
		value := 0.0
		for i := range samples {
			at := now.Add(-2*time.Minute - time.Duration(samples-1-i)*30*time.Second)
			if i > 0 {
				if at.After(now.Add(-time.Hour)) {
					value += after
				} else {
					value += before
				}
			}
			fmt.Fprintf(&text, "%s{%s} %g %d\n", name, labels, value, at.UnixMilli())
		}
	}
	identity := func(node, orchestrator string) string {
		return `node_id="` + node + `",orchestrator="` + orchestrator + `"`
	}
	mine, other, spoof, unenrolled := identity(telemetryNode, orchA), identity(otherTelemetryNode, orchB), identity(telemetryNode, orchB), identity(otherTelemetryNode, orchA)
	app := func(name, id string) string {
		return `app="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name) + `",app_id="` + id + `",runner_id="r-` + id + `",mode="persistent",`
	}
	alpha, odd := app("alpha", "id-1"), app(weird, "id-2")
	// alpha: 2 calls per sample before, then 4 plus 1 error per sample.
	counter("livepeer_app_calls_total", alpha+`protocol="http",outcome="success",`+mine, 2, 4)
	counter("livepeer_app_calls_total", alpha+`protocol="http",outcome="error",`+mine, 0, 1)
	counter("livepeer_app_calls_total", odd+`protocol="http",outcome="success",`+mine, 1, 1)
	for _, tenant := range []string{other, spoof, unenrolled} {
		counter("livepeer_app_calls_total", alpha+`protocol="http",outcome="error",`+tenant, 1000, 1000)
	}
	// alpha's first response took 50–100 ms before and 0.5–1 s since.
	for _, le := range []string{"0.05", "0.1", "0.5", "1", "+Inf"} {
		before, after := 0.0, 0.0
		if le != "0.05" {
			before = 2
		}
		if le == "1" || le == "+Inf" {
			after = 5
		}
		counter("livepeer_app_response_header_duration_seconds_bucket", alpha+`protocol="http",le="`+le+`",`+mine, before, after)
		counter("livepeer_app_call_duration_seconds_bucket", alpha+`protocol="http",le="`+le+`",`+mine, before, after)
		counter("livepeer_app_response_header_duration_seconds_bucket", alpha+`protocol="http",le="`+le+`",`+other, map[bool]float64{true: 1000}[le == "+Inf"], map[bool]float64{true: 1000}[le == "+Inf"])
	}
	// A second fleet with ten apps: app-N makes 2(N+1) calls per sample, and
	// only the two quietest ever fail.
	crowded := identity(crowdedNode, orchB)
	for i := range 10 {
		labels := app(fmt.Sprintf("app-%d", i), fmt.Sprintf("many-%d", i)) + `protocol="http",`
		outcome := map[bool]string{true: "error", false: "success"}[i < 2]
		counter("livepeer_app_calls_total", labels+`outcome="`+outcome+`",`+crowded, float64(2*(i+1)), float64(2*(i+1)))
		for _, le := range []string{"0.1", "+Inf"} {
			counter("livepeer_app_response_header_duration_seconds_bucket", labels+`le="`+le+`",`+crowded, float64(2*(i+1)), float64(2*(i+1)))
		}
	}
	counter("livepeer_session_ends_total", alpha+`reason="released",`+mine, 1, 1)
	counter("livepeer_stream_transfer_bytes_total", alpha+`protocol="http",direction="in",`+mine, 3000, 3000)
	counter("livepeer_runner_registered", alpha+mine, 0, 0)
	counter("livepeer_runner_registered", odd+mine, 0, 0)
	counter("livepeer_runner_registered", app("alpha", "id-other")+other, 0, 0)
	resp, err := http.Post(metricsURL+"/api/v1/import/prometheus", "text/plain", strings.NewReader(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatal("import", resp.Status)
	}
	flushStore(t, metricsURL)

	var view telemetryPerformanceView
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if view = s.readPerformance(t.Context(), orchA, nodes, "1h", time.Hour, ""); len(view.Apps) == 2 && len(view.Panels[0].Series) == 2 {
			break
		}
	}
	encoded, _ := json.Marshal(view)
	within := func(got telemetrySample, low, high float64) bool { return float64(got) >= low && float64(got) <= high }
	if view.SummaryError != "" || len(view.Apps) != 2 || view.Apps[0].App != "alpha" || view.Apps[1].App != weird || !view.Apps[0].Selectable || !view.Apps[1].Selectable {
		t.Fatalf("apps: %s", encoded)
	}
	// 116 samples fall in the last hour and 120 in the hour before.
	total, first := view.Total, view.Apps[0]
	if !within(total.Calls, 660, 720) || !within(total.CallsPrevious, 340, 370) || !within(total.Failed, 108, 120) || total.FailedPrevious != 0 ||
		!within(first.Calls, 550, 600) || !within(first.CallsPrevious, 230, 245) || !within(first.Failed, 108, 120) ||
		!within(view.Apps[1].Calls, 108, 120) || view.Apps[1].Failed != 0 {
		t.Fatalf("calls and failures: %s", encoded)
	}
	if !within(first.FirstResponseP95, 0.5, 1) || !within(first.FirstResponseP95Previous, 0.05, 0.1) || !within(first.DurationP95, 0.5, 1) || !within(total.FirstResponseP95, 0.5, 1) ||
		!math.IsNaN(float64(view.Apps[1].FirstResponseP95)) {
		t.Fatalf("latency: %s", encoded)
	}
	if len(view.Machines) != 1 || view.Machines[0].NodeID != telemetryNode || !within(view.Machines[0].Calls, 660, 720) {
		t.Fatalf("machines: %s", encoded)
	}
	panels := map[string]telemetryPanel{}
	for _, panel := range view.Panels {
		if panel.Error != "" {
			t.Fatalf("panel %s failed", panel.ID)
		}
		panels[panel.ID] = panel
	}
	// A point without a value fails the test: compared with a number, it
	// would pass as neither too high nor too low.
	last := func(series telemetrySeries) float64 {
		t.Helper()
		for i := len(series.Values) - 1; i >= 0; i-- {
			if v := float64(series.Values[i]); !math.IsNaN(v) {
				return v
			}
		}
		t.Fatalf("series %v has no values", series.Labels)
		return 0
	}
	// A rate is counted over the five minutes before each point, and the
	// samples end two minutes ago: ten minutes back, the window is all there.
	settled := func(series telemetrySeries) float64 {
		t.Helper()
		v := float64(series.Values[len(series.Values)-1-20])
		if math.IsNaN(v) {
			t.Fatalf("series %v has no value ten minutes back", series.Labels)
		}
		return v
	}
	find := func(id string, labels ...string) telemetrySeries {
		t.Helper()
		for _, series := range panels[id].Series {
			match := true
			for i := 0; i+1 < len(labels); i += 2 {
				match = match && series.Labels[labels[i]] == labels[i+1]
			}
			if match {
				return series
			}
		}
		t.Fatalf("panel %s has no series %v: %+v", id, labels, panels[id])
		return telemetrySeries{}
	}
	// alpha now makes 5 calls per 30 seconds, one of them failed.
	if v := settled(find("calls", "app", "alpha")); math.Abs(v-5.0/30) > 0.01 {
		t.Fatal("calls per second", v)
	}
	if v := last(find("failed_share", "app", "alpha")); math.Abs(v-0.2) > 0.01 {
		t.Fatal("failed share", v)
	}
	if v := last(find("failed_share", "app", weird)); v != 0 {
		t.Fatal("failed share of an app without failures", v)
	}
	if v := last(find("first_response", "app", "alpha", "quantile", "p95")); v < 0.5 || v > 1 {
		t.Fatal("first response p95", v)
	}
	if v := last(find("first_response", "app", "alpha", "quantile", "p50")); v < 0.5 || v > 1 {
		t.Fatal("first response p50", v)
	}
	if v := settled(find("outcomes", "outcome", "error")); math.Abs(v-1.0/30) > 0.005 {
		t.Fatal("errors per second", v)
	}
	if v := settled(find("session_ends", "reason", "released")); math.Abs(v-2) > 0.1 {
		t.Fatal("session ends per minute", v)
	}
	if v := settled(find("traffic", "direction", "in")); math.Abs(v-100) > 2 {
		t.Fatal("stream bytes per second", v)
	}

	// One app, chosen by a name that needs quoting: its totals and charts
	// only, with every app still listed.
	one := s.readPerformance(t.Context(), orchA, nodes, "1h", time.Hour, weird)
	encoded, _ = json.Marshal(one)
	if one.SummaryError != "" || len(one.Apps) != 2 || !within(one.Total.Calls, 108, 120) || one.Total.Failed != 0 || !math.IsNaN(float64(one.Total.FirstResponseP95)) ||
		len(one.Machines) != 1 || !within(one.Machines[0].Calls, 108, 120) {
		t.Fatalf("one app: %s", encoded)
	}
	for _, panel := range one.Panels {
		if panel.ID == "calls" && (len(panel.Series) != 1 || panel.Series[0].Labels["app"] != weird) {
			t.Fatalf("one app's calls: %+v", panel)
		}
	}
	// A machine that is not enrolled contributes nothing, whatever it claims.
	if none := s.readPerformance(t.Context(), orchB, []string{strings.Repeat("z", 26)}, "1h", time.Hour, ""); len(none.Apps) != 0 || len(none.Machines) != 0 || len(none.Panels[0].Series) != 0 {
		t.Fatalf("unenrolled machine: %+v", none)
	}

	// With more than eight apps, every per-app chart draws the same eight:
	// the busiest. The two quietest apps fail every call, so a chart that
	// picked its own top apps would show them for failures alone.
	many := s.readPerformance(t.Context(), orchB, []string{crowdedNode}, "1h", time.Hour, "")
	byPanel := map[string][]string{}
	var rest []float64
	for _, panel := range many.Panels {
		if panel.Error != "" {
			t.Fatalf("panel %s failed", panel.ID)
		}
		seen := map[string]bool{}
		for _, series := range panel.Series {
			if series.Labels["rest"] == "true" {
				rest = append(rest, settled(series))
				continue
			}
			if name := series.Labels["app"]; !seen[name] {
				seen[name] = true
				byPanel[panel.ID] = append(byPanel[panel.ID], name)
			}
		}
	}
	busiest := []string{"app-2", "app-3", "app-4", "app-5", "app-6", "app-7", "app-8", "app-9"}
	for _, id := range []string{"calls", "failed_share", "first_response"} {
		if !slices.Equal(byPanel[id], busiest) {
			t.Fatalf("%s draws %v, want %v", id, byPanel[id], busiest)
		}
	}
	// app-0 and app-1 together make 2 + 4 calls per 30 seconds.
	if len(rest) != 1 || math.Abs(rest[0]-6.0/30) > 0.01 || len(many.Apps) != 10 {
		t.Fatalf("other apps' calls %v of %d apps", rest, len(many.Apps))
	}

	// Logs: Node events, app output and other tenants' lines.
	var logLinesBody strings.Builder
	line := func(node, orchestrator, namespace, container, message string, ago time.Duration) {
		json.NewEncoder(&logLinesBody).Encode(map[string]string{"time": now.Add(-ago).UTC().Format(time.RFC3339Nano), "message": message,
			"node_id": node, "orchestrator": orchestrator, "source": map[bool]string{true: "system", false: "app"}[namespace == "livepeer"],
			"namespace": namespace, "pod": "pod-1", "container": container})
	}
	nodeLine := func(node, orchestrator, message string, ago time.Duration) {
		line(node, orchestrator, "livepeer", "orchestrator", message, ago)
	}
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=INFO msg="runner state changed" event=runner_ready operation=runner_lifecycle runner_id=r-id-1 app_id=id-1 app=alpha outcome=success`, 9*time.Minute)
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=WARN msg="runner proxy failed" event=proxy_failed operation=proxy outcome=error runner_id=r-id-1 app_id=id-1 session_id=session_abc123 error_kind=upstream_failure`, 8*time.Minute)
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=INFO msg="session ended" event=session_ended operation=release outcome=released app=alpha runner_id=r-id-1 app_id=id-1 session_id=session_abc123`, 7*time.Minute)
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=INFO msg="session ended" event=session_ended operation=release outcome=released app="we\"ird\\app" runner_id=r-id-2 app_id=id-2 session_id=session_zzz999`, 6*time.Minute)
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=INFO msg="payment observed" event=payment operation=receive outcome=success app=alpha runner_id=r-id-1 app_id=id-1`, 5*time.Minute)
	nodeLine(telemetryNode, orchA, `time=2026-12-01T10:00:00Z level=INFO msg="http request" event=http_request operation=call outcome=success`, 4*time.Minute)
	nodeLine(otherTelemetryNode, orchB, `time=2026-12-01T10:00:00Z level=WARN msg="runner proxy failed" event=proxy_failed operation=proxy outcome=error runner_id=other app_id=id-1 session_id=session_abc123 error_kind=other_tenant`, 3*time.Minute)
	nodeLine(telemetryNode, orchB, `time=2026-12-01T10:00:00Z level=WARN msg="runner proxy failed" event=proxy_failed operation=proxy outcome=error runner_id=spoof app_id=id-1 session_id=session_abc123 error_kind=spoofed`, 3*time.Minute)
	nodeLine(otherTelemetryNode, orchA, `time=2026-12-01T10:00:00Z level=WARN msg="runner proxy failed" event=proxy_failed operation=proxy outcome=error runner_id=stray app_id=id-1 session_id=session_abc123 error_kind=unenrolled`, 3*time.Minute)
	line(telemetryNode, orchA, "apps", "runner", "handling session_abc123 for a client", 8*time.Minute+30*time.Second)
	line(telemetryNode, orchA, "apps", "runner", "handling session_abc1234 for another client", 8*time.Minute)
	line(telemetryNode, orchA, "apps", "runner", "session_abc123 was seven hours ago", 7*time.Hour)
	resp, err = http.Post(logsURL+"/insert/jsonline?"+url.Values{"_stream_fields": {telemetryLogStreamFields}, "_msg_field": {"message"}, "_time_field": {"time"}}.Encode(),
		"application/json", strings.NewReader(logLinesBody.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatal("insert", resp.Status)
	}
	// The store shows each stream's lines when it has flushed them, and not
	// all streams at once. What follows waits for some lines and then reads
	// others, so every line is made visible here.
	flushStore(t, logsURL)

	var events telemetryEventsView
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && len(events.Events) < 4; time.Sleep(250 * time.Millisecond) {
		if events, err = s.readNodeEvents(t.Context(), orchA, nodes, "1h", time.Hour, "", false); err != nil {
			t.Fatal(err)
		}
	}
	encoded, _ = json.Marshal(events)
	// Newest first: the two session ends, the failed proxy request and the
	// runner event. A successful payment and a plain request are not events.
	if len(events.Events) != 4 || events.Events[0].SessionID != "session_zzz999" || events.Events[0].App != weird || events.Events[3].Event != "runner_ready" {
		t.Fatalf("events: %s", encoded)
	}
	if failed := events.Events[2]; failed.Event != "proxy_failed" || failed.Level != "WARN" || failed.Message != "runner proxy failed" || failed.Outcome != "error" ||
		failed.ErrorKind != "upstream_failure" || failed.AppID != "id-1" || failed.RunnerID != "r-id-1" || failed.SessionID != "session_abc123" || failed.NodeID != telemetryNode {
		t.Fatalf("failed event: %s", encoded)
	}
	for _, leak := range []string{"other_tenant", "spoofed", "unenrolled", otherTelemetryNode} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("events contain %q: %s", leak, encoded)
		}
	}
	problems, err := s.readNodeEvents(t.Context(), orchA, nodes, "1h", time.Hour, "", true)
	if err != nil || len(problems.Events) != 1 || problems.Events[0].Event != "proxy_failed" {
		t.Fatalf("warnings and errors: %+v %v", problems.Events, err)
	}
	// alpha's events include the failed proxy request, which names only the app ID.
	ofAlpha, err := s.readNodeEvents(t.Context(), orchA, nodes, "1h", time.Hour, "alpha", false)
	if err != nil || len(ofAlpha.Events) != 3 || ofAlpha.Events[0].Event != "session_ended" || ofAlpha.Events[1].Event != "proxy_failed" || ofAlpha.Events[2].Event != "runner_ready" {
		t.Fatalf("alpha's events: %+v %v", ofAlpha.Events, err)
	}
	ofWeird, err := s.readNodeEvents(t.Context(), orchA, nodes, "1h", time.Hour, weird, false)
	if err != nil || len(ofWeird.Events) != 1 || ofWeird.Events[0].SessionID != "session_zzz999" {
		t.Fatalf("the oddly named app's events: %+v %v", ofWeird.Events, err)
	}

	// The session's lines, oldest first: the app's own line, the failed proxy
	// request and the session end. A longer ID that starts the same way is
	// another session, and lines outside the window are left out.
	session, err := s.readSession(t.Context(), orchA, nodes, "session_abc123", now.Add(-10*time.Minute), now)
	encoded, _ = json.Marshal(session)
	if err != nil || len(session.Lines) != 3 || session.Lines[0].Message != "handling session_abc123 for a client" || session.Lines[0].Source != "app" ||
		!strings.Contains(session.Lines[1].Message, "event=proxy_failed") || !strings.Contains(session.Lines[2].Message, "event=session_ended") || session.End != now.Unix() {
		t.Fatalf("session: %s %v", encoded, err)
	}
	for _, leak := range []string{"other_tenant", "spoofed", "unenrolled", "session_abc1234", "seven hours"} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("session contains %q: %s", leak, encoded)
		}
	}
	if old, err := s.readSession(t.Context(), orchA, nodes, "session_abc123", now.Add(-7*time.Hour), now); err != nil || len(old.Lines) != 1 || old.Lines[0].Message != "session_abc123 was seven hours ago" {
		t.Fatalf("earlier window: %+v %v", old.Lines, err)
	}
}

// Most of the Node's counters belong to one runner. Charts must count a runner
// that lived two minutes and a failure that was counted once exactly as the
// totals do: over a week, drawn in 42-minute steps, and over six hours, where
// each point looks back over four 90-second steps. The events lie away from
// the ends of the six-hour range, where a moving average is only partly drawn.
func TestPerformanceChartsAddUpToTheTotals(t *testing.T) {
	vmBinary := os.Getenv("VICTORIAMETRICS_BINARY")
	if vmBinary == "" {
		t.Skip("set VICTORIAMETRICS_BINARY to the pinned v1.158.0 release")
	}
	metricsURL := startVictoria(t, vmBinary)
	p := testParams()
	p.TelemetryParams = enabledTelemetry(metricsURL, metricsURL)
	s := New(nil, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	const week = 7 * 24 * time.Hour
	// The clock sits on a step of both ranges, so the charts end where the
	// totals do.
	step := int64(metricStep(week) / time.Second)
	now := time.Unix(time.Now().Unix()/step*step, 0)
	s.now = func() time.Time { return now }

	var text strings.Builder
	// series writes a sample every 30 seconds, the first one `ago` before now.
	series := func(name, labels string, ago time.Duration, values ...float64) {
		for i, value := range values {
			at := now.Add(-ago + time.Duration(i)*30*time.Second)
			fmt.Fprintf(&text, "%s{%s,node_id=%q,orchestrator=%q} %g %d\n", name, labels, telemetryNode, orchA, value, at.UnixMilli())
		}
	}
	growing := func(samples int, by float64) []float64 {
		values := make([]float64, samples)
		for i := range values {
			values[i] = float64(i) * by
		}
		return values
	}
	once := slices.Repeat([]float64{1}, 21) // counted once, then reported unchanged for ten minutes
	runner := func(id string) string {
		return `app="alpha",app_id="id-1",runner_id="` + id + `",mode="persistent",protocol="http"`
	}
	// A runner that makes 2 calls per sample for three hours, until two
	// minutes ago: 712 calls and 356 sessions.
	const steady = 357
	series("livepeer_app_calls_total", runner("r-1")+`,outcome="success"`, 3*time.Hour, growing(steady, 2)...)
	series("livepeer_session_ends_total", runner("r-1")+`,reason="client_stop"`, 3*time.Hour, growing(steady, 1)...)
	// A runner that lived two minutes and made 20 calls.
	series("livepeer_app_calls_total", runner("r-2")+`,outcome="success"`, 100*time.Minute, 4, 8, 12, 16, 20)
	// The first runner's calls took under a second and the second's between
	// 5 and 15 seconds. The slow calls are a tenth of a week's step and less
	// than half of any six minutes, so the median stays under a second.
	// Weighed by rate, the short-lived runner would be two thirds of the
	// calls and the median several seconds.
	for _, le := range []string{"1", "5", "15", "+Inf"} {
		slow := []float64{0, 0, 0, 0, 0}
		if le == "15" || le == "+Inf" {
			slow = []float64{4, 8, 12, 16, 20}
		}
		series("livepeer_app_call_duration_seconds_bucket", runner("r-1")+`,le="`+le+`"`, 3*time.Hour, growing(steady, 2)...)
		series("livepeer_app_call_duration_seconds_bucket", runner("r-2")+`,le="`+le+`"`, 100*time.Minute, slow...)
	}
	// Things that happened once.
	series("livepeer_app_calls_total", runner("r-3")+`,outcome="error"`, 50*time.Minute, once...)
	series("livepeer_session_ends_total", runner("r-3")+`,reason="billing_error"`, 70*time.Minute, once...)
	series("livepeer_payment_operations_total", `operation="charge",outcome="timeout"`, 30*time.Minute, once...)
	resp, err := http.Post(metricsURL+"/api/v1/import/prometheus", "text/plain", strings.NewReader(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatal("import", resp.Status)
	}
	flushStore(t, metricsURL)

	nodes := []string{telemetryNode}
	// counted adds a chart's points up to events: each point is a rate per
	// `per` seconds that held for one step.
	counted := func(panels []telemetryPanel, step int64, id string, per float64, labels ...string) float64 {
		t.Helper()
		for _, panel := range panels {
			if panel.ID != id {
				continue
			}
			if panel.Error != "" {
				t.Fatalf("panel %s failed", id)
			}
			for _, series := range panel.Series {
				match := true
				for i := 0; i+1 < len(labels); i += 2 {
					match = match && series.Labels[labels[i]] == labels[i+1]
				}
				if !match {
					continue
				}
				sum, points := 0.0, 0
				for _, value := range series.Values {
					if v := float64(value); !math.IsNaN(v) {
						sum += v * float64(step) / per
						points++
					}
				}
				if points == 0 {
					t.Fatalf("panel %s series %v has no values", id, labels)
				}
				return sum
			}
		}
		t.Fatalf("panel %s has no series %v", id, labels)
		return 0
	}
	// Every sample lies in the last three hours, so both ranges hold the same
	// totals. The events that happened once lie 30, 50 and 70 minutes back:
	// on, a third of the way past and two thirds past a 90-second step.
	for _, read := range []struct {
		name string
		span time.Duration
	}{{"7d", week}, {"6h", 6 * time.Hour}} {
		var view telemetryPerformanceView
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
			if view = s.readPerformance(t.Context(), orchA, nodes, read.name, read.span, ""); float64(view.Total.Calls) > 720 {
				break
			}
		}
		encoded, _ := json.Marshal(view)
		if view.SummaryError != "" || math.Abs(float64(view.Total.Calls)-733) > 2 || view.Total.Failed != 1 {
			t.Fatalf("%s totals: %s", read.name, encoded)
		}
		for _, c := range []struct {
			id     string
			per    float64
			labels []string
			want   float64
		}{
			{"calls", 1, []string{"app", "alpha"}, 733},
			{"outcomes", 1, []string{"outcome", "success"}, 732},
			{"outcomes", 1, []string{"outcome", "error"}, 1},
			{"session_ends", 60, []string{"reason", "client_stop"}, 356},
			{"session_ends", 60, []string{"reason", "billing_error"}, 1},
			{"payment_failures", 60, []string{"operation", "charge", "outcome", "timeout"}, 1},
		} {
			if got := counted(view.Panels, view.Step, c.id, c.per, c.labels...); math.Abs(got-c.want) > 0.01*c.want+0.01 {
				t.Errorf("%s: %s %v adds up to %g, want %g", read.name, c.id, c.labels, got, c.want)
			}
		}
		// The one failed call shows where it happened, as a small share of
		// the calls counted with it.
		failed := 0.0
		for _, panel := range view.Panels {
			if panel.ID == "failed_share" && len(panel.Series) == 1 {
				for _, value := range panel.Series[0].Values {
					if v := float64(value); !math.IsNaN(v) {
						failed = max(failed, v)
					}
				}
			}
		}
		if failed <= 0 || failed > 0.05 {
			t.Errorf("%s: failed share peaks at %g: %s", read.name, failed, encoded)
		}
		// The median call stays under a second at every point that has calls.
		median, points := 0.0, 0
		for _, panel := range view.Panels {
			if panel.ID != "duration" {
				continue
			}
			for _, series := range panel.Series {
				if series.Labels["quantile"] != "p50" {
					continue
				}
				for _, value := range series.Values {
					if v := float64(value); !math.IsNaN(v) {
						median, points = max(median, v), points+1
					}
				}
			}
		}
		if points == 0 || median >= 1 {
			t.Errorf("%s: the median call duration peaks at %g s over %d points: %s", read.name, median, points, encoded)
		}

		// A machine's own chart of app calls counts the same way.
		machine := s.readMachineMetrics(t.Context(), Machine{NodeID: telemetryNode, OrchestratorAddress: orchA}, read.name, read.span)
		if got := counted(machine.Panels, machine.Step, "app_calls", 1, "app", "alpha", "outcome", "success"); math.Abs(got-732) > 7 {
			t.Errorf("%s: a machine's successful calls add up to %g", read.name, got)
		}
		if got := counted(machine.Panels, machine.Step, "app_calls", 1, "app", "alpha", "outcome", "error"); math.Abs(got-1) > 0.02 {
			t.Errorf("%s: a machine's failed calls add up to %g", read.name, got)
		}
	}
}

// Past the fleet limit, every read covers only the newest machines and says so.
func TestFleetPerformanceReadsSayWhenMachinesAreLeftOut(t *testing.T) {
	s, upstream, _ := performanceFixture(t)
	// Retired machines may remain visible while waiting for host cleanup.
	execSQL(t, s.db, `INSERT INTO lpcc.enrollments
 (node_id,orchestrator_address,enrolled_by_user_id,fingerprint,hostname,install_dir,k3s_version,credential_version,retired_at)
 SELECT lpad(translate(n::text,'0123456789','abcdefghij'),26,'a'),$1,$2,lpad(to_hex(n),64,'0'),'worker','/opt/livepeer','v1.37.2+k3s1',1,now()
 FROM generate_series(1,$3) n`, orchA, ownerA, telemetryMaxFleetMachines+1)
	for path, key := range map[string]string{
		"/api/machines/telemetry/performance?orchestrator_address=" + orchA:                       "extra_filters[]",
		"/api/machines/telemetry/events?orchestrator_address=" + orchA:                            "extra_stream_filters",
		"/api/machines/telemetry/session?session_id=session_abc123&orchestrator_address=" + orchA: "extra_stream_filters",
	} {
		w := request(t, s, "GET", path, "session-a", nil)
		requireStatus(t, w, 200)
		if !strings.Contains(w.Body.String(), `"machines_truncated":true`) {
			t.Fatalf("%s does not say that machines were left out: %.300s", path, w.Body.String())
		}
		requests := upstream.take()
		if n := strings.Count(requests[len(requests)-1].Query().Get(key), "|") + 1; n != telemetryMaxFleetMachines {
			t.Fatalf("%s scoped to %d machines", path, n)
		}
	}
}
