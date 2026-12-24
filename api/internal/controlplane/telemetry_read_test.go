package controlplane

import (
	"bytes"
	"context"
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

func TestCleanTelemetryText(t *testing.T) {
	for _, c := range []struct {
		in, want  string
		limit     int
		truncated bool
	}{
		{"plain", "plain", 10, false},
		{"\x1b[31mred\x1b[0m and \x1b]8;;https://example.invalid\x07link\x1b]8;;\x07", "red and link", 100, false},
		{"tab\tnew\nline\rret sep", "tab new line ret sep", 100, false},
		{"nul\x00bell\x07del\x7fc1\u0085", "nulbelldelc1", 100, false},
		{"\u202egnp.exe\u2066x\u2069", "gnp.exex", 100, false},
		{"bad\xffutf8", "bad\uFFFDutf8", 100, false},
		{"héllo wörld", "héllo", 5, true},
	} {
		got, truncated := cleanTelemetryText(c.in, c.limit)
		if got != c.want || truncated != c.truncated {
			t.Errorf("cleanTelemetryText(%q) = %q, %v; want %q, %v", c.in, got, truncated, c.want, c.truncated)
		}
	}
}

func logQuery(t *testing.T, query string, span time.Duration) (string, error) {
	t.Helper()
	filter, _, _, err := telemetryLogQuery(httptest.NewRequest("GET", "/?"+query, nil), span)
	return filter, err
}

func TestTelemetryLogQueryIsLiteral(t *testing.T) {
	for query, want := range map[string]string{
		"":           `*`,
		"source=app": `source:="app"`,
		"q=" + url.QueryEscape(`" or * | delete`):     `~"(?i)\" or \\* \\| delete"`,
		"source=event&q=" + url.QueryEscape(`a.b(c)`): `source:="event" ~"(?i)a\\.b\\(c\\)"`,
	} {
		if got, err := logQuery(t, query, time.Hour); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", query, got, err, want)
		}
	}
	for query, code := range map[string]string{
		"source=kernel": "invalid_source",
		"source=" + url.QueryEscape("app\" or *"):    "invalid_source",
		"q=" + url.QueryEscape("two\nlines"):         "invalid_search",
		"q=" + url.QueryEscape("\u202eflip"):         "invalid_search",
		"q=" + strings.Repeat("x", 257):              "invalid_search",
		"q=" + url.QueryEscape(string([]byte{0xff})): "invalid_search",
	} {
		if _, err := logQuery(t, query, time.Hour); errorDetails(err).reason != code {
			t.Errorf("%s: %v, want %s", query, err, code)
		}
	}
	if _, err := logQuery(t, "q=error", 24*time.Hour); errorDetails(err).reason != "search_range" {
		t.Fatal("a search over 24 hours was accepted", err)
	}
	if _, err := logQuery(t, "", 24*time.Hour); err != nil {
		t.Fatal("a 24-hour read without search was refused", err)
	}
}

func TestTelemetryGrid(t *testing.T) {
	now := time.Unix(1_800_000_017, 0)
	for name, span := range telemetryMetricRanges {
		step := metricStep(span)
		g := newTelemetryGrid(now, span, step)
		if span%step != 0 || g.end%g.step != 0 || g.points() > telemetryMetricPoints+1 || g.end > now.Unix() || g.end-g.start != int64(span/time.Second) {
			t.Errorf("%s: step %v grid %+v", name, step, g)
		}
	}
	for name, span := range telemetryLogRanges {
		if g := newTelemetryGrid(now, span, span/telemetryLogBuckets); span%(span/telemetryLogBuckets) != 0 || g.points() != telemetryLogBuckets+1 {
			t.Errorf("%s: grid %+v", name, g)
		}
	}
	if step := metricStep(time.Hour); step != 30*time.Second {
		t.Fatal("finer than the scrape interval", step)
	}
}

func TestMatrixSeries(t *testing.T) {
	g := telemetryGrid{start: 1000, end: 1120, step: 30}
	var results []string
	for i := range 25 {
		results = append(results, fmt.Sprintf(`{"metric":{"pod":"p%02d","namespace":"ns","node_id":"leak","orchestrator":"0xleak"},"values":[[1000,"1"],[1060,"NaN"],[1090,"+Inf"],[1300,"9"]]}`, 24-i))
	}
	results[0] = `{"metric":{"pod":"\u001b[31m0red\u202e","namespace":"ns"},"values":[[1030,"2.5"]]}`
	body := `{"status":"success","data":{"resultType":"matrix","result":[` + strings.Join(results, ",") + `]}}`
	series, truncated, err := matrixSeries([]byte(body), []string{"namespace", "pod"}, g, telemetryMaxSeries, nil)
	if err != nil || !truncated || len(series) != telemetryMaxSeries {
		t.Fatal(len(series), truncated, err)
	}
	encoded, _ := json.Marshal(series)
	for _, leak := range []string{"leak", "\x1b", "\u202e", `\u001b`} {
		if bytes.Contains(encoded, []byte(leak)) {
			t.Fatalf("response contains %q: %s", leak, encoded)
		}
	}
	if series[1].Labels["pod"] != "p00" || len(series[1].Labels) != 2 || !bytes.Contains(encoded, []byte(`"values":[1,null,null,null,null]`)) {
		t.Fatalf("unexpected series: %s", encoded)
	}
	if !bytes.Contains(encoded, []byte(`{"labels":{"namespace":"ns","pod":"0red"},"values":[null,2.5,null,null,null]}`)) {
		t.Fatalf("cleaned series missing: %s", encoded)
	}
	for _, bad := range []string{`{}`, `{"status":"error"}`, `{"status":"success","data":{"resultType":"vector","result":[]}}`,
		`{"status":"success","data":{"resultType":"matrix","result":[{"metric":{},"values":[["x","1"]]}]}}`} {
		if _, _, err := matrixSeries([]byte(bad), nil, g, telemetryMaxSeries, nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestTelemetryReadBudget(t *testing.T) {
	r := newTelemetryReader(http.DefaultTransport)
	now := time.Unix(1_800_000_000, 0)
	for i := range telemetryReadBurst {
		if ok, _ := r.allow(ownerA, now); !ok {
			t.Fatal("refused within the burst", i)
		}
	}
	if ok, wait := r.allow(ownerA, now); ok || wait != 2*time.Second {
		t.Fatal("allowed past the burst", ok, wait)
	}
	if ok, _ := r.allow(ownerB, now); !ok {
		t.Fatal("one user's budget limited another")
	}
	if ok, _ := r.allow(ownerA, now.Add(2*time.Second)); !ok {
		t.Fatal("budget did not refill")
	}
	for i := range telemetryReadUsers {
		r.allow(strconv.Itoa(i), now)
	}
	if ok, _ := r.allow("newcomer", now.Add(time.Hour)); !ok || len(r.users) > telemetryReadUsers {
		t.Fatal("idle budgets were not pruned", len(r.users))
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// telemetryReadUpstream stands in for VictoriaMetrics and VictoriaLogs. It
// records every request and answers with machine-controlled text that the API
// must clean, plus labels the API must not return.
type telemetryReadUpstream struct {
	mu       sync.Mutex
	requests []url.URL
	fail     string
	garble   string   // queries containing this get a well-formed answer of the wrong type
	nodes    []string // node IDs answered by per-machine (fleet) queries
	delay    time.Duration
	inflight int
	peak     int // most requests in flight at once
}

func (u *telemetryReadUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.requests = append(u.requests, *r.URL)
	fail, garble, nodes, delay := u.fail, u.garble, u.nodes, u.delay
	u.inflight++
	u.peak = max(u.peak, u.inflight)
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.inflight--
		u.mu.Unlock()
	}()
	time.Sleep(delay)
	if fail != "" && (r.URL.Path == fail || strings.Contains(r.URL.Query().Get("query"), fail)) {
		http.Error(w, "storage detail "+r.URL.RawQuery, http.StatusInternalServerError)
		return
	}
	if garble != "" && strings.Contains(r.URL.Query().Get("query"), garble) {
		io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		return
	}
	byNode := strings.Contains(r.URL.Query().Get("query"), "by (node_id)")
	switch r.URL.Path {
	case "/api/v1/query_range":
		start := r.URL.Query().Get("start")
		if byNode {
			var results []string
			for _, node := range nodes {
				results = append(results, fmt.Sprintf(`{"metric":{"node_id":%q,"direction":"in","orchestrator":"0xleak"},"values":[[%s,"0.25"]]}`, node, start))
			}
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[%s]}}`, strings.Join(results, ","))
			return
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"namespace":"ns\u001b[2J","pod":"web","direction":"in","average":"1m","resource":"cpu","app":"a","outcome":"ok","entrypoint":"web","code":"200","container":"c","node_id":"leak","orchestrator":"0xleak"},"values":[[%s,"0.5"]]}]}}`, start)
	case "/api/v1/query":
		var results []string
		for _, node := range nodes {
			results = append(results, fmt.Sprintf(`{"metric":{"node_id":%q},"value":[%s,"42"]}`, node, r.URL.Query().Get("time")))
		}
		fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[%s]}}`, strings.Join(results, ","))
	case "/select/logsql/query":
		io.WriteString(w, `{"_time":"2026-12-01T10:00:00.5Z","_msg":"\u001b[31mfailed\u001b[0m \u202eevil","source":"app","namespace":"ns","pod":"web","container":"c","orchestrator":"0xleak"}`+"\n")
		io.WriteString(w, `{"_time":"2026-12-01T09:59:00Z","_msg":"`+strings.Repeat("x", telemetryMaxMessageRunes+5)+`","source":"system"}`+"\n")
	case "/select/logsql/hits":
		io.WriteString(w, `{"hits":[{"fields":{"source":"app"},"timestamps":["2026-12-01T10:00:00Z"],"values":[3],"total":3}]}`)
	default:
		http.NotFound(w, r)
	}
}

func (u *telemetryReadUpstream) take() []url.URL {
	u.mu.Lock()
	defer u.mu.Unlock()
	requests := u.requests
	u.requests = nil
	return requests
}

func (u *telemetryReadUpstream) setNodes(nodes ...string) {
	u.mu.Lock()
	u.nodes = nodes
	u.mu.Unlock()
}

func (u *telemetryReadUpstream) setFail(fail string) {
	u.mu.Lock()
	u.fail = fail
	u.mu.Unlock()
}

// setDelay holds each answer for d and resets the in-flight peak.
func (u *telemetryReadUpstream) setDelay(d time.Duration) {
	u.mu.Lock()
	u.delay, u.peak = d, 0
	u.mu.Unlock()
}

func (u *telemetryReadUpstream) peakInflight() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.peak
}

func (u *telemetryReadUpstream) setGarble(garble string) {
	u.mu.Lock()
	u.garble = garble
	u.mu.Unlock()
}

func telemetryReadFixture(t *testing.T) (*Server, *telemetryReadUpstream, *lockedBuffer) {
	t.Helper()
	s := newTestServer(t)
	upstream := &telemetryReadUpstream{}
	storage := httptest.NewServer(upstream)
	t.Cleanup(storage.Close)
	s.params.TelemetryParams = enabledTelemetry(storage.URL, storage.URL+"/")
	logs := &lockedBuffer{}
	s.logger = slog.New(slog.NewTextHandler(logs, nil))
	return s, upstream, logs
}

func requireCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	requireStatus(t, w, status)
	var body struct{ Code string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != code {
		t.Fatalf("code %q, want %q: %s", body.Code, code, w.Body.String())
	}
}

func TestMachineTelemetryReadBoundaries(t *testing.T) {
	s, upstream, logs := telemetryReadFixture(t)
	a := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))["node_id"]
	metrics := func(node, query string) string { return "/api/machines/" + node + "/telemetry/metrics" + query }
	scopeA := `{node_id="` + a + `",orchestrator="` + orchA + `"}`

	// The owner reads its machine. Storage filters come from the enrollment;
	// identity parameters in the request are ignored.
	w := request(t, s, "GET", metrics(a, "?range=1h&extra_filters[]="+url.QueryEscape(`{node_id="`+b+`"}`)+"&orchestrator_address="+orchB), "session-a", nil)
	requireStatus(t, w, 200)
	var view telemetryMetricsView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.NodeID != a || view.Step != 30 || len(view.Panels) != len(machineMetricPanels) {
		t.Fatal(err, w.Body.String())
	}
	for _, leak := range []string{"leak", `\u001b`, b} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("response contains %q: %s", leak, w.Body.String())
		}
	}
	requests := upstream.take()
	if len(requests) != len(machineMetricPanels) {
		t.Fatal("queries", len(requests))
	}
	for _, r := range requests {
		if q := r.Query(); r.Path != "/api/v1/query_range" || len(q["extra_filters[]"]) != 1 || q.Get("extra_filters[]") != scopeA ||
			q.Get("step") != "30s" || strings.Contains(q.Get("query"), "{window}") || strings.Contains(q.Get("query"), "{seconds}") || len(q) != 5 {
			t.Fatalf("unscoped query %v", q)
		}
	}
	if !strings.Contains(logs.String(), "msg=\"telemetry read\" view=machine_metrics user_id="+ownerA+" node_id="+a+" orchestrator="+orchA+" administrator=false range=1h") {
		t.Fatal("missing read audit", logs.String())
	}

	// Members of other orchestrators get the same answer as for an unknown
	// machine, and no storage query runs.
	denied := request(t, s, "GET", metrics(a, ""), "session-b", nil)
	unknown := request(t, s, "GET", metrics(strings.Repeat("a", 26), ""), "session-b", nil)
	requireCode(t, denied, 404, "machine_not_found")
	if denied.Body.String() != unknown.Body.String() {
		t.Fatal("denial differs from an unknown machine", denied.Body.String(), unknown.Body.String())
	}
	requireCode(t, request(t, s, "GET", metrics("not-a-node", ""), "session-a", nil), 404, "machine_not_found")
	requireStatus(t, request(t, s, "GET", metrics(a, ""), "", nil), 401)
	requireCode(t, request(t, s, "GET", metrics(a, "?range=30d"), "session-a", nil), 400, "invalid_range")
	if n := len(upstream.take()); n != 0 {
		t.Fatal("storage queried for a refused read", n)
	}

	// Administrators read any machine, scoped to that machine's orchestrator.
	adminA(t, s)
	w = request(t, s, "GET", metrics(b, "?range=7d"), "session-a", nil)
	requireStatus(t, w, 200)
	for _, r := range upstream.take() {
		if q := r.Query(); q.Get("extra_filters[]") != `{node_id="`+b+`",orchestrator="`+orchB+`"}` || q.Get("step") != "2520s" {
			t.Fatalf("administrator read scoped wrongly %v", q)
		}
	}
	if !strings.Contains(logs.String(), "node_id="+b+" orchestrator="+orchB+" administrator=true range=7d") {
		t.Fatal("administrator read not audited as such", logs.String())
	}

	// Logs: the search is literal, the identity comes from the enrollment,
	// and the search text stays out of Control Center's logs.
	search := `" or * | delete`
	logPath := "/api/machines/" + a + "/telemetry/logs?range=6h&source=app&q=" + url.QueryEscape(search)
	w = request(t, s, "GET", logPath, "session-a", nil)
	requireStatus(t, w, 200)
	var lv telemetryLogsView
	if err := json.Unmarshal(w.Body.Bytes(), &lv); err != nil || len(lv.Lines) != 2 || len(lv.Volume) != 1 || lv.Step != 360 || lv.LimitReached {
		t.Fatal(err, w.Body.String())
	}
	if lv.Lines[0].Message != "failed evil" || lv.Lines[0].Time != "2026-12-01T10:00:00.5Z" || !lv.Lines[1].Truncated ||
		len([]rune(lv.Lines[1].Message)) != telemetryMaxMessageRunes || strings.Contains(w.Body.String(), "leak") {
		t.Fatal("log lines not cleaned", w.Body.String())
	}
	filter := `source:="app" ~"(?i)\" or \\* \\| delete"`
	requests = upstream.take()
	if len(requests) != 2 {
		t.Fatal("log queries", requests)
	}
	for _, r := range requests {
		q := r.Query()
		if q.Get("extra_stream_filters") != `{node_id="`+a+`"}` || q.Get("extra_filters") != `orchestrator:="`+orchA+`"` || q.Get("start") == "" {
			t.Fatalf("unscoped log query %v", q)
		}
		switch r.Path {
		case "/select/logsql/query":
			if q.Get("query") != filter+" | sort by (_time desc) | limit 200 | fields _time, _msg, source, namespace, pod, container" {
				t.Fatal(q.Get("query"))
			}
		case "/select/logsql/hits":
			if q.Get("query") != filter || q.Get("field") != "source" || q.Get("step") != "360s" {
				t.Fatal(q)
			}
		default:
			t.Fatal(r.Path)
		}
	}
	if strings.Contains(logs.String(), "delete") || !strings.Contains(logs.String(), "view=machine_logs user_id="+ownerA+" node_id="+a) ||
		!strings.Contains(logs.String(), "source=app search=true") {
		t.Fatal("log read audit", logs.String())
	}
	logs404 := request(t, s, "GET", "/api/machines/"+a+"/telemetry/logs", "session-b", nil)
	requireCode(t, logs404, 404, "machine_not_found")
	requireCode(t, request(t, s, "GET", "/api/machines/"+a+"/telemetry/logs?range=24h&q=x", "session-a", nil), 400, "search_range")
	requireCode(t, request(t, s, "GET", "/api/machines/"+a+"/telemetry/logs?range=7d", "session-a", nil), 400, "invalid_range")
	requireCode(t, request(t, s, "GET", "/api/machines/"+a+"/telemetry/logs?limit=501", "session-a", nil), 400, "invalid_limit")
	requireCode(t, request(t, s, "GET", "/api/machines/"+a+"/telemetry/logs?source=kernel", "session-a", nil), 400, "invalid_source")
	if n := len(upstream.take()); n != 0 {
		t.Fatal("storage queried for a refused read", n)
	}

	// A failed chart fails alone; failed log lines fail the read, while a
	// failed volume chart does not. Storage error text never reaches logs.
	upstream.setFail("node_load1")
	w = request(t, s, "GET", metrics(a, ""), "session-a", nil)
	requireStatus(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	for _, p := range view.Panels {
		if (p.ID == "load") != (p.Error == "unavailable") || (p.ID != "load" && len(p.Series) != 1) {
			t.Fatalf("panel %+v", p)
		}
	}
	// An answer that cannot be decoded still yields an empty series list.
	upstream.setFail("")
	upstream.setGarble("node_load1")
	w = request(t, s, "GET", metrics(a, ""), "session-a", nil)
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `{"id":"load","series":[],"error":"unavailable"}`) || strings.Contains(w.Body.String(), `"series":null`) {
		t.Fatal("undecodable chart", w.Body.String())
	}
	upstream.setGarble("")
	upstream.setFail("/select/logsql/hits")
	w = request(t, s, "GET", logPath, "session-a", nil)
	requireStatus(t, w, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &lv); err != nil || lv.VolumeError != "unavailable" || len(lv.Volume) != 0 || len(lv.Lines) != 2 {
		t.Fatal(err, w.Body.String())
	}
	upstream.setFail("/select/logsql/query")
	requireCode(t, request(t, s, "GET", logPath, "session-a", nil), 503, "telemetry_unavailable")
	if strings.Contains(logs.String(), "storage detail") || strings.Contains(logs.String(), "delete") || !strings.Contains(logs.String(), "reason=status_500") {
		t.Fatal("storage failure logging", logs.String())
	}
	upstream.setFail("")

	s.params.TelemetryEnabled = false
	requireCode(t, request(t, s, "GET", metrics(a, ""), "session-a", nil), 404, "telemetry_disabled")
}

func TestMachineTelemetryReadLimits(t *testing.T) {
	s, upstream, _ := telemetryReadFixture(t)
	a := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	now := time.Now()
	s.now = func() time.Time { return now }
	path := "/api/machines/" + a + "/telemetry/metrics"
	for range telemetryReadBurst {
		requireStatus(t, request(t, s, "GET", path, "session-a", nil), 200)
	}
	w := request(t, s, "GET", path, "session-a", nil)
	requireCode(t, w, 429, "telemetry_rate_limited")
	if w.Header().Get("Retry-After") != "2" {
		t.Fatal("Retry-After", w.Header())
	}
	// The budget applies before the machine lookup, so probing is bounded too.
	requireCode(t, request(t, s, "GET", "/api/machines/"+strings.Repeat("b", 26)+"/telemetry/metrics", "session-a", nil), 429, "telemetry_rate_limited")
	requireStatus(t, request(t, s, "GET", path, "session-b", nil), 404)
	now = now.Add(2 * time.Second)
	requireStatus(t, request(t, s, "GET", path, "session-a", nil), 200)

	// With every read slot taken, a read waits and then reports busy.
	for range telemetryReadSlots {
		s.telemetryReads.slots <- struct{}{}
	}
	upstream.take()
	busy := httptest.NewRecorder()
	waiting, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	release, ok := s.telemetryReadSlot(busy, httptest.NewRequestWithContext(waiting, "GET", path, nil))
	if ok || release != nil {
		t.Fatal("took a slot while all were in use")
	}
	requireCode(t, busy, 503, "telemetry_busy")
	if busy.Header().Get("Retry-After") != "5" {
		t.Fatal("Retry-After", busy.Header())
	}
	for range telemetryReadSlots {
		<-s.telemetryReads.slots
	}
}

// TestMachineTelemetryReadsRealStorage runs the fixed queries against the
// pinned VictoriaMetrics and VictoriaLogs releases, with another orchestrator's
// data and spoofed data present, and checks what one machine's read returns.
func TestMachineTelemetryReadsRealStorage(t *testing.T) {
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
	mine := Machine{NodeID: telemetryNode, OrchestratorAddress: orchA}

	// Samples every 30 seconds for the last 40 minutes, ending two minutes ago
	// so that VictoriaMetrics' 30-second latency offset does not hide them.
	var text strings.Builder
	sample := func(name, labels string, value func(i int) float64) {
		for i := range 77 {
			at := now.Add(-2*time.Minute - time.Duration(76-i)*30*time.Second)
			fmt.Fprintf(&text, "%s{%s} %g %d\n", name, labels, value(i), at.UnixMilli())
		}
	}
	identity := func(node, orchestrator string) string {
		return `node_id="` + node + `",orchestrator="` + orchestrator + `"`
	}
	a, b, spoof := identity(telemetryNode, orchA), identity(otherTelemetryNode, orchB), identity(telemetryNode, orchB)
	sample("node_cpu_seconds_total", `mode="idle",cpu="0",`+a, func(i int) float64 { return float64(i) * 7.5 })
	sample("node_cpu_seconds_total", `mode="idle",cpu="0",`+b, func(i int) float64 { return float64(i) * 30 })
	sample("node_cpu_seconds_total", `mode="idle",cpu="0",`+identity(otherTelemetryNode, orchA), func(i int) float64 { return float64(i) * 15 })
	sample("up", `job="node-exporter",`+a, func(int) float64 { return 1 })
	// An older series of the same machine, last seen two days ago under
	// another node name, must not make the machine look silent.
	for i := range 10 {
		fmt.Fprintf(&text, "up{job=\"node-exporter\",instance=\"old-name\",%s} 1 %d\n", a, now.Add(-48*time.Hour+time.Duration(i)*30*time.Second).UnixMilli())
	}
	sample("node_load1", a, func(int) float64 { return 1 })
	sample("node_load5", a, func(int) float64 { return 2 })
	sample("node_load1", spoof, func(int) float64 { return 999 })
	sample("node_load5", b, func(int) float64 { return 888 })
	for pod := range 25 {
		sample("container_memory_working_set_bytes", fmt.Sprintf(`job="kubelet-cadvisor",container="c",namespace="ns",pod="pod-%02d",`, pod)+a, func(int) float64 { return float64(pod) })
	}
	sample("container_memory_working_set_bytes", "job=\"kubelet-cadvisor\",container=\"c\",namespace=\"ns\",pod=\"pod-\x1b[31mred\u202e\","+a, func(int) float64 { return 100 })
	sample("container_memory_working_set_bytes", `job="kubelet-cadvisor",container="c",namespace="ns",pod="other-tenant",`+b, func(int) float64 { return 1000 })
	// As dcgm-exporter and gpu-encoder-metrics label them. GPU 1 has no video
	// encoder, and a ninth GPU is not charted.
	gpu := func(index int, more string) string {
		return fmt.Sprintf(`job="gpu",gpu="%d",UUID="GPU-%d",modelName="NVIDIA L4",%s`, index, index, more)
	}
	for index, use := range map[int]float64{0: 0.25, 1: 0.5, 8: 1} {
		constant := func(v float64) func(int) float64 { return func(int) float64 { return v } }
		sample("DCGM_FI_DEV_GPU_UTIL_RATIO", gpu(index, a), constant(use))
		sample("DCGM_FI_DEV_FB_USED_BYTES", gpu(index, a), constant(6e9))
		sample("DCGM_FI_DEV_FB_CAPACITY_BYTES", gpu(index, a), constant(24e9))
		sample("DCGM_FI_DEV_GPU_TEMP_CELSIUS", gpu(index, a), constant(60))
		sample("DCGM_FI_DEV_BOARD_POWER_WATTS", gpu(index, a), constant(31.5))
	}
	sample("DCGM_FI_DEV_ENC_UTIL_RATIO", gpu(0, a), func(int) float64 { return 0.1 })
	sample("livepeer_gpu_encoder_sessions", gpu(0, a), func(int) float64 { return 3 })
	sample("DCGM_FI_DEV_GPU_UTIL_RATIO", gpu(0, b), func(int) float64 { return 0.99 })
	// The exporter lists an XID only once it has occurred.
	for i := range 20 {
		fmt.Fprintf(&text, "DCGM_EXP_XID_ERRORS_TOTAL{xid=\"31\",%s} 2 %d\n", gpu(0, a), now.Add(-20*time.Minute+time.Duration(i)*30*time.Second).UnixMilli())
	}
	resp, err := http.Post(metricsURL+"/api/v1/import/prometheus", "text/plain", strings.NewReader(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatal("import", resp.Status)
	}
	flushStore(t, metricsURL)

	var logLinesBody strings.Builder
	line := func(node, orchestrator, source, message string, ago time.Duration) {
		json.NewEncoder(&logLinesBody).Encode(map[string]string{"time": now.Add(-ago).UTC().Format(time.RFC3339Nano), "message": message,
			"node_id": node, "orchestrator": orchestrator, "source": source, "namespace": "ns", "pod": "web", "container": "c"})
	}
	line(telemetryNode, orchA, "app", `Error: quote " and backslash \ here | or *`, 3*time.Minute)
	line(telemetryNode, orchA, "system", "\x1b[31mred\x1b[0m alert \u202eevil", 2*time.Minute)
	line(telemetryNode, orchA, "app", "plain .* text", time.Minute)
	line(otherTelemetryNode, orchB, "app", `Error: quote " and backslash \ here | or * (other tenant)`, time.Minute)
	line(telemetryNode, orchB, "app", `Error: quote " and backslash \ here | or * (spoofed)`, time.Minute)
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

	var view telemetryMetricsView
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if view = s.readMachineMetrics(t.Context(), mine, "1h", time.Hour); len(view.Panels[0].Series) > 0 {
			break
		}
	}
	panels := map[string]telemetryPanel{}
	for _, p := range view.Panels {
		if p.Error != "" {
			t.Fatalf("panel %s failed", p.ID)
		}
		panels[p.ID] = p
	}
	defined := func(p telemetryPanel) []float64 {
		var values []float64
		for _, s := range p.Series {
			for _, v := range s.Values {
				if !math.IsNaN(float64(v)) {
					values = append(values, float64(v))
				}
			}
		}
		return values
	}
	cpu := defined(panels["cpu"])
	if len(panels["cpu"].Series) != 1 || len(cpu) < 60 {
		t.Fatal("cpu", panels["cpu"])
	}
	for _, v := range cpu {
		if math.Abs(v-0.75) > 0.01 {
			t.Fatal("cpu used is not this machine's", v)
		}
	}
	load := panels["load"]
	if len(load.Series) != 2 || load.Series[0].Labels["average"] != "1m" || load.Series[1].Labels["average"] != "5m" {
		t.Fatal("load", load)
	}
	for _, v := range defined(load) {
		if v != 1 && v != 2 {
			t.Fatal("load includes another orchestrator's or spoofed samples", v)
		}
	}
	memory := panels["pod_memory"]
	encoded, _ := json.Marshal(memory)
	if len(memory.Series) != telemetryMaxSeries || bytes.Contains(encoded, []byte("other-tenant")) || bytes.Contains(encoded, []byte("pod-00\"")) ||
		!bytes.Contains(encoded, []byte(`"pod":"pod-red"`)) {
		t.Fatalf("pod memory: %s", encoded)
	}
	if len(panels["network"].Series) != 0 {
		t.Fatal("network has series without samples", panels["network"])
	}
	gpus := map[string][]float64{}
	for _, series := range panels["gpu"].Series {
		if len(series.Labels) != 2 {
			t.Fatal("GPU labels", series.Labels)
		}
		key := series.Labels["measure"] + " " + series.Labels["gpu"]
		gpus[key] = defined(telemetryPanel{Series: []telemetrySeries{series}})
	}
	for key, want := range map[string]float64{"use 0": 0.25, "use 1": 0.5, "memory 0": 0.25, "memory 1": 0.25, "temperature 0": 60, "temperature 1": 60,
		"power 0": 31.5, "power 1": 31.5, "encoder 0": 0.1, "encoder_sessions 0": 3, "errors 1": 0} {
		if len(gpus[key]) < 60 {
			t.Fatal("GPU measure", key, gpus[key])
		}
		for _, v := range gpus[key] {
			if v != want {
				t.Fatal("GPU measure", key, v, "want", want)
			}
		}
	}
	// A new XID counts from zero, for one chart window.
	if e := gpus["errors 0"]; len(e) < 60 || slices.Max(e) != 2 || slices.Min(e) != 0 {
		t.Fatal("GPU errors", e)
	}
	if len(gpus) != 12 {
		t.Fatal("GPU measures", len(gpus), gpus)
	}

	// The fleet view keeps only machines the orchestrator enrolled, even when
	// a series claims the orchestrator's label for another machine.
	fleet := s.readFleetTelemetry(t.Context(), orchA, []string{telemetryNode}, "1h", time.Hour)
	encoded, _ = json.Marshal(fleet)
	if fleet.SnapshotError != "" || len(fleet.Machines) != 1 || bytes.Contains(encoded, []byte(otherTelemetryNode)) {
		t.Fatalf("fleet: %s", encoded)
	}
	for _, p := range fleet.Panels {
		if p.Error != "" || (p.ID == "cpu" && (len(p.Series) != 1 || p.Series[0].Labels["node_id"] != telemetryNode)) {
			t.Fatalf("fleet panel %s: %+v", p.ID, p)
		}
	}
	for _, v := range defined(fleet.Panels[0]) {
		if math.Abs(v-0.75) > 0.01 {
			t.Fatal("fleet cpu is not this machine's", v)
		}
	}
	if seen := float64(fleet.Machines[0].LastSeenSeconds); seen < 60 || seen > 180 || !math.IsNaN(float64(fleet.Machines[0].Restarts1h)) {
		t.Fatalf("fleet snapshot %+v", fleet.Machines[0])
	}

	read := func(query string) telemetryLogsView {
		t.Helper()
		filter, _, _, err := telemetryLogQuery(httptest.NewRequest("GET", "/?"+query, nil), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		v, err := s.readMachineLogs(t.Context(), mine, "1h", time.Hour, filter, 200)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	var all telemetryLogsView
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline) && len(all.Lines) < 3; time.Sleep(250 * time.Millisecond) {
		all = read("")
	}
	if len(all.Lines) != 3 || all.Lines[0].Message != "plain .* text" || all.Lines[1].Message != "red alert evil" || all.VolumeError != "" {
		t.Fatalf("lines %+v", all)
	}
	counts := map[string]float64{}
	for _, series := range all.Volume {
		for _, v := range series.Values {
			if !math.IsNaN(float64(v)) {
				counts[series.Labels["source"]] += float64(v)
			}
		}
	}
	if counts["app"] != 2 || counts["system"] != 1 || len(counts) != 2 {
		t.Fatal("volume", counts)
	}
	for query, want := range map[string]string{
		"q=" + url.QueryEscape(`QUOTE " AND BACKSLASH \ HERE | OR *`): `Error: quote " and backslash \ here | or *`,
		"q=" + url.QueryEscape(`.*`):                                  "plain .* text",
		"source=system":                                               "red alert evil",
	} {
		if v := read(query); len(v.Lines) != 1 || v.Lines[0].Message != want {
			t.Errorf("%s: %+v", query, v.Lines)
		}
	}
	if v := read("q=" + url.QueryEscape(`" or *`)); len(v.Lines) != 0 {
		t.Fatal("search text was not literal", v.Lines)
	}
}

// TestStoresOnlyNarrowOnAddedFilters checks, on the pinned releases, that a
// reader who adds filter arguments of its own cannot see past the filter that
// whatever sits in front of the stores enforces. Readers who send their own
// queries depend on this. VictoriaMetrics before v1.158.0 merged the arguments
// with "or", so an added one widened the result.
func TestStoresOnlyNarrowOnAddedFilters(t *testing.T) {
	vmBinary, vlBinary := os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmBinary == "" || vlBinary == "" {
		t.Skip("set VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned v1.158.0 and v1.55.0 releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)
	var samples, logLines strings.Builder
	for _, orchestrator := range []string{orchA, orchB} {
		for i := range 10 {
			fmt.Fprintf(&samples, "up{job=\"node-exporter\",orchestrator=%q} 1 %d\n", orchestrator, now.Add(-2*time.Minute-time.Duration(i)*30*time.Second).UnixMilli())
		}
		json.NewEncoder(&logLines).Encode(map[string]string{"time": now.Add(-time.Minute).UTC().Format(time.RFC3339Nano), "message": "hello",
			"node_id": "node-of-" + orchestrator, "orchestrator": orchestrator, "source": "app", "namespace": "ns", "pod": "web", "container": "c"})
	}
	for _, write := range []struct{ url, kind, body string }{
		{metricsURL + "/api/v1/import/prometheus", "text/plain", samples.String()},
		{logsURL + "/insert/jsonline?" + url.Values{"_stream_fields": {telemetryLogStreamFields}, "_msg_field": {"message"}, "_time_field": {"time"}}.Encode(), "application/json", logLines.String()},
	} {
		resp, err := http.Post(write.url, write.kind, strings.NewReader(write.body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatal("write", write.url, resp.Status)
		}
	}
	flushStore(t, metricsURL)
	flushStore(t, logsURL)

	// orchestrators lists the orchestrators a response names, whatever its shape.
	orchestrators := func(body []byte) string {
		found := map[string]bool{}
		for _, orchestrator := range []string{orchA, orchB} {
			if bytes.Contains(body, []byte(orchestrator)) {
				found[orchestrator] = true
			}
		}
		switch {
		case found[orchA] && found[orchB]:
			return "both"
		case found[orchA]:
			return "A"
		case found[orchB]:
			return "B"
		}
		return "none"
	}
	// read sends the enforced filter in the URL, as a proxy does, and the
	// reader's own arguments either beside it or in the request body.
	read := func(base, path string, enforced url.Values, inBody bool, reader ...url.Values) string {
		t.Helper()
		query, own := url.Values{}, url.Values{}
		for name, values := range enforced {
			query[name] = values
		}
		for _, args := range reader {
			for name, values := range args {
				own[name] = values
			}
		}
		var resp *http.Response
		var err error
		if inBody {
			resp, err = http.Post(base+path+"?"+query.Encode(), "application/x-www-form-urlencoded", strings.NewReader(own.Encode()))
		} else {
			for name, values := range own {
				query[name] = append(query[name], values...)
			}
			resp, err = http.Get(base + path + "?" + query.Encode())
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode/100 != 2 {
			t.Fatal(path, resp.Status, string(body))
		}
		return orchestrators(body)
	}
	at := strconv.FormatInt(now.Unix(), 10)
	start := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)

	mine, theirs := `{orchestrator="`+orchA+`"}`, `{orchestrator="`+orchB+`"}`
	for _, endpoint := range []struct {
		path string
		args url.Values
	}{
		{"/api/v1/query", url.Values{"query": {"last_over_time(up[10m])"}, "time": {at}}},
		{"/api/v1/query_range", url.Values{"query": {"last_over_time(up[10m])"}, "start": {start}, "end": {at}, "step": {"60"}}},
		{"/api/v1/series", url.Values{"match[]": {"up"}, "start": {start}, "end": {at}}},
		{"/api/v1/label/orchestrator/values", url.Values{"start": {start}, "end": {at}}},
	} {
		if got := read(metricsURL, endpoint.path, nil, false, endpoint.args); got != "both" {
			t.Fatal("metrics without a filter", endpoint.path, got)
		}
		for _, enforcedName := range []string{"extra_filters[]", "extra_filters"} {
			enforced := url.Values{enforcedName: {mine}}
			if got := read(metricsURL, endpoint.path, enforced, false, endpoint.args); got != "A" {
				t.Fatal("metrics with the filter", endpoint.path, enforcedName, got)
			}
			for _, addedName := range []string{"extra_filters[]", "extra_filters"} {
				for _, inBody := range []bool{false, true} {
					// A filter in the body is ignored when the URL has one; either way nothing of the other orchestrator's shows.
					if got := read(metricsURL, endpoint.path, enforced, inBody, endpoint.args, url.Values{addedName: {theirs}}); got == "B" || got == "both" {
						t.Fatal("metrics: an added filter widened the result", endpoint.path, enforcedName, addedName, inBody, got)
					}
				}
			}
		}
	}

	enforced := url.Values{"extra_filters": {"orchestrator:=" + strconv.Quote(orchA)}}
	theirLogs := "orchestrator:=" + strconv.Quote(orchB)
	for _, endpoint := range []struct {
		path string
		args url.Values
	}{
		{"/select/logsql/query", url.Values{"query": {"*"}, "start": {start}, "end": {at}}},
		{"/select/logsql/field_values", url.Values{"query": {"*"}, "field": {"orchestrator"}, "start": {start}, "end": {at}}},
		{"/select/logsql/hits", url.Values{"query": {"*"}, "field": {"orchestrator"}, "step": {"1h"}, "start": {start}, "end": {at}}},
	} {
		if got := read(logsURL, endpoint.path, nil, false, endpoint.args); got != "both" {
			t.Fatal("logs without a filter", endpoint.path, got)
		}
		if got := read(logsURL, endpoint.path, enforced, false, endpoint.args); got != "A" {
			t.Fatal("logs with the filter", endpoint.path, got)
		}
		for _, added := range []url.Values{
			{"extra_filters": {theirLogs}},
			{"extra_filters": {"*"}},
			{"extra_filters": {theirLogs + " or *"}},
			{"extra_stream_filters": {`{node_id="node-of-` + orchB + `"}`}},
			{"query": {theirLogs}},
			{"query": {"* | union (" + theirLogs + ")"}},
		} {
			for _, inBody := range []bool{false, true} {
				if got := read(logsURL, endpoint.path, enforced, inBody, endpoint.args, added); got == "B" || got == "both" {
					t.Fatal("logs: an added argument widened the result", endpoint.path, added, inBody, got)
				}
			}
		}
	}
}

func TestFleetTelemetryReadBoundaries(t *testing.T) {
	s, upstream, logs := telemetryReadFixture(t)
	a1 := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	a2 := enroll(t, s, ownerA, strings.Repeat("c", 64))["node_id"]
	b := enroll(t, s, ownerB, strings.Repeat("b", 64))["node_id"]
	upstream.setNodes(a1, a2, b, "leak")
	fleet := func(orchestrator, query string) string {
		return "/api/machines/telemetry?orchestrator_address=" + orchestrator + query
	}

	// A member reads its fleet. Storage is scoped to the orchestrator, the
	// request cannot change that, and series of machines the orchestrator did
	// not enroll are dropped.
	// The clock sits 100 seconds past a 24h grid point (step 360s): charts end
	// at the grid point, while the snapshot is taken now.
	now := time.Unix(1796184000+100, 0)
	s.now = func() time.Time { return now }
	w := request(t, s, "GET", fleet(orchA, "&range=24h&node_id="+b+"&extra_filters[]="+url.QueryEscape(`{orchestrator="`+orchB+`"}`)), "session-a", nil)
	s.now = nil
	requireStatus(t, w, 200)
	var view telemetryFleetView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || view.OrchestratorAddress != orchA || view.Step != 360 || len(view.Panels) != len(fleetMetricPanels) {
		t.Fatal(err, w.Body.String())
	}
	for _, leak := range []string{b, "leak"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("response contains %q: %s", leak, w.Body.String())
		}
	}
	listed := map[string]bool{}
	for _, m := range view.Machines {
		listed[m.NodeID] = m.LastSeenSeconds == 42 && m.NetworkIn == 42 && m.NetworkOut == 42
	}
	if len(view.Machines) != 2 || !listed[a1] || !listed[a2] {
		t.Fatal("machines", view.Machines)
	}
	for _, p := range view.Panels {
		if len(p.Series) != 2 || p.Error != "" {
			t.Fatalf("panel %+v", p)
		}
	}
	requests := upstream.take()
	if len(requests) != len(fleetMetricPanels)+len(fleetSnapshotQueries) {
		t.Fatal("queries", len(requests))
	}
	for _, r := range requests {
		if q := r.Query(); len(q["extra_filters[]"]) != 1 || q.Get("extra_filters[]") != `{orchestrator="`+orchA+`"}` ||
			(r.Path == "/api/v1/query_range" && (q.Get("step") != "360s" || q.Get("end") != "1796184000")) ||
			(r.Path == "/api/v1/query" && q.Get("time") != "1796184100") {
			t.Fatalf("unscoped or mistimed query %s %v", r.Path, q)
		}
	}
	if !strings.Contains(logs.String(), "view=fleet_metrics user_id="+ownerA+" orchestrator="+orchA+" range=24h") {
		t.Fatal("missing read audit", logs.String())
	}

	// Snapshot and chart queries share the read's upstream concurrency.
	upstream.setDelay(30 * time.Millisecond)
	requireStatus(t, request(t, s, "GET", fleet(orchA, ""), "session-a", nil), 200)
	if peak := upstream.peakInflight(); peak > telemetryReadParallel || peak < 2 {
		t.Fatal("fleet read upstream concurrency", peak)
	}
	upstream.setDelay(0)
	upstream.take()

	// Only members read a fleet; administrators use the administration views.
	requireCode(t, request(t, s, "GET", fleet(orchA, ""), "session-b", nil), 403, "orchestrator_access_required")
	requireCode(t, request(t, s, "GET", "/api/machines/telemetry", "session-a", nil), 400, "invalid_orchestrator")
	requireStatus(t, request(t, s, "GET", fleet(orchA, ""), "", nil), 401)
	adminA(t, s)
	requireCode(t, request(t, s, "GET", fleet(orchB, ""), "session-a", nil), 403, "orchestrator_access_required")
	if n := len(upstream.take()); n != 0 {
		t.Fatal("storage queried for a refused read", n)
	}

	// A failed snapshot still lists the machines, without values.
	upstream.setFail("tlast_over_time")
	w = request(t, s, "GET", fleet(orchA, ""), "session-a", nil)
	requireStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), `"snapshot_error":"unavailable"`) || !strings.Contains(w.Body.String(), `"last_seen_seconds":null`) {
		t.Fatal(w.Body.String())
	}
	upstream.setFail("")

	// An orchestrator without machines needs no storage query.
	upstream.take()
	empty := s.readFleetTelemetry(t.Context(), orchB, nil, "1h", time.Hour)
	if len(empty.Panels) != len(fleetMetricPanels) || len(empty.Machines) != 0 || len(upstream.take()) != 0 {
		t.Fatalf("empty fleet %+v", empty)
	}
}
