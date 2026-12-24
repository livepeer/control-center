package controlplane

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Operators read their own machines' telemetry through fixed, server-built
// queries. The API is the only gatekeeper: the identity filters come from the
// enrollment record, never from the request, and VictoriaMetrics and
// VictoriaLogs also enforce them on every query as extra filters. Machines
// control every label and log line they push, so all of that text is cleaned
// here and the console renders it only as plain text.

const (
	telemetryReadTimeout      = 10 * time.Second
	telemetryReadSlots        = 4               // concurrent read requests per replica
	telemetryReadParallel     = 4               // upstream queries at a time per read request
	telemetryReadWait         = 5 * time.Second // longest wait for a read slot
	telemetryReadRate         = 0.5             // sustained read requests per second per user
	telemetryReadBurst        = 10
	telemetryReadUsers        = 10000 // tracked users before idle budgets are pruned
	telemetryMaxSeries        = 20
	telemetryGPUs             = 8 // GPUs charted for one machine
	telemetryMetricPoints     = 240
	telemetryMinStep          = 30 * time.Second // the vmagent scrape interval
	telemetryRateWindow       = 5 * time.Minute  // shortest time a chart point looks back over
	telemetryMaxResponseBytes = 10 << 20
	telemetryLogLines         = 200
	telemetryMaxLogLines      = 500
	telemetryLogBuckets       = 60
	telemetryMaxMessageRunes  = 4096
	telemetryMaxLabelRunes    = 128
	telemetryMaxSearchRunes   = 256
	telemetrySearchMaxRange   = 6 * time.Hour
)

var telemetryMetricRanges = map[string]time.Duration{"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}
var telemetryLogRanges = map[string]time.Duration{"15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour}
var telemetryLogSources = []string{"system", "app", "host", "event"}

// Node IDs are 16 random bytes in unpadded, lower-case base32.
var nodeIDPattern = regexp.MustCompile(`^[a-z2-7]{26}$`)

// telemetryMetricPanel is one chart. Queries are MetricsQL constants without
// identity selectors: the storage-enforced filters scope them to one machine
// or one orchestrator. {window} becomes the time each point looks back over,
// and {seconds} its length in seconds.
type telemetryMetricPanel struct {
	id     string
	labels []string // the only labels returned for each series
	limit  int      // most series returned; telemetryMaxSeries when zero
	query  string
}

var machineMetricPanels = []telemetryMetricPanel{
	{id: "cpu", query: `1 - avg(rate(node_cpu_seconds_total{mode="idle"}[{window}]))`},
	{id: "memory", query: `1 - sum(node_memory_MemAvailable_bytes) / sum(node_memory_MemTotal_bytes)`},
	{id: "disk", query: `1 - sum(node_filesystem_avail_bytes{mountpoint="/"}) / sum(node_filesystem_size_bytes{mountpoint="/"})`},
	{id: "network", labels: []string{"direction"}, query: `label_set(sum(rate(container_network_receive_bytes_total{job="kubelet-cadvisor",id="/"}[{window}])), "direction", "in")
 or label_set(sum(rate(container_network_transmit_bytes_total{job="kubelet-cadvisor",id="/"}[{window}])), "direction", "out")`},
	{id: "load", labels: []string{"average"}, query: `label_set(max(node_load1), "average", "1m") or label_set(max(node_load5), "average", "5m")`},
	{id: "pressure", labels: []string{"resource"}, query: `label_set(sum(rate(node_pressure_cpu_waiting_seconds_total[{window}])), "resource", "cpu")
 or label_set(sum(rate(node_pressure_memory_waiting_seconds_total[{window}])), "resource", "memory")
 or label_set(sum(rate(node_pressure_io_waiting_seconds_total[{window}])), "resource", "io")`},
	{id: "pod_cpu", labels: []string{"namespace", "pod"}, query: `topk_max(20, sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{job="kubelet-cadvisor",container!=""}[{window}])))`},
	{id: "pod_memory", labels: []string{"namespace", "pod"}, query: `topk_max(20, sum by (namespace, pod) (container_memory_working_set_bytes{job="kubelet-cadvisor",container!=""}))`},
	{id: "restarts", labels: []string{"namespace", "pod", "container"}, query: `topk_max(20, sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[1h])) > 0)`},
	// Counted per window, as the performance charts do: see performancePanels.
	{id: "app_calls", labels: []string{"app", "outcome"}, query: `topk_max(20, sum by (app, outcome) (increase(livepeer_app_calls_total[{window}])) / {seconds})`},
	// Every GPU measure in one query, so a machine without GPUs costs only one
	// more. Eight GPUs are the most that a chart tells apart. XIDs include
	// uncorrectable memory errors, and their counter starts with the first one.
	{id: "gpu", labels: []string{"gpu", "measure"}, limit: 8 * telemetryGPUs, query: `label_set(max by (gpu) (DCGM_FI_DEV_GPU_UTIL_RATIO{gpu=~"[0-7]"}), "measure", "use")
 or label_set(max by (gpu) (DCGM_FI_DEV_FB_USED_BYTES{gpu=~"[0-7]"}) / max by (gpu) (DCGM_FI_DEV_FB_CAPACITY_BYTES{gpu=~"[0-7]"}), "measure", "memory")
 or label_set(max by (gpu) (DCGM_FI_DEV_ENC_UTIL_RATIO{gpu=~"[0-7]"}), "measure", "encoder")
 or label_set(max by (gpu) (DCGM_FI_DEV_DEC_UTIL_RATIO{gpu=~"[0-7]"}), "measure", "decoder")
 or label_set(max by (gpu) (livepeer_gpu_encoder_sessions{gpu=~"[0-7]"}), "measure", "encoder_sessions")
 or label_set(max by (gpu) (DCGM_FI_DEV_GPU_TEMP_CELSIUS{gpu=~"[0-7]"}), "measure", "temperature")
 or label_set(max by (gpu) (DCGM_FI_DEV_BOARD_POWER_WATTS{gpu=~"[0-7]"}), "measure", "power")
 or label_set(sum by (gpu) (increase_pure(DCGM_EXP_XID_ERRORS_TOTAL{gpu=~"[0-7]"}[{window}]) or max by (gpu) (DCGM_FI_DEV_GPU_UTIL_RATIO{gpu=~"[0-7]"}) * 0), "measure", "errors")`},
	{id: "ingress", labels: []string{"entrypoint", "code"}, query: `topk_max(20, sum by (entrypoint, code) (rate(traefik_entrypoint_requests_total[{window}])))`},
}

// telemetrySample encodes missing, NaN and infinite values as JSON null.
type telemetrySample float64

func (v telemetrySample) MarshalJSON() ([]byte, error) {
	f := float64(v)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return []byte("null"), nil
	}
	return strconv.AppendFloat(nil, f, 'g', -1, 64), nil
}

type telemetrySeries struct {
	Labels map[string]string `json:"labels"`
	Values []telemetrySample `json:"values"`
}

type telemetryPanel struct {
	ID        string            `json:"id"`
	Series    []telemetrySeries `json:"series"`
	Truncated bool              `json:"truncated,omitempty"`
	Error     string            `json:"error,omitempty"`
}

type telemetryMetricsView struct {
	NodeID string           `json:"node_id"`
	Range  string           `json:"range"`
	Start  int64            `json:"start"`
	End    int64            `json:"end"`
	Step   int64            `json:"step"`
	Panels []telemetryPanel `json:"panels"`
}

type telemetryLogLine struct {
	Time      string `json:"time"`
	Message   string `json:"message"`
	Source    string `json:"source,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type telemetryLogsView struct {
	NodeID       string             `json:"node_id"`
	Range        string             `json:"range"`
	Start        int64              `json:"start"`
	End          int64              `json:"end"`
	Step         int64              `json:"step"`
	Volume       []telemetrySeries  `json:"volume"`
	VolumeError  string             `json:"volume_error,omitempty"`
	Lines        []telemetryLogLine `json:"lines"`
	LimitReached bool               `json:"limit_reached"`
}

// telemetryGrid is the shared time axis of a response: points at start,
// start+step, ..., end, in Unix seconds.
type telemetryGrid struct{ start, end, step int64 }

func newTelemetryGrid(now time.Time, span, step time.Duration) telemetryGrid {
	s := int64(step / time.Second)
	end := now.Unix() / s * s
	return telemetryGrid{start: end - int64(span/time.Second), end: end, step: s}
}

func (g telemetryGrid) points() int { return int((g.end-g.start)/g.step) + 1 }

func (g telemetryGrid) index(unix float64) (int, bool) {
	i := math.Round((unix - float64(g.start)) / float64(g.step))
	if i < 0 || int(i) >= g.points() {
		return 0, false
	}
	return int(i), true
}

func (g telemetryGrid) empty() []telemetrySample {
	values := make([]telemetrySample, g.points())
	for i := range values {
		values[i] = telemetrySample(math.NaN())
	}
	return values
}

// metricStep keeps each chart near telemetryMetricPoints points, never finer
// than the scrape interval. Every range is a whole number of steps.
func metricStep(span time.Duration) time.Duration {
	return max(telemetryMinStep, span/telemetryMetricPoints)
}

// ansiEscape matches terminal CSI and OSC sequences and two-byte escapes.
var ansiEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])`)

// cleanTelemetryText makes machine-supplied text safe to show as plain text:
// valid UTF-8, no terminal escape sequences, no control or bidirectional
// formatting characters (whitespace controls become spaces), at most limit
// runes. It reports whether the text was shortened.
func cleanTelemetryText(s string, limit int) (string, bool) {
	s = ansiEscape.ReplaceAllString(strings.ToValidUTF8(s, "\uFFFD"), "")
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || unicode.In(r, unicode.Zl, unicode.Zp):
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			continue
		}
		if n == limit {
			return b.String(), true
		}
		b.WriteRune(r)
		n++
	}
	return b.String(), false
}

func cleanTelemetryLabel(s string) string {
	s, _ = cleanTelemetryText(s, telemetryMaxLabelRunes)
	return s
}

// telemetryReader bounds operator reads on one replica: a token bucket per
// user, and a fixed number of read requests in flight.
type telemetryReader struct {
	client *http.Client
	slots  chan struct{}
	mu     sync.Mutex
	users  map[string]*telemetryBucket
}

func newTelemetryReader(transport http.RoundTripper) *telemetryReader {
	return &telemetryReader{
		client: &http.Client{Transport: transport, Timeout: telemetryReadTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		slots: make(chan struct{}, telemetryReadSlots),
		users: map[string]*telemetryBucket{},
	}
}

func (t *telemetryReader) allow(user string, now time.Time) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	refill := func(b *telemetryBucket) {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens = math.Min(telemetryReadBurst, b.tokens+elapsed*telemetryReadRate)
		}
		b.last = now
	}
	b := t.users[user]
	if b == nil {
		if len(t.users) >= telemetryReadUsers {
			for id, idle := range t.users {
				if refill(idle); idle.tokens >= telemetryReadBurst {
					delete(t.users, id)
				}
			}
		}
		if len(t.users) >= telemetryReadUsers {
			return false, time.Duration(math.Ceil(1/telemetryReadRate)) * time.Second
		}
		b = &telemetryBucket{tokens: telemetryReadBurst, last: now}
		t.users[user] = b
	}
	refill(b)
	if b.tokens < 1 {
		return false, time.Duration(math.Ceil((1-b.tokens)/telemetryReadRate)) * time.Second
	}
	b.tokens--
	return true, 0
}

// telemetryAccess is an authorized read of one machine's telemetry. The
// caller must release its slot.
type telemetryAccess struct {
	user     UserIdentity
	machine  Machine
	viaAdmin bool
	release  func()
}

// machineTelemetryAccess authenticates the caller, applies the machine read
// rule, charges the caller's read budget and takes a read slot.
func (s *Server) machineTelemetryAccess(w http.ResponseWriter, r *http.Request) (*telemetryAccess, bool) {
	u, err := s.user(r.Context(), bearer(r))
	if err != nil {
		s.respondError(w, err)
		return nil, false
	}
	if !s.params.TelemetryEnabled {
		s.respondError(w, problem(404, "telemetry_disabled", "Telemetry is not enabled."))
		return nil, false
	}
	if !s.allowTelemetryRead(w, u) {
		return nil, false
	}
	node := r.PathValue("node_id")
	if !nodeIDPattern.MatchString(node) {
		s.respondError(w, problem(404, "machine_not_found", "Machine enrollment not found."))
		return nil, false
	}
	m, viaAdmin, err := s.readableMachine(r.Context(), u, node, true)
	if err != nil {
		s.respondError(w, err)
		return nil, false
	}
	release, ok := s.telemetryReadSlot(w, r)
	if !ok {
		return nil, false
	}
	return &telemetryAccess{user: u, machine: m, viaAdmin: viaAdmin, release: release}, true
}

func (s *Server) allowTelemetryRead(w http.ResponseWriter, u UserIdentity) bool {
	if allowed, wait := s.telemetryReads.allow(u.ID, s.currentTime()); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(wait/time.Second))))
		s.respondError(w, problem(429, "telemetry_rate_limited", "Too many telemetry requests. Try again shortly."))
		return false
	}
	return true
}

func (s *Server) telemetryReadSlot(w http.ResponseWriter, r *http.Request) (func(), bool) {
	timer := time.NewTimer(telemetryReadWait)
	defer timer.Stop()
	select {
	case s.telemetryReads.slots <- struct{}{}:
		return func() { <-s.telemetryReads.slots }, true
	case <-timer.C:
	case <-r.Context().Done():
	}
	w.Header().Set("Retry-After", "5")
	s.respondError(w, problem(503, "telemetry_busy", "Telemetry is busy. Try again shortly."))
	return nil, false
}

// telemetryRange reads a named range, or the fallback when none is given.
func telemetryRange(r *http.Request, ranges map[string]time.Duration, fallback string) (string, time.Duration, error) {
	name := r.URL.Query().Get("range")
	if name == "" {
		name = fallback
	}
	span, ok := ranges[name]
	if !ok {
		return "", 0, problem(400, "invalid_range", "Choose a supported time range.")
	}
	return name, span, nil
}

// telemetryReadFailure classifies a failed storage read for diagnostics. The
// error text is never logged: a URL error repeats the query, which can hold
// an operator's search text.
func telemetryReadFailure(err error) string {
	var status telemetryStatusError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &status):
		return "status_" + strconv.Itoa(int(status))
	case errors.Is(err, errTelemetryTooLarge):
		return "too_large"
	case errors.Is(err, errTelemetryDecode):
		return "decode"
	}
	return "connection"
}

type telemetryStatusError int

func (e telemetryStatusError) Error() string {
	return fmt.Sprintf("telemetry storage returned status %d", int(e))
}

var errTelemetryTooLarge = errors.New("telemetry storage response is too large")
var errTelemetryDecode = errors.New("telemetry storage response is invalid")

func (s *Server) telemetryQuery(ctx context.Context, base, path string, query url.Values) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(base, "/") + path)
	if err != nil {
		return nil, err
	}
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "livepeer-control-center-telemetry")
	resp, err := s.telemetryReads.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, telemetryMaxResponseBytes+1))
	switch {
	case err != nil:
		return nil, err
	case resp.StatusCode != http.StatusOK:
		return nil, telemetryStatusError(resp.StatusCode)
	case len(body) > telemetryMaxResponseBytes:
		return nil, errTelemetryTooLarge
	}
	return body, nil
}

// metricsFilter scopes every series selector of a VictoriaMetrics query.
func metricsFilter(labels ...string) string {
	pairs := make([]string, 0, len(labels)/2)
	for i := 0; i+1 < len(labels); i += 2 {
		pairs = append(pairs, labels[i]+"="+strconv.Quote(labels[i+1]))
	}
	return "{" + strings.Join(pairs, ",") + "}"
}

// metricPanels runs the panels in parallel. A panel that fails reports an
// error on its own and does not fail the others. When nodes is set, series
// for any other node_id are dropped.
func (s *Server) metricPanels(ctx context.Context, limit chan struct{}, panels []telemetryMetricPanel, filter string, grid telemetryGrid, nodes map[string]bool, diagnostics, node string) []telemetryPanel {
	// The window is a whole number of steps, so that every event is counted
	// in the same number of points.
	least := int64(telemetryRateWindow / time.Second)
	seconds := strconv.FormatInt((least+grid.step-1)/grid.step*grid.step, 10)
	window := strings.NewReplacer("{window}", seconds+"s", "{seconds}", seconds)
	result := make([]telemetryPanel, len(panels))
	var wg sync.WaitGroup
	for i, panel := range panels {
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			result[i] = telemetryPanel{ID: panel.id, Series: []telemetrySeries{}}
			body, err := s.telemetryQuery(ctx, s.params.TelemetryMetricsURL, "/api/v1/query_range", url.Values{
				"query":           {window.Replace(panel.query)},
				"start":           {strconv.FormatInt(grid.start, 10)},
				"end":             {strconv.FormatInt(grid.end, 10)},
				"step":            {strconv.FormatInt(grid.step, 10) + "s"},
				"extra_filters[]": {filter},
			})
			if err == nil {
				result[i].Series, result[i].Truncated, err = matrixSeries(body, panel.labels, grid, cmp.Or(panel.limit, telemetryMaxSeries), nodes)
			}
			if err != nil {
				// A failed chart keeps an empty series list, never null.
				result[i].Series, result[i].Truncated, result[i].Error = []telemetrySeries{}, false, "unavailable"
				s.telemetryWarn(diagnostics, telemetryReadFailure(err), node, "telemetry storage read failed", "panel", panel.id)
			}
		})
	}
	wg.Wait()
	return result
}

// matrixSeries maps a VictoriaMetrics range result onto the grid, keeping only
// the panel's labels, cleaned, and at most limit series. When nodes is set,
// only series whose node_id is in it are kept.
func matrixSeries(body []byte, labels []string, grid telemetryGrid, limit int, nodes map[string]bool) ([]telemetrySeries, bool, error) {
	var out struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Values [][]any           `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Status != "success" || out.Data.ResultType != "matrix" {
		return nil, false, errTelemetryDecode
	}
	series := make([]telemetrySeries, 0, min(len(out.Data.Result), limit))
	for _, result := range out.Data.Result {
		if nodes != nil && !nodes[result.Metric["node_id"]] {
			continue
		}
		s := telemetrySeries{Labels: make(map[string]string, len(labels)), Values: grid.empty()}
		for _, name := range labels {
			s.Labels[name] = cleanTelemetryLabel(result.Metric[name])
		}
		for _, pair := range result.Values {
			if len(pair) != 2 {
				return nil, false, errTelemetryDecode
			}
			at, ok := pair[0].(float64)
			raw, isText := pair[1].(string)
			if !ok || !isText {
				return nil, false, errTelemetryDecode
			}
			value, err := strconv.ParseFloat(raw, 64)
			if i, inside := grid.index(at); err == nil && inside {
				s.Values[i] = telemetrySample(value)
			}
		}
		series = append(series, s)
	}
	sortSeries(series, labels)
	truncated := len(series) > limit
	if truncated {
		series = series[:limit]
	}
	return series, truncated, nil
}

func sortSeries(series []telemetrySeries, labels []string) {
	slices.SortStableFunc(series, func(a, b telemetrySeries) int {
		for _, name := range labels {
			if c := strings.Compare(a.Labels[name], b.Labels[name]); c != 0 {
				return c
			}
		}
		return 0
	})
}

func (s *Server) machineTelemetryMetrics(w http.ResponseWriter, r *http.Request) {
	name, span, err := telemetryRange(r, telemetryMetricRanges, "6h")
	if err != nil {
		s.respondError(w, err)
		return
	}
	access, ok := s.machineTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	m := access.machine
	s.logger.Info("telemetry read", "view", "machine_metrics", "user_id", access.user.ID, "node_id", m.NodeID,
		"orchestrator", m.OrchestratorAddress, "administrator", access.viaAdmin, "range", name)
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	respond(w, http.StatusOK, s.readMachineMetrics(ctx, m, name, span))
}

// readMachineMetrics reads one machine's charts, scoped by the identity the
// enrollment record holds.
func (s *Server) readMachineMetrics(ctx context.Context, m Machine, name string, span time.Duration) telemetryMetricsView {
	grid := newTelemetryGrid(s.currentTime(), span, metricStep(span))
	filter := metricsFilter("node_id", m.NodeID, "orchestrator", m.OrchestratorAddress)
	return telemetryMetricsView{NodeID: m.NodeID, Range: name, Start: grid.start, End: grid.end, Step: grid.step,
		Panels: s.metricPanels(ctx, make(chan struct{}, telemetryReadParallel), machineMetricPanels, filter, grid, nil, "metrics_read", m.NodeID)}
}

// telemetryLogQuery validates the log filters and builds the LogsQL filter.
// The search text is matched literally and case-insensitively: it is escaped
// as a regular expression and then quoted as a LogsQL string.
func telemetryLogQuery(r *http.Request, span time.Duration) (filter, source string, search bool, err error) {
	q := r.URL.Query()
	var parts []string
	if source = q.Get("source"); source != "" {
		if !slices.Contains(telemetryLogSources, source) {
			return "", "", false, problem(400, "invalid_source", "Choose a supported log source.")
		}
		parts = append(parts, "source:="+strconv.Quote(source))
	}
	if text := q.Get("q"); text != "" {
		if !utf8.ValidString(text) || utf8.RuneCountInString(text) > telemetryMaxSearchRunes ||
			strings.IndexFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }) >= 0 {
			return "", "", false, problem(400, "invalid_search", "Search text must be at most 256 characters, on one line.")
		}
		if span > telemetrySearchMaxRange {
			return "", "", false, problem(400, "search_range", "Search covers at most the last 6 hours.")
		}
		parts = append(parts, "~"+strconv.Quote("(?i)"+regexp.QuoteMeta(text)))
		search = true
	}
	if len(parts) == 0 {
		return "*", source, false, nil
	}
	return strings.Join(parts, " "), source, search, nil
}

func telemetryLogLimit(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return telemetryLogLines, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > telemetryMaxLogLines {
		return 0, problem(400, "invalid_limit", "Choose between 1 and 500 log lines.")
	}
	return n, nil
}

// logsFilters scopes a VictoriaLogs query to one machine of one orchestrator.
func logsFilters(node, orchestrator string) url.Values {
	return url.Values{
		"extra_stream_filters": {"{node_id=" + strconv.Quote(node) + "}"},
		"extra_filters":        {"orchestrator:=" + strconv.Quote(orchestrator)},
	}
}

func (s *Server) machineTelemetryLogs(w http.ResponseWriter, r *http.Request) {
	name, span, err := telemetryRange(r, telemetryLogRanges, "1h")
	if err != nil {
		s.respondError(w, err)
		return
	}
	filter, source, search, err := telemetryLogQuery(r, span)
	if err != nil {
		s.respondError(w, err)
		return
	}
	limit, err := telemetryLogLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	access, ok := s.machineTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	m := access.machine
	// The search text stays out of logs; only whether there was one is recorded.
	s.logger.Info("telemetry read", "view", "machine_logs", "user_id", access.user.ID, "node_id", m.NodeID,
		"orchestrator", m.OrchestratorAddress, "administrator", access.viaAdmin, "range", name, "source", source, "search", search)
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	view, err := s.readMachineLogs(ctx, m, name, span, filter, limit)
	if err != nil {
		s.respondError(w, problem(503, "telemetry_unavailable", "Logs are temporarily unavailable."))
		return
	}
	respond(w, http.StatusOK, view)
}

// readMachineLogs reads one machine's newest matching log lines and their
// volume by source, scoped by the identity the enrollment record holds. The
// lines are required; the volume chart may fail on its own.
func (s *Server) readMachineLogs(ctx context.Context, m Machine, name string, span time.Duration, filter string, limit int) (telemetryLogsView, error) {
	now := s.currentTime()
	grid := newTelemetryGrid(now, span, span/telemetryLogBuckets)
	scoped := func(extra url.Values) url.Values {
		values := logsFilters(m.NodeID, m.OrchestratorAddress)
		values.Set("start", strconv.FormatInt(now.Add(-span).Unix(), 10))
		values.Set("end", strconv.FormatInt(now.Unix(), 10))
		for key, value := range extra {
			values[key] = value
		}
		return values
	}
	view := telemetryLogsView{NodeID: m.NodeID, Range: name, Start: grid.start, End: grid.end, Step: grid.step, Volume: []telemetrySeries{}}
	var volume []telemetrySeries
	var volumeErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		var body []byte
		body, volumeErr = s.telemetryQuery(ctx, s.params.TelemetryLogsURL, "/select/logsql/hits", scoped(url.Values{
			"query": {filter}, "step": {strconv.FormatInt(grid.step, 10) + "s"}, "field": {"source"},
		}))
		if volumeErr == nil {
			volume, volumeErr = hitsSeries(body, grid)
		}
	})
	body, err := s.telemetryQuery(ctx, s.params.TelemetryLogsURL, "/select/logsql/query", scoped(url.Values{
		"query": {filter + " | sort by (_time desc) | limit " + strconv.Itoa(limit) + " | fields _time, _msg, source, namespace, pod, container"},
	}))
	if err == nil {
		view.Lines, err = logLines(body)
	}
	wg.Wait()
	if volumeErr == nil {
		view.Volume = volume
	} else {
		view.VolumeError = "unavailable"
		s.telemetryWarn("logs_read", telemetryReadFailure(volumeErr), m.NodeID, "telemetry storage read failed", "panel", "volume")
	}
	if err != nil {
		s.telemetryWarn("logs_read", telemetryReadFailure(err), m.NodeID, "telemetry storage read failed", "panel", "lines")
		return view, err
	}
	view.LimitReached = len(view.Lines) == limit
	return view, nil
}

// hitsSeries maps VictoriaLogs hit counts by source onto the grid.
func hitsSeries(body []byte, grid telemetryGrid) ([]telemetrySeries, error) {
	var out struct {
		Hits []struct {
			Fields     map[string]string `json:"fields"`
			Timestamps []string          `json:"timestamps"`
			Values     []float64         `json:"values"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, errTelemetryDecode
	}
	series := make([]telemetrySeries, 0, min(len(out.Hits), telemetryMaxSeries))
	for _, hit := range out.Hits {
		if len(hit.Timestamps) != len(hit.Values) {
			return nil, errTelemetryDecode
		}
		s := telemetrySeries{Labels: map[string]string{"source": cleanTelemetryLabel(hit.Fields["source"])}, Values: grid.empty()}
		for i, raw := range hit.Timestamps {
			at, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return nil, errTelemetryDecode
			}
			if index, inside := grid.index(float64(at.Unix())); inside {
				s.Values[index] = telemetrySample(hit.Values[i])
			}
		}
		series = append(series, s)
	}
	sortSeries(series, []string{"source"})
	return series[:min(len(series), telemetryMaxSeries)], nil
}

// logRows decodes VictoriaLogs JSON lines in the order given, with each
// row's time in UTC.
func logRows(body []byte) ([]map[string]string, error) {
	rows := []map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64<<10), telemetryMaxResponseBytes)
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var row map[string]string
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return nil, errTelemetryDecode
		}
		at, err := time.Parse(time.RFC3339Nano, row["_time"])
		if err != nil {
			return nil, errTelemetryDecode
		}
		row["_time"] = at.UTC().Format(time.RFC3339Nano)
		rows = append(rows, row)
	}
	if scanner.Err() != nil {
		return nil, errTelemetryDecode
	}
	return rows, nil
}

// logLine cleans every field of a log row for plain-text display.
func logLine(row map[string]string) telemetryLogLine {
	line := telemetryLogLine{Time: row["_time"], Source: cleanTelemetryLabel(row["source"]),
		Namespace: cleanTelemetryLabel(row["namespace"]), Pod: cleanTelemetryLabel(row["pod"]), Container: cleanTelemetryLabel(row["container"])}
	line.Message, line.Truncated = cleanTelemetryText(row["_msg"], telemetryMaxMessageRunes)
	return line
}

// logLines decodes VictoriaLogs JSON lines, newest first, and cleans every
// field for plain-text display.
func logLines(body []byte) ([]telemetryLogLine, error) {
	rows, err := logRows(body)
	if err != nil {
		return nil, err
	}
	lines := make([]telemetryLogLine, 0, len(rows))
	for _, row := range rows {
		lines = append(lines, logLine(row))
	}
	return lines, nil
}
