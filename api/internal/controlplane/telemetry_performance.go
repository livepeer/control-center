package controlplane

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The performance view shows how one orchestrator's apps serve calls: calls,
// failures and latency by app and by machine, each next to the same measure
// for the period before, and the Node's events and log lines behind a failed
// session. Only members of the orchestrator read it. Storage scopes every
// query to the orchestrator and to the machines it has enrolled. An app
// filter is one more quoted label match, never part of a query's text.

const (
	telemetryMaxApps      = 50
	telemetryMaxAppRunes  = 128
	telemetryMaxAppIDs    = 100
	telemetryEventLines   = 200
	telemetrySessionLines = 500
	telemetrySessionSpan  = 6 * time.Hour
	telemetrySessionReach = 31 * 24 * time.Hour // how far back a lookup may be centred
)

// A call failed when the Node, the runner or the stream broke. Refused,
// unpaid and cancelled calls are not failures of the app.
const failedCallOutcomes = `outcome=~"error|transport_error|stream_error"`

// The charts count what happened in each window with increase() and divide
// by the window's length, {seconds}. The Node's counters mostly belong to one
// runner and last only as long as it does, and rate() misreads those twice:
// it divides by the time between a series' own samples in the window, so a
// runner that lived two minutes weighs as if it had lasted the whole window,
// and it sees nothing in a counter that appears at 1 and never moves again.
// Counted this way, every event weighs the same wherever it falls. A point
// covers one chart step on the 24-hour and 7-day ranges, so those charts add
// up to the totals above them to within a step at each end: a chart ends on
// its last whole step, and its first point covers the step before the range.
// On the shorter ranges a point is a moving
// average over several steps, as it was with rate(): single scrapes would be
// too noisy to read. That spreads an event over the minutes after it, so the
// newest minutes are only partly drawn and the minutes just before the range
// still show at its start.
//
// The per-app charts all draw the same apps: the eight with the most calls in
// any window of the range. A chart that picked its own top apps could show an
// app's failures without its calls, or none of the apps another chart shows.
// Calls of the other apps are summed into one series, labelled rest, which
// also tells the console that apps were left out.
const (
	appCalls    = `sum by (app) (increase(livepeer_app_calls_total[{window}]))`
	busiestApps = `topk_max(8, ` + appCalls + `)`
)

// performancePanels are the charts. The first six describe the calls; the
// rest show what was failing behind them, per minute.
var performancePanels = []telemetryMetricPanel{
	{id: "calls", labels: []string{"app", "rest"}, query: `topk_max(8, ` + appCalls + ` / {seconds}, "rest=true")`},
	{id: "failed_share", labels: []string{"app"}, query: `((sum by (app) (increase(livepeer_app_calls_total{` + failedCallOutcomes + `}[{window}])) or 0 * ` + appCalls + `)
 / (` + appCalls + ` > 0)) and on (app) ` + busiestApps},
	{id: "first_response", labels: []string{"app", "quantile"}, query: quantilePanel("livepeer_app_response_header_duration_seconds_bucket")},
	{id: "duration", labels: []string{"app", "quantile"}, query: quantilePanel("livepeer_app_call_duration_seconds_bucket")},
	{id: "outcomes", labels: []string{"outcome"}, query: `sum by (outcome) (increase(livepeer_app_calls_total[{window}])) / {seconds}`},
	{id: "traffic", labels: []string{"direction"}, query: `sum by (direction) (increase(livepeer_stream_transfer_bytes_total[{window}])) / {seconds}`},
	{id: "runner_failures", labels: []string{"destination", "outcome"}, query: `topk_max(20, ` + perMinute(`sum by (destination, outcome) (increase(livepeer_upstream_requests_total{outcome!~"success|cancelled"}[{window}]))`) + `)`},
	{id: "session_ends", labels: []string{"reason"}, query: perMinute(`sum by (reason) (increase(livepeer_session_ends_total[{window}]))`)},
	{id: "stream_errors", labels: []string{"protocol", "outcome"}, query: perMinute(`sum by (protocol, outcome) (increase(livepeer_stream_errors_total[{window}]))`)},
	{id: "payment_failures", labels: []string{"operation", "outcome"}, query: `topk_max(20, ` + perMinute(`sum by (operation, outcome) (increase(livepeer_payment_operations_total{outcome!~"success|cancelled"}[{window}]))`) + `)`},
}

// perMinute turns a count per window into a count per minute.
func perMinute(count string) string {
	return `60 * ` + count + ` / {seconds}`
}

func quantilePanel(buckets string) string {
	counts := `sum by (app, le) (increase(` + buckets + `[{window}]))`
	return `(label_set(histogram_quantile(0.5, ` + counts + `), "quantile", "p50") or label_set(histogram_quantile(0.95, ` + counts + `), "quantile", "p95")) and on (app) ` + busiestApps
}

// performanceMeasures are totals over the whole range, in the order of
// telemetryPerformanceStat's pairs. {by} and {byle} are the grouping, {range}
// the range, and {offset} is empty or shifts the range to the one before.
var performanceMeasures = []string{
	`sum{by} (increase(livepeer_app_calls_total[{range}]{offset}))`,
	`sum{by} (increase(livepeer_app_calls_total{` + failedCallOutcomes + `}[{range}]{offset}))`,
	`histogram_quantile(0.95, sum{byle} (increase(livepeer_app_response_header_duration_seconds_bucket[{range}]{offset})))`,
	`histogram_quantile(0.95, sum{byle} (increase(livepeer_app_call_duration_seconds_bucket[{range}]{offset})))`,
}

// performanceQuery asks for a measure over the range and over the range
// before it, as two series told apart by a period label.
func performanceQuery(measure, group string, span time.Duration) string {
	by, byLE := "", " by (le)"
	if group != "" {
		by, byLE = " by ("+group+")", " by ("+group+", le)"
	}
	window := strconv.FormatInt(int64(span/time.Second), 10) + "s"
	period := func(offset string) string {
		return strings.NewReplacer("{by}", by, "{byle}", byLE, "{range}", window, "{offset}", offset).Replace(measure)
	}
	return `label_set(` + period("") + `, "period", "current") or label_set(` + period(" offset "+window) + `, "period", "previous")`
}

// telemetryPerformanceStat holds each measure for the range and for the
// range before it. Missing values are null.
type telemetryPerformanceStat struct {
	Calls                    telemetrySample `json:"calls"`
	CallsPrevious            telemetrySample `json:"calls_previous"`
	Failed                   telemetrySample `json:"failed"`
	FailedPrevious           telemetrySample `json:"failed_previous"`
	FirstResponseP95         telemetrySample `json:"first_response_p95_seconds"`
	FirstResponseP95Previous telemetrySample `json:"first_response_p95_seconds_previous"`
	DurationP95              telemetrySample `json:"duration_p95_seconds"`
	DurationP95Previous      telemetrySample `json:"duration_p95_seconds_previous"`
}

// performanceValues are a stat's values: measure by measure, the range and
// then the range before it.
type performanceValues [8]float64

func emptyPerformanceValues() *performanceValues {
	var v performanceValues
	for i := range v {
		v[i] = math.NaN()
	}
	return &v
}

func (v *performanceValues) stat() telemetryPerformanceStat {
	// Where calls were counted and none of them failed, the failure series
	// does not exist: that is zero failures, not an unknown number.
	for period := range 2 {
		if !math.IsNaN(v[period]) && math.IsNaN(v[2+period]) {
			v[2+period] = 0
		}
	}
	return telemetryPerformanceStat{
		Calls: telemetrySample(v[0]), CallsPrevious: telemetrySample(v[1]),
		Failed: telemetrySample(v[2]), FailedPrevious: telemetrySample(v[3]),
		FirstResponseP95: telemetrySample(v[4]), FirstResponseP95Previous: telemetrySample(v[5]),
		DurationP95: telemetrySample(v[6]), DurationP95Previous: telemetrySample(v[7]),
	}
}

// telemetryPerformanceApp is one app's row. App is the name cleaned for
// display. Selectable says that it is also the app's stored name, unchanged,
// and so can be sent back as the app filter.
type telemetryPerformanceApp struct {
	App string `json:"app"`
	telemetryPerformanceStat
	Selectable bool `json:"selectable"`
}

type telemetryPerformanceMachine struct {
	NodeID string `json:"node_id"`
	telemetryPerformanceStat
}

type telemetryPerformanceView struct {
	OrchestratorAddress string                        `json:"orchestrator_address"`
	Range               string                        `json:"range"`
	Start               int64                         `json:"start"`
	End                 int64                         `json:"end"`
	Step                int64                         `json:"step"`
	App                 string                        `json:"app,omitempty"`
	Total               telemetryPerformanceStat      `json:"total"`
	Apps                []telemetryPerformanceApp     `json:"apps"`
	AppsTruncated       bool                          `json:"apps_truncated,omitempty"`
	Machines            []telemetryPerformanceMachine `json:"machines"`
	MachinesTruncated   bool                          `json:"machines_truncated,omitempty"`
	SummaryError        string                        `json:"summary_error,omitempty"`
	Panels              []telemetryPanel              `json:"panels"`
}

type telemetryNodeEvent struct {
	Time      string `json:"time"`
	NodeID    string `json:"node_id"`
	Level     string `json:"level,omitempty"`
	Event     string `json:"event"`
	Message   string `json:"message,omitempty"`
	Operation string `json:"operation,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ErrorKind string `json:"error_kind,omitempty"`
	App       string `json:"app,omitempty"`
	AppID     string `json:"app_id,omitempty"`
	RunnerID  string `json:"runner_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

type telemetryEventsView struct {
	OrchestratorAddress string               `json:"orchestrator_address"`
	Range               string               `json:"range"`
	Start               int64                `json:"start"`
	End                 int64                `json:"end"`
	App                 string               `json:"app,omitempty"`
	Problems            bool                 `json:"problems"`
	Events              []telemetryNodeEvent `json:"events"`
	LimitReached        bool                 `json:"limit_reached"`
	MachinesTruncated   bool                 `json:"machines_truncated,omitempty"`
	// AppIDsIncomplete says that not all of the app's IDs could be used, so
	// events that name only an app ID may be missing from an app's events.
	AppIDsIncomplete bool `json:"app_ids_incomplete,omitempty"`
}

type telemetrySessionLine struct {
	NodeID string `json:"node_id"`
	telemetryLogLine
}

type telemetrySessionView struct {
	OrchestratorAddress string                 `json:"orchestrator_address"`
	SessionID           string                 `json:"session_id"`
	Start               int64                  `json:"start"`
	End                 int64                  `json:"end"`
	Lines               []telemetrySessionLine `json:"lines"`
	LimitReached        bool                   `json:"limit_reached"`
	MachinesTruncated   bool                   `json:"machines_truncated,omitempty"`
}

// fleetNodePattern matches exactly the given machines. Node IDs hold only
// lower-case letters and digits, so they need no escaping.
func fleetNodePattern(nodes []string) string {
	valid := make([]string, 0, len(nodes))
	for _, node := range nodes {
		if nodeIDPattern.MatchString(node) {
			valid = append(valid, node)
		}
	}
	return strings.Join(valid, "|")
}

// fleetMetricsFilter scopes every series selector of a VictoriaMetrics query
// to an orchestrator's enrolled machines and, when app is set, to one app.
func fleetMetricsFilter(orchestrator string, nodes []string, app string) string {
	filter := "{orchestrator=" + strconv.Quote(orchestrator) + ",node_id=~" + strconv.Quote(fleetNodePattern(nodes))
	if app != "" {
		filter += ",app=" + strconv.Quote(app)
	}
	return filter + "}"
}

// fleetLogsFilters scopes a VictoriaLogs query to an orchestrator's enrolled machines.
func fleetLogsFilters(orchestrator string, nodes []string) url.Values {
	return url.Values{
		"extra_stream_filters": {"{node_id=~" + strconv.Quote(fleetNodePattern(nodes)) + "}"},
		"extra_filters":        {"orchestrator:=" + strconv.Quote(orchestrator)},
	}
}

// telemetryApp reads the app filter. The name is matched exactly: only
// printable text is accepted, so quoting it escapes nothing but quotes and
// backslashes, which both query languages read back as written.
func telemetryApp(r *http.Request) (string, error) {
	app := r.URL.Query().Get("app")
	if app == "" {
		return "", nil
	}
	if !validTelemetryApp(app) {
		return "", problem(400, "invalid_app", "Choose an app from the list.")
	}
	return app, nil
}

func validTelemetryApp(app string) bool {
	return app != "" && utf8.ValidString(app) && utf8.RuneCountInString(app) <= telemetryMaxAppRunes && !strings.ContainsFunc(app, func(r rune) bool { return !strconv.IsPrint(r) })
}

func (s *Server) fleetPerformance(w http.ResponseWriter, r *http.Request) {
	name, span, err := telemetryRange(r, telemetryMetricRanges, "6h")
	if err != nil {
		s.respondError(w, err)
		return
	}
	app, err := telemetryApp(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	access, ok := s.fleetTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	// The app name is the caller's text and stays out of logs.
	s.logger.Info("telemetry read", "view", "performance", "user_id", access.user.ID, "orchestrator", access.orchestrator, "range", name, "app_filter", app != "")
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	view := s.readPerformance(ctx, access.orchestrator, access.nodes, name, span, app)
	// Past the fleet view's limit, the read covers only the newest machines.
	view.MachinesTruncated = access.truncated
	respond(w, http.StatusOK, view)
}

// readPerformance reads the performance summary and charts of one
// orchestrator's machines. The app table always lists every app; the totals,
// the machines and the charts cover the chosen app, or all of them.
func (s *Server) readPerformance(ctx context.Context, orchestrator string, nodes []string, name string, span time.Duration, app string) telemetryPerformanceView {
	now := s.currentTime()
	grid := newTelemetryGrid(now, span, metricStep(span))
	view := telemetryPerformanceView{OrchestratorAddress: orchestrator, Range: name, Start: grid.start, End: grid.end, Step: grid.step, App: app,
		Total: emptyPerformanceValues().stat(), Apps: []telemetryPerformanceApp{}, Machines: []telemetryPerformanceMachine{}, Panels: []telemetryPanel{}}
	if len(nodes) == 0 {
		for _, panel := range performancePanels {
			view.Panels = append(view.Panels, telemetryPanel{ID: panel.id, Series: []telemetrySeries{}})
		}
		return view
	}
	everyApp, chosen := fleetMetricsFilter(orchestrator, nodes, ""), fleetMetricsFilter(orchestrator, nodes, app)
	groups := []struct{ label, filter string }{{"", chosen}, {"app", everyApp}, {"node_id", chosen}}
	summary := make([]map[string]*performanceValues, len(groups))
	for i := range summary {
		summary[i] = map[string]*performanceValues{}
	}
	var summaryErr error
	var mu sync.Mutex
	var wg sync.WaitGroup
	// Summary and chart queries share one read's upstream concurrency.
	limit := make(chan struct{}, telemetryReadParallel)
	for g, group := range groups {
		for m, measure := range performanceMeasures {
			wg.Go(func() {
				limit <- struct{}{}
				defer func() { <-limit }()
				body, err := s.telemetryQuery(ctx, s.params.TelemetryMetricsURL, "/api/v1/query", url.Values{
					"query": {performanceQuery(measure, group.label, span)}, "time": {strconv.FormatInt(now.Unix(), 10)}, "extra_filters[]": {group.filter},
				})
				var samples []vectorSample
				if err == nil {
					samples, err = instantVector(body)
				}
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					if summaryErr == nil {
						summaryErr = err
					}
					return
				}
				for _, sample := range samples {
					period := slices.Index([]string{"current", "previous"}, sample.metric["period"])
					if period < 0 {
						continue
					}
					key := sample.metric[group.label]
					if summary[g][key] == nil {
						summary[g][key] = emptyPerformanceValues()
					}
					summary[g][key][2*m+period] = sample.value
				}
			})
		}
	}
	view.Panels = s.metricPanels(ctx, limit, performancePanels, chosen, grid, nil, "performance_read", "")
	wg.Wait()
	if summaryErr != nil {
		// A partly read summary would compare numbers that do not belong together.
		view.SummaryError = "unavailable"
		s.telemetryWarn("performance_read", telemetryReadFailure(summaryErr), "", "telemetry storage read failed", "panel", "summary")
		return view
	}
	if total := summary[0][""]; total != nil {
		view.Total = total.stat()
	}
	for name, values := range summary[1] {
		// A name that cleaning changes is not the stored label any more, and
		// filtering by it would read nothing, or another app.
		shown := cleanTelemetryLabel(name)
		view.Apps = append(view.Apps, telemetryPerformanceApp{App: shown, telemetryPerformanceStat: values.stat(), Selectable: shown == name && validTelemetryApp(name)})
	}
	// Busiest first; apps without calls in the range come last.
	calls := func(a telemetryPerformanceApp) float64 {
		if math.IsNaN(float64(a.Calls)) {
			return -1
		}
		return float64(a.Calls)
	}
	slices.SortFunc(view.Apps, func(a, b telemetryPerformanceApp) int {
		if ca, cb := calls(a), calls(b); ca != cb {
			if ca > cb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.App, b.App); c != 0 {
			return c
		}
		// Two stored names can clean to the same text; the unchanged one first.
		if a.Selectable != b.Selectable {
			if a.Selectable {
				return -1
			}
			return 1
		}
		return 0
	})
	if view.AppsTruncated = len(view.Apps) > telemetryMaxApps; view.AppsTruncated {
		view.Apps = view.Apps[:telemetryMaxApps]
	}
	for _, node := range nodes {
		if values := summary[2][node]; values != nil {
			view.Machines = append(view.Machines, telemetryPerformanceMachine{NodeID: node, telemetryPerformanceStat: values.stat()})
		}
	}
	return view
}

// The Node writes one logfmt line per runner, session, proxy and payment
// event. Session IDs appear only in these lines, never in metric labels.
const (
	nodeEventStream = `{namespace="livepeer",container="orchestrator"}`
	nodeEventUnpack = `unpack_logfmt fields (level, msg, event, operation, outcome, reason, error_kind, app, app_id, runner_id, session_id)`
	nodeEventFilter = `(event:~"^(runner_|session_|proxy_|payment_)" or (event:=payment outcome:!=success))`
	nodeEventFields = `_time, node_id, level, msg, event, operation, outcome, reason, error_kind, app, app_id, runner_id, session_id`
)

// sessionIDPattern is the Node's rule for session IDs, which clients may
// choose: any ID the Node accepts can be looked up.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// telemetryAppIDTimeout bounds the app ID lookup that precedes an app's
// events. It is a share of the read's time, so that a slow lookup falls back
// to matching by name while the events themselves can still be read.
var telemetryAppIDTimeout = telemetryReadTimeout / 4

func (s *Server) fleetEvents(w http.ResponseWriter, r *http.Request) {
	name, span, err := telemetryRange(r, telemetryLogRanges, "1h")
	if err != nil {
		s.respondError(w, err)
		return
	}
	app, err := telemetryApp(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	problems := false
	if raw := r.URL.Query().Get("problems"); raw != "" {
		if problems, err = strconv.ParseBool(raw); err != nil {
			s.respondError(w, problem(400, "invalid_filter", "Choose all events or only warnings and errors."))
			return
		}
	}
	access, ok := s.fleetTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	s.logger.Info("telemetry read", "view", "node_events", "user_id", access.user.ID, "orchestrator", access.orchestrator, "range", name, "app_filter", app != "", "problems", problems)
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	view, err := s.readNodeEvents(ctx, access.orchestrator, access.nodes, name, span, app, problems)
	if err != nil {
		s.respondError(w, problem(503, "telemetry_unavailable", "Events are temporarily unavailable."))
		return
	}
	view.MachinesTruncated = access.truncated
	respond(w, http.StatusOK, view)
}

// appIDs lists the IDs under which an app's runners registered in the range,
// quoted. Some events name only the app ID, so they are matched through it.
// The list is complete unless an ID was unusable or there were too many.
func (s *Server) appIDs(ctx context.Context, orchestrator string, nodes []string, app string, span time.Duration, now time.Time) (ids []string, complete bool, err error) {
	body, err := s.telemetryQuery(ctx, s.params.TelemetryMetricsURL, "/api/v1/query", url.Values{
		"query": {`count by (app_id) (last_over_time(livepeer_runner_registered[` + strconv.FormatInt(int64(span/time.Second), 10) + `s]))`},
		"time":  {strconv.FormatInt(now.Unix(), 10)}, "extra_filters[]": {fleetMetricsFilter(orchestrator, nodes, app)},
	})
	if err != nil {
		return nil, false, err
	}
	samples, err := instantVector(body)
	if err != nil {
		return nil, false, err
	}
	complete = true
	for _, sample := range samples {
		switch id := sample.metric["app_id"]; {
		case id == "":
		case !utf8.ValidString(id) || strings.ContainsFunc(id, func(r rune) bool { return !strconv.IsPrint(r) }):
			complete = false
		default:
			ids = append(ids, strconv.Quote(id))
		}
	}
	slices.Sort(ids)
	if len(ids) > telemetryMaxAppIDs {
		ids, complete = ids[:telemetryMaxAppIDs], false
	}
	return ids, complete, nil
}

// readNodeEvents reads the newest Node events of one orchestrator's machines.
func (s *Server) readNodeEvents(ctx context.Context, orchestrator string, nodes []string, name string, span time.Duration, app string, problems bool) (telemetryEventsView, error) {
	now := s.currentTime()
	view := telemetryEventsView{OrchestratorAddress: orchestrator, Range: name, Start: now.Add(-span).Unix(), End: now.Unix(), App: app, Problems: problems, Events: []telemetryNodeEvent{}}
	if len(nodes) == 0 {
		return view, nil
	}
	filter := nodeEventFilter
	if problems {
		filter += ` level:in("WARN", "ERROR")`
	}
	if app != "" {
		match := "app:=" + strconv.Quote(app)
		lookup, cancel := context.WithTimeout(ctx, telemetryAppIDTimeout)
		ids, complete, err := s.appIDs(lookup, orchestrator, nodes, app, span, now)
		cancel()
		// Events that carry the app's name are always found. The view says
		// when others may be missing.
		view.AppIDsIncomplete = !complete
		if err != nil {
			s.telemetryWarn("events_read", telemetryReadFailure(err), "", "telemetry storage read failed", "panel", "app_ids")
		} else if len(ids) > 0 {
			match = "(" + match + " or app_id:in(" + strings.Join(ids, ", ") + "))"
		}
		filter += " " + match
	}
	values := fleetLogsFilters(orchestrator, nodes)
	values.Set("start", strconv.FormatInt(view.Start, 10))
	values.Set("end", strconv.FormatInt(view.End, 10))
	values.Set("query", nodeEventStream+" | "+nodeEventUnpack+" | filter "+filter+" | sort by (_time desc) | limit "+strconv.Itoa(telemetryEventLines)+" | fields "+nodeEventFields)
	body, err := s.telemetryQuery(ctx, s.params.TelemetryLogsURL, "/select/logsql/query", values)
	var rows []map[string]string
	if err == nil {
		rows, err = logRows(body)
	}
	if err != nil {
		s.telemetryWarn("events_read", telemetryReadFailure(err), "", "telemetry storage read failed", "panel", "events")
		return view, err
	}
	enrolled := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		enrolled[node] = true
	}
	for _, row := range rows {
		if !enrolled[row["node_id"]] {
			continue
		}
		event := telemetryNodeEvent{Time: row["_time"], NodeID: row["node_id"], Level: cleanTelemetryLabel(row["level"]), Event: cleanTelemetryLabel(row["event"]),
			Operation: cleanTelemetryLabel(row["operation"]), Outcome: cleanTelemetryLabel(row["outcome"]), Reason: cleanTelemetryLabel(row["reason"]),
			ErrorKind: cleanTelemetryLabel(row["error_kind"]), App: cleanTelemetryLabel(row["app"]), AppID: cleanTelemetryLabel(row["app_id"]),
			RunnerID: cleanTelemetryLabel(row["runner_id"]), SessionID: cleanTelemetryLabel(row["session_id"])}
		event.Message, _ = cleanTelemetryText(row["msg"], telemetryMaxLabelRunes)
		view.Events = append(view.Events, event)
	}
	view.LimitReached = len(rows) == telemetryEventLines
	return view, nil
}

func (s *Server) fleetSession(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("session_id")
	if !sessionIDPattern.MatchString(id) {
		s.respondError(w, problem(400, "invalid_session", "Enter a session ID: up to 128 letters, digits, hyphens or underscores."))
		return
	}
	now := s.currentTime()
	// Without a time, the lookup covers the hours up to now.
	at := now.Add(-telemetrySessionSpan / 2)
	if raw := r.URL.Query().Get("at"); raw != "" {
		unix, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || unix > now.Unix() || unix < now.Add(-telemetrySessionReach).Unix() {
			s.respondError(w, problem(400, "invalid_time", "Choose a time in the last 31 days."))
			return
		}
		at = time.Unix(unix, 0)
	}
	access, ok := s.fleetTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	// The session ID is the caller's text and stays out of logs.
	s.logger.Info("telemetry read", "view", "session_lookup", "user_id", access.user.ID, "orchestrator", access.orchestrator, "at", at.Unix())
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	view, err := s.readSession(ctx, access.orchestrator, access.nodes, id, at, now)
	if err != nil {
		s.respondError(w, problem(503, "telemetry_unavailable", "Logs are temporarily unavailable."))
		return
	}
	view.MachinesTruncated = access.truncated
	respond(w, http.StatusOK, view)
}

// readSession reads every log line of one orchestrator's machines that holds
// the session ID as a whole word, in the hours around a time, oldest first.
func (s *Server) readSession(ctx context.Context, orchestrator string, nodes []string, id string, at, now time.Time) (telemetrySessionView, error) {
	end := at.Add(telemetrySessionSpan / 2)
	if end.After(now) {
		end = now
	}
	view := telemetrySessionView{OrchestratorAddress: orchestrator, SessionID: id, Start: at.Add(-telemetrySessionSpan / 2).Unix(), End: end.Unix(), Lines: []telemetrySessionLine{}}
	if len(nodes) == 0 {
		return view, nil
	}
	values := fleetLogsFilters(orchestrator, nodes)
	values.Set("start", strconv.FormatInt(view.Start, 10))
	values.Set("end", strconv.FormatInt(view.End, 10))
	values.Set("query", strconv.Quote(id)+" | sort by (_time desc) | limit "+strconv.Itoa(telemetrySessionLines)+" | fields _time, _msg, node_id, source, namespace, pod, container")
	body, err := s.telemetryQuery(ctx, s.params.TelemetryLogsURL, "/select/logsql/query", values)
	var rows []map[string]string
	if err == nil {
		rows, err = logRows(body)
	}
	if err != nil {
		s.telemetryWarn("session_read", telemetryReadFailure(err), "", "telemetry storage read failed", "panel", "lines")
		return view, err
	}
	enrolled := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		enrolled[node] = true
	}
	for _, row := range slices.Backward(rows) {
		if enrolled[row["node_id"]] {
			view.Lines = append(view.Lines, telemetrySessionLine{NodeID: row["node_id"], telemetryLogLine: logLine(row)})
		}
	}
	view.LimitReached = len(rows) == telemetrySessionLines
	return view, nil
}
