package controlplane

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// The fleet view shows every machine of one orchestrator side by side. Only
// members of that orchestrator may read it, administrators included only when
// they are members. Storage scopes the queries to the orchestrator, and the
// API keeps only series of machines that the orchestrator has enrolled.

const telemetryMaxFleetMachines = 100

var fleetMetricPanels = []telemetryMetricPanel{
	{id: "cpu", labels: []string{"node_id"}, limit: telemetryMaxFleetMachines,
		query: `1 - avg by (node_id) (rate(node_cpu_seconds_total{mode="idle"}[{window}]))`},
	{id: "memory", labels: []string{"node_id"}, limit: telemetryMaxFleetMachines,
		query: `1 - sum by (node_id) (node_memory_MemAvailable_bytes) / sum by (node_id) (node_memory_MemTotal_bytes)`},
	{id: "disk", labels: []string{"node_id"}, limit: telemetryMaxFleetMachines,
		query: `1 - sum by (node_id) (node_filesystem_avail_bytes{mountpoint="/"}) / sum by (node_id) (node_filesystem_size_bytes{mountpoint="/"})`},
}

// fleetSnapshotQueries are instant values for each machine, as of now.
var fleetSnapshotQueries = []struct{ field, query string }{
	// The newest sample of any of the machine's series: an older series, such
	// as one from before a node rename, must not make it look silent.
	{"last_seen_seconds", `time() - max by (node_id) (tlast_over_time(up{job="node-exporter"}[7d]))`},
	{"restarts_1h", `sum by (node_id) (increase(kube_pod_container_status_restarts_total[1h]))`},
	{"oom_kills_1h", `sum by (node_id) (increase(container_oom_events_total[1h]))`},
	{"network_in_bytes_per_second", `sum by (node_id) (rate(container_network_receive_bytes_total{job="kubelet-cadvisor",id="/"}[5m]))`},
	{"network_out_bytes_per_second", `sum by (node_id) (rate(container_network_transmit_bytes_total{job="kubelet-cadvisor",id="/"}[5m]))`},
}

type telemetryFleetMachine struct {
	NodeID          string          `json:"node_id"`
	LastSeenSeconds telemetrySample `json:"last_seen_seconds"`
	Restarts1h      telemetrySample `json:"restarts_1h"`
	OOMKills1h      telemetrySample `json:"oom_kills_1h"`
	NetworkIn       telemetrySample `json:"network_in_bytes_per_second"`
	NetworkOut      telemetrySample `json:"network_out_bytes_per_second"`
}

type telemetryFleetView struct {
	OrchestratorAddress string                  `json:"orchestrator_address"`
	Range               string                  `json:"range"`
	Start               int64                   `json:"start"`
	End                 int64                   `json:"end"`
	Step                int64                   `json:"step"`
	Panels              []telemetryPanel        `json:"panels"`
	Machines            []telemetryFleetMachine `json:"machines"`
	MachinesTruncated   bool                    `json:"machines_truncated,omitempty"`
	SnapshotError       string                  `json:"snapshot_error,omitempty"`
}

// fleetNodes lists the machines the console shows for an orchestrator, newest
// first: active machines and removed ones whose cleanup is not acknowledged.
func (s *Server) fleetNodes(ctx context.Context, orchestrator string) ([]string, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id FROM (
 SELECT m.node_id::text AS node_id,m.created_at AS at FROM lpcc.machines m WHERE m.orchestrator_address=$1
 UNION ALL
 SELECT e.node_id::text,e.retired_at FROM lpcc.enrollments e WHERE e.orchestrator_address=$1 AND e.retired_at IS NOT NULL AND e.removal_ack_at IS NULL
) i ORDER BY at DESC,node_id LIMIT $2`, orchestrator, telemetryMaxFleetMachines+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var nodes []string
	for rows.Next() {
		var node string
		if err := rows.Scan(&node); err != nil {
			return nil, false, err
		}
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	truncated := len(nodes) > telemetryMaxFleetMachines
	return nodes[:min(len(nodes), telemetryMaxFleetMachines)], truncated, nil
}

// fleetAccess is an authorized read of one orchestrator's telemetry. The
// caller must release its slot.
type fleetAccess struct {
	user         UserIdentity
	orchestrator string
	nodes        []string
	truncated    bool
	release      func()
}

// fleetTelemetryAccess authenticates the caller, charges its read budget,
// requires membership of the orchestrator, lists the orchestrator's machines
// and takes a read slot.
func (s *Server) fleetTelemetryAccess(w http.ResponseWriter, r *http.Request) (*fleetAccess, bool) {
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
	address, err := s.orchestrator(r, u.ID)
	if err != nil {
		s.respondError(w, err)
		return nil, false
	}
	nodes, truncated, err := s.fleetNodes(r.Context(), address)
	if err != nil {
		s.databaseError(w, err)
		return nil, false
	}
	release, ok := s.telemetryReadSlot(w, r)
	if !ok {
		return nil, false
	}
	return &fleetAccess{user: u, orchestrator: address, nodes: nodes, truncated: truncated, release: release}, true
}

func (s *Server) fleetTelemetry(w http.ResponseWriter, r *http.Request) {
	name, span, err := telemetryRange(r, telemetryMetricRanges, "6h")
	if err != nil {
		s.respondError(w, err)
		return
	}
	access, ok := s.fleetTelemetryAccess(w, r)
	if !ok {
		return
	}
	defer access.release()
	s.logger.Info("telemetry read", "view", "fleet_metrics", "user_id", access.user.ID, "orchestrator", access.orchestrator, "range", name)
	ctx, cancel := context.WithTimeout(r.Context(), telemetryReadTimeout)
	defer cancel()
	view := s.readFleetTelemetry(ctx, access.orchestrator, access.nodes, name, span)
	view.MachinesTruncated = access.truncated
	respond(w, http.StatusOK, view)
}

// readFleetTelemetry reads the fleet charts and snapshot of one orchestrator,
// keeping only the given machines.
func (s *Server) readFleetTelemetry(ctx context.Context, orchestrator string, nodes []string, name string, span time.Duration) telemetryFleetView {
	now := s.currentTime()
	grid := newTelemetryGrid(now, span, metricStep(span))
	view := telemetryFleetView{OrchestratorAddress: orchestrator, Range: name, Start: grid.start, End: grid.end, Step: grid.step,
		Panels: []telemetryPanel{}, Machines: []telemetryFleetMachine{}}
	if len(nodes) == 0 {
		for _, panel := range fleetMetricPanels {
			view.Panels = append(view.Panels, telemetryPanel{ID: panel.id, Series: []telemetrySeries{}})
		}
		return view
	}
	enrolled := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		enrolled[node] = true
	}
	filter := metricsFilter("orchestrator", orchestrator)
	// The snapshot is as of now, not the chart's last grid point, which can be
	// up to one step (42 minutes for 7d) earlier.
	snapshot := make([]map[string]float64, len(fleetSnapshotQueries))
	var snapshotErr error
	var mu sync.Mutex
	var wg sync.WaitGroup
	// Snapshot and chart queries share one read's upstream concurrency.
	limit := make(chan struct{}, telemetryReadParallel)
	for i, q := range fleetSnapshotQueries {
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			body, err := s.telemetryQuery(ctx, s.params.TelemetryMetricsURL, "/api/v1/query", url.Values{
				"query": {q.query}, "time": {strconv.FormatInt(now.Unix(), 10)}, "extra_filters[]": {filter},
			})
			var values map[string]float64
			if err == nil {
				values, err = vectorByNode(body, enrolled)
			}
			mu.Lock()
			defer mu.Unlock()
			snapshot[i] = values
			if err != nil && snapshotErr == nil {
				snapshotErr = err
			}
		})
	}
	view.Panels = s.metricPanels(ctx, limit, fleetMetricPanels, filter, grid, enrolled, "fleet_read", "")
	wg.Wait()
	if snapshotErr != nil {
		view.SnapshotError = "unavailable"
		s.telemetryWarn("fleet_read", telemetryReadFailure(snapshotErr), "", "telemetry storage read failed", "panel", "snapshot")
	}
	value := func(i int, node string) telemetrySample {
		if v, ok := snapshot[i][node]; ok {
			return telemetrySample(v)
		}
		return telemetrySample(math.NaN())
	}
	for _, node := range nodes {
		view.Machines = append(view.Machines, telemetryFleetMachine{NodeID: node,
			LastSeenSeconds: value(0, node), Restarts1h: value(1, node), OOMKills1h: value(2, node),
			NetworkIn: value(3, node), NetworkOut: value(4, node)})
	}
	return view
}

type vectorSample struct {
	metric map[string]string
	value  float64
}

// instantVector decodes an instant VictoriaMetrics result.
func instantVector(body []byte) ([]vectorSample, error) {
	var out struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Value  []any             `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Status != "success" || out.Data.ResultType != "vector" {
		return nil, errTelemetryDecode
	}
	samples := make([]vectorSample, 0, len(out.Data.Result))
	for _, result := range out.Data.Result {
		if len(result.Value) != 2 {
			return nil, errTelemetryDecode
		}
		text, ok := result.Value[1].(string)
		if !ok {
			return nil, errTelemetryDecode
		}
		if v, err := strconv.ParseFloat(text, 64); err == nil {
			samples = append(samples, vectorSample{metric: result.Metric, value: v})
		}
	}
	return samples, nil
}

// vectorByNode reads an instant VictoriaMetrics result keyed by node_id,
// keeping only enrolled machines.
func vectorByNode(body []byte, enrolled map[string]bool) (map[string]float64, error) {
	samples, err := instantVector(body)
	if err != nil {
		return nil, err
	}
	values := map[string]float64{}
	for _, sample := range samples {
		if node := sample.metric["node_id"]; enrolled[node] {
			values[node] = sample.value
		}
	}
	return values, nil
}
