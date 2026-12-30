package discovery

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/livepeer/node/destination"
	shared "github.com/livepeer/node/discovery/shared"
)

type Manager struct {
	collector           *shared.Collector[runner]
	transport           *transport
	backend             Store
	logger              *slog.Logger
	interval            time.Duration
	selectionInterval   time.Duration
	instanceID          string
	ownHost             string
	publicURL           string // The public GET /discovery, which source links extend.
	reconcileMu         sync.Mutex
	mu                  sync.Mutex // Source selection/order and metrics indices change together.
	selected            []Source
	configured          []Source
	publication         publication
	oversized           atomic.Bool
	fleetPolled         bool // See polled.
	reconciledAt        time.Time
	reconcileFailed     bool
	refreshes, failures uint64
	refreshDuration     time.Duration
}

func New(config Config, deps Dependencies) (*Manager, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if deps.Store == nil {
		return nil, errors.New("discovery source store is required")
	}
	policy, err := destination.New("fleet discovery", config.Grants)
	if err != nil {
		return nil, errors.New("invalid discovery destination grants")
	}
	base := deps.Transport
	if base == nil {
		base = policy.Transport(3 * time.Second)
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	t := &transport{base: base, signToken: deps.SignToken}
	f := &Manager{transport: t, backend: deps.Store, logger: logger, interval: config.RefreshInterval,
		selectionInterval: config.ReconcileInterval, instanceID: uuid.New().String(),
		publicURL: strings.TrimRight(config.OwnURL, "/") + "/discovery"}
	if own, err := url.Parse(config.OwnURL); err == nil && own.Host != "" {
		own.Path = "/discovery"
		own.RawPath = ""
		if endpoint, err := canonicalEndpoint(own.String()); err == nil {
			f.ownHost = endpoint.Host
		}
	}
	f.collector = &shared.Collector[runner]{Client: &http.Client{Transport: t, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		MaxFailures: max(1, config.MaxFailedRefreshes), Logger: logger.With("component", "fleet_discovery"),
		Observe: func(_ int, duration time.Duration, err error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.refreshes++
			f.refreshDuration += duration
			if err != nil {
				f.failures++
			}
		}}
	return f, nil
}

// Run owns the polling worker. Run once, then Close/join before discarding it.
func (f *Manager) Run(ctx context.Context) { f.collector.Run(ctx, f.interval) }
func (f *Manager) Close()                  { f.collector.Close() }

// A raw runner preserves extension fields and the original numeric/timestamp
// tokens. Node's shared codec alone validates and merges inventory records.
type runner struct {
	URL        string `json:"url"`
	App        string `json:"app"`
	ObservedAt string `json:"observed_at"`
	Version    string `json:"version,omitempty"`
	// gpuName is the runner's gpu.name, which only the gpu filter uses.
	gpuName string
	data    json.RawMessage
}

func (r *runner) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("discovery runner must be an object")
	}
	var value runner
	fields := map[string]*string{"url": &value.URL, "app": &value.App, "observed_at": &value.ObservedAt, "version": &value.Version}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("invalid discovery runner property")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if key == "gpu" {
			// Like any extension, a malformed GPU does not invalidate the runner.
			var gpu struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(raw, &gpu) != nil {
				gpu.Name = ""
			}
			value.gpuName = gpu.Name
		}
		for canonical, target := range fields {
			if !strings.EqualFold(key, canonical) {
				continue
			}
			if key != canonical || seen[canonical] {
				return errors.New("ambiguous discovery runner identity")
			}
			if err := json.Unmarshal(raw, target); err != nil {
				return err
			}
			seen[canonical] = true
		}
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	value.data = append(json.RawMessage(nil), data...)
	*r = value
	return nil
}
func (r runner) MarshalJSON() ([]byte, error) { return r.data, nil }
func (r runner) DiscoveryIdentity() (string, string, string) {
	return r.URL, r.App, r.ObservedAt
}

type publishedRunner struct {
	runner
	nodeID    string
	queriedAt time.Time
}

// Keep membership and public responses on the same filtering and winner rules.
// Each winning record retains the source snapshot that supplied it.
func (f *Manager) publicInventory(snapshots []shared.Snapshot[runner]) []shared.Entry[publishedRunner] {
	selected := make(map[string]Source, len(f.selected))
	for _, source := range f.selected {
		selected[source.URL] = source
	}
	entries := []shared.Entry[publishedRunner]{}
	for _, snapshot := range snapshots {
		source, ok := selected[snapshot.URL]
		if !ok {
			continue
		}
		for _, entry := range snapshot.Entries {
			if !publicAddress(source, entry.Address) {
				continue
			}
			published := shared.Entry[publishedRunner]{Address: entry.Address, Runners: []publishedRunner{}}
			for _, candidate := range entry.Runners {
				if publicRunnerURL(source, candidate.URL) {
					published.Runners = append(published.Runners, publishedRunner{candidate, source.NodeID, snapshot.QueriedAt})
				}
			}
			if len(published.Runners) > 0 {
				published.Orchestrator = entry.Orchestrator
			}
			entries = append(entries, published)
		}
	}
	return shared.Merge(entries)
}

type publication struct {
	sources               []Source
	snapshots             []shared.Snapshot[runner]
	entries               []shared.Entry[publishedRunner]
	byOrchestratorAddress map[string][]int
	whole                 encodedInventory // All entries.
}

// Caller holds f.mu.
func (f *Manager) currentPublication() publication {
	snapshots := slices.DeleteFunc(f.collector.Snapshots(), func(s shared.Snapshot[runner]) bool { return len(s.Entries) == 0 })
	p := f.publication
	// Collector polls replace immutable entry slices, and reconciliation replaces f.selected.
	if p.entries != nil && slices.Equal(p.sources, f.selected) &&
		slices.EqualFunc(p.snapshots, snapshots, func(a, b shared.Snapshot[runner]) bool {
			return a.URL == b.URL && &a.Entries[0] == &b.Entries[0]
		}) {
		return p
	}
	entries := slices.DeleteFunc(f.publicInventory(snapshots), func(e shared.Entry[publishedRunner]) bool { return len(e.Runners) == 0 })
	p = publication{sources: f.selected, snapshots: snapshots, entries: entries, byOrchestratorAddress: map[string][]int{}, whole: encode(entries)}
	for i, entry := range entries {
		if entry.Orchestrator != "" {
			address := strings.ToLower(entry.Orchestrator)
			p.byOrchestratorAddress[address] = append(p.byOrchestratorAddress[address], i)
		}
	}
	f.publication = p
	return p
}

func (p publication) filterOrchestrators(orchestrators []string) []shared.Entry[publishedRunner] {
	if len(orchestrators) == 0 {
		return p.entries
	}
	var indexes []int
	seen := map[string]bool{}
	for _, address := range orchestrators {
		address = strings.ToLower(address)
		if !seen[address] {
			seen[address] = true
			indexes = append(indexes, p.byOrchestratorAddress[address]...)
		}
	}
	slices.Sort(indexes)
	result := make([]shared.Entry[publishedRunner], 0, len(indexes))
	for _, i := range indexes {
		result = append(result, p.entries[i])
	}
	return result
}

// filterRunners keeps the runners that match any of the apps and, unless it is
// nil, the GPU filter, and omits entries without runners.
func filterRunners(entries []shared.Entry[publishedRunner], apps []string, gpu *shared.GPUFilter) []shared.Entry[publishedRunner] {
	if len(apps) == 0 && gpu == nil {
		return entries
	}
	wanted := make(map[string]bool, len(apps))
	for _, app := range apps {
		wanted[strings.ToLower(app)] = true
	}
	result := make([]shared.Entry[publishedRunner], 0)
	for _, entry := range entries {
		var runners []publishedRunner
		for _, runner := range entry.Runners {
			if (len(apps) == 0 || wanted[strings.ToLower(runner.App)]) && gpu.Selects(runner.gpuName) {
				runners = append(runners, runner)
			}
		}
		if len(runners) > 0 {
			entry.Runners = runners
			result = append(result, entry)
		}
	}
	return result
}

func matchesAddress(addresses []string, address string) bool {
	return slices.ContainsFunc(addresses, func(wanted string) bool { return strings.EqualFold(wanted, address) })
}

// filterAddresses keeps the entries of the machines at any of the addresses.
func filterAddresses(entries []shared.Entry[publishedRunner], addresses []string) []shared.Entry[publishedRunner] {
	if len(addresses) == 0 {
		return entries
	}
	result := make([]shared.Entry[publishedRunner], 0, 1)
	for _, entry := range entries {
		if matchesAddress(addresses, entry.Address) {
			result = append(result, entry)
		}
	}
	return result
}

// encodedInventory is a response body. Each form is built once, when first needed.
type encodedInventory struct {
	plain, gzipped func() ([]byte, error)
}

func encode(entries []shared.Entry[publishedRunner]) encodedInventory {
	plain := sync.OnceValues(func() ([]byte, error) {
		body, err := json.Marshal(entries)
		return append(body, '\n'), err
	})
	return encodedInventory{plain: plain, gzipped: sync.OnceValues(func() ([]byte, error) {
		body, err := plain()
		if err != nil {
			return nil, err
		}
		var compressed bytes.Buffer
		writer, _ := gzip.NewWriterLevel(&compressed, gzip.BestSpeed) // Fails only for an unknown level.
		if _, err := writer.Write(body); err != nil {
			return nil, err
		}
		err = writer.Close()
		return compressed.Bytes(), err
	})}
}

// acceptsGzip reports whether the client asks for gzip, as Node and Cloudflare do.
func acceptsGzip(r *http.Request) bool {
	for _, header := range r.Header.Values("Accept-Encoding") {
		for coding := range strings.SplitSeq(header, ",") {
			name, weight, _ := strings.Cut(coding, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
				continue
			}
			_, value, _ := strings.Cut(weight, "=")
			quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			return err != nil || quality > 0
		}
	}
	return false
}

// unread returns the public addresses of the selected machines that have not
// answered since they were selected, up to the failure limit. Readers may still
// have such a machine's runners from before a restart. Caller holds f.mu.
func (f *Manager) unread() []string {
	addresses := []string{}
	for i, state := range f.sourceStates() {
		source := f.selected[i]
		if state.State == "uninitialized" && state.Failures < f.collector.MaxFailures && publicAddress(source, source.ServiceURL) {
			addresses = append(addresses, source.ServiceURL)
		}
	}
	return addresses
}

// polled reports whether each machine has been polled since the start. A failed
// poll counts, but while no machine has answered, only the failure limit does.
// Once true, it stays true when machines join. Caller holds f.mu.
func (f *Manager) polled() bool {
	if !f.fleetPolled {
		failures := 1
		if !f.collector.Initialized() {
			failures = f.collector.MaxFailures
		}
		f.fleetPolled = !f.reconciledAt.IsZero() && !slices.ContainsFunc(f.sourceStates(), func(s SourceStatus) bool {
			return s.State == "uninitialized" && s.Failures < failures
		})
	}
	return f.fleetPolled
}

// published returns the current inventory and the unread machines. It reports
// whether the machines are known, and whether each has been polled.
func (f *Manager) published() (p publication, unread []string, known, polled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Read the inventory last, so that it has each machine that answers in between.
	unread, polled = f.unread(), f.polled()
	return f.currentPublication(), unread, !f.reconciledAt.IsZero(), polled
}

func (f *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid discovery query", http.StatusBadRequest)
		return
	}
	published, unread, known, polled := f.published()
	addresses, orchestrators, apps := query["address"], query["orchestrator"], query["app"]
	// Node keeps the runners it has on an error, but replaces them with any answer.
	if len(addresses) > 0 {
		if !known || slices.ContainsFunc(unread, func(address string) bool { return matchesAddress(addresses, address) }) {
			http.Error(w, "the machine has not answered yet", http.StatusServiceUnavailable)
			return
		}
	} else if !polled {
		http.Error(w, "the machines have not been polled yet", http.StatusServiceUnavailable)
		return
	}
	// The signer and Node's own discovery match GPU names the same way.
	var gpu *shared.GPUFilter
	if names, ok := query["gpu"]; ok {
		gpu = shared.NewGPUFilter(names)
	}
	inventory := published.whole
	filtered := len(addresses) > 0 || len(orchestrators) > 0 || len(apps) > 0 || gpu != nil
	if filtered {
		inventory = encode(filterRunners(filterAddresses(published.filterOrchestrators(orchestrators), addresses), apps, gpu))
	}
	body, err := inventory.plain()
	size := len(body)
	w.Header().Add("Vary", "Accept-Encoding")
	gzipped := acceptsGzip(r)
	if err == nil && gzipped {
		body, err = inventory.gzipped()
	}
	if err != nil {
		http.Error(w, "cannot encode discovery inventory", http.StatusInternalServerError)
		return
	}
	oversized := size > shared.MaxBody
	if !filtered {
		// Readers ask for the whole inventory all the time, so log that it is
		// too large when that starts, not on each request.
		oversized = !f.oversized.Swap(oversized) && oversized
	}
	if oversized {
		f.logger.WarnContext(r.Context(), "fleet discovery response exceeds client size limit", "response_bytes", size, "max_bytes", shared.MaxBody)
	}
	w.Header().Set("Content-Type", "application/json")
	if gzipped {
		w.Header().Set("Content-Encoding", "gzip")
	}
	_, _ = w.Write(body)
}

// ServeSources lists a discovery URL for each published or unread machine, in
// the format of a Node signer's orchestrator webhook. A signer that polls them
// reads the whole inventory in parts, each about as large as the machine's own.
func (f *Manager) ServeSources(w http.ResponseWriter, _ *http.Request) {
	published, addresses, known, _ := f.published()
	if !known {
		// Signers keep their list on an error, but clear it on an empty one.
		http.Error(w, "the machines are not known yet", http.StatusServiceUnavailable)
		return
	}
	for _, entry := range published.entries {
		addresses = append(addresses, entry.Address)
	}
	slices.Sort(addresses)
	type source struct {
		Address string `json:"address"`
	}
	sources := make([]source, 0, len(addresses))
	for _, address := range slices.Compact(addresses) {
		sources = append(sources, source{f.publicURL + "?address=" + url.QueryEscape(address)})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sources)
}
