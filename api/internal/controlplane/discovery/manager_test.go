package discovery

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	shared "github.com/livepeer/node/discovery/shared"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type simulatedDiscoveryBackend struct {
	mu      sync.Mutex
	sources []Source
	err     bool
}

func (b *simulatedDiscoveryBackend) Sources(context.Context) ([]Source, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err {
		return nil, errors.New("source-store-sentinel")
	}
	return append([]Source(nil), b.sources...), nil
}

const discoveryTestRecord = `{"url":"https://orch.example/apps/a/session","openapi_url":"https://docs.example/openapi.json","app":"test","version":"v1","observed_at":"2000-01-01T00:00:00.123+00:00","mode":"persistent","capacity":4,"capacity_used":1,"capacity_available":3,"gpu":{"name":"H100"},"price_info":{"price":123456789012345678901234567890,"price_usd":0.123456789012345678901234567890123456,"currency":"wei","unit":"seconds"},"extension":{"integer":9007199254740993,"ratio":1.2300e+04}}`
const discoveryTestInventory = `[{"nodes":[{"url":"https://never-follow.example","queried_at":"2000-01-01T00:00:00Z"}]},{"address":"https://orch.example","runners":[` + discoveryTestRecord + `]}]`

func testSource(id, endpoint string) Source {
	return Source{NodeID: id, URL: endpoint + "/discovery", ServiceURL: "https://orch.example", ProxyURLTemplate: "https://{proxy}.apps.example", AuthMode: AuthBearer, Lifecycle: "active", Ready: true, Generation: 1, VerifiedGeneration: 1}
}
func testFleet(t *testing.T, b *simulatedDiscoveryBackend, servers ...*httptest.Server) (*Manager, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	f, err := New(Config{RefreshInterval: 5 * time.Minute, ReconcileInterval: time.Minute, MaxFailedRefreshes: 6, Grants: []string{"127.0.0.1", "::1"}, OwnURL: "https://aggregate.example/base/"}, Dependencies{Store: b, SignToken: func(source Source) (string, error) { return "test-bearer-" + source.NodeID, nil }, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	for _, server := range servers {
		roots.AddCert(server.Certificate())
	}
	f.transport.base.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	t.Cleanup(f.collector.Close)
	return f, &logs
}
func reconcileFleet(t *testing.T, f *Manager) {
	t.Helper()
	if err := f.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
}
func fleetBody(f *Manager) string {
	w := httptest.NewRecorder()
	f.ServeHTTP(w, httptest.NewRequest("GET", "https://aggregate.example/discovery", nil))
	return w.Body.String()
}

func TestFleetIdentityAndPartialPublication(t *testing.T) {
	source := testSource("one", "https://source.example")
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b)
	var inventory atomic.Value
	bad := `{"url":"http://10.43.0.7/private?token=sentinel","app":"broken","observed_at":"2000-01-01T00:00:00Z"}`
	inventory.Store(`[{"address":"https://orch.example","runners":[` + discoveryTestRecord + `,` + bad + `]}]`)
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(inventory.Load().(string)))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	want := `[{"address":"https://orch.example","runners":[` + discoveryTestRecord + "]}]\n"
	for range 2 {
		if body := fleetBody(f); body != want {
			t.Fatal("healthy sibling changed or unsafe URL published", body)
		}
	}
	reconcileFleet(t, f)
	if !f.Status().Sources[0].PublicationBlocked {
		t.Fatal("filtered runner lacked diagnostics")
	}
	// Canonical identity values must be exactly those a JSON consumer receives.
	for _, identity := range []string{
		`"url":"http://10.43.0.7/private?token=sentinel","URL":"https://orch.example/apps/a/session","app":"test","observed_at":"2000-01-01T00:00:00Z"`,
		`"url":"http://10.43.0.7/private?token=sentinel","url":"https://orch.example/apps/a/session","app":"test","observed_at":"2000-01-01T00:00:00Z"`,
		`"url":"https://orch.example/apps/a/session","app":"test","App":"other","observed_at":"2000-01-01T00:00:00Z"`,
		`"url":"https://orch.example/apps/a/session","app":"test","observed_at":"2000-01-01T00:00:00Z","Observed_At":"2001-01-01T00:00:00Z"`,
	} {
		inventory.Store(`[{"address":"https://orch.example","runners":[{` + identity + `}]}]`)
		f.collector.Refresh(t.Context(), false)
		if body := fleetBody(f); body != want || f.Status().Sources[0].State != "retained" {
			t.Fatal("ambiguous identity replaced accepted inventory", body)
		}
	}
	// A new version still needs the right owning address. App-level routing
	// errors then affect publication, rather than predecessor credential cleanup.
	b.sources[0].Generation, b.sources[0].VerifiedGeneration = 2, 2
	inventory.Store(`[{"address":"https://wrong.example","runners":[` + discoveryTestRecord + `]}]`)
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	if !f.Status().Sources[0].PublicationBlocked {
		t.Fatal("wrong owning address was published")
	}
	inventory.Store(`[{"address":"https://orch.example","runners":[` + discoveryTestRecord + `,` + bad + `]}]`)
	f.collector.Refresh(t.Context(), false)
	reconcileFleet(t, f)
	if !f.Status().Sources[0].PublicationBlocked || fleetBody(f) != want {
		t.Fatal("filtered runner changed a valid sibling")
	}

	const address = "0x123456789012345678901234567890123456789a"
	const updatedAddress = "0x123456789012345678901234567890123456789b"
	lookup := func(query string) string {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/discovery?orchestrator="+query, nil))
		return w.Body.String()
	}
	advertised := strings.Replace(discoveryTestInventory, `"runners":`, `"orchestrator":"`+address+`","runners":`, 1)
	inventory.Store(advertised)
	f.collector.Refresh(t.Context(), false)
	if body := lookup(strings.ToUpper(address) + "&orchestrator=" + address); !strings.Contains(body, discoveryTestRecord) || body != fleetBody(f) {
		t.Fatal("case-insensitive lookup did not return exactly one group", body)
	}
	inventory.Store(strings.Replace(advertised, address, updatedAddress, 1))
	f.collector.Refresh(t.Context(), false)
	if lookup(address) != "[]\n" || !strings.Contains(lookup(updatedAddress), discoveryTestRecord) {
		t.Fatal("lookup did not reflect the updated orchestrator address")
	}
	b.sources[0].ServiceURL = "https://wrong.example"
	reconcileFleet(t, f)
	if body := lookup(updatedAddress); body != "[]\n" {
		t.Fatal("lookup retained runners after the public URL changed", body)
	}
}

func TestFleetFiltersByOrchestratorAndApp(t *testing.T) {
	const first = "0x123456789012345678901234567890123456789a"
	const second = "0x123456789012345678901234567890123456789b"
	one := testSource("one", "https://source-one.example")
	two := testSource("two", "https://source-two.example")
	two.ServiceURL = "https://other.example"
	b := &simulatedDiscoveryBackend{sources: []Source{one, two}}
	f, _ := testFleet(t, b)
	other := strings.NewReplacer(`"app":"test"`, `"app":"Other"`, "/apps/a/", "/apps/b/").Replace(discoveryTestRecord)
	group := func(address, orchestrator, runners string) string {
		return fmt.Sprintf(`{"address":%q,"orchestrator":%q,"runners":[%s]}`, address, orchestrator, runners)
	}
	testGroup := group(one.ServiceURL, first, discoveryTestRecord)
	firstGroup := group(one.ServiceURL, first, discoveryTestRecord+","+other)
	secondGroup := group(two.ServiceURL, second, strings.Replace(other, one.ServiceURL, two.ServiceURL, 1))
	f.transport.base = discoveryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := firstGroup
		if r.URL.String() == two.URL {
			body = secondGroup
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[" + body + "]"))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	for _, tc := range []struct{ query, groups string }{
		{"app=TEST", testGroup},
		{"app=other&app=TEST&app=test", firstGroup + "," + secondGroup},
		{"app=missing", ""},
		{"app=", ""},
		{"app=test&orchestrator=" + strings.ToUpper(first), testGroup},
		{"app=test&orchestrator=" + second, ""},
		{"orchestrator=" + second + "&orchestrator=" + strings.ToUpper(first) + "&orchestrator=" + first, firstGroup + "," + secondGroup},
		{"address=" + url.QueryEscape(one.ServiceURL), firstGroup},
		{"address=" + strings.ToUpper(two.ServiceURL) + "&address=" + one.ServiceURL, firstGroup + "," + secondGroup},
		{"address=" + one.ServiceURL + "&app=test", testGroup},
		{"address=" + one.ServiceURL + "&orchestrator=" + second, ""},
		{"address=https://missing.example", ""},
		{"address=", ""},
		{"", firstGroup + "," + secondGroup},
	} {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/discovery?"+tc.query, nil))
		if want := "[" + tc.groups + "]\n"; w.Code != http.StatusOK || w.Body.String() != want {
			t.Errorf("query %q: got %d %s, want 200 %s", tc.query, w.Code, w.Body.String(), want)
		}
	}
}

// discoveryResponses answers an HTTP client from the manager, without a network.
func discoveryResponses(f *Manager) discoveryRoundTripFunc {
	return func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if r.URL.Path == "/base/discovery/sources" {
			f.ServeSources(w, r)
		} else {
			f.ServeHTTP(w, r)
		}
		return w.Result(), nil
	}
}

// oversizedFleet publishes machines whose inventories fit Node's limit alone,
// and exceed it together.
func oversizedFleet(t *testing.T) (*Manager, *atomic.Int64, *bytes.Buffer) {
	t.Helper()
	b := &simulatedDiscoveryBackend{}
	for i := range 4 {
		source := testSource(fmt.Sprint(i), fmt.Sprintf("https://source-%d.example", i))
		source.ServiceURL = fmt.Sprintf("https://orch-%d.example/a+b", i)
		b.sources = append(b.sources, source)
	}
	f, logs := testFleet(t, b)
	var padding atomic.Int64
	padding.Store(1 << 20)
	f.transport.base = discoveryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		address := strings.Replace("https://"+r.URL.Host, "source", "orch", 1) + "/a+b"
		record := strings.Replace(discoveryTestRecord, "https://orch.example", address, 1)
		record = strings.Replace(record, `"extension":`, `"padding":"`+strings.Repeat("x", int(padding.Load()))+`","extension":`, 1)
		body := fmt.Sprintf(`[{"address":%q,"runners":[%s]}]`, address, record)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	return f, &padding, logs
}

func TestFleetReadInParts(t *testing.T) {
	f, _, _ := oversizedFleet(t)
	client := &http.Client{Transport: discoveryResponses(f)}
	// A signer reads the list of sources as its webhook, then polls each source.
	response, err := client.Get("https://aggregate.example/base/discovery/sources")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var listed []struct{ Address string }
	if err := json.NewDecoder(response.Body).Decode(&listed); err != nil || response.StatusCode != 200 || response.Header.Get("Content-Type") != "application/json" {
		t.Fatal("sources unavailable", response.Status, err)
	}
	read := func(endpoints ...string) (runners int) {
		collector := shared.Collector[runner]{Client: client, MaxFailures: 1, Logger: slog.New(slog.DiscardHandler)}
		defer collector.Close()
		var sources []*url.URL
		for _, endpoint := range endpoints {
			u, err := url.Parse(endpoint)
			if err != nil || shared.ValidateEndpointURL(u) != nil {
				t.Fatal("Node refuses the source", endpoint)
			}
			sources = append(sources, u)
		}
		collector.SetSources(sources)
		collector.Refresh(t.Context(), false)
		for _, snapshot := range collector.Snapshots() {
			for _, entry := range snapshot.Entries {
				runners += len(entry.Runners)
			}
		}
		return runners
	}
	if n := read("https://aggregate.example/base/discovery"); n != 0 {
		t.Fatal("the whole inventory fits the limit, so this test proves nothing", n)
	}
	var endpoints []string
	for _, source := range listed {
		endpoints = append(endpoints, source.Address)
	}
	if n := read(endpoints...); n != 4 || len(endpoints) != 4 {
		t.Fatal("inventory incomplete when read in parts", n, endpoints)
	}
}

func TestFleetLogsOversizedInventoryWhenItStarts(t *testing.T) {
	f, padding, logs := oversizedFleet(t)
	warnings := func() int { return strings.Count(logs.String(), "exceeds client size limit") }
	resize := func(size int64) {
		padding.Store(size)
		f.collector.Refresh(t.Context(), false)
		for range 3 {
			// Cloudflare asks for gzip, and the limit applies to the uncompressed size.
			r := httptest.NewRequest(http.MethodGet, "/discovery", nil)
			r.Header.Set("Accept-Encoding", "gzip")
			f.ServeHTTP(httptest.NewRecorder(), r)
		}
	}
	for _, step := range []struct {
		size int64
		want int
	}{{1 << 20, 1}, {1<<20 + 1, 1}, {1, 1}, {1 << 20, 2}} {
		resize(step.size)
		if n := warnings(); n != step.want {
			t.Fatalf("%d warnings after padding %d, want %d", n, step.size, step.want)
		}
	}
	// A filter that still selects too much is the reader's to narrow.
	for want := 3; want < 5; want++ {
		f.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/discovery?app=test", nil))
		if n := warnings(); n != want {
			t.Fatalf("%d warnings after a filtered request, want %d", n, want)
		}
	}
}

func TestFleetCompression(t *testing.T) {
	source := testSource("one", "https://source.example")
	f, _ := testFleet(t, &simulatedDiscoveryBackend{sources: []Source{source}})
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(discoveryTestInventory))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	want := fleetBody(f)
	// Requests share one encoding of the whole inventory until it changes.
	encoded := func() (*byte, *byte) {
		published, _, _, _ := f.published()
		plain, _ := published.whole.plain()
		gzipped, _ := published.whole.gzipped()
		return &plain[0], &gzipped[0]
	}
	plain, gzipped := encoded()
	if p, g := encoded(); p != plain || g != gzipped {
		t.Error("the same inventory was encoded again")
	}
	f.collector.Refresh(t.Context(), false)
	if p, g := encoded(); p == plain || g == gzipped {
		t.Error("a new poll kept the old encoding")
	}
	for _, target := range []string{"/discovery", "/discovery?app=test"} {
		for _, tc := range []struct {
			accept  string
			gzipped bool
		}{
			{"", false}, {"identity", false}, {"br, zstd", false}, {"gzip;q=0", false}, {"br, GZIP; Q=0.000", false}, {"xgzip", false},
			{"gzip", true}, {"br, gzip", true}, {"gzip, br", true}, {"deflate, GZip;q=0.5", true}, {"gzip;q=1.0", true},
		} {
			r := httptest.NewRequest(http.MethodGet, target, nil)
			r.Header.Set("Accept-Encoding", tc.accept)
			w := httptest.NewRecorder()
			f.ServeHTTP(w, r)
			body := w.Body.String()
			if tc.gzipped {
				reader, err := gzip.NewReader(w.Body)
				if err != nil {
					t.Fatalf("%s with %q: %v", target, tc.accept, err)
				}
				plain, err := io.ReadAll(reader)
				if err != nil {
					t.Fatalf("%s with %q: %v", target, tc.accept, err)
				}
				body = string(plain)
			}
			if encoded := w.Header().Get("Content-Encoding") == "gzip"; encoded != tc.gzipped || body != want || w.Header().Get("Vary") != "Accept-Encoding" || w.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s with %q: %v %s", target, tc.accept, w.Header(), body)
			}
		}
	}
}

func TestFleetPartsWaitForAMachineToAnswer(t *testing.T) {
	one, two := testSource("one", "https://source-one.example"), testSource("two", "https://source-two.example")
	two.ServiceURL = "https://other.example"
	three := testSource("three", "https://source-three.example")
	three.ServiceURL = "https://three.example"
	private := testSource("private", "https://source-private.example")
	private.ServiceURL = "http://10.43.0.7"
	b := &simulatedDiscoveryBackend{sources: []Source{one, two, private}}
	f, _ := testFleet(t, b)
	inventory := func(source Source) string {
		return strings.ReplaceAll(discoveryTestInventory, "https://orch.example", source.ServiceURL)
	}
	var offline atomic.Bool
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	f.transport.base = discoveryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := inventory(one)
		switch r.URL.String() {
		case two.URL:
			if arrived != nil {
				arrived <- struct{}{}
				<-release
			}
			if offline.Load() {
				return nil, errors.New("offline")
			}
			body = inventory(two)
		case three.URL:
			body = inventory(three)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	// Each want lists the machines in the sources and those that answer 503, and
	// the status of requests for more than given machines.
	check := func(state string, listed, waiting []Source, fleet int) {
		t.Helper()
		w := httptest.NewRecorder()
		f.ServeSources(w, httptest.NewRequest(http.MethodGet, "/discovery/sources", nil))
		want := http.StatusOK
		if listed == nil {
			want = http.StatusServiceUnavailable
		}
		if w.Code != want {
			t.Errorf("%s: sources answered %d %s, want %d", state, w.Code, w.Body, want)
		}
		if n := strings.Count(w.Body.String(), `"address"`); n != len(listed) {
			t.Errorf("%s: %d sources %s, want %d", state, n, w.Body, len(listed))
		}
		for _, source := range []Source{one, two, three} {
			address := url.QueryEscape(source.ServiceURL)
			inList := slices.ContainsFunc(listed, func(s Source) bool { return s.NodeID == source.NodeID })
			if strings.Count(w.Body.String(), "?address="+address+`"`) != map[bool]int{true: 1}[inList] {
				t.Errorf("%s: sources %s, want machine %s listed: %v", state, w.Body, source.NodeID, inList)
			}
			w := httptest.NewRecorder()
			f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/discovery?address="+address, nil))
			want, body := http.StatusOK, "[]\n"
			if slices.ContainsFunc(waiting, func(s Source) bool { return s.NodeID == source.NodeID }) {
				want, body = http.StatusServiceUnavailable, "the machine has not answered yet\n"
			} else if inList {
				body = inventory(source)[strings.Index(inventory(source), `,{"address"`):]
				body = "[" + body[1:] + "\n"
			}
			if w.Code != want || w.Body.String() != body {
				t.Errorf("%s: machine %s answered %d %s, want %d %s", state, source.NodeID, w.Code, w.Body, want, body)
			}
		}
		for _, target := range []string{"/discovery", "/discovery?app=test", "/discovery?orchestrator=0x1", "/discovery?gpu=H100"} {
			w := httptest.NewRecorder()
			f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
			if w.Code != fleet || fleet == http.StatusServiceUnavailable && w.Body.String() != "the machines have not been polled yet\n" {
				t.Errorf("%s: %s answered %d %s, want %d", state, target, w.Code, w.Body, fleet)
			}
		}
	}
	check("before the machines are known", nil, []Source{one, two, three}, http.StatusServiceUnavailable)
	reconcileFleet(t, f)
	check("before the first poll", []Source{one, two}, []Source{one, two}, http.StatusServiceUnavailable)
	done := make(chan struct{})
	go func() { f.collector.Refresh(t.Context(), false); close(done) }()
	<-arrived
	readOne := func(s shared.Snapshot[runner]) bool { return s.URL == one.URL }
	for deadline := time.Now().Add(10 * time.Second); !slices.ContainsFunc(f.collector.Snapshots(), readOne); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first machine was not read")
		}
	}
	check("with one machine unread", []Source{one, two}, []Source{two}, http.StatusServiceUnavailable)
	offline.Store(true)
	close(release)
	<-done
	arrived = nil
	check("after a failed first poll", []Source{one, two}, []Source{two}, http.StatusOK)
	for range f.collector.MaxFailures - 2 {
		f.collector.Refresh(t.Context(), false)
	}
	check("one failure below the limit", []Source{one, two}, []Source{two}, http.StatusOK)
	f.collector.Refresh(t.Context(), false)
	check("at the failure limit", []Source{one}, nil, http.StatusOK)
	offline.Store(false)
	f.collector.Refresh(t.Context(), false)
	check("after recovery", []Source{one, two}, nil, http.StatusOK)
	b.sources = append(b.sources, three)
	reconcileFleet(t, f)
	check("with a new machine", []Source{one, two, three}, []Source{three}, http.StatusOK)
	f.collector.Refresh(t.Context(), false)
	check("with the new machine read", []Source{one, two, three}, nil, http.StatusOK)
	b.sources = []Source{one, {NodeID: "two", URL: two.URL, ServiceURL: two.ServiceURL, AuthMode: AuthBearer, Lifecycle: "active", Blocked: true, Generation: 1, VerifiedGeneration: 1}}
	reconcileFleet(t, f)
	check("after removing two machines", []Source{one}, nil, http.StatusOK)
}

// Nobody asks for the inventory before the second machine joins.
func TestFleetKeepsAnsweringWhenAMachineJoins(t *testing.T) {
	one, two := testSource("one", "https://source-one.example"), testSource("two", "https://source-two.example")
	b := &simulatedDiscoveryBackend{sources: []Source{one}}
	f, _ := testFleet(t, b)
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(discoveryTestInventory))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	b.sources = []Source{one, two}
	reconcileFleet(t, f)
	if body := fleetBody(f); !strings.Contains(body, `"app":"test"`) {
		t.Fatal("a new machine held back the inventory", body)
	}
}

// A problem that all machines share, such as a rejected signing key, must not
// look like an empty fleet.
func TestFleetWaitsWhileNoMachineAnswers(t *testing.T) {
	for _, recovers := range []bool{true, false} {
		f, _ := testFleet(t, &simulatedDiscoveryBackend{sources: []Source{testSource("one", "https://source-one.example"), testSource("two", "https://source-two.example")}})
		var healthy atomic.Bool
		f.transport.base = discoveryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if healthy.Load() && r.URL.Host == "source-one.example" {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(discoveryTestInventory))}, nil
			}
			return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
		})
		reconcileFleet(t, f)
		polls := f.collector.MaxFailures
		if recovers {
			polls-- // One machine answers while the other is still below the limit.
		}
		for range polls - 1 {
			f.collector.Refresh(t.Context(), false)
			if body := fleetBody(f); body != "the machines have not been polled yet\n" {
				t.Fatal("failed polls were served as an inventory", body)
			}
		}
		healthy.Store(recovers)
		f.collector.Refresh(t.Context(), false)
		if body := fleetBody(f); recovers != strings.Contains(body, `"app":"test"`) || !recovers && body != "[]\n" {
			t.Fatal("the wait did not end", recovers, body)
		}
	}
}

func TestFleetWithoutMachinesHasNoParts(t *testing.T) {
	f, _ := testFleet(t, &simulatedDiscoveryBackend{})
	reconcileFleet(t, f)
	w := httptest.NewRecorder()
	f.ServeSources(w, httptest.NewRequest(http.MethodGet, "/discovery/sources", nil))
	if w.Code != 200 || w.Body.String() != "[]\n" || fleetBody(f) != "[]\n" {
		t.Fatal(w.Code, w.Body, fleetBody(f))
	}
}

func TestFleetFiltersByGPU(t *testing.T) {
	source := testSource("one", "https://source-one.example")
	f, _ := testFleet(t, &simulatedDiscoveryBackend{sources: []Source{source}})
	runner := func(app, gpu string) string {
		record := strings.NewReplacer(`"app":"test"`, `"app":"`+app+`"`, "/apps/a/", "/apps/"+app+"/", `"gpu":{"name":"H100"}`, gpu).Replace(discoveryTestRecord)
		return strings.Replace(record, ",,", ",", 1)
	}
	l4 := runner("l4", `"gpu":{"name":"NVIDIA L4","vram_mb":23034}`)
	h100 := runner("h100", `"gpu":{"name":"NVIDIA H100 80GB HBM3","vram_mb":81559}`)
	other := runner("other", `"gpu":{"name":"NVIDIA L4","vram_mb":23034}`)
	cpu := runner("cpu", "")
	// These have no usable name, and stay listed as they are.
	index, odd := runner("index", `"gpu":0`), runner("odd", `"gpu":{"name":["NVIDIA L4"]}`)
	all := []string{l4, h100, other, cpu, index, odd}
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		body := fmt.Sprintf(`[{"address":%q,"runners":[%s]}]`, source.ServiceURL, strings.Join(all, ","))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"", all},
		{"gpu=L4", []string{l4, other}},
		{"gpu=nvidia+l4", []string{l4, other}},
		{"gpu=H100&gpu=L4", []string{l4, h100, other}},
		{"gpu=h100+80gb", []string{h100}},
		{"gpu=L40S", nil},
		{"gpu=", []string{cpu, index, odd}},
		{"gpu=L4&app=OTHER", []string{other}},
		{"gpu=L4&app=h100", nil},
		{"app=l4", []string{l4}},
	} {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/discovery?"+tc.query, nil))
		var got []struct {
			Runners []json.RawMessage `json:"runners"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got) != min(1, len(tc.want)) {
			t.Fatalf("query %q: %d %s", tc.query, w.Code, w.Body)
		}
		runners := []string{}
		for _, entry := range got {
			for _, r := range entry.Runners {
				runners = append(runners, string(r))
			}
		}
		slices.Sort(runners)
		want := slices.Sorted(slices.Values(tc.want))
		if !slices.Equal(runners, want) {
			t.Errorf("query %q: got %v, want %v", tc.query, runners, want)
		}
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/discovery?gpu=%ZZ", nil))
	if w.Code != http.StatusBadRequest {
		t.Errorf("malformed filter: got %d", w.Code)
	}
}

func TestFleetMalformedReplacementRetainsThenEvictsAndRecovers(t *testing.T) {
	source := testSource("one", "https://source.example")
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b)
	var body atomic.Value
	body.Store(discoveryTestInventory)
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body.Load().(string)))}, nil
	})
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	original := f.collector.Snapshots()[0].QueriedAt
	body.Store("<html>upstream error</html>")
	b.sources[0].Generation, b.sources[0].VerifiedGeneration = 2, 2
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	if f.Status().Sources[0].State != "retained" || f.collector.Snapshots()[0].QueriedAt != original {
		t.Fatal("invalid replacement changed retained observation")
	}
	for range 6 {
		f.collector.Refresh(t.Context(), false)
		reconcileFleet(t, f)
	}
	if f.Status().Sources[0].State != "evicted" {
		t.Fatal("invalid replacement did not evict")
	}
	body.Store(discoveryTestInventory)
	f.collector.Refresh(t.Context(), false)
	if f.Status().Sources[0].State != "healthy" {
		t.Fatal("replacement did not recover")
	}
}

func TestFleetSignerRotationDuringPollAndSignerFailure(t *testing.T) {
	source := testSource("one", "https://source.example")
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b)
	var signing atomic.Value
	signing.Store("old-bearer")
	f.transport.signToken = func(Source) (string, error) {
		raw := signing.Load().(string)
		if raw == "" {
			return "", errors.New("signing unavailable")
		}
		return raw, nil
	}
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var allowNew atomic.Bool
	f.transport.base = discoveryRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		status, body := 200, discoveryTestInventory
		if r.Header.Get("Authorization") == "Bearer new-bearer" && !allowNew.Load() {
			status, body = 401, "denied"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	reconcileFleet(t, f)
	done := make(chan struct{})
	go func() { f.collector.Refresh(t.Context(), false); close(done) }()
	<-started
	signing.Store("new-bearer")
	close(release)
	<-done
	f.collector.Refresh(t.Context(), false)
	if f.Status().Sources[0].State != "retained" {
		t.Fatal("denied replacement lost retained inventory")
	}
	allowNew.Store(true)
	f.collector.Refresh(t.Context(), false)
	if f.Status().Sources[0].State != "healthy" {
		t.Fatal("new signer did not recover without source reconciliation")
	}
	before := calls.Load()
	signing.Store("")
	f.collector.Refresh(t.Context(), false)
	if calls.Load() != before || f.Status().Sources[0].State != "retained" {
		t.Fatal("signer failure did not fail closed")
	}
}

func TestFleetSourceAuthenticationAndLosslessAggregate(t *testing.T) {
	b := &simulatedDiscoveryBackend{}
	var calls atomic.Int32
	var servers []*httptest.Server
	for i := 0; i < 3; i++ {
		id := fmt.Sprint(i)
		bearer := "test-bearer-" + id
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != "/discovery" {
				t.Error("unexpected request path")
			}
			if i == 2 {
				if r.Header.Get("Authorization") != "" {
					t.Error("unauthenticated source received credentials")
				}
			} else if r.Header.Get("Authorization") != "Bearer "+bearer {
				t.Error("wrong source credential")
				w.WriteHeader(403)
				return
			}
			io.WriteString(w, discoveryTestInventory)
		}))
		t.Cleanup(server.Close)
		source := testSource(id, server.URL)
		if i == 2 {
			source.AuthMode = AuthNone
		}
		b.sources = append(b.sources, source)
		servers = append(servers, server)
	}
	f, logs := testFleet(t, b, servers...)
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	reconcileFleet(t, f)
	for range 2 {
		body := fleetBody(f)
		assertDiscoverySchema(t, body)
		var entries []struct {
			Address string            `json:"address"`
			Runners []json.RawMessage `json:"runners"`
		}
		if err := json.Unmarshal([]byte(body), &entries); err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || len(entries[0].Runners) != 1 || string(entries[0].Runners[0]) != discoveryTestRecord {
			t.Fatalf("record changed: %s", body)
		}
		if strings.Contains(body, "nodes") || strings.Contains(body, "127.0.0.1") {
			t.Fatal("aggregate advertised source topology")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("HTTP reads or metadata caused extra polling", calls.Load())
	}
	status := f.Status()
	if len(status.Sources) != 3 || status.Sources[0].State != "healthy" || status.Sources[0].NewestObservation == nil {
		t.Fatalf("missing source status: %+v", status)
	}
	statusJSON, _ := json.Marshal(status)
	for _, output := range []string{logs.String(), string(statusJSON), fleetBody(f)} {
		for _, sentinel := range []string{"client-sentinel", "secret-sentinel", "ref-", "127.0.0.1", "never-follow"} {
			if strings.Contains(output, sentinel) {
				t.Fatal("sensitive source data in output", sentinel)
			}
		}
	}
}

// The contract fixture is Node's docs/discovery.schema.json at the exact module
// revision pinned in go.mod. Keep it in sync when upgrading the Collector.
func assertDiscoverySchema(t *testing.T, body string) {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	schema, err := compiler.Compile("testdata/discovery.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(value); err != nil {
		t.Fatal(err)
	}
}

func TestFleetFailuresEvictionEmptyAndRecovery(t *testing.T) {
	var mu sync.Mutex
	status, body := 200, discoveryTestInventory
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer server.Close()
	source := testSource("one", server.URL)
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b, server)
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	original := f.collector.Snapshots()[0]
	for i, test := range []struct {
		status int
		body   string
	}{{401, "unauthorized"}, {403, "unauthorized"}, {302, "login"}, {200, "<html>login</html>"}, {200, strings.Repeat(" ", shared.MaxBody+1)}, {200, "null"}} {
		mu.Lock()
		status, body = test.status, test.body
		mu.Unlock()
		f.collector.Refresh(t.Context(), false)
		if i < 5 {
			snapshots := f.collector.Snapshots()
			if len(snapshots) != 1 || snapshots[0].QueriedAt != original.QueriedAt || fleetBody(f) == "[]\n" {
				t.Fatal("failure discarded retained observation")
			}
		} else if len(f.collector.Snapshots()) != 0 {
			t.Fatal("sixth failure did not evict")
		}
	}
	diagnostic := f.Status().Sources[0]
	if diagnostic.State != "evicted" || diagnostic.LastSuccess == nil || diagnostic.Failures != 6 {
		t.Fatalf("eviction diagnostics lost: %+v", diagnostic)
	}
	mu.Lock()
	status, body = 200, discoveryTestInventory
	mu.Unlock()
	f.collector.Refresh(t.Context(), false)
	if fleetBody(f) == "[]\n" {
		t.Fatal("source did not recover")
	}
	mu.Lock()
	body = "[]"
	mu.Unlock()
	f.collector.Refresh(t.Context(), false)
	if fleetBody(f) != "[]\n" || f.Status().Sources[0].State != "healthy" {
		t.Fatal("authoritative empty was not a healthy replacement")
	}
}

func TestFleetSelectionLifecycleAndStoreFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, discoveryTestInventory) }))
	defer server.Close()
	source := testSource("one", server.URL)
	source.Generation, source.VerifiedGeneration = 5, 5
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b, server)
	reconcileFleet(t, f)
	f.collector.Refresh(t.Context(), false)
	b.mu.Lock()
	b.sources[0].Ready = false

	b.mu.Unlock()
	reconcileFleet(t, f)
	if fleetBody(f) == "[]\n" {
		t.Fatal("offline source was removed instead of retained")
	}
	b.mu.Lock()
	b.err = true
	b.mu.Unlock()
	if f.Reconcile(t.Context()) == nil || !f.Status().ReconciliationFailed || fleetBody(f) == "[]\n" {
		t.Fatal("failed source read became an empty selection")
	}
	b.mu.Lock()
	b.err = false
	b.sources[0].Lifecycle = "draining"
	b.mu.Unlock()
	reconcileFleet(t, f)
	if !f.Status().Sources[0].Selected {
		t.Fatal("draining source lost withdrawal polling")
	}
	b.mu.Lock()
	b.sources[0].NodeID = "new-node"
	b.sources[0].URL = "https://replacement.example/discovery"
	f.transport.base = discoveryRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(discoveryTestInventory))}, nil
	})
	b.sources[0].Generation, b.sources[0].VerifiedGeneration = 1, 1
	b.sources[0].Lifecycle = "active"
	b.sources[0].Ready = true
	b.mu.Unlock()
	reconcileFleet(t, f)
	if len(f.collector.Snapshots()) != 0 {
		t.Fatal("node-only replacement reused predecessor cache")
	}
	f.collector.Refresh(t.Context(), false)
	reconcileFleet(t, f)
	b.mu.Lock()
	b.sources[0].NodeID = "unverified-node"
	b.sources[0].URL = "https://unverified.example/discovery"
	b.sources[0].Generation, b.sources[0].VerifiedGeneration = 2, 1
	b.sources[0].Ready = false
	b.mu.Unlock()
	reconcileFleet(t, f)
	if f.Status().Sources[0].Selected || len(f.collector.Snapshots()) != 0 || fleetBody(f) != "[]\n" {
		t.Fatal("unverified replacement retained predecessor incarnation")
	}
	b.mu.Lock()
	b.sources[0].Lifecycle = "removed"
	b.mu.Unlock()
	reconcileFleet(t, f)
	if fleetBody(f) != "[]\n" || len(f.collector.Snapshots()) != 0 {
		t.Fatal("removed source remains advertised")
	}
	b.mu.Lock()
	b.sources = nil
	b.mu.Unlock()
	reconcileFleet(t, f)
	if !f.collector.Initialized() {
		t.Fatal("authoritative empty selection is uninitialized")
	}
}

func TestFleetPublicURLBoundary(t *testing.T) {
	source := testSource("one", "https://source.example")
	for _, test := range []struct {
		url   string
		valid bool
	}{{"https://orch.example/apps/a/session", true}, {"https://a.apps.example", true}, {"http://10.0.0.1/app", false}, {"https://other.example/app", false}, {"https://user:token@orch.example/app", false}, {"https://orch.example/app?token=secret", false}, {"https://a.b.apps.example", false}, {"https://api.apps.example", false}, {"https://api-aaaaaaa.apps.example", false}, {"https://discovery.apps.example", false}, {"https://discovery-aaaaaaa.apps.example", false}, {"https://orch.example", false}} {
		entry := shared.Entry[runner]{Address: source.ServiceURL, Runners: []runner{{URL: test.url}}}
		if publicEntry(source, entry) != test.valid {
			t.Error("wrong publication decision", test.url)
		}
	}
}

func TestFleetWorkerStartsEmptyAndClosesPendingWork(t *testing.T) {
	var block atomic.Bool
	started := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if block.Load() {
			started <- struct{}{}
			<-r.Context().Done()
			return
		}
		io.WriteString(w, discoveryTestInventory)
	}))
	defer server.Close()
	synctest.Test(t, func(t *testing.T) {
		b := &simulatedDiscoveryBackend{}
		f, _ := testFleet(t, b, server)
		f.transport.base.(*http.Transport).DisableKeepAlives = true
		reconcileFleet(t, f)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() { f.collector.Run(ctx, time.Hour); close(done) }()
		source := testSource("one", server.URL)
		b.mu.Lock()
		b.sources = []Source{source}
		b.mu.Unlock()
		reconcileFleet(t, f)
		synctest.Wait()
		if len(f.collector.Snapshots()) == 0 {
			t.Fatal("new source did not wake initially empty worker")
		}
		f.collector.Refresh(ctx, false) // Join the initial refresh before starting another.
		block.Store(true)
		refreshDone := make(chan struct{})
		go func() { f.collector.Refresh(ctx, false); close(refreshDone) }()
		<-started
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("worker did not cancel and join pending collection")
		}
		<-refreshDone
		f.collector.Refresh(t.Context(), false) // Closed collectors cannot restart.
	})
}

func TestFleetReplacementFencesInFlightResult(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, discoveryTestInventory)
	}))
	defer server.Close()
	source := testSource("one", server.URL)
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b, server)
	reconcileFleet(t, f)
	done := make(chan struct{})
	go func() { f.collector.Refresh(t.Context(), false); close(done) }()
	<-started
	b.mu.Lock()
	b.sources[0].NodeID = "replacement-node"
	b.sources[0].URL = "https://replacement.example/discovery"
	b.mu.Unlock()
	reconcileFleet(t, f)
	close(release)
	<-done
	if len(f.collector.Snapshots()) != 0 {
		t.Fatal("replacement accepted predecessor in-flight result")
	}
}

func TestFleetBlockedAndUnverifiedSources(t *testing.T) {
	source := testSource("one", "https://source.example")
	source.Ready = false
	source.VerifiedGeneration = 0
	b := &simulatedDiscoveryBackend{sources: []Source{source}}
	f, _ := testFleet(t, b)
	reconcileFleet(t, f)
	if f.Status().Sources[0].Selected {
		t.Fatal("unverified provisioning source was admitted")
	}
	b.sources[0].VerifiedGeneration = 1
	reconcileFleet(t, f)
	if !f.Status().Sources[0].Selected {
		t.Fatal("durably approved offline source cannot recover after restart")
	}
	b.sources[0].Blocked = true
	reconcileFleet(t, f)
	if f.Status().Sources[0].Selected || f.Status().Sources[0].SelectionReason != "blocked" {
		t.Fatal("explicit ingress withdrawal was treated as offline retention")
	}
	b.sources[0].Blocked = false
	b.sources[0].Generation = 2
	b.sources[0].VerifiedGeneration = 2
	reconcileFleet(t, f)
	b.sources[0].Generation = 1
	if f.Reconcile(t.Context()) == nil {
		t.Fatal("older generation replaced newer selection")
	}
}
