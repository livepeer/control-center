package httpsource

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/internal/testutil"
	"github.com/livepeer/control-center/runtime/onchain"
	"github.com/livepeer/control-center/runtime/transport"
)

type fakeKube struct {
	last       *transport.Artifact
	ready      bool
	reply      func(string) any
	err        error
	publishErr error
}

func cacheBundle(t *testing.T, store artifact.Store, m contract.Metadata, files map[string][]byte) string {
	t.Helper()
	files = maps.Clone(files)
	if files["kustomization.yaml"] == nil {
		files["kustomization.yaml"] = []byte("resources: []\n")
	}
	files["runtime.json"], _ = json.Marshal(m)
	data, err := artifact.Pack(files)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := store.Put(data)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestDownloadsDoNotHoldPublishedAuthorityOrObservationReporting(t *testing.T) {
	f := newFixture(t)
	base := &http.Transport{DisableKeepAlives: true}
	f.source.Control.Client.Transport = base
	synctest.Test(t, func(t *testing.T) {
		if err := f.source.Sync(t.Context()); err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		f.source.Control.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/config") {
				close(entered)
				select {
				case <-release:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			return base.RoundTrip(r)
		})
		done := make(chan error, 1)
		go func() { done <- f.source.Sync(t.Context()) }()
		<-entered
		defer func() {
			close(release)
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		if _, ok := f.source.Desired(); !ok {
			t.Fatal("slow fetch revoked valid delivered authority")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := f.source.Report(ctx); err != nil {
			t.Fatal("download blocked reporting", err)
		}
	})
}

func TestNodeReadinessIgnoresBrokenPeerReconciliation(t *testing.T) {
	f := newFixture(t)
	m := f.meta
	m.BundleFormat = contract.BundleFormat
	cache := func(connector string) string {
		return cacheBundle(t, f.source.Store, m, map[string][]byte{"system/node/node.yaml": []byte("same Node inputs"), "system/connector/connector.yaml": []byte(connector)})
	}
	old, current := cache("healthy peer"), cache("broken peer")
	f.kube.reply = func(path string) any {
		switch {
		case path == fluxPath+"livepeer-node":
			return map[string]any{"metadata": map[string]any{"generation": 1}, "status": map[string]any{"observedGeneration": 1, "lastAppliedRevision": old, "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}
		case strings.Contains(path, "/deployments/orchestrator"):
			return map[string]any{"metadata": map[string]any{"generation": 1}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"uid": "node-pod", "annotations": map[string]any{"livepeer.io/config-sha256": m.ConfigDigest}}}}, "status": map[string]any{"observedGeneration": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}}
		case strings.Contains(path, "/pods?"):
			return map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"uid": "node-pod", "annotations": map[string]any{"livepeer.io/config-sha256": m.ConfigDigest}}, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}}
		default:
			return nil
		}
	}
	f.source.Control.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "orchestrator.livepeer.svc.cluster.local" {
			body := "ok"
			if r.URL.Path == "/discovery" {
				body = `[{"address":"https://machine.example"}]`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if err := f.source.report(t.Context(), &delivery{Metadata: m, Digest: current}); err != nil {
		t.Fatal(err)
	}
	if report := f.lastReport(); report["ready"] != true || report["bundle_sha256"] != old[7:] {
		t.Fatal("peer failure suppressed Node or invented its applied archive", report)
	}
}

func TestIngressReadinessDuringFluxReconciliation(t *testing.T) {
	f := newFixture(t)
	m := f.meta
	m.IngressConfigDigest = strings.Repeat("e", 64)
	const routes = "system/ingress/routes.yaml"
	current := cacheBundle(t, f.source.Store, m, map[string][]byte{routes: []byte("current routes")})
	previous := cacheBundle(t, f.source.Store, m, map[string][]byte{routes: []byte("previous routes")})
	f.source.reporting.Store(&delivery{Metadata: m, Digest: current})

	readyCondition := func(status, reason string) []transport.Condition {
		return []transport.Condition{{Type: "Ready", Status: status, Reason: reason}}
	}
	succeeded := map[string]string{"lastReconciledStatus": "ReconciliationSucceeded"}
	failed := map[string]string{"lastReconciledStatus": "HealthCheckFailed"}
	for _, tc := range []struct {
		name             string
		fluxStatus       map[string]any
		deploymentStatus map[string]int
		ingressDigest    string
		wantReady        bool
	}{
		{name: "routine reconciliation", wantReady: true},
		{name: "ready without history", fluxStatus: map[string]any{"conditions": readyCondition("True", "ReconciliationSucceeded"), "history": nil}, wantReady: true},
		{name: "failed reconciliation", fluxStatus: map[string]any{"conditions": readyCondition("False", "HealthCheckFailed")}},
		{name: "explicit artifact failure", fluxStatus: map[string]any{"conditions": readyCondition("False", "ArtifactFailed")}},
		{name: "retry after failed health check", fluxStatus: map[string]any{"history": []map[string]string{failed, succeeded}}},
		{name: "progress without history", fluxStatus: map[string]any{"history": nil}},
		{name: "unknown for another reason", fluxStatus: map[string]any{"conditions": readyCondition("Unknown", "ProgressingWithRetry")}},
		{name: "changed routing rules", fluxStatus: map[string]any{"lastAppliedRevision": previous}},
		{name: "different attempted revision", fluxStatus: map[string]any{"lastAttemptedRevision": previous}},
		{name: "stale Flux generation", fluxStatus: map[string]any{"observedGeneration": 0}},
		{name: "unhealthy ingress", deploymentStatus: map[string]int{"readyReplicas": 0}},
		{name: "different ingress digest", ingressDigest: strings.Repeat("a", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fluxStatus := map[string]any{
				"observedGeneration":  1,
				"lastAppliedRevision": current, "lastAttemptedRevision": current,
				"conditions": readyCondition("Unknown", "Progressing"),
				"history":    []map[string]string{succeeded},
			}
			maps.Copy(fluxStatus, tc.fluxStatus)
			deploymentStatus := map[string]int{"observedGeneration": 1, "updatedReplicas": 1, "readyReplicas": 1}
			maps.Copy(deploymentStatus, tc.deploymentStatus)
			f.kube.reply = func(path string) any {
				switch path {
				case fluxPath + "livepeer-ingress":
					return map[string]any{"metadata": map[string]int{"generation": 1}, "status": fluxStatus}
				case "/apis/apps/v1/namespaces/livepeer/deployments/ingress-auth":
					annotations := map[string]string{"livepeer.io/ingress-config-sha256": cmp.Or(tc.ingressDigest, m.IngressConfigDigest)}
					return map[string]any{
						"spec":     map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": annotations}}},
						"metadata": map[string]int{"generation": 1},
						"status":   deploymentStatus,
					}
				default:
					return nil
				}
			}
			f.mu.Lock()
			f.reports = nil
			f.mu.Unlock()
			if err := f.source.Report(t.Context()); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.reports) != 1 {
				t.Fatalf("got %d runtime reports, want 1", len(f.reports))
			}
			if got := f.reports[0]["ingress_ready"]; got != tc.wantReady {
				t.Fatalf("ingress_ready = %v, want %v", got, tc.wantReady)
			}
		})
	}
}

func (k *fakeKube) Publish(_ context.Context, _ string, a *transport.Artifact, ready bool, _ string) error {
	if k.publishErr != nil {
		return k.publishErr
	}
	if a != nil {
		copy := *a
		k.last = &copy
	}
	k.ready = ready
	return nil
}
func (k *fakeKube) Request(_ context.Context, _ string, path string, _ any, out any) error {
	if k.err != nil {
		return k.err
	}
	if k.reply == nil {
		return &transport.HTTPError{Status: 404}
	}
	v := k.reply(path)
	if v == nil {
		return &transport.HTTPError{Status: 404}
	}
	b, _ := json.Marshal(v)
	return transport.Decode(b, out)
}

func TestCacheRetainsPeerAppliedAndAttemptedInputs(t *testing.T) {
	f := newFixture(t)
	cache := func(label string, age time.Duration) string {
		digest := cacheBundle(t, f.source.Store, f.meta, map[string][]byte{"label": []byte(label)})
		stamp := time.Now().Add(-age)
		if err := os.Chtimes(filepath.Join(f.source.Store.Directory, digest[7:]+".tar.gz"), stamp, stamp); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	var current string
	for n := 0; n < 10; n++ {
		current = cache(formatInt(int64(n)), 0)
	}
	applied, attempted, orphan := cache("applied", 3*time.Hour), cache("attempted", 3*time.Hour), cache("orphan", 4*time.Hour)
	ingressApplied, ingressAttempted := cache("ingress-applied", 3*time.Hour), cache("ingress-attempted", 3*time.Hour)
	republished := cache("republished", 4*time.Hour)
	if err := artifact.AtomicWrite(filepath.Join(f.source.Store.Directory, republished[7:]+".seen"), []byte(republished), 0600); err != nil {
		t.Fatal(err)
	}
	f.kube.reply = func(path string) any {
		if path == fluxPath+"livepeer-node" {
			return map[string]any{"status": map[string]any{"lastAppliedRevision": applied, "lastAttemptedRevision": attempted}}
		}
		if path == fluxPath+"livepeer-ingress" {
			return map[string]any{"status": map[string]any{"lastAppliedRevision": ingressApplied, "lastAttemptedRevision": ingressAttempted}}
		}
		return nil
	}
	f.kube.err = &transport.HTTPError{Status: 500}
	f.source.gc(t.Context(), current)
	if _, err := f.source.Store.Get(orphan); err != nil {
		t.Fatal("unknown references allowed collection")
	}
	f.kube.err = nil
	f.source.gc(t.Context(), current)
	for _, digest := range []string{applied, attempted, ingressApplied, ingressAttempted, republished} {
		if _, err := f.source.Store.Get(digest); err != nil {
			t.Fatal("peer input collected", err)
		}
	}
	if _, err := f.source.Store.Get(orphan); !os.IsNotExist(err) {
		t.Fatal("unreferenced expired archive retained", err)
	}
}

type sourceFixture struct {
	source         *Source
	kube           *fakeKube
	mu             sync.Mutex
	data           []byte
	status         int
	meta           contract.Metadata
	reports        []map[string]any
	cleanupReady   bool
	checkInVersion string
	checkInReply   string
	fetches        int
	configChecks   int
}

func newFixture(t *testing.T) *sourceFixture {
	t.Helper()
	set := testutil.Assignment(t)
	f := &sourceFixture{status: 200, kube: &fakeKube{}, meta: contract.Metadata{Onchain: onchain.Offchain(), NodeID: set.NodeID, CredentialVersion: 1, Generation: 1, BundleFormat: contract.BundleFormat, ConfigDigest: strings.Repeat("a", 64), ServiceURL: "https://machine.example"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("b", 64) {
			t.Error("wrong service credential")
		}
		if r.Method == "GET" {
			f.fetches++
			w.Header().Set("ETag", `"`+strings.TrimPrefix(artifact.Digest(f.data), "sha256:")+`"`)
			w.Header().Set(contract.CheckInHeader, f.checkInVersion)
			if f.cleanupReady {
				w.Header().Set("X-Livepeer-App-Cleanup-Ready", "true")
			}
			w.Header().Set("X-Livepeer-Node-ID", f.meta.NodeID)
			w.Header().Set("X-Livepeer-Credential-Version", "1")
			w.WriteHeader(f.status)
			w.Write(f.data)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/check-in") {
			var in struct {
				Config *contract.CheckInConfig `json:"config"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Config == nil {
				t.Error("invalid config check", err)
				w.WriteHeader(400)
				return
			}
			f.configChecks++
			if f.checkInReply != "" {
				w.Write([]byte(f.checkInReply))
				return
			}
			json.NewEncoder(w).Encode(contract.CheckInResponse{
				Config: &contract.CheckInConfigResult{
					CheckInResult: contract.CheckInResult{HTTPStatus: 200},
					Changed:       in.Config.PublishedSHA256 != strings.TrimPrefix(artifact.Digest(f.data), "sha256:"),
				},
			})
			return
		}
		var report map[string]any
		if json.NewDecoder(r.Body).Decode(&report) != nil {
			t.Error("invalid report")
		}
		f.reports = append(f.reports, report)
		w.Write([]byte("{}"))
	}))
	t.Cleanup(server.Close)
	root := t.TempDir()
	token := filepath.Join(root, "token")
	os.WriteFile(token, []byte(strings.Repeat("b", 64)), 0600)
	identity := filepath.Join(root, "identity")
	b, _ := json.Marshal(map[string]any{"node_id": set.NodeID, "credential_version": 1})
	os.WriteFile(identity, b, 0600)
	control, err := transport.NewControl(server.URL+"/v1/nodes/"+set.NodeID+"/config", token, true)
	if err != nil {
		t.Fatal(err)
	}
	f.source = &Source{Control: control, Kube: f.kube, Store: artifact.Store{Directory: filepath.Join(root, "cache")}, ArtifactURL: "http://artifacts.private:8080", IdentityFile: identity}
	f.set(t, map[string][]byte{"kustomization.yaml": []byte("resources: []\n"), "orchestrator.yaml": []byte("node")}, f.meta)
	return f
}

func TestConfigDigestCheckRepairsLocalPublicationAndFetchesChanges(t *testing.T) {
	f := newFixture(t)
	set := testutil.Assignment(t)
	apps, err := appbundle.Render(set, appbundle.Options{})
	if err != nil {
		t.Fatal(err)
	}
	meta := f.meta
	meta.AppsGeneration = set.Generation
	meta.AppsDigest = apps.Index.IntentDigest
	meta.AppsPayloadDigest = apps.Digest()
	files := map[string][]byte{"kustomization.yaml": []byte("resources: []\n")}
	maps.Copy(files, apps.Files)
	f.set(t, files, meta)
	f.checkInVersion = contract.CheckInVersion
	f.source.CheckIn = transport.NewCheckIn(f.source.Control)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go f.source.CheckIn.Run(ctx)

	sync := func() {
		t.Helper()
		if err := f.source.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	assertRequests := func(fetches, checks int) {
		t.Helper()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fetches != fetches || f.configChecks != checks {
			t.Fatalf("config fetches/checks = %d/%d, want %d/%d", f.fetches, f.configChecks, fetches, checks)
		}
	}

	sync()
	first := f.kube.last.Digest
	f.kube.last = nil
	sync()
	assertRequests(1, 1)
	if f.kube.last == nil || f.kube.last.Digest != first {
		t.Fatal("matching digest did not republish the cached artifact")
	}

	if err := os.WriteFile(filepath.Join(f.source.Store.Directory, first[7:]+".tar.gz"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	sync()
	assertRequests(2, 1)
	if _, err := f.source.Store.Get(first); err != nil {
		t.Fatal("corrupt artifact was not recovered", err)
	}

	badWatermark := meta
	badWatermark.AppsGeneration--
	raw, err := json.Marshal(badWatermark)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.source.Store.Directory, "enrollment.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	sync()
	assertRequests(3, 1)

	meta.Generation++
	f.set(t, files, meta)
	sync()
	assertRequests(4, 2)
	if f.kube.last.Digest == first {
		t.Fatal("changed bundle was not published")
	}
	f.mu.Lock()
	f.checkInReply = `{"config":{"http_status":503,"code":"database_unavailable"}}`
	f.mu.Unlock()
	if err := f.source.Sync(ctx); transport.ErrorCode(err) != "database_unavailable" {
		t.Fatalf("explicit API refusal was lost: %v", err)
	}
	assertRequests(4, 3)
	sync()
	assertRequests(5, 3)
	for i, reply := range []string{"invalid check-in response", strings.Repeat("x", 16385)} {
		f.mu.Lock()
		f.checkInReply = reply
		f.mu.Unlock()
		sync()
		assertRequests(6+i, 4+i)
		if f.source.deliveryFailure.Load() {
			t.Fatal("successful GET fallback marked configuration delivery failed")
		}
	}
	f.mu.Lock()
	f.status = http.StatusServiceUnavailable
	f.mu.Unlock()
	if err := f.source.Sync(ctx); !transport.IsStatus(err, http.StatusServiceUnavailable) || !f.source.deliveryFailure.Load() {
		t.Fatalf("failed GET fallback was not reported: %v", err)
	}
	assertRequests(8, 6)
}

func TestTerminalSelectionIsGatedAndNeverRepublishesRetainedWorkload(t *testing.T) {
	f := newFixture(t)
	m := f.meta
	m.Terminal = true
	m.BundleFormat = contract.BundleFormat
	p := appbundle.Unavailable()
	m.AppsPayloadDigest = p.Digest()
	files := map[string][]byte{"kustomization.yaml": []byte("resources: []\n"), "node.txt": []byte("retained")}
	for name, b := range p.Files {
		files[name] = b
	}
	final := m
	final.TerminalCleanup = true
	files["terminal-cleanup/kustomization.yaml"] = []byte("resources: []\n")
	files["terminal-cleanup/runtime.json"], _ = json.Marshal(final)
	for name, b := range p.Files {
		files["terminal-cleanup/"+name] = b
	}
	f.set(t, files, m)
	original := artifact.Digest(f.data)
	if err := f.source.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.kube.last.Digest != original {
		t.Fatal("cleanup bypassed backend app receipt gate")
	}
	f.mu.Lock()
	f.cleanupReady = true
	f.mu.Unlock()
	if err := f.source.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	cleanup := f.kube.last.Digest
	if cleanup == original {
		t.Fatal("did not select central cleanup phase")
	}
	raw, _ := f.source.Store.Get(cleanup)
	selected, _ := artifact.Read(raw)
	if selected["node.txt"] != nil {
		t.Fatal("Node retained after cleanup gate")
	}
	f.mu.Lock()
	f.cleanupReady = false
	f.mu.Unlock()
	if err := f.source.Sync(t.Context()); err != nil || f.kube.last.Digest != cleanup {
		t.Fatal("terminal phase rolled back", err)
	}
}
func (f *sourceFixture) set(t *testing.T, files map[string][]byte, m contract.Metadata) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(m)
	files["runtime.json"] = b
	data, err := artifact.Pack(files)
	if err != nil {
		t.Fatal(err)
	}
	f.data = data
	f.meta = m
	f.status = 200
}
func (f *sourceFixture) lastReport() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reports[len(f.reports)-1]
}
func TestSourcePreservesArtifactAndIsolatesInvalidAppInput(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.source.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	first := f.kube.last.Digest
	observed := f.source.reporting.Load().DownloadedAt
	if err := f.source.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if !f.source.reporting.Load().DownloadedAt.Equal(observed) {
		t.Fatal("unchanged validated download renewed original observation")
	}
	f.mu.Lock()
	f.status = 503
	f.mu.Unlock()
	if err := f.source.Sync(ctx); err == nil || f.kube.last.Digest != first || f.kube.ready {
		t.Fatal("fetch failure changed artifact")
	}
	if _, err := f.source.Store.Get(first); err != nil {
		t.Fatal("last artifact unavailable", err)
	}
	m := f.meta
	m.Generation = 2
	m.BundleFormat = contract.BundleFormat
	m.AppsGeneration = 7
	m.AppsDigest = "sha256:" + strings.Repeat("f", 64)
	f.set(t, map[string][]byte{"kustomization.yaml": []byte("resources: []\n"), "orchestrator.yaml": []byte("management repair")}, m)
	if err := f.source.Sync(ctx); err != nil {
		t.Fatal("app input blocked management", err)
	}
	if err := f.source.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if f.kube.last.Digest == first || !f.kube.ready || f.lastReport()["apps_error"] == "" {
		t.Fatal("missing management repair/app diagnostic")
	}
	b, _ := os.ReadFile(filepath.Join(f.source.Store.Directory, "enrollment.json"))
	watermark, err := transport.ReadMetadata(b)
	if err != nil || watermark.Generation != 2 || watermark.AppsGeneration != 0 {
		t.Fatal("bad app advanced watermark", watermark, err)
	}
	set := testutil.Assignment(t)
	p, err := appbundle.Render(set, appbundle.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m.Generation = 3
	m.AppsGeneration = set.Generation
	m.AppsDigest = p.Index.IntentDigest
	m.AppsPayloadDigest = p.Digest()
	files := map[string][]byte{"kustomization.yaml": []byte("resources: []\n")}
	for name, b := range p.Files {
		files[name] = b
	}
	f.set(t, files, m)
	if err = f.source.Sync(ctx); err != nil {
		t.Fatal("invalid predecessor fenced valid app generation", err)
	}
	if !f.source.reporting.Load().DownloadedAt.After(observed) {
		t.Fatal("changed artifact kept predecessor download time")
	}
	// A restarted adapter retains both terminal and generation fences.
	m.Generation = 1
	f.set(t, files, m)
	restarted := Source{Control: f.source.Control, Kube: f.source.Kube, Store: f.source.Store, ArtifactURL: f.source.ArtifactURL, IdentityFile: f.source.IdentityFile}
	if err = restarted.Sync(ctx); err == nil {
		t.Fatal("accepted older generation after restart")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestAppOnlyApplicationReportsActualAppliedArchive(t *testing.T) {
	f := newFixture(t)
	set := testutil.Assignment(t)
	cache := func(generation int64, node string) (contract.Metadata, string) {
		set.Generation = generation
		p, err := appbundle.Render(set, appbundle.Options{})
		if err != nil {
			t.Fatal(err)
		}
		m := f.meta
		m.BundleFormat = contract.BundleFormat
		m.AppsGeneration = generation
		m.AppsDigest = p.Index.IntentDigest
		m.AppsPayloadDigest = p.Digest()
		files := map[string][]byte{"kustomization.yaml": []byte("resources:\n- management\n"), "system/node/orchestrator.yaml": []byte(node)}
		for name, b := range p.Files {
			files[name] = b
		}
		return m, cacheBundle(t, f.source.Store, m, files)
	}
	_, old := cache(1, "same node")
	m, current := cache(2, "same node")
	if !f.source.componentUnchanged("livepeer-node", old, current) {
		t.Fatal("did not isolate app-only payload change")
	}
	f.kube.reply = func(path string) any {
		if strings.HasPrefix(path, fluxPath) {
			return map[string]any{"metadata": map[string]any{"generation": 1}, "status": map[string]any{"observedGeneration": 1, "lastAppliedRevision": old, "conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}
		}
		if strings.Contains(path, "/deployments/orchestrator") {
			return map[string]any{"metadata": map[string]any{"generation": 1}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"uid": "node-pod", "annotations": map[string]any{"livepeer.io/config-sha256": m.ConfigDigest}}}}, "status": map[string]any{"observedGeneration": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}}
		}
		if strings.Contains(path, "/pods?") {
			return map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"uid": "node-pod", "annotations": map[string]any{"livepeer.io/config-sha256": m.ConfigDigest}}, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}}}}
		}
		return nil
	}
	f.source.Control.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Hostname() == "orchestrator.livepeer.svc.cluster.local" {
			body := "ok"
			if r.URL.Path == "/discovery" {
				body = `[{"address":"https://machine.example"}]`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	if err := f.source.report(context.Background(), &delivery{Metadata: m, Digest: current}); err != nil {
		t.Fatal(err)
	}
	report := f.lastReport()
	if report["ready"] != true || report["bundle_sha256"] != old[7:] {
		t.Fatal("invented applied archive", report)
	}
	// A failed render can retain the same app generation while metadata changes.
	// Failed publication must not revoke readiness of verified identical management.
	data, err := f.source.Store.Get(old)
	if err != nil {
		t.Fatal(err)
	}
	files, err := artifact.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := transport.ReadMetadata(files["runtime.json"])
	if err != nil {
		t.Fatal(err)
	}
	f.set(t, files, retained)
	if err := f.source.Sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	retained.AppsError, retained.RequestedAppsGeneration = "generation_failed", 2
	f.set(t, files, retained)
	f.kube.publishErr = errors.New("publication_failed")
	if err := f.source.Sync(t.Context()); err == nil {
		t.Fatal("fixture publication succeeded")
	}
	if err := f.source.Report(t.Context()); err != nil {
		t.Fatal(err)
	}
	if report := f.lastReport(); report["ready"] != true || report["bundle_sha256"] != old[7:] || report["delivery_reason"] != "fetch_or_publication_failed" || report["apps_error"] != "generation_failed" {
		t.Fatal("retained app input suppressed management reporting", report)
	}
	f.kube.publishErr = nil
	_, changed := cache(3, "changed node")
	if f.source.componentUnchanged("livepeer-node", old, changed) {
		t.Fatal("ignored infrastructure change")
	}
	os.WriteFile(filepath.Join(f.source.Store.Directory, old[7:]+".tar.gz"), []byte("corrupt"), 0600)
	if err := f.source.report(context.Background(), &delivery{Metadata: m, Digest: current}); err != nil {
		t.Fatal(err)
	}
	if f.lastReport()["ready"] != false {
		t.Fatal("trusted corrupt cache")
	}
}

func TestComponentComparisonCannotBorrowCrossEnrollmentOrCorruptEvidence(t *testing.T) {
	s := &Source{Store: artifact.Store{Directory: t.TempDir()}}
	cache := func(nodeID, node, connector string) string {
		m := contract.Metadata{Onchain: onchain.Offchain(), NodeID: nodeID, CredentialVersion: 1, Generation: 1, BundleFormat: contract.BundleFormat}
		return cacheBundle(t, s.Store, m, map[string][]byte{"system/node/kustomization.yaml": []byte(node), "system/connector/kustomization.yaml": []byte(connector)})
	}
	old := cache(strings.Repeat("a", 26), "same node", "old connector")
	current := cache(strings.Repeat("a", 26), "same node", "broken connector")
	if !s.componentUnchanged("livepeer-node", old, current) || s.componentUnchanged("livepeer-connector", old, current) {
		t.Fatal("component evidence coupled")
	}
	if s.componentUnchanged("livepeer-node", old, cache(strings.Repeat("b", 26), "same node", "old connector")) {
		t.Fatal("borrowed old enrollment proof")
	}
	os.WriteFile(filepath.Join(s.Store.Directory, old[7:]+".tar.gz"), []byte("corrupt"), 0600)
	if s.componentUnchanged("livepeer-node", old, current) {
		t.Fatal("trusted corrupt archive")
	}
}

func TestAppValidationFailureRemainsReportableWithoutPayloadExcerpt(t *testing.T) {
	f := newFixture(t)
	if err := f.source.report(t.Context(), &delivery{Metadata: f.meta, AppError: "payload excerpt credential-sentinel"}); err != nil {
		t.Fatal(err)
	}
	report := f.lastReport()
	if report["apps_error"] != "invalid_app_payload" {
		t.Fatal("raw validation error crossed status wire", report)
	}
}

func TestSoftwareObservations(t *testing.T) {
	f := newFixture(t)
	oldVersion, oldCommit := Version, Commit
	Version, Commit = "v1", "abcdef123"
	t.Cleanup(func() { Version, Commit = oldVersion, oldCommit })
	node := `{"metadata":{"uid":"pod","labels":{"app":"orchestrator"}},"spec":{"nodeName":"host","containers":[{"name":"orchestrator","image":"desired:unobserved"}]},"status":{"podIP":"10.42.0.2","containerStatuses":[{"name":"orchestrator","containerID":"containerd://old","imageID":"containerd://sha256:actual","state":{"running":{}}}]}}`
	reads, restart := 0, false
	f.kube.reply = func(path string) any {
		pod := node
		if !strings.Contains(path, "/livepeer/pods?") {
			labels := `"app":"source-controller"`
			if strings.Contains(path, "/kube-system/") {
				labels = `"k8s-app":"kube-dns"`
			}
			if strings.Contains(path, "/system-upgrade/") {
				labels = `"upgrade.cattle.io/plan":"livepeer-k3s"`
				pod = strings.Replace(pod, `"containerStatuses":`, `"initContainerStatuses":[{"name":"drain","containerID":"containerd://drain","imageID":"containerd://sha256:drain","state":{"running":{}}}],"containerStatuses":`, 1)
			}
			pod = strings.Replace(pod, `"app":"orchestrator"`, labels, 1)
		}
		if strings.Contains(path, "labelSelector=") {
			reads++
			if restart && reads%2 == 0 {
				pod = strings.ReplaceAll(pod, "containerd://old", "containerd://new")
			}
		}
		return json.RawMessage(`{"items":[` + pod + `]}`)
	}
	f.source.Control.Client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "10.42.0.2:8936" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected build probe", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("# TYPE livepeer_build_info gauge\nlivepeer_build_info{component=\"orchestrator\",version=\"v1\",revision=\"abcdef123\"} 1\n"))}, nil
	})
	installed := installedRecord{RecordedAt: time.Now().Add(-24 * time.Hour).UTC(), FluxCLI: "v2.7.0", GVisor: "release-observed"}
	f.source.InstalledSoftwareFile = filepath.Join(t.TempDir(), "software.json")
	b, _ := json.Marshal(installed)
	if err := os.WriteFile(f.source.InstalledSoftwareFile, b, 0600); err != nil {
		t.Fatal(err)
	}
	find := func(o []contract.SoftwareIdentity, name string) *contract.SoftwareIdentity {
		for _, i := range o {
			if i.Component == name {
				return &i
			}
		}
		return nil
	}
	o := f.source.software(t.Context(), "host")
	nodeSoftware := find(o, "livepeer-node")
	gvisor := find(o, "gvisor")
	if nodeSoftware == nil || nodeSoftware.Commit != "abcdef123" ||
		gvisor == nil || gvisor.Scope != "installed" || !gvisor.RecordedAt.Equal(installed.RecordedAt) ||
		find(o, "host-components-missing") == nil {
		t.Fatalf("lost observations: %+v", o)
	}
	if c := find(o, "livepeer/orchestrator/orchestrator"); c == nil || c.ImageID != "containerd://sha256:actual" || find(o, "kube-system/coredns/orchestrator") == nil || find(o, "system-upgrade/livepeer-k3s-upgrade/drain") == nil {
		t.Fatal("invented image identity")
	}
	restart = true
	reads = 0
	o = f.source.software(t.Context(), "host")
	if find(o, "livepeer-node") != nil || find(o, "gvisor") == nil {
		t.Fatal("restart contaminated independent observations")
	}
	restart = false
	if err := os.Remove(f.source.InstalledSoftwareFile); err != nil {
		t.Fatal(err)
	}
	o = f.source.software(t.Context(), "host")
	if find(o, "gvisor") != nil || find(o, "livepeer-node") == nil {
		t.Fatal("missing installation record contaminated live observations")
	}
}

func TestHostReleaseReportsRepairAfterConfirmedDrift(t *testing.T) {
	dir := t.TempDir()
	source := Source{InstalledSoftwareFile: filepath.Join(dir, "software.json")}
	release := strings.Repeat("a", 64)
	recorded := time.Now().Add(-time.Hour).UTC()
	receipt := map[string]any{"release": release, "recorded_at": recorded, "flux_cli": "v2.10.0", "gvisor": "release-installed"}
	writeReceipt := func() {
		t.Helper()
		b, _ := json.Marshal(receipt)
		if err := os.WriteFile(filepath.Join(dir, "host-release.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeReceipt()
	probed := recorded.Add(time.Minute)
	for _, tc := range []struct {
		installed installedRecord
		component string
	}{
		{installedRecord{RecordedAt: probed}, "host-components"},
		{installedRecord{RecordedAt: recorded.Add(-time.Second), GVisor: "older-probe"}, "host-components"},
		{installedRecord{RecordedAt: probed, GVisor: "different-release"}, "host-components-repair"},
	} {
		got := source.hostRelease(tc.installed)
		if got == nil || got.Component != tc.component || got.Version != release || !got.RecordedAt.Equal(recorded) {
			t.Fatalf("unexpected receipt for %+v: %+v", tc.installed, got)
		}
	}
	receipt["invalidated"] = true
	writeReceipt()
	if got := source.hostRelease(installedRecord{}); got == nil || got.Component != "host-components-repair" {
		t.Fatalf("manual repair did not invalidate the receipt: %+v", got)
	}
	receipt["invalidated"] = false
	for _, invalid := range []any{"invalid", time.Time{}, time.Now().Add(time.Hour)} {
		receipt["recorded_at"] = invalid
		writeReceipt()
		if got := source.hostRelease(installedRecord{}); got == nil || got.Component != "host-components-missing" {
			t.Fatalf("unusable timestamp %v did not request receipt recovery: %+v", invalid, got)
		}
	}
}

func TestHostFeaturesGateTelemetryObservationAndCleanup(t *testing.T) {
	f := newFixture(t)
	f.source.HostFeaturesFile = filepath.Join(t.TempDir(), "host-features.json")
	var paths []string
	f.kube.reply = func(path string) any {
		paths = append(paths, path)
		if strings.Contains(path, "/pods?") {
			return json.RawMessage(`{"items":[]}`)
		}
		return nil
	}
	telemetryRead := func() bool {
		paths = nil
		f.source.gc(t.Context(), "sha256:"+strings.Repeat("a", 64))
		return slices.Contains(paths, fluxPath+"livepeer-telemetry")
	}
	feature := func(o []contract.SoftwareIdentity) *contract.SoftwareIdentity {
		for _, i := range o {
			if i.Component == "host-telemetry" {
				return &i
			}
		}
		return nil
	}
	if telemetryRead() || feature(f.source.software(t.Context(), "host")) != nil {
		t.Fatal("host without the recorded feature used telemetry RBAC")
	}
	recorded := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for _, invalid := range []string{`{}`, `{"recorded_at":"` + recorded.Format(time.RFC3339) + `","features":{"Telemetry":1}}`,
		`{"recorded_at":"` + recorded.Format(time.RFC3339) + `","features":{"telemetry":0}}`, `{"recorded_at":"2999-01-01T00:00:00Z","features":{"telemetry":1}}`} {
		if err := os.WriteFile(f.source.HostFeaturesFile, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if telemetryRead() || feature(f.source.software(t.Context(), "host")) != nil {
			t.Fatal("invalid host feature record accepted", invalid)
		}
	}
	if err := os.WriteFile(f.source.HostFeaturesFile, []byte(`{"recorded_at":"`+recorded.Format(time.RFC3339)+`","features":{"telemetry":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !telemetryRead() {
		t.Fatal("telemetry inputs unpinned on a capable host")
	}
	if i := feature(f.source.software(t.Context(), "host")); i == nil || i.Scope != "installed" || i.Version != "1" || !i.RecordedAt.Equal(recorded) {
		t.Fatalf("host feature observation: %+v", i)
	}
}

func TestGPUInventoryIsReportedOnlyToAPIsThatAcceptIt(t *testing.T) {
	f := newFixture(t)
	sys := t.TempDir()
	device := filepath.Join(sys, "bus", "pci", "devices", "0000:41:00.0")
	for name, value := range map[string]string{"vendor": "0x10de", "class": "0x030200", "device": "0x2330"} {
		if err := os.MkdirAll(device, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(device, name), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.source.GPUs.Sys, f.source.GPUs.Proc = sys, t.TempDir()
	if err := f.source.report(t.Context(), &delivery{Metadata: f.meta}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.lastReport()["gpus"]; ok {
		t.Fatal("GPU inventory sent to an API that rejects unknown fields")
	}
	meta := f.meta
	meta.MachineGPUs = true
	if err := f.source.report(t.Context(), &delivery{Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(f.lastReport()["gpus"])
	var gpus contract.GPUs
	if err := json.Unmarshal(b, &gpus); err != nil || len(gpus.Devices) != 1 || gpus.Devices[0].DeviceID != "2330" || gpus.Devices[0].KernelDriver != "" || gpus.Error != "" {
		t.Fatalf("GPU inventory: %s", b)
	}
	// Loading the driver shows up in the next report.
	if err := os.Symlink("../../../bus/pci/drivers/nvidia", filepath.Join(device, "driver")); err != nil {
		t.Fatal(err)
	}
	version := filepath.Join(sys, "module", "nvidia", "version")
	if err := os.MkdirAll(filepath.Dir(version), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(version, []byte("550.54.15\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.source.report(t.Context(), &delivery{Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(f.lastReport()["gpus"])
	gpus = contract.GPUs{}
	if err := json.Unmarshal(b, &gpus); err != nil || gpus.DriverVersion != "550.54.15" || len(gpus.Devices) != 1 || gpus.Devices[0].KernelDriver != "nvidia" {
		t.Fatalf("driver change not reported: %s", b)
	}
}

func TestGPUSupportIsReportedOnlyToAPIsThatAcceptIt(t *testing.T) {
	f := newFixture(t)
	f.source.GPUSupportFile = filepath.Join(t.TempDir(), "gpu.json")
	allocatable := "1"
	// rewrite, when set, is written to gpu.json while the report lists Pods.
	rewrite := ""
	f.kube.reply = func(path string) any {
		if rewrite != "" && strings.Contains(path, "/pods?") {
			if err := os.WriteFile(f.source.GPUSupportFile, []byte(rewrite), 0o644); err != nil {
				t.Error(err)
			}
			rewrite = ""
		}
		switch {
		case strings.HasPrefix(path, "/api/v1/nodes?labelSelector="):
			if path != "/api/v1/nodes?labelSelector="+url.QueryEscape("livepeer.io/node-id="+f.meta.NodeID) {
				t.Error("another node read", path)
			}
			status := map[string]any{"allocatable": map[string]string{"cpu": "4"}}
			if allocatable != "" {
				status["allocatable"] = map[string]string{"cpu": "4", "nvidia.com/gpu": allocatable}
			}
			return map[string]any{"items": []any{map[string]any{"status": status}}}
		case strings.Contains(path, "/pods?"):
			return json.RawMessage(`{"items":[]}`)
		}
		return nil
	}
	report := func(meta contract.Metadata) (contract.GPUSupport, bool) {
		t.Helper()
		if err := f.source.report(t.Context(), &delivery{Metadata: meta}); err != nil {
			t.Fatal(err)
		}
		raw, ok := f.lastReport()["gpu_support"]
		var g contract.GPUSupport
		if ok {
			b, _ := json.Marshal(raw)
			if err := json.Unmarshal(b, &g); err != nil {
				t.Fatal(err)
			}
		}
		return g, ok
	}
	// As bootstrap writes it.
	recorded := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	record := `{"recorded_at":"` + recorded + `","state":"offered","smoke":"passed","smoke_at":"2026-12-22T11:07:07Z"}`
	if err := os.WriteFile(f.source.GPUSupportFile, []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := report(f.meta); ok {
		t.Fatal("GPU support sent to an API that rejects unknown fields")
	}
	meta := f.meta
	meta.MachineGPUSupport = true
	g, ok := report(meta)
	if !ok || g.State != contract.GPUSupportOffered || g.Smoke != "passed" || g.SmokeAt == nil || !g.SmokeAt.Equal(time.Date(2026, 12, 22, 11, 7, 7, 0, time.UTC)) ||
		g.Allocatable == nil || *g.Allocatable != 1 {
		t.Fatalf("GPU support: %+v", g)
	}
	// A bootstrap write while the report reads the host features leaves the
	// record out of that report; the next one has it.
	rewrite = `{"recorded_at":"` + recorded + `","state":"withdrawn","reason":"smoke_failed"}`
	if _, ok := report(meta); ok {
		t.Fatal("GPU support changed during the report was sent")
	}
	if g, ok := report(meta); !ok || g.State != contract.GPUSupportWithdrawn {
		t.Fatalf("next report: %+v", g)
	}
	if err := os.WriteFile(f.source.GPUSupportFile, []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	// No GPU registered is zero; an unreadable node is unknown.
	allocatable = ""
	if g, _ := report(meta); g.Allocatable == nil || *g.Allocatable != 0 {
		t.Fatalf("no registered GPU: %+v", g)
	}
	allocatable = "lots"
	if g, ok := report(meta); !ok || g.Allocatable != nil {
		t.Fatalf("unreadable allocatable: %+v", g)
	}
	allocatable = "1"
	// A host with GPU support off has nothing to allocate; its node is not read.
	nodeReads := 0
	reply := f.kube.reply
	f.kube.reply = func(path string) any {
		if strings.HasPrefix(path, "/api/v1/nodes?") {
			nodeReads++
		}
		return reply(path)
	}
	if err := os.WriteFile(f.source.GPUSupportFile, []byte(`{"recorded_at":"`+recorded+`","state":"off"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if g, ok := report(meta); !ok || g.State != contract.GPUSupportOff || g.Allocatable != nil || nodeReads != 0 {
		t.Fatalf("GPU support off: %+v, %d node reads", g, nodeReads)
	}
	// A report that reads the node for a K3s upgrade reads it once.
	if err := os.WriteFile(f.source.GPUSupportFile, []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
	upgrading := meta
	upgrading.UpgradeVersion = "v1.37.4+k3s1"
	if g, _ := report(upgrading); g.Allocatable == nil || *g.Allocatable != 1 || nodeReads != 1 {
		t.Fatalf("node read twice: %+v, %d node reads", g, nodeReads)
	}
	// When that read fails, the count is unknown, not read again.
	counting := f.kube.reply
	f.kube.reply = func(path string) any {
		if strings.HasPrefix(path, "/api/v1/nodes?") {
			nodeReads++
			return json.RawMessage(`{"items":[]}`)
		}
		return reply(path)
	}
	nodeReads = 0
	if g, ok := report(upgrading); !ok || g.State != contract.GPUSupportOffered || g.Allocatable != nil || nodeReads != 1 {
		t.Fatalf("failed upgrade node read: %+v, %d node reads", g, nodeReads)
	}
	f.kube.reply = counting
	// A missing, future, unknown or inconsistent record is not reported.
	for _, invalid := range []string{`{}`, `{"recorded_at":"2999-01-01T00:00:00Z","state":"offered"}`,
		`{"recorded_at":"` + recorded + `","state":"on"}`, `{"recorded_at":"` + recorded + `","state":"withdrawn"}`,
		`{"recorded_at":"` + recorded + `","state":"offered","smoke":"passed"}`, `not json`} {
		if err := os.WriteFile(f.source.GPUSupportFile, []byte(invalid), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, ok := report(meta); ok {
			t.Fatal("invalid GPU support reported", invalid)
		}
	}
	if err := os.Remove(f.source.GPUSupportFile); err != nil {
		t.Fatal(err)
	}
	if _, ok := report(meta); ok {
		t.Fatal("GPU support reported without a record")
	}
}
