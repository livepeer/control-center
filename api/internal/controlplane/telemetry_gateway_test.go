package controlplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	gatewayClient  = "5d1f3b1e-7a0c-4d55-9a57-2f6c1b0e9a11"
	gatewayAPIJob  = "controlcenter-api"
	gatewaySecrets = "secrets-host"
)

// gatewayUpstream stands where a store stands for vmauth and passes every
// request on to the real store, keeping a note of each one. The test reads the
// notes to know what vmauth let through and with which arguments.
type gatewayUpstream struct {
	mu       sync.Mutex
	requests []string
	filtered int
}

func (u *gatewayUpstream) front(t *testing.T, store string) string {
	target, err := url.Parse(store)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.requests = append(u.requests, r.Method+" "+r.URL.Path)
		// vmauth puts the filter it enforces in the URL, whatever the reader sent.
		if filters := r.URL.Query()["extra_filters"]; len(filters) > 0 && strings.TrimSpace(strings.Join(filters, "")) != "" {
			u.filtered++
		}
		u.mu.Unlock()
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func (u *gatewayUpstream) seen() (requests []string, filtered int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.requests...), u.filtered
}

// TestReadGatewayShowsEachReaderTheirOwnData runs deploy/vmauth.yaml on the
// pinned vmauth, in front of the pinned stores, with tokens signed the way
// Auth signs them. It checks what each kind of token can read on every
// endpoint the file allows, that a reader's own arguments cannot widen that,
// and that no other request ever reaches a store.
func TestReadGatewayShowsEachReaderTheirOwnData(t *testing.T) {
	vmauth, vmBinary, vlBinary := os.Getenv("VMAUTH_BINARY"), os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmauth == "" || vmBinary == "" || vlBinary == "" {
		t.Skip("set VMAUTH_BINARY, VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned v1.158.0, v1.158.0 and v1.55.0 releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)
	at := strconv.FormatInt(now.Unix(), 10)
	start := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)

	markers := seedReaderStores(t, metricsURL, logsURL, now)

	auth := newReaderIssuer(t, nil)
	issuer, key := auth.url, auth.key
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// token is a session as Auth issues it to an app, with the claims the
	// console adds; change adjusts it for one case.
	token := func(metricsFilter, logsFilter string, signer *ecdsa.PrivateKey, change func(jwt.MapClaims)) string {
		claims := jwt.MapClaims{"iss": issuer, "aud": "authenticated", "role": "authenticated", "sub": ownerA, "client_id": gatewayClient,
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
			"vm_access": map[string]any{"metrics_extra_filters": []string{metricsFilter}, "logs_extra_filters": []string{logsFilter}}}
		if change != nil {
			change(claims)
		}
		return auth.sign(t, signer, claims)
	}
	// These are the filters lpcc.app_session_claims writes.
	member := func(orchestrators ...string) string {
		return token(`{orchestrator=~"`+strings.Join(orchestrators, "|")+`"}`, `orchestrator:in("`+strings.Join(orchestrators, `","`)+`")`, key, nil)
	}
	ofA, ofBoth := member(orchA), member(orchA, orchB)
	ofNone := token(`{orchestrator="-"}`, `orchestrator:="-"`, key, nil)
	everything := func(signer *ecdsa.PrivateKey, change func(jwt.MapClaims)) string {
		return token(`{__name__!=""}`, "*", signer, change)
	}
	administrator := everything(key, nil)

	upstream := &gatewayUpstream{}
	gateway := startReadGateway(t, vmauth, map[string]string{"TELEMETRY_TOKEN_ISSUER": issuer, "GRAFANA_OAUTH_CLIENT_ID": gatewayClient, "ASSISTANT_TELEMETRY_ISSUER": "http://127.0.0.1:1",
		"TELEMETRY_METRICS_URL": upstream.front(t, metricsURL), "TELEMETRY_LOGS_URL": upstream.front(t, logsURL)})

	// read sends one request and reports its status and, for an answer with
	// data, whose data the body shows.
	read := func(session, method, path string, args url.Values) (int, string) {
		t.Helper()
		var req *http.Request
		if method == http.MethodPost {
			req, _ = http.NewRequest(method, gateway+path, strings.NewReader(args.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			req, _ = http.NewRequest(method, gateway+path+"?"+args.Encode(), nil)
		}
		if session != "" {
			req.Header.Set("Authorization", "Bearer "+session)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode/100 != 2 {
			// A refusal may quote the request back; it holds no stored data.
			return resp.StatusCode, ""
		}
		var shown []string
		for name, marks := range markers {
			for _, mark := range marks {
				if strings.Contains(string(body), mark) {
					shown = append(shown, name)
					break
				}
			}
		}
		sort.Strings(shown)
		return resp.StatusCode, strings.Join(shown, "+")
	}
	// The keys are fetched when vmauth starts; wait until a good token works.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if status, _ := read(administrator, "GET", "/metrics/api/v1/labels", nil); status == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the gateway never accepted a valid token")
		}
	}

	type endpoint struct {
		path string
		args url.Values
	}
	span := func(extra url.Values) url.Values {
		args := url.Values{"start": {start}, "end": {at}}
		for name, values := range extra {
			args[name] = values
		}
		return args
	}
	// Every endpoint deploy/vmauth.yaml allows, with arguments that make its
	// answer show whose data it holds.
	metrics := []endpoint{
		{"/metrics/api/v1/query", url.Values{"query": {"last_over_time(up[10m])"}, "time": {at}}},
		{"/metrics/api/v1/query_range", span(url.Values{"query": {"last_over_time(up[10m])"}, "step": {"60"}})},
		{"/metrics/api/v1/series", span(url.Values{"match[]": {"up"}})},
		{"/metrics/api/v1/series", span(url.Values{"match[]": {`{__name__!=""}`}})},
		{"/metrics/api/v1/labels", span(nil)},
	}
	// The API's own series has no orchestrator label, so this one never shows it.
	orchestratorValues := endpoint{"/metrics/api/v1/label/orchestrator/values", span(nil)}
	logs := []endpoint{
		{"/logs/select/logsql/query", span(url.Values{"query": {"*"}})},
		{"/logs/select/logsql/hits", span(url.Values{"query": {"*"}, "field": {"orchestrator"}, "step": {"1h"}})},
		// Fields with one value everywhere are left out unless asked for, and one orchestrator's logs are all alike here.
		{"/logs/select/logsql/facets", span(url.Values{"query": {"*"}, "keep_const_fields": {"1"}})},
		{"/logs/select/logsql/stats_query", url.Values{"query": {"* | stats by (orchestrator) count() lines"}, "time": {at}}},
		{"/logs/select/logsql/stats_query_range", span(url.Values{"query": {"* | stats by (orchestrator) count() lines"}, "step": {"1h"}})},
		{"/logs/select/logsql/streams", span(url.Values{"query": {"*"}})},
		{"/logs/select/logsql/stream_ids", span(url.Values{"query": {"*"}})},
		{"/logs/select/logsql/stream_field_names", span(url.Values{"query": {"*"}})},
		{"/logs/select/logsql/stream_field_values", span(url.Values{"query": {"*"}, "field": {"node_id"}})},
		{"/logs/select/logsql/field_names", span(url.Values{"query": {"*"}})},
		{"/logs/select/logsql/field_values", span(url.Values{"query": {"*"}, "field": {"orchestrator"}})},
	}
	methods := []string{"GET", "POST"}

	// What each kind of token shows, sent as Grafana sends it (POST) and as a
	// browser would (GET).
	for _, c := range []struct {
		name, session     string
		inMetrics, inLogs string
	}{
		{"a member of one orchestrator", ofA, "A", "A"},
		{"a member of both", ofBoth, "A+B", "A+B"},
		{"a member of none", ofNone, "", ""},
		{"an administrator", administrator, "A+B+api+secrets", "A+B+secrets"},
	} {
		for _, method := range methods {
			for _, e := range metrics {
				if status, got := read(c.session, method, e.path, e.args); status != 200 || got != c.inMetrics {
					t.Fatalf("%s, %s %s: status %d, shows %q, want %q", c.name, method, e.path, status, got, c.inMetrics)
				}
			}
			for _, e := range append([]endpoint{orchestratorValues}, logs...) {
				if status, got := read(c.session, method, e.path, e.args); status != 200 || got != c.inLogs {
					t.Fatalf("%s, %s %s: status %d, shows %q, want %q", c.name, method, e.path, status, got, c.inLogs)
				}
			}
		}
	}

	// A reader's own arguments never show another orchestrator's data.
	theirMetrics, theirLogs := `{orchestrator="`+orchB+`"}`, "orchestrator:="+strconv.Quote(orchB)
	with := func(base, added url.Values) url.Values {
		args := url.Values{}
		for name, values := range base {
			args[name] = values
		}
		for name, values := range added {
			args[name] = values
		}
		return args
	}
	for _, method := range methods {
		for _, e := range append([]endpoint{orchestratorValues}, metrics...) {
			for _, added := range []url.Values{
				{"extra_filters": {theirMetrics}}, {"extra_filters[]": {theirMetrics}}, {"extra_label": {"orchestrator=" + orchB}},
				{"extra_filters": {`{__name__!=""}`}}, {"extra_filters[]": {`{orchestrator=~".+"}`}}, {"match[]": {theirMetrics}},
			} {
				if _, got := read(ofA, method, e.path, with(e.args, added)); strings.Trim(got, "A") != "" {
					t.Fatalf("metrics: %s %s with %v shows %q", method, e.path, added, got)
				}
			}
		}
		for _, e := range logs {
			for _, added := range []url.Values{
				{"extra_filters": {theirLogs}}, {"extra_filters": {"*"}}, {"extra_stream_filters": {`{node_id="node-of-` + orchB + `"}`}},
				{"query": {theirLogs}}, {"query": {"* | union (" + theirLogs + ")"}}, {"query": {"orchestrator:in(" + theirLogs + " | fields orchestrator)"}},
			} {
				if _, got := read(ofA, method, e.path, with(e.args, added)); strings.Trim(got, "A") != "" {
					t.Fatalf("logs: %s %s with %v shows %q", method, e.path, added, got)
				}
			}
		}
	}
	// Everything that has reached a store so far came with a filter.
	if requests, filtered := upstream.seen(); len(requests) == 0 || filtered != len(requests) {
		t.Fatalf("%d of %d requests reached a store without a filter", len(requests)-filtered, len(requests))
	}

	// refused sends a request that must go no further than vmauth.
	refused := func(what, session, method, path string, args url.Values) {
		t.Helper()
		before, _ := upstream.seen()
		status, _ := read(session, method, path, args)
		if after, _ := upstream.seen(); len(after) != len(before) {
			t.Fatalf("%s: %s %s reached a store as %q", what, method, path, after[len(after)-1])
		}
		if status/100 == 2 {
			t.Fatalf("%s: %s %s answered %d", what, method, path, status)
		}
	}

	// Tokens that must not be accepted at all.
	for name, session := range map[string]string{
		"no token":                      "",
		"not a token":                   "session-a",
		"signed by another key":         everything(otherKey, nil),
		"expired":                       everything(key, func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Minute).Unix() }),
		"from another issuer":           everything(key, func(c jwt.MapClaims) { c["iss"] = "https://elsewhere.example/auth/v1" }),
		"the console's own session":     everything(key, func(c jwt.MapClaims) { delete(c, "client_id") }),
		"issued to another app":         everything(key, func(c jwt.MapClaims) { c["client_id"] = "0b1c2d3e-0000-4000-8000-000000000000" }),
		"an app whose ID only contains": everything(key, func(c jwt.MapClaims) { c["client_id"] = "x" + gatewayClient + "x" }),
		"without filters":               everything(key, func(c jwt.MapClaims) { delete(c, "vm_access") }),
		"with an empty filter object":   everything(key, func(c jwt.MapClaims) { c["vm_access"] = map[string]any{} }),
		"with empty filter lists": everything(key, func(c jwt.MapClaims) {
			c["vm_access"] = map[string]any{"metrics_extra_filters": []string{}, "logs_extra_filters": []string{}}
		}),
		"with empty filters":         token("", "", key, nil),
		"with only a metrics filter": everything(key, func(c jwt.MapClaims) { delete(c["vm_access"].(map[string]any), "logs_extra_filters") }),
		"with only a logs filter":    everything(key, func(c jwt.MapClaims) { delete(c["vm_access"].(map[string]any), "metrics_extra_filters") }),
	} {
		for _, e := range []endpoint{metrics[0], logs[0]} {
			for _, method := range methods {
				refused(name, session, method, e.path, e.args)
				if status, _ := read(session, method, e.path, e.args); status != 401 {
					t.Fatalf("%s: %s %s answered %d, want 401", name, method, e.path, status)
				}
			}
		}
	}

	// Nothing but the listed read endpoints goes through, even for an administrator.
	for _, path := range []string{
		"/metrics/api/v1/admin/tsdb/delete_series", "/metrics/api/v1/import/prometheus", "/metrics/api/v1/import", "/metrics/api/v1/write",
		"/metrics/api/v1/export", "/metrics/federate", "/metrics/api/v1/status/tsdb", "/metrics/api/v1/status/top_queries",
		"/metrics/api/v1/status/active_queries", "/metrics/api/v1/metadata", "/metrics/api/v1/series/count", "/metrics/internal/force_flush",
		"/metrics/snapshot/create", "/metrics/flags", "/metrics/metrics", "/metrics/vmui/", "/metrics/", "/metrics",
		"/metrics/api/v1/query/../admin/tsdb/delete_series", "/metrics/api/v1/query/", "/metrics//api/v1/admin/tsdb/delete_series",
		"/metrics/api/v1/label/a/b/values", "/metrics/api/v1/label/..%2Fadmin/values",
		"/logs/insert/jsonline", "/logs/select/vmui/", "/logs/select/tenant_ids", "/logs/select/logsql/tail", "/logs/select/logsql/query/../../../insert/jsonline",
		"/logs/internal/force_flush", "/logs/delete/run_task", "/logs/flags", "/logs/metrics", "/logs/",
		"/api/v1/query", "/select/logsql/query", "/flags", "/-/reload", "/debug/pprof/heap", "/health", "/",
	} {
		for _, method := range methods {
			refused("an administrator", administrator, method, path, url.Values{"match[]": {"up"}, "query": {"*"}})
		}
	}
	// The stores still hold everything.
	if status, got := read(administrator, "GET", metrics[2].path, metrics[2].args); status != 200 || got != "A+B+api+secrets" {
		t.Fatal("metrics after the refused requests", status, got)
	}
	if status, got := read(administrator, "GET", logs[0].path, logs[0].args); status != 200 || got != "A+B+secrets" {
		t.Fatal("logs after the refused requests", status, got)
	}
}

// seedReaderStores writes the data the reader tests look for: two
// orchestrators, the secrets host, and a series with no orchestrator at all,
// as the API's own metrics have. Each also has a label, a log field and a log
// stream field that nothing else has, so that an answer listing only names
// still shows whose data it was built from. It returns, for each owner, the
// strings that mark an answer as holding that owner's data.
func seedReaderStores(t *testing.T, metricsURL, logsURL string, now time.Time) map[string][]string {
	t.Helper()
	at := strconv.FormatInt(now.Unix(), 10)
	start := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)
	owners := []struct{ name, orchestrator, prefix string }{
		{"A", orchA, "tenant_a_"}, {"B", orchB, "tenant_b_"}, {"secrets", gatewaySecrets, "tenant_secrets_"},
	}
	markers := map[string][]string{"api": {gatewayAPIJob, "tenant_api_"}}
	var samples, logLines strings.Builder
	series := []string{`job="` + gatewayAPIJob + `",tenant_api_label="1"`}
	streamFields := telemetryLogStreamFields
	for _, owner := range owners {
		markers[owner.name] = []string{owner.orchestrator, owner.prefix}
		series = append(series, `orchestrator="`+owner.orchestrator+`",`+owner.prefix+`label="1"`)
		streamFields += "," + owner.prefix + "stream"
		json.NewEncoder(&logLines).Encode(map[string]string{"time": now.Add(-time.Minute).UTC().Format(time.RFC3339Nano), "message": "hello",
			"node_id": "node-of-" + owner.orchestrator, "orchestrator": owner.orchestrator, "source": "app", "namespace": "ns", "pod": "web", "container": "c",
			owner.prefix + "field": "1", owner.prefix + "stream": "1"})
	}
	for _, labels := range series {
		for i := range 10 {
			fmt.Fprintf(&samples, "up{%s} 1 %d\n", labels, now.Add(-2*time.Minute-time.Duration(i)*30*time.Second).UnixMilli())
		}
	}
	for _, write := range []struct{ url, kind, body string }{
		{metricsURL + "/api/v1/import/prometheus", "text/plain", samples.String()},
		{logsURL + "/insert/jsonline?" + url.Values{"_stream_fields": {streamFields}, "_msg_field": {"message"}, "_time_field": {"time"}}.Encode(), "application/json", logLines.String()},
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
	// A log stream's ID says nothing about its owner, so ask the store which is whose.
	for _, owner := range owners {
		var ids struct {
			Values []struct {
				Value string `json:"value"`
			} `json:"values"`
		}
		body := get(t, logsURL+"/select/logsql/stream_ids?"+url.Values{"query": {"orchestrator:=" + strconv.Quote(owner.orchestrator)}, "start": {start}, "end": {at}}.Encode())
		if err := json.Unmarshal(body, &ids); err != nil || len(ids.Values) != 1 || ids.Values[0].Value == "" {
			t.Fatal("stream IDs of", owner.name, string(body), err)
		}
		markers[owner.name] = append(markers[owner.name], ids.Values[0].Value)
	}
	return markers
}

// readerIssuer is Auth as far as readers' tokens need it: it signs them and
// publishes the keys to check them with.
type readerIssuer struct {
	url string
	key *ecdsa.PrivateKey
}

// newReaderIssuer starts the issuer. more answers any other request under its
// address, for tests that also sign people in.
func newReaderIssuer(t *testing.T, more http.Handler) *readerIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	issuer := &readerIssuer{url: "http://" + server.Listener.Addr().String() + "/auth/v1", key: key}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		coordinate := func(b []byte) string {
			return base64.RawURLEncoding.EncodeToString(append(make([]byte, 32-len(b)), b...))
		}
		switch r.URL.Path {
		case "/auth/v1/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer.url, "jwks_uri": issuer.url + "/.well-known/jwks.json"})
		case "/auth/v1/.well-known/jwks.json":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "key-1",
				"x": coordinate(key.X.Bytes()), "y": coordinate(key.Y.Bytes())}}})
		default:
			if more == nil {
				w.WriteHeader(404)
				return
			}
			more.ServeHTTP(w, r)
		}
	})
	server.Start()
	t.Cleanup(server.Close)
	return issuer
}

func (i *readerIssuer) sign(t *testing.T, signer *ecdsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	signed := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	signed.Header["kid"] = "key-1"
	out, err := signed.SignedString(signer)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// startReadGateway runs vmauth with the repository's configuration on a free
// port and returns its address. Its own status pages go to a second port, as
// in the deployment, so that no reader can reach them.
func startReadGateway(t *testing.T, binary string, environment map[string]string) string {
	t.Helper()
	free := func() string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().String()
	}
	address, internal := free(), free()
	cmd := exec.Command(binary, "-auth.config=../../../deploy/vmauth.yaml", "-httpListenAddr="+address, "-httpInternalListenAddr="+internal, "-loggerLevel=ERROR")
	cmd.Env = os.Environ()
	for name, value := range environment {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	output, err := os.CreateTemp(t.TempDir(), "vmauth-*.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	logged := func() string {
		text, _ := os.ReadFile(output.Name())
		return string(text)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log("vmauth output:\n" + logged())
		}
	})
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if resp, err := http.Get("http://" + internal + "/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return "http://" + address
			}
		}
	}
	t.Fatal("vmauth did not become healthy:\n" + logged())
	return ""
}
