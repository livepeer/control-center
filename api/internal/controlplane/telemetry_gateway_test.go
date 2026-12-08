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
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	gatewayClient  = "5d1f3b1e-7a0c-4d55-9a57-2f6c1b0e9a11"
	gatewayAPIJob  = "controlcenter-api"
	gatewaySecrets = "secrets-host"
)

// TestReadGatewayShowsEachReaderTheirOwnData runs deploy/vmauth.yaml on the
// pinned vmauth, in front of the pinned stores, with tokens signed the way
// Auth signs them. It checks what each kind of token can read, that a reader's
// own arguments cannot widen that, and that nothing but the listed read
// endpoints is reachable.
func TestReadGatewayShowsEachReaderTheirOwnData(t *testing.T) {
	vmauth, vmBinary, vlBinary := os.Getenv("VMAUTH_BINARY"), os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmauth == "" || vmBinary == "" || vlBinary == "" {
		t.Skip("set VMAUTH_BINARY, VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned v1.158.0, v1.158.0 and v1.55.0 releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)

	// Two orchestrators, the secrets host, and a series with no orchestrator at
	// all, as the API's own metrics have.
	var samples, logLines strings.Builder
	for _, labels := range []string{`orchestrator="` + orchA + `"`, `orchestrator="` + orchB + `"`, `orchestrator="` + gatewaySecrets + `"`, `job="` + gatewayAPIJob + `"`} {
		for i := range 10 {
			fmt.Fprintf(&samples, "up{%s} 1 %d\n", labels, now.Add(-2*time.Minute-time.Duration(i)*30*time.Second).UnixMilli())
		}
	}
	for _, orchestrator := range []string{orchA, orchB, gatewaySecrets} {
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

	// Auth, as far as vmauth needs it: where its signing keys are published.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		coordinate := func(b []byte) string {
			return base64.RawURLEncoding.EncodeToString(append(make([]byte, 32-len(b)), b...))
		}
		switch r.URL.Path {
		case "/auth/v1/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/.well-known/jwks.json"})
		case "/auth/v1/.well-known/jwks.json":
			json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "key-1",
				"x": coordinate(key.X.Bytes()), "y": coordinate(key.Y.Bytes())}}})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(auth.Close)
	issuer = auth.URL + "/auth/v1"

	// token is a session as Auth issues it to an app, with the claims the
	// console adds; change adjusts it for one case.
	token := func(metricsFilter, logsFilter string, change func(jwt.MapClaims)) string {
		claims := jwt.MapClaims{"iss": issuer, "aud": "authenticated", "role": "authenticated", "sub": ownerA, "client_id": gatewayClient,
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
			"vm_access": map[string]any{"metrics_extra_filters": []string{metricsFilter}, "logs_extra_filters": []string{logsFilter}}}
		signer := key
		if change != nil {
			change(claims)
			if claims["signed_by_another_key"] != nil {
				delete(claims, "signed_by_another_key")
				signer = otherKey
			}
		}
		signed := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		signed.Header["kid"] = "key-1"
		out, err := signed.SignedString(signer)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	member := func(orchestrators ...string) string {
		quoted := make([]string, len(orchestrators))
		for i, orchestrator := range orchestrators {
			quoted[i] = strconv.Quote(orchestrator)
		}
		return token(`{orchestrator=~"`+strings.Join(orchestrators, "|")+`"}`, "orchestrator:in("+strings.Join(quoted, ",")+")", nil)
	}
	ofA, ofBoth, ofNone := member(orchA), member(orchA, orchB), member("none")
	administrator := token(`{__name__!=""}`, "*", nil)

	gateway := startReadGateway(t, vmauth, map[string]string{"TELEMETRY_TOKEN_ISSUER": issuer, "GRAFANA_OAUTH_CLIENT_ID": gatewayClient,
		"TELEMETRY_METRICS_URL": metricsURL, "TELEMETRY_LOGS_URL": logsURL})

	// read sends one request and reports its status and, for an answer with
	// data, whose data the body names.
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
		var named []string
		for name, marker := range map[string]string{"A": orchA, "B": orchB, "secrets": gatewaySecrets, "api": gatewayAPIJob} {
			if strings.Contains(string(body), marker) {
				named = append(named, name)
			}
		}
		sort.Strings(named)
		return resp.StatusCode, strings.Join(named, "+")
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

	at := strconv.FormatInt(now.Unix(), 10)
	start := strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)
	type endpoint struct {
		path string
		args url.Values
	}
	metrics := []endpoint{
		{"/metrics/api/v1/query", url.Values{"query": {"last_over_time(up[10m])"}, "time": {at}}},
		{"/metrics/api/v1/query_range", url.Values{"query": {"last_over_time(up[10m])"}, "start": {start}, "end": {at}, "step": {"60"}}},
		{"/metrics/api/v1/series", url.Values{"match[]": {"up"}, "start": {start}, "end": {at}}},
		{"/metrics/api/v1/series", url.Values{"match[]": {`{__name__!=""}`}, "start": {start}, "end": {at}}},
	}
	logs := []endpoint{
		{"/logs/select/logsql/query", url.Values{"query": {"*"}, "start": {start}, "end": {at}}},
		{"/logs/select/logsql/field_values", url.Values{"query": {"*"}, "field": {"orchestrator"}, "start": {start}, "end": {at}}},
		{"/logs/select/logsql/hits", url.Values{"query": {"*"}, "field": {"orchestrator"}, "step": {"1h"}, "start": {start}, "end": {at}}},
		{"/logs/select/logsql/stats_query", url.Values{"query": {"* | stats by (orchestrator) count() lines"}, "time": {at}}},
		{"/logs/select/logsql/streams", url.Values{"query": {"*"}, "start": {start}, "end": {at}}},
	}

	// What each kind of token shows, on every read endpoint, sent as Grafana
	// sends it (POST) and as a browser would (GET).
	for _, c := range []struct {
		name, session     string
		inMetrics, inLogs string
	}{
		{"a member of one orchestrator", ofA, "A", "A"},
		{"a member of both", ofBoth, "A+B", "A+B"},
		{"a member of none", ofNone, "", ""},
		{"an administrator", administrator, "A+B+api+secrets", "A+B+secrets"},
	} {
		for _, method := range []string{"GET", "POST"} {
			for _, e := range metrics {
				if status, got := read(c.session, method, e.path, e.args); status != 200 || got != c.inMetrics {
					t.Fatalf("%s, %s %s: status %d, sees %q, want %q", c.name, method, e.path, status, got, c.inMetrics)
				}
			}
			for _, e := range logs {
				if status, got := read(c.session, method, e.path, e.args); status != 200 || got != c.inLogs {
					t.Fatalf("%s, %s %s: status %d, sees %q, want %q", c.name, method, e.path, status, got, c.inLogs)
				}
			}
		}
		// The orchestrator label has the same values as the orchestrators that have logs.
		names := url.Values{"query": {"*"}, "start": {start}, "end": {at}}
		if status, got := read(c.session, "GET", "/metrics/api/v1/label/orchestrator/values", names); status != 200 || got != c.inLogs {
			t.Fatalf("%s, orchestrator label values: status %d, sees %q, want %q", c.name, status, got, c.inLogs)
		}
		for _, path := range []string{"/metrics/api/v1/labels", "/logs/select/logsql/field_names", "/logs/select/logsql/stream_field_names"} {
			if status, _ := read(c.session, "GET", path, names); status != 200 {
				t.Fatalf("%s, %s: status %d", c.name, path, status)
			}
		}
	}

	// A reader's own arguments never show another orchestrator's data.
	theirMetrics, theirLogs := `{orchestrator="`+orchB+`"}`, "orchestrator:="+strconv.Quote(orchB)
	for _, method := range []string{"GET", "POST"} {
		for _, e := range metrics {
			for _, added := range []url.Values{
				{"extra_filters": {theirMetrics}}, {"extra_filters[]": {theirMetrics}}, {"extra_label": {"orchestrator=" + orchB}},
				{"extra_filters": {`{__name__!=""}`}}, {"extra_filters[]": {`{orchestrator=~".+"}`}},
			} {
				args := url.Values{}
				for name, values := range e.args {
					args[name] = values
				}
				for name, values := range added {
					args[name] = values
				}
				if _, got := read(ofA, method, e.path, args); strings.Trim(got, "A") != "" {
					t.Fatalf("metrics: %s %s with %v shows %q", method, e.path, added, got)
				}
			}
		}
		for _, e := range logs {
			for _, added := range []url.Values{
				{"extra_filters": {theirLogs}}, {"extra_filters": {"*"}}, {"extra_stream_filters": {`{node_id="node-of-` + orchB + `"}`}},
				{"query": {theirLogs}}, {"query": {"* | union (" + theirLogs + ")"}}, {"query": {"orchestrator:in(" + theirLogs + " | fields orchestrator)"}},
			} {
				args := url.Values{}
				for name, values := range e.args {
					args[name] = values
				}
				for name, values := range added {
					args[name] = values
				}
				if _, got := read(ofA, method, e.path, args); strings.Trim(got, "A") != "" {
					t.Fatalf("logs: %s %s with %v shows %q", method, e.path, added, got)
				}
			}
		}
	}

	// Tokens that must not be accepted at all.
	for name, session := range map[string]string{
		"no token":                      "",
		"not a token":                   "session-a",
		"signed by another key":         token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { c["signed_by_another_key"] = true }),
		"expired":                       token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { c["exp"] = now.Add(-time.Minute).Unix() }),
		"from another issuer":           token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { c["iss"] = "https://elsewhere.example/auth/v1" }),
		"the console's own session":     token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { delete(c, "client_id") }),
		"issued to another app":         token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { c["client_id"] = "0b1c2d3e-0000-4000-8000-000000000000" }),
		"an app whose ID only contains": token(`{__name__!=""}`, "*", func(c jwt.MapClaims) { c["client_id"] = "x" + gatewayClient + "x" }),
		"without filters":               token("", "", func(c jwt.MapClaims) { delete(c, "vm_access") }),
		"with an empty filter object":   token("", "", func(c jwt.MapClaims) { c["vm_access"] = map[string]any{} }),
		"with empty filter lists": token("", "", func(c jwt.MapClaims) {
			c["vm_access"] = map[string]any{"metrics_extra_filters": []string{}, "logs_extra_filters": []string{}}
		}),
		"with empty filters":         token("", "", nil),
		"with only a metrics filter": token(`{__name__!=""}`, "", func(c jwt.MapClaims) { delete(c["vm_access"].(map[string]any), "logs_extra_filters") }),
		"with only a logs filter":    token("", "*", func(c jwt.MapClaims) { delete(c["vm_access"].(map[string]any), "metrics_extra_filters") }),
	} {
		for _, e := range []endpoint{metrics[0], logs[0]} {
			if status, got := read(session, "GET", e.path, e.args); status != 401 || got != "" {
				t.Fatalf("%s: %s answered %d and showed %q", name, e.path, status, got)
			}
		}
	}

	// Nothing but the listed read endpoints is reachable, even for an administrator.
	for _, path := range []string{
		"/metrics/api/v1/admin/tsdb/delete_series", "/metrics/api/v1/import/prometheus", "/metrics/api/v1/import", "/metrics/api/v1/write",
		"/metrics/api/v1/export", "/metrics/federate", "/metrics/api/v1/status/tsdb", "/metrics/api/v1/status/top_queries",
		"/metrics/api/v1/status/active_queries", "/metrics/api/v1/metadata", "/metrics/api/v1/series/count", "/metrics/internal/force_flush",
		"/metrics/snapshot/create", "/metrics/flags", "/metrics/metrics", "/metrics/vmui/", "/metrics/", "/metrics",
		"/metrics/api/v1/query/../admin/tsdb/delete_series", "/metrics/api/v1/query/", "/metrics//api/v1/admin/tsdb/delete_series",
		"/metrics/api/v1/label/a/b/values", "/metrics/api/v1/label/..%2Fadmin/values",
		"/logs/insert/jsonline", "/logs/select/vmui/", "/logs/select/tenant_ids", "/logs/select/logsql/tail", "/logs/select/logsql/query/../../../insert/jsonline",
		"/logs/internal/force_flush", "/logs/delete/run_task", "/logs/flags", "/logs/metrics", "/logs/",
		"/api/v1/query", "/select/logsql/query", "/metrics", "/flags", "/-/reload", "/debug/pprof/heap", "/health", "/",
	} {
		for _, method := range []string{"GET", "POST"} {
			status, got := read(administrator, method, path, url.Values{"match[]": {"up"}, "query": {"*"}})
			if status/100 == 2 {
				t.Fatalf("%s %s answered %d and showed %q", method, path, status, got)
			}
		}
	}
	// And none of those attempts changed what is stored.
	if status, got := read(administrator, "GET", metrics[2].path, metrics[2].args); status != 200 || got != "A+B+api+secrets" {
		t.Fatal("metrics after the refused requests", status, got)
	}
	if status, got := read(administrator, "GET", logs[0].path, logs[0].args); status != 200 || got != "A+B+secrets" {
		t.Fatal("logs after the refused requests", status, got)
	}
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
	var output strings.Builder
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Log("vmauth output:\n" + output.String())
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
	t.Fatal("vmauth did not become healthy:\n" + output.String())
	return ""
}
