package secretservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	protocol "github.com/livepeer/control-center/secrets"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

func scrape(t *testing.T, s *Service) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 {
		t.Fatal("metrics scrape", w.Code)
	}
	return w.Body.String()
}

func TestMetricsAreNotServedOnThePublicOrigin(t *testing.T) {
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1"})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "secrets_") {
		t.Fatal("the public handler must not serve metrics", w.Code, w.Body.String())
	}
	for _, tc := range []struct{ method, path string }{{"POST", "/metrics"}, {"GET", "/v1/secrets"}, {"GET", "/"}} {
		w := httptest.NewRecorder()
		s.MetricsHandler().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Fatal("the metrics handler serves only GET /metrics", tc, w.Code)
		}
	}
	if body := scrape(t, s); !strings.Contains(body, "\nsecrets_setup_grants_issued_total 0\n") || !strings.Contains(body, "\ngo_goroutines ") {
		t.Fatal("expected the service and runtime metrics", body)
	}
}

func TestRequestMetricsUseRoutePatterns(t *testing.T) {
	const node = "privatenodeidentifier234567"
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", AllowedOrigin: "https://ui.example"})
	serve := func(method, path string, header map[string]string) int {
		req := httptest.NewRequest(method, path, nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w.Code
	}
	if code := serve("POST", "/v1/machines/"+node+"/revoke", nil); code != 401 {
		t.Fatal("unauthenticated revoke", code)
	}
	if code := serve("GET", "/v1/missing/"+testOwner, nil); code != 404 {
		t.Fatal("unknown route", code)
	}
	if code := serve("DELETE", "/v1/machines", nil); code != 405 {
		t.Fatal("wrong method", code)
	}
	if code := serve("POST", "/v1//machines/"+node+"/revoke", nil); code < 300 || code > 399 {
		t.Fatal("unclean path", code)
	}
	if code := serve("OPTIONS", "/v1/secrets?orchestrator_address="+testOwner, map[string]string{"Origin": "https://ui.example"}); code != 204 {
		t.Fatal("preflight", code)
	}
	for _, tc := range []struct {
		route, code string
		want        float64
	}{
		{"POST /v1/machines/{node}/revoke", "401", 1},
		{routeUnmatched, "404", 1}, {routeUnmatched, "405", 1}, {routePreflight, "204", 1},
	} {
		if got := testutil.ToFloat64(s.metrics.requests.WithLabelValues(tc.route, tc.code)); got != tc.want {
			t.Fatal("requests", tc.route, tc.code, got)
		}
	}
	body := scrape(t, s)
	if !strings.Contains(body, `route="POST /v1/machines/{node}/revoke"`) {
		t.Fatal("route patterns are label values", body)
	}
	for _, private := range []string{node, testOwner, "/v1/missing", "/v1//machines"} {
		if strings.Contains(body, private) {
			t.Fatal("metrics must not carry request paths or identities:", private)
		}
	}
}

func TestUpstreamMetricsNameOperationsNotIdentities(t *testing.T) {
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", SupabaseURL: "https://auth.example",
		ControlURL: "https://control.example", ControlToken: "control-token", VaultURL: "https://vault.example", VaultToken: "vault-token"})
	s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "auth.example" && r.URL.Path == "/auth/v1/user":
			return reply(200, `{"id":"`+testUser+`"}`), nil
		case r.URL.Host == "control.example" && r.URL.Path == "/internal/users/"+testUser+"/orchestrators/"+testOwner:
			return reply(200, `{"user_id":"`+testUser+`","orchestrator_address":"`+testOwner+`"}`), nil
		case r.URL.Host == "control.example" && strings.HasPrefix(r.URL.Path, "/internal/secrets/nodes/"):
			return reply(503, `{"code":"unavailable"}`), nil
		case r.URL.Host == "vault.example" && strings.HasPrefix(r.URL.Path, "/v1/transit/encrypt/orchestrator-"):
			return reply(200, `{"data":{"ciphertext":"vault:v1:sealed"}}`), nil
		case r.URL.Host == "vault.example" && strings.HasPrefix(r.URL.Path, "/v1/transit/decrypt/orchestrator-"):
			return nil, errors.New("connection refused")
		}
		t.Fatal("unexpected request", r.Method, r.URL)
		return nil, nil
	})
	req := httptest.NewRequest("POST", "/v1/enrollment-grants?orchestrator_address="+testOwner, nil)
	req.Header.Set("Authorization", "Bearer operator-session")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal("grant", w.Code, w.Body.String())
	}
	ctx := context.Background()
	if _, e := s.Transit.Wrap(ctx, testOwner, make([]byte, 32)); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Transit.Unwrap(ctx, testOwner, "vault:v1:sealed"); e == nil {
		t.Fatal("unwrap must fail without Vault")
	}
	if _, e := s.Metadata.Machine(ctx, "privatenodeidentifier234567", nil); e == nil {
		t.Fatal("machine lookup must fail")
	}
	if _, e := s.Metadata.Machine(ctx, "privatenodeidentifier234567", &protocol.MachineBinding{}); e == nil {
		t.Fatal("machine binding must fail")
	}
	for _, tc := range [][3]string{
		{"supabase", "user", "200"}, {"control", "membership", "200"}, {"control", "machine", "503"},
		{"control", "machine_bind", "503"}, {"vault", "encrypt", "200"}, {"vault", "decrypt", "error"},
	} {
		if got := testutil.ToFloat64(s.metrics.upstream.WithLabelValues(tc[0], tc[1], tc[2])); got != 1 {
			t.Fatal("upstream", tc, got)
		}
	}
	body := scrape(t, s)
	for _, private := range []string{testUser, testOwner, "privatenodeidentifier234567", "orchestrator-", "vault-token", "control-token"} {
		if strings.Contains(body, private) {
			t.Fatal("metrics must not carry identities or credentials:", private)
		}
	}
}

func TestChecksReportVaultSealAndTokenTTL(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", VaultURL: "https://vault.example", VaultToken: "vault-token"})
	s.Now = func() time.Time { return now }
	health, lookup := reply(503, `{"initialized":true,"sealed":true}`), 200
	s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/v1/sys/health":
			return health, nil
		case "/v1/auth/token/lookup-self":
			if r.Header.Get("X-Vault-Token") != "vault-token" {
				t.Fatal("lookup-self must use the service token")
			}
			return reply(lookup, `{"data":{"ttl":3600}}`), nil
		}
		t.Fatal("unexpected request", r.URL)
		return nil, nil
	})
	gauge := func(check string) float64 { return testutil.ToFloat64(s.metrics.checkUp.WithLabelValues(check)) }

	s.check(context.Background())
	if gauge(checkDatabase) != 0 || gauge(checkVault) != 0 || gauge(checkVaultToken) != 1 {
		t.Fatal("checks", gauge(checkDatabase), gauge(checkVault), gauge(checkVaultToken))
	}
	if testutil.ToFloat64(s.metrics.vaultSealed) != 1 || testutil.ToFloat64(s.metrics.vaultTokenTTL) != 3600 {
		t.Fatal("sealed Vault and token TTL")
	}
	if testutil.ToFloat64(s.metrics.checkSuccess.WithLabelValues(checkVaultToken)) != float64(now.Unix()) {
		t.Fatal("last success time")
	}

	health, lookup = reply(200, `{"initialized":true,"sealed":false}`), 403
	s.check(context.Background())
	if gauge(checkVault) != 1 || testutil.ToFloat64(s.metrics.vaultSealed) != 0 || gauge(checkVaultToken) != 0 {
		t.Fatal("unsealed Vault, refused token lookup")
	}
	if testutil.ToFloat64(s.metrics.vaultTokenTTL) != 3600 {
		t.Fatal("a failed lookup keeps the last known TTL")
	}
}

func TestASlowCheckDoesNotFailTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", VaultURL: "https://vault.example", VaultToken: "vault-token"})
		s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/v1/sys/health" {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			// Like a real transport, refuse a request whose deadline has passed.
			if e := r.Context().Err(); e != nil {
				return nil, e
			}
			return reply(200, `{"data":{"ttl":60}}`), nil
		})
		start := time.Now()
		s.check(context.Background())
		if elapsed := time.Since(start); elapsed != 10*time.Second {
			t.Fatal("a pass waits for its slowest check, up to the timeout", elapsed)
		}
		if testutil.ToFloat64(s.metrics.checkUp.WithLabelValues(checkVault)) != 0 ||
			testutil.ToFloat64(s.metrics.checkUp.WithLabelValues(checkVaultToken)) != 1 {
			t.Fatal("a hanging Vault health check must not fail the token lookup")
		}
	})
}

func TestCollectRecordsItsResult(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := New(nil, Config{})
	s.Now = func() time.Time { return now }
	s.recordCollect(errors.New("database unavailable"))
	s.recordCollect(nil)
	if testutil.ToFloat64(s.metrics.collectRuns.WithLabelValues("error")) != 1 ||
		testutil.ToFloat64(s.metrics.collectRuns.WithLabelValues("ok")) != 1 ||
		testutil.ToFloat64(s.metrics.collectSuccess) != float64(now.Unix()) {
		t.Fatal("collect metrics")
	}
}
