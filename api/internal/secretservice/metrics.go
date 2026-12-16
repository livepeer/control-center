package secretservice

import (
	"context"
	"crypto/hpke"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	protocol "github.com/livepeer/control-center/secrets"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics are served only by MetricsHandler, on a listener of its own that is
// never routed through the tunnel. Label values are route patterns, upstream
// operations, status codes and check names: never addresses, node IDs, user
// IDs or raw paths.
type metrics struct {
	registry         *prometheus.Registry
	requests         *prometheus.CounterVec
	requestDuration  *prometheus.HistogramVec
	upstream         *prometheus.CounterVec
	upstreamDuration *prometheus.HistogramVec
	collectRuns      *prometheus.CounterVec
	collectSuccess   prometheus.Gauge
	checkUp          *prometheus.GaugeVec
	checkSuccess     *prometheus.GaugeVec
	vaultSealed      prometheus.Gauge
	vaultTokenTTL    prometheus.Gauge
	dataKeys         *prometheus.CounterVec
}

const (
	// Requests that match no registered route, including redirects to a
	// cleaned path and wrong methods, share one label.
	routeUnmatched = "unmatched"
	// CORS preflight requests never reach a route.
	routePreflight = "preflight"

	checkDatabase   = "database"
	checkVault      = "vault"
	checkVaultToken = "vault_token"
)

func newMetrics(s *Service) *metrics {
	m := &metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "secrets_http_requests_total", Help: "Requests served, by route pattern and status code.",
		}, []string{"route", "code"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "secrets_http_request_duration_seconds", Help: "Time to serve a request, by route pattern.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route"}),
		upstream: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "secrets_upstream_requests_total",
			Help: "Requests to Supabase, Control Center and Vault, by operation and status code (error when no response).",
		}, []string{"target", "operation", "code"}),
		upstreamDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "secrets_upstream_request_duration_seconds", Help: "Time to an upstream response, by operation.",
			Buckets: prometheus.DefBuckets,
		}, []string{"target", "operation"}),
		collectRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "secrets_collect_runs_total", Help: "Background clean-up passes, by result.",
		}, []string{"result"}),
		collectSuccess: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "secrets_collect_last_success_timestamp_seconds", Help: "Unix time of the last successful clean-up pass.",
		}),
		checkUp: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "secrets_check_up",
			Help: "1 if the last dependency check passed: database (ping), vault (active and unsealed), vault_token (lookup-self).",
		}, []string{"check"}),
		checkSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "secrets_check_last_success_timestamp_seconds", Help: "Unix time each dependency check last passed.",
		}, []string{"check"}),
		vaultSealed: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "secrets_vault_sealed", Help: "1 if Vault last reported itself sealed.",
		}),
		vaultTokenTTL: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "secrets_vault_token_ttl_seconds",
			Help: "Remaining TTL of the service's Vault token at its last lookup; 0 for a token that does not expire.",
		}),
		dataKeys: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "secrets_data_keys_total",
			Help: "Data keys accepted from browsers (upload) or sealed to runtimes (delivery), by HPKE KEM.",
		}, []string{"direction", "kem"}),
	}
	m.registry.MustRegister(m.requests, m.requestDuration, m.upstream, m.upstreamDuration, m.collectRuns,
		m.collectSuccess, m.checkUp, m.checkSuccess, m.vaultSealed, m.vaultTokenTTL, m.dataKeys,
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "secrets_setup_grants_issued_total", Help: "Enrollment grants issued.",
		}, func() float64 { return float64(s.issued.Load()) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "secrets_setup_grants_rejected_total", Help: "Enrollment grant requests refused before issuance.",
		}, func() float64 { return float64(s.issuanceRejected.Load()) }),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	if s.DB != nil {
		m.registry.MustRegister(collectors.NewDBStatsCollector(s.DB, "lpsecrets"))
	}
	for _, check := range []string{checkDatabase, checkVault, checkVaultToken} {
		m.checkUp.WithLabelValues(check)
	}
	for _, direction := range []string{"upload", "delivery"} {
		for _, kem := range []hpke.KEM{protocol.HybridKEM(), protocol.ClassicalKEM()} {
			m.dataKeys.WithLabelValues(direction, protocol.KEMName(kem))
		}
	}
	return m
}

// dataKey counts one data key by direction and KEM, so X25519-only envelopes
// can be retired once their count stops growing.
func (m *metrics) dataKey(direction string, kem hpke.KEM) {
	m.dataKeys.WithLabelValues(direction, protocol.KEMName(kem)).Inc()
}

// MetricsHandler serves GET /metrics and nothing else. Serve it on its own
// listener, never on the public origin.
func (s *Service) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.metrics.registry, promhttp.HandlerOpts{ErrorHandling: promhttp.ContinueOnError}))
	return mux
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}
func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

// instrument counts each request under the pattern the mux would route it to.
// ServeMux.Handler can also return a cleaned request path, for redirects, so
// only registered patterns become label values.
func (m *metrics) instrument(mux *http.ServeMux, routes map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := routeUnmatched
		if r.Method == http.MethodOptions {
			route = routePreflight
		} else if _, pattern := mux.Handler(r); routes[pattern] {
			route = pattern
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		m.requests.WithLabelValues(route, strconv.Itoa(rec.status)).Inc()
		m.requestDuration.WithLabelValues(route).Observe(time.Since(start).Seconds())
	})
}

func statusCode(code int) string {
	if code < 100 || code > 599 {
		return "other"
	}
	return strconv.Itoa(code)
}

// do sends an upstream request and records it under fixed target and
// operation names.
func (s *Service) do(req *http.Request, target, operation string) (*http.Response, error) {
	start := time.Now()
	res, err := s.HTTP.Do(req)
	if s.metrics != nil {
		code := "error"
		if err == nil {
			code = statusCode(res.StatusCode)
		}
		s.metrics.upstream.WithLabelValues(target, operation, code).Inc()
		s.metrics.upstreamDuration.WithLabelValues(target, operation).Observe(time.Since(start).Seconds())
	}
	return res, err
}

// RunChecks checks the database, Vault and the service's Vault token now and
// then every interval until ctx ends.
func (s *Service) RunChecks(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		s.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// check runs the checks concurrently, each with its own timeout, so a slow
// dependency affects only its own gauges.
func (s *Service) check(parent context.Context) {
	var wg sync.WaitGroup
	for _, c := range []struct {
		name string
		run  func(context.Context) bool
	}{
		{checkDatabase, func(ctx context.Context) bool { return s.DB != nil && s.DB.PingContext(ctx) == nil }},
		{checkVault, s.checkVault},
		{checkVaultToken, s.checkVaultToken},
	} {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()
			s.recordCheck(c.name, c.run(ctx))
		})
	}
	wg.Wait()
}

func (s *Service) recordCheck(check string, ok bool) {
	if s.metrics == nil {
		return
	}
	up := 0.0
	if ok {
		up = 1
		s.metrics.checkSuccess.WithLabelValues(check).Set(float64(s.Now().Unix()))
	}
	s.metrics.checkUp.WithLabelValues(check).Set(up)
}

// checkVault reads Vault's unauthenticated health endpoint: 200 is
// initialized, unsealed and active; 503 is sealed.
func (s *Service) checkVault(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.Config.VaultURL, "/")+"/v1/sys/health", nil)
	if err != nil {
		return false
	}
	res, err := s.do(req, "vault", "health")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var health struct {
		Sealed *bool `json:"sealed"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&health) == nil && health.Sealed != nil && s.metrics != nil {
		sealed := 0.0
		if *health.Sealed {
			sealed = 1
		}
		s.metrics.vaultSealed.Set(sealed)
	}
	return res.StatusCode == http.StatusOK
}

// checkVaultToken looks up the service's own token, which its policy allows,
// and records the TTL left before manage-vault.py must renew it.
func (s *Service) checkVaultToken(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(s.Config.VaultURL, "/")+"/v1/auth/token/lookup-self", nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Vault-Token", s.Config.VaultToken)
	res, err := s.do(req, "vault", "token_lookup")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var token struct {
		Data struct {
			TTL *int64 `json:"ttl"`
		} `json:"data"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&token) != nil || token.Data.TTL == nil {
		return false
	}
	if s.metrics != nil {
		s.metrics.vaultTokenTTL.Set(float64(*token.Data.TTL))
	}
	return true
}

func (s *Service) recordCollect(err error) {
	if s.metrics == nil {
		return
	}
	if err != nil {
		s.metrics.collectRuns.WithLabelValues("error").Inc()
		return
	}
	s.metrics.collectRuns.WithLabelValues("ok").Inc()
	s.metrics.collectSuccess.Set(float64(s.Now().Unix()))
}
