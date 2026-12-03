package controlplane

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	protocol "github.com/livepeer/control-center/secrets"
)

var secretsHostToken = strings.Repeat("h", 32)

func secretsHostServer(t *testing.T) (*Server, *telemetryCapture) {
	t.Helper()
	s, capture := telemetryServer(t)
	s.params.SecretsHostTelemetryToken = secretsHostToken
	return s, capture
}

type secretsHostPush struct {
	kind, token, query    string
	contentType, encoding string
	body                  []byte
}

func secretsHostMetrics() secretsHostPush {
	return secretsHostPush{kind: telemetryMetrics, token: secretsHostToken, contentType: "application/x-protobuf", encoding: "snappy", body: []byte("remote-write")}
}

func secretsHostLogs() secretsHostPush {
	return secretsHostPush{kind: telemetryLogs, token: secretsHostToken, contentType: "application/x-ndjson", body: []byte("log-lines")}
}

// send goes through the public listener, the way the secrets host reaches the API.
func (p secretsHostPush) send(t *testing.T, s *Server) *httptest.ResponseRecorder {
	t.Helper()
	path := "/internal/telemetry/" + secretsHostTelemetryID + "/" + p.kind
	if p.query != "" {
		path += "?" + p.query
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(p.body))
	if p.token != "" {
		r.Header.Set("Authorization", "Bearer "+p.token)
	}
	r.Header.Set("Content-Type", p.contentType)
	if p.encoding != "" {
		r.Header.Set("Content-Encoding", p.encoding)
	}
	w := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(w, r)
	return w
}

func TestSecretsHostIdentityMatchesNoMachineOrOrchestrator(t *testing.T) {
	if nodeIDPattern.MatchString(secretsHostTelemetryID) {
		t.Fatal("the secrets host identity must not be a valid node ID")
	}
	if _, err := protocol.OrchestratorAddress(secretsHostTelemetryID); err == nil {
		t.Fatal("the secrets host identity must not be a valid orchestrator address")
	}
}

func TestSecretsHostTelemetryStampsItsReservedIdentity(t *testing.T) {
	s, capture := secretsHostServer(t)
	metrics := secretsHostMetrics()
	metrics.query = "extra_label=node_id%3D" + telemetryNode + "&extra_label=orchestrator%3D" + orchA
	if w := metrics.send(t, s); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	got := capture.last()
	if got.path != "/api/v1/write" || !slices.Equal(got.query["extra_label"], []string{"node_id=" + secretsHostTelemetryID, "orchestrator=" + secretsHostTelemetryID}) {
		t.Fatal("metrics identity", got.path, got.query)
	}
	if w := secretsHostLogs().send(t, s); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	got = capture.last()
	if got.path != "/insert/jsonline" || got.query.Get("extra_fields") != "node_id="+secretsHostTelemetryID+",orchestrator="+secretsHostTelemetryID ||
		got.query.Get("_stream_fields") != telemetryLogStreamFields || string(got.body) != "log-lines" {
		t.Fatal("logs identity", got.path, got.query)
	}
	if got.header.Get("Authorization") != "" {
		t.Fatal("the token must not reach storage")
	}
	if s.telemetry.requests[telemetryMetrics].Load() != 0 || s.telemetry.secretsHost.requests[telemetryMetrics].Load() != 1 ||
		s.telemetry.secretsHost.bytes[telemetryLogs].Load() != uint64(len("log-lines")) {
		t.Fatal("the secrets host's traffic must be counted apart from the fleet's")
	}
}

func TestSecretsHostTelemetryRejections(t *testing.T) {
	s, capture := secretsHostServer(t)
	s.params.TelemetryMaxBodyBytes = 8 << 20
	fleetToken := telemetryToken(t, s, telemetryNode, orchA, 2)
	for name, tc := range map[string]struct {
		change func(*secretsHostPush)
		status int
		reason string
	}{
		"no token":           {func(p *secretsHostPush) { p.token = "" }, 401, "unauthorized"},
		"wrong token":        {func(p *secretsHostPush) { p.token = strings.Repeat("x", 32) }, 401, "unauthorized"},
		"a machine's token":  {func(p *secretsHostPush) { p.token = fleetToken }, 401, "unauthorized"},
		"over the host body": {func(p *secretsHostPush) { p.body = make([]byte, secretsHostTelemetryMaxBody+1) }, 413, "too_large"},
		"bad encoding":       {func(p *secretsHostPush) { p.encoding = "br" }, 415, "unsupported_media_type"},
	} {
		push := secretsHostMetrics()
		tc.change(&push)
		before := s.telemetry.secretsHost.rejected[[2]string{telemetryMetrics, tc.reason}].Load()
		if w := push.send(t, s); w.Code != tc.status {
			t.Fatal(name, w.Code, w.Body.String())
		}
		if s.telemetry.secretsHost.rejected[[2]string{telemetryMetrics, tc.reason}].Load() != before+1 {
			t.Fatal(name, "rejection not counted")
		}
	}
	if capture.count() != 0 {
		t.Fatal("a rejected write reached storage")
	}
	s.params.SecretsHostTelemetryToken = ""
	if w := secretsHostMetrics().send(t, s); w.Code != 403 {
		t.Fatal("accepted without a configured token", w.Code)
	}
	s.params.SecretsHostTelemetryToken, s.params.TelemetryEnabled = secretsHostToken, false
	if w := secretsHostMetrics().send(t, s); w.Code != 403 {
		t.Fatal("accepted with telemetry disabled", w.Code)
	}
	for _, reason := range telemetryRejectReasons {
		if s.telemetry.rejected[[2]string{telemetryMetrics, reason}].Load() != 0 {
			t.Fatal("secrets host rejections counted as the fleet's", reason)
		}
	}
}

func TestSecretsHostRoutesOnThePublicListener(t *testing.T) {
	s, capture := secretsHostServer(t)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/internal/telemetry/" + secretsHostTelemetryID + "/metrics"},
		{http.MethodPost, "/internal/telemetry/" + secretsHostTelemetryID + "/traces"},
		{http.MethodPost, "/internal/telemetry/other-host/metrics"},
		{http.MethodPost, "/internal/telemetry/" + secretsHostTelemetryID + "/metrics/extra"},
		{http.MethodPost, "/internal/telemetry/x/../" + secretsHostTelemetryID + "/metrics"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader("remote-write"))
		r.Header.Set("Authorization", "Bearer "+secretsHostToken)
		w := httptest.NewRecorder()
		s.PublicHandler().ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatal("public listener admitted", tc, w.Code)
		}
	}
	if capture.count() != 0 {
		t.Fatal("a refused request reached storage")
	}
}

func TestSecretsHostRateLimitSurvivesEnrollmentRefresh(t *testing.T) {
	s, _ := secretsHostServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	full := secretsHostMetrics()
	full.body = make([]byte, secretsHostTelemetryMaxBody)
	for range 2 {
		if w := full.send(t, s); w.Code != 204 {
			t.Fatal("burst capacity refused", w.Code)
		}
	}
	if w := full.send(t, s); w.Code != 429 || w.Header().Get("Retry-After") != "16" {
		t.Fatal("rate limit", w.Code, w.Header().Get("Retry-After"))
	}
	// The secrets host is never enrolled; refreshing enrollments keeps its bucket.
	s.telemetry.replace(map[string]telemetryMachine{telemetryNode: {orchestrator: orchA, credentialVersion: 2}})
	if w := full.send(t, s); w.Code != 429 {
		t.Fatal("an enrollment refresh reset the secrets host's bucket", w.Code)
	}
	if w := metricsPush(s, t).send(t, s); w.Code != 204 {
		t.Fatal("the secrets host used up a machine's budget", w.Code)
	}
}

func TestSecretsHostTelemetryMetricsText(t *testing.T) {
	s, _ := telemetryServer(t)
	if strings.Contains(request(t, s, http.MethodGet, "/metrics", "", nil).Body.String(), "secrets_host") {
		t.Fatal("secrets host counters without a configured token")
	}
	s.params.SecretsHostTelemetryToken = secretsHostToken
	secretsHostMetrics().send(t, s)
	text := request(t, s, http.MethodGet, "/metrics", "", nil).Body.String()
	for _, line := range []string{
		`control_telemetry_secrets_host_requests_total{kind="metrics"} 1` + "\n",
		`control_telemetry_secrets_host_bytes_total{kind="metrics"} 12` + "\n",
		`control_telemetry_secrets_host_rejected_total{kind="logs",reason="unauthorized"} 0` + "\n",
		`control_telemetry_ingest_requests_total{kind="metrics"} 0` + "\n",
	} {
		if !strings.Contains(text, line) {
			t.Fatalf("missing %q in\n%s", line, text)
		}
	}
}

// Real-binary check that storage records the secrets host's data under its
// reserved identity even when the host sends a machine's labels and fields.
func TestSecretsHostStorageOverridesSpoofedIdentity(t *testing.T) {
	vmBinary, vlBinary := os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmBinary == "" || vlBinary == "" {
		t.Skip("set VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned v1.155.0 and v1.53.0 releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	s, _ := secretsHostServer(t)
	s.params.TelemetryMetricsURL, s.params.TelemetryLogsURL = metricsURL, logsURL
	now := time.Now()

	push := secretsHostMetrics()
	push.body = snappyBlock(remoteWrite(map[string]string{"__name__": "secrets_host_probe", "job": "probe", "node_id": telemetryNode, "orchestrator": orchA}, 1, now))
	if w := push.send(t, s); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	var series struct {
		Metric map[string]string `json:"metric"`
	}
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		get(t, metricsURL+"/internal/force_flush")
		if body := get(t, metricsURL+"/api/v1/export?"+url.Values{"match[]": {"secrets_host_probe"}}.Encode()); len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &series); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if series.Metric["node_id"] != secretsHostTelemetryID || series.Metric["orchestrator"] != secretsHostTelemetryID || series.Metric["job"] != "probe" {
		t.Fatal("stored metric identity", series.Metric)
	}

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	json.NewEncoder(zw).Encode(map[string]string{"time": now.UTC().Format(time.RFC3339Nano), "message": "probe", "node_id": telemetryNode,
		"orchestrator": orchA, "source": "host"})
	zw.Close()
	logs := secretsHostLogs()
	logs.encoding, logs.body = "gzip", compressed.Bytes()
	if w := logs.send(t, s); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	var entry map[string]string
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if body := get(t, logsURL+"/select/logsql/query?query="+url.QueryEscape("_time:5m")); len(bytes.TrimSpace(body)) > 0 {
			if err := json.Unmarshal(body, &entry); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if entry["node_id"] != secretsHostTelemetryID || entry["orchestrator"] != secretsHostTelemetryID || entry["_msg"] != "probe" ||
		!strings.Contains(entry["_stream"], `node_id="`+secretsHostTelemetryID+`"`) {
		t.Fatal("stored log identity", entry)
	}
}
