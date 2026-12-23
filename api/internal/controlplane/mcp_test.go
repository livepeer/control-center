package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/golang-jwt/jwt/v5"
)

const operatorTestClient = "7806b64b-e2da-42a2-8804-a5c54d7fa8bf"

func mcpTestSession(t *testing.T, s *Server, user, clientID string) string {
	t.Helper()
	id := uuid.New().String()
	execSQL(t, s.db, `INSERT INTO auth.sessions (id, user_id, oauth_client_id) VALUES ($1, $2, $3)`, id, user, clientID)
	return id
}

func mcpRPCBody(t *testing.T, method string, params any) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	requireNoError(t, err)
	return string(body)
}

func operatorRequest(handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://api.example"+path, strings.NewReader(body))
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	return resp
}

func TestMCPOAuth(t *testing.T) {
	p := testParams()
	p.PublicAPIURL = "https://api.example/"
	p.TelemetryEnabled = false
	off := New(nil, p, nil).PublicHandler()
	requireStatus(t, operatorRequest(off, "POST", mcpPath, "", ""), 404)
	requireStatus(t, operatorRequest(off, "GET", mcpMetadataPath, "", ""), 404)
	requireStatus(t, operatorRequest(off, "GET", mcpMetadataRoot, "", ""), 404)

	auth := newMCPAuth(t)
	p.SupabaseURL = auth.url
	p.ControlCenterMCPOAuthClientID = operatorTestClient
	requireNoError(t, p.validateMCP())
	s := New(nil, p, nil)
	handler := s.PublicHandler()
	requireStatus(t, operatorRequest(handler, "GET", mcpTelemetryPath+"/jwks", "", ""), 404)
	resource := "https://api.example" + mcpPath
	var config struct {
		MCP struct {
			URL       string `json:"url"`
			ClientID  string `json:"client_id"`
			Telemetry bool   `json:"telemetry_enabled"`
		} `json:"mcp"`
	}
	settings := operatorRequest(handler, "GET", "/api/config", "", "")
	requireStatus(t, settings, 200)
	requireNoError(t, json.Unmarshal(settings.Body.Bytes(), &config))
	if config.MCP.URL != resource || config.MCP.ClientID != operatorTestClient || config.MCP.Telemetry {
		t.Fatalf("unexpected console MCP settings: %+v", config.MCP)
	}
	wantChallenge := `Bearer resource_metadata="https://api.example` + mcpMetadataPath + `"`
	metadata := operatorRequest(handler, "GET", mcpMetadataPath, "", "")
	requireStatus(t, metadata, 200)
	rootMetadata := operatorRequest(handler, "GET", mcpMetadataRoot, "", "")
	requireStatus(t, rootMetadata, 200)
	if !bytes.Equal(rootMetadata.Body.Bytes(), metadata.Body.Bytes()) {
		t.Fatal("root and resource-specific metadata differ")
	}
	var document struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	requireNoError(t, json.Unmarshal(metadata.Body.Bytes(), &document))
	if document.Resource != resource || !slices.Equal(document.Servers, []string{s.params.tokenIssuer()}) {
		t.Fatalf("unexpected resource metadata: %+v", document)
	}
	unauthenticated := operatorRequest(handler, "POST", mcpPath, "", "")
	requireStatus(t, unauthenticated, 401)
	if got := unauthenticated.Header().Get("WWW-Authenticate"); got != wantChallenge {
		t.Fatalf("challenge = %q, want %q", got, wantChallenge)
	}
	for _, tc := range []struct {
		name   string
		claim  string
		value  any
		signer any
	}{
		{name: "telemetry client", claim: "client_id", value: mcpClient},
		{name: "Grafana client", claim: "client_id", value: grafanaClient},
		{name: "browser session", claim: "client_id", value: nil},
		{name: "wrong audience", claim: "aud", value: "authenticated"},
		{name: "additional audience", claim: "aud", value: []string{resource, "https://other.example/mcp"}},
		{name: "missing session ID", claim: "session_id", value: nil},
		{name: "wrong issuer", claim: "iss", value: "https://other.example/auth/v1"},
		{name: "expired", claim: "exp", value: time.Now().Add(-time.Second).Unix()},
		{name: "anonymous", claim: "is_anonymous", value: true},
		{name: "invalid UUID", claim: "sub", value: "not-a-user"},
		{name: "wrong algorithm", signer: []byte("not-a-signing-key")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.MapClaims{"sub": ownerA, "aud": resource, "client_id": operatorTestClient}
			if tc.claim != "" {
				claims[tc.claim] = tc.value
			}
			signer := tc.signer
			if signer == nil {
				signer = auth.key("key-1")
			}
			token := auth.token(t, "key-1", signer, claims)
			resp := operatorRequest(handler, "POST", mcpPath, token, "")
			requireStatus(t, resp, 401)
			if resp.Header().Get("WWW-Authenticate") != wantChallenge+`, error="invalid_token"` {
				t.Fatal("missing invalid-token challenge")
			}
		})
	}
	valid := auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
		"sub": ownerA, "aud": resource, "client_id": operatorTestClient,
	})
	requireStatus(t, operatorRequest(handler, "GET", "/api/orchestrators", valid, ""), 403)
	req := httptest.NewRequest("POST", resource, nil)
	req.Header.Set("Origin", "https://other.example")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	requireStatus(t, resp, 403)
	req = httptest.NewRequest("POST", "https://other.example"+mcpPath, nil)
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	requireStatus(t, resp, 403)
}

func TestMCPDelegatesOnlyTelemetryWithLiveFilters(t *testing.T) {
	fixture := newTestServer(t)
	auth := newMCPAuth(t)
	p := fixture.params
	p.SupabaseURL, p.TelemetryEnabled, p.ControlCenterMCPOAuthClientID = auth.url, true, operatorTestClient
	signer, issuer := newMCPTelemetrySigner(p), p.mcpTelemetryIssuer()
	start := func(prefix string) *httptest.Server {
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				Method string `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || r.URL.Path != "/mcp" || r.Method != "POST" {
				w.WriteHeader(400)
				return
			}
			var result any
			switch req.Method {
			case "tools/list":
				if r.Header.Get("Authorization") != "" {
					w.WriteHeader(403)
					return
				}
				schema := map[string]string{"type": "object"}
				result = map[string]any{"tools": []map[string]any{
					{"name": "query", "inputSchema": schema},
					{"name": "issue_invitation", "inputSchema": schema},
				}}
			case "tools/call":
				time.Sleep(25 * time.Millisecond)
				token := bearer(r)
				if req.Params.Name != "query" {
					w.WriteHeader(403)
					return
				}
				claims := jwt.MapClaims{}
				_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
					return &signer.key.PublicKey, nil
				}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience(mcpTelemetryAudience),
					jwt.WithIssuer(issuer), jwt.WithExpirationRequired())
				if err != nil || claims["sub"] != ownerA {
					w.WriteHeader(403)
					return
				}
				result = map[string]any{"content": []map[string]string{{"type": "text", "text": prefix}},
					"structuredContent": claims["vm_access"]}
			default:
				w.WriteHeader(400)
				return
			}
			if prefix == "logs" {
				payload, err := json.Marshal(result)
				if err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				fmt.Fprint(w, "\xef\xbb\xbf: keepalive\r\n\r\n")
				fmt.Fprint(w, "event: progress\rdata: ignored\r\r")
				fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
				fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n")
				fmt.Fprintf(w, "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\r\ndata: \"result\":%s}\r\n\r\n", payload)
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
				case <-time.After(time.Second):
					t.Error("MCP client did not close the event stream after the matching response")
				}
				return
			}
			respond(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		}))
		t.Cleanup(backend.Close)
		return backend
	}
	metrics, logs := start("metrics"), start("logs")
	p.MCPMetricsURL, p.MCPLogsURL = metrics.URL, logs.URL
	server := New(fixture.db, p, fixture.logger)
	oauthToken := auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
		"sub": ownerA, "aud": server.mcpURL(), "client_id": operatorTestClient,
		"session_id": mcpTestSession(t, fixture, ownerA, operatorTestClient),
		"vm_access":  map[string]any{"metrics_extra_filters": []string{`{__name__!=""}`}, "logs_extra_filters": []string{"*"}},
	})
	public := server.PublicHandler()
	rpc := func(method, params string) string {
		t.Helper()
		response := operatorRequest(public, "POST", mcpPath, oauthToken, mcpRPCBody(t, method, json.RawMessage(params)))
		requireStatus(t, response, 200)
		return response.Body.String()
	}
	list := rpc("tools/list", "{}")
	// The sign-in HTTP client can have a shorter timeout than a telemetry query.
	server.client.Timeout = 10 * time.Millisecond
	for _, name := range []string{"list_orchestrators", "set_app_policy", "metrics_query", "logs_query"} {
		if !strings.Contains(list, name) {
			t.Fatalf("missing %s: %s", name, list)
		}
	}
	if strings.Contains(list, "invitation") || strings.Contains(list, "accept_invite") {
		t.Fatal(list)
	}
	for _, name := range []string{"issue_invitation", "metrics_issue_invitation"} {
		if result := rpc("tools/call", `{"name":"`+name+`","arguments":{}}`); !strings.Contains(result, "unknown tool") {
			t.Fatalf("invitation tool %s could be called: %s", name, result)
		}
	}
	if bodies := rpc("tools/call", `{"name":"list_orchestrators"}`); !strings.Contains(bodies, orchA) {
		t.Fatal(bodies)
	}
	for _, kind := range telemetryKinds {
		if result := rpc("tools/call", `{"name":"`+kind+`_query","arguments":{}}`); !strings.Contains(result, orchA) ||
			strings.Contains(result, `["*"]`) || strings.Contains(result, orchB) {
			t.Fatalf("expected scoped %s result, got %s", kind, result)
		}
	}
	adminA(t, fixture)
	if result := rpc("tools/call", `{"name":"logs_query","arguments":{}}`); !strings.Contains(result, `["*"]`) {
		t.Fatalf("expected fleet-wide logs after granting administrator, got %s", result)
	}
	if result := rpc("tools/call", `{"name":"list_members","arguments":{"orchestrator_address":"`+orchB+`"}}`); !strings.Contains(result, "orchestrator_access_required") {
		t.Fatalf("administrator gained operator membership: %s", result)
	}
	execSQL(t, fixture.db, `UPDATE lpcc.administrator_grants SET revoked_at=now(),revision=revision+1 WHERE bound_user_id=$1`, ownerA)
	execSQL(t, fixture.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerA)
	if result := rpc("tools/call", `{"name":"metrics_query","arguments":{}}`); !strings.Contains(result, `orchestrator=\"-\"`) {
		t.Fatalf("expected empty telemetry scope after revocation, got %s", result)
	}

	metrics.Close()
	list = rpc("tools/list", "{}")
	if !strings.Contains(list, "list_orchestrators") || !strings.Contains(list, "logs_query") || strings.Contains(list, "metrics_query") {
		t.Fatalf("unexpected tool discovery with metrics unavailable: %s", list)
	}
	if result := rpc("tools/call", `{"name":"metrics_query","arguments":{}}`); !strings.Contains(result, `"isError":true`) ||
		!strings.Contains(result, "telemetry is temporarily unavailable") {
		t.Fatalf("expected an unavailable telemetry tool error, got %s", result)
	}
}

func TestMCPBackendEventStreamResponseLimit(t *testing.T) {
	const reply = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"
	keepalive := ":" + strings.Repeat(" ", 512) + "\n\n"
	for _, tc := range []struct {
		name string
		size int
		want error
	}{
		{"reply ends at the limit", telemetryMaxResponseBytes, nil},
		{"reply exceeds the limit", telemetryMaxResponseBytes + 1, errMCPBackendRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			padding := tc.size - len(reply)
			stream := strings.Repeat(keepalive, padding/len(keepalive)) +
				strings.Repeat("\n", padding%len(keepalive)) + reply + keepalive
			response := &http.Response{
				Header: http.Header{"Content-Type": {"text/event-stream"}},
				Body:   io.NopCloser(strings.NewReader(stream)),
			}
			var result json.RawMessage
			if err := readMCPBackendResponse(response, &result); !errors.Is(err, tc.want) {
				t.Fatalf("SSE response returned %s, %v, want %v", result, err, tc.want)
			}
			if tc.want == nil && string(result) != "{}" {
				t.Fatalf("SSE reply = %s, want {}", result)
			}
		})
	}
}

func TestMCPTokenHook(t *testing.T) {
	s := newTestServer(t)
	s.params.PublicAPIURL = "https://api.example/"
	s.params.ControlCenterMCPOAuthClientID = operatorTestClient
	requireNoError(t, s.ConfigureMCP(t.Context()))
	hook := func(client string) map[string]any {
		t.Helper()
		event, err := json.Marshal(map[string]any{
			"user_id": ownerA,
			"claims": map[string]any{
				"aud": "authenticated", "sub": ownerA, "client_id": client, "vm_access": "discard", "grafana_role": "discard",
			},
		})
		requireNoError(t, err)
		var raw []byte
		requireNoError(t, s.db.QueryRow(`SELECT lpcc.app_session_claims($1::jsonb)`, string(event)).Scan(&raw))
		var out struct {
			Claims map[string]any `json:"claims"`
		}
		requireNoError(t, json.Unmarshal(raw, &out))
		return out.Claims
	}
	operator := hook(operatorTestClient)
	if operator["aud"] != s.mcpURL() || operator["vm_access"] != nil || operator["grafana_role"] != nil {
		t.Fatalf("operator claims: %v", operator)
	}
	telemetry := hook(mcpClient)
	if telemetry["aud"] != "authenticated" || telemetry["grafana_role"] != "Editor" || telemetry["vm_access"] == nil {
		t.Fatalf("telemetry claims: %v", telemetry)
	}
	s.params.ControlCenterMCPOAuthClientID = ""
	requireNoError(t, s.ConfigureMCP(t.Context()))
	if got := hook(operatorTestClient)["aud"]; got != "authenticated" {
		t.Fatalf("disabled operator client audience = %v", got)
	}
}

func TestMCPTools(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	own := enroll(t, s, ownerA, strings.Repeat("a", 64))["node_id"]
	foreign := enroll(t, s, ownerB, strings.Repeat("b", 64))["node_id"]
	app := publishAssignmentRevision(t, s, registryFixture(t), "")
	requireStatus(t, request(t, s, "GET", "/api/machines/"+foreign+"/status", "session-a", nil), 200)

	auth := newMCPAuth(t)
	p := s.params
	p.PublicAPIURL = "https://api.example"
	p.SupabaseURL = auth.url
	p.ControlCenterMCPOAuthClientID = operatorTestClient
	p.TelemetryEnabled = false
	operator := New(s.db, p, s.logger)
	requireNoError(t, operator.ConfigureMCP(t.Context()))
	handler := operator.PublicHandler()
	session := mcpTestSession(t, s, ownerA, operatorTestClient)
	token := auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
		"sub": ownerA, "aud": operator.mcpURL(), "client_id": operatorTestClient, "session_id": session,
	})
	batch := httptest.NewRequest("POST", operator.mcpURL(), strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`))
	batch.Header.Set("Authorization", "Bearer "+token)
	batch.Header.Set("Content-Type", "application/json")
	batch.Header.Set("Accept", "application/json, text/event-stream")
	batchResponse := httptest.NewRecorder()
	handler.ServeHTTP(batchResponse, batch)
	requireStatus(t, batchResponse, 400)
	if !strings.Contains(batchResponse.Body.String(), "Send one MCP message") {
		t.Fatal(batchResponse.Body.String())
	}
	rpc := func(method string, params any) json.RawMessage {
		t.Helper()
		response := operatorRequest(handler, "POST", mcpPath, token, mcpRPCBody(t, method, params))
		requireStatus(t, response, 200)
		var reply struct {
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		requireNoError(t, json.Unmarshal(response.Body.Bytes(), &reply))
		if reply.Result == nil {
			return reply.Error
		}
		return reply.Result
	}
	call := func(name string, args map[string]any) json.RawMessage {
		t.Helper()
		return rpc("tools/call", map[string]any{"name": name, "arguments": args})
	}
	requireContent := func(result json.RawMessage, want string) {
		t.Helper()
		if !bytes.Contains(result, []byte(want)) {
			t.Fatalf("missing %q in %s", want, result)
		}
	}

	requireContent(rpc("initialize", map[string]any{
		"protocolVersion": "2025-11-25", "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "operator test", "version": "1"},
	}), "livepeer-control-center")
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			Annotations struct {
				ReadOnly bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	requireNoError(t, json.Unmarshal(rpc("tools/list", map[string]any{}), &list))
	writeTools := []string{"create_publisher_catalog", "publish_publisher_app", "retire_publisher_app_revision", "set_app_policy"}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		if tool.Annotations.ReadOnly == slices.Contains(writeTools, tool.Name) {
			t.Fatalf("unexpected read-only hint for %s", tool.Name)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{
		"create_publisher_catalog", "get_machine_status", "get_publisher_app", "get_publisher_app_revision",
		"list_apps", "list_machines", "list_members", "list_orchestrators", "list_publisher_apps", "list_publisher_catalogs", "list_publisher_members",
		"publish_publisher_app", "retire_publisher_app_revision", "set_app_policy", "validate_publisher_app",
	}) {
		t.Fatalf("tools = %v", names)
	}
	ownScope := map[string]any{"orchestrator_address": orchA}
	foreignScope := map[string]any{"orchestrator_address": orchB}
	for _, tc := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"list_orchestrators", nil, orchA},
		{"list_members", ownScope, ownerA},
		{"list_machines", ownScope, own},
		{"get_machine_status", map[string]any{"node_id": own}, own},
		{"list_apps", ownScope, app.CatalogPath},
		{"list_members", foreignScope, "orchestrator_access_required"},
		{"list_machines", foreignScope, "orchestrator_access_required"},
		{"list_apps", foreignScope, "orchestrator_access_required"},
		{"get_machine_status", map[string]any{"node_id": foreign}, "machine_not_found"},
	} {
		requireContent(call(tc.tool, tc.args), tc.want)
	}
	adminToken := token
	token = auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
		"sub": ownerB, "aud": operator.mcpURL(), "client_id": operatorTestClient,
		"session_id": mcpTestSession(t, s, ownerB, operatorTestClient),
	})
	requireContent(call("get_machine_status", map[string]any{"node_id": foreign}), foreign)
	requireContent(call("get_machine_status", map[string]any{"node_id": own}), "machine_not_found")
	token = adminToken
	requireContent(call("set_app_policy", map[string]any{
		"orchestrator_address": orchA, "name": app.CatalogPath, "denied": true,
	}), "expected_generation")
	change := map[string]any{"orchestrator_address": orchB, "name": app.CatalogPath, "denied": true, "expected_generation": 0}
	requireContent(call("set_app_policy", change), "orchestrator_access_required")
	change["orchestrator_address"] = orchA
	policyBody := mcpRPCBody(t, "tools/call", map[string]any{"name": "set_app_policy", "arguments": change})

	// A reverse proxy can preserve the configured public Host on a loopback listener.
	proxyCall := func(ctx context.Context, version, body string) *httptest.ResponseRecorder {
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43811})
		req := httptest.NewRequestWithContext(ctx, "POST", operator.mcpURL(), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("MCP-Protocol-Version", version)
		if version == "2026-07-28" {
			req.Header.Set("Mcp-Method", "subscriptions/listen")
		}
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		return resp
	}
	listResponse := proxyCall(t.Context(), "2025-11-25", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	requireStatus(t, listResponse, 200)
	requireContent(listResponse.Body.Bytes(), "set_app_policy")

	listenCtx, stopListening := context.WithTimeout(t.Context(), 500*time.Millisecond)
	listenResponse := proxyCall(listenCtx, "2026-07-28", `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{
 "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}},
 "notifications":{"toolsListChanged":true}
}}`)
	stopListening()
	requireStatus(t, listenResponse, 200)
	requireContent(listenResponse.Body.Bytes(), "notifications/subscriptions/acknowledged")

	// Policy writes must stop while waiting for the lock when the older transport's request expires.
	lock, err := s.db.BeginTx(t.Context(), nil)
	requireNoError(t, err)
	defer lock.Rollback()
	_, err = lock.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock(1129073483,2)`)
	requireNoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		proxyCall(ctx, "2025-03-26", policyBody)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("policy write remained blocked after the request expired")
	}
	requireNoError(t, lock.Rollback())

	execSQL(t, s.db, `UPDATE auth.users SET banned_until=now()+interval '1 day' WHERE id=$1`, ownerA)
	requireStatus(t, operatorRequest(handler, "POST", mcpPath, token, policyBody), 401)
	execSQL(t, s.db, `UPDATE auth.users SET banned_until=now()-interval '1 day' WHERE id=$1`, ownerA)
	requireContent(call("set_app_policy", change), `"generation":1`)
	requireContent(call("set_app_policy", change), "policy_conflict")
	change["expected_generation"] = 1
	change["denied"] = false
	requireContent(call("set_app_policy", change), `"generation":2`)
	requireContent(call("list_apps", ownScope), `"generation":2`)
	var audited int
	requireNoError(t, s.db.QueryRow(`SELECT count(*) FROM lpcc.admin_audit_events
 WHERE actor_id=$1 AND target_id=$2 AND action IN ('orchestrator.policy.deny','orchestrator.policy.allow')`,
		ownerA, orchA+"/"+app.CatalogPath).Scan(&audited))
	if audited != 2 {
		t.Fatalf("policy audit events for the signed-in actor = %d", audited)
	}
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1 AND orchestrator_address=$2`, ownerA, orchA)
	requireContent(call("get_machine_status", map[string]any{"node_id": own}), "machine_not_found")
	requireContent(call("list_machines", ownScope), "orchestrator_access_required")
	execSQL(t, s.db, `DELETE FROM auth.sessions WHERE id=$1`, session)
	listBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	now := operator.mcp.clock()
	operator.mcp.clock = func() time.Time { return now }
	for range int(mcpBurst) {
		w := operatorRequest(handler, "POST", mcpPath, token, listBody)
		if w.Code == http.StatusTooManyRequests {
			break
		}
		requireStatus(t, w, 401)
	}
	requireStatus(t, operatorRequest(handler, "POST", mcpPath, token, listBody), 429)
	renewed := auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
		"sub": ownerA, "aud": operator.mcpURL(), "client_id": operatorTestClient,
		"session_id": mcpTestSession(t, s, ownerA, operatorTestClient),
	})
	requireStatus(t, operatorRequest(handler, "POST", mcpPath, renewed, listBody), 200)
}
