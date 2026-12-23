package controlplane

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func requireRateLimit(t *testing.T, w *httptest.ResponseRecorder, code, retry string) {
	t.Helper()
	requireCode(t, w, http.StatusTooManyRequests, code)
	if got := w.Header().Get("Retry-After"); got != retry {
		t.Fatalf("Retry-After = %q, want %q", got, retry)
	}
}

func TestOperatorRateLimitsBeforeDatabase(t *testing.T) {
	p := testParams()
	p.SupabaseURL = "https://auth.example"
	s := New(nil, p, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	s.now = func() time.Time { return now }
	s.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"` + ownerA + `"}`))}, nil
	})
	grant, _, err := s.params.signEnrollment(ownerA, orchA, now)
	requireNoError(t, err)
	for _, tc := range []struct {
		path, token, retry string
		burst              int
	}{
		{"/api/bootstrap-token", "session-a", "12", 5},
		{"/v1/nodes/register", grant, "30", 10},
		{"/api/publisher/catalogs/acme/apps/validate", "session-a", "2", 10},
	} {
		for range tc.burst {
			requireStatus(t, request(t, s, http.MethodPost, tc.path, tc.token, nil), http.StatusBadRequest)
		}
		requireRateLimit(t, request(t, s, http.MethodPost, tc.path, tc.token, nil), "rate_limited", tc.retry)
	}
	requireRateLimit(t, request(t, s, http.MethodPost, "/api/publisher/catalogs/acme/apps", "session-a", nil), "rate_limited", "2")
}

func TestPublisherRateLimitSharedBetweenRESTAndMCP(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := s.mcpServer().Connect(context.WithValue(t.Context(), mcpUserKey{}, ownerA), serverTransport, nil)
	requireNoError(t, err)
	t.Cleanup(func() { _ = serverSession.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	clientSession, err := client.Connect(t.Context(), clientTransport, nil)
	requireNoError(t, err)
	t.Cleanup(func() { _ = clientSession.Close() })

	rest := func(slug string) *httptest.ResponseRecorder {
		return request(t, s, http.MethodPost, testPublisherCatalogs, "session-a", map[string]string{"slug": slug})
	}
	call := func(slug string) *mcp.CallToolResult {
		result, err := clientSession.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "create_publisher_catalog", Arguments: map[string]any{"slug": slug},
		})
		requireNoError(t, err)
		return result
	}
	requireCode(t, rest("invalid slug"), http.StatusBadRequest, "invalid_catalog_slug")
	if result := call("invalid slug"); !result.IsError {
		t.Fatalf("accepted invalid MCP catalog slug: %+v", result)
	}
	requireStatus(t, rest("alpha"), http.StatusCreated)
	if result := call("beta"); result.IsError {
		t.Fatalf("MCP catalog creation failed: %+v", result)
	}
	requireRateLimit(t, rest("gamma"), "rate_limited", "720")
	result := call("gamma")
	if !result.IsError || len(result.Content) != 1 {
		t.Fatalf("unexpected MCP result: %+v", result)
	}
	if content, ok := result.Content[0].(*mcp.TextContent); !ok || !strings.Contains(content.Text, "Retry after 720 seconds") {
		t.Fatalf("MCP response missing retry delay: %+v", result.Content[0])
	}
}

func TestMCPLimitBeforeSessionQuery(t *testing.T) {
	s, auth := mcpServer(t)
	now := time.Now()
	s.mcp.clock = func() time.Time { return now }
	for range mcpBurst {
		if ok, _ := s.mcp.sessionBudget.allow(ownerC, now); !ok {
			t.Fatal("MCP burst exhausted too soon")
		}
	}
	token := auth.token(t, "key-1", auth.key("key-1"), nil)
	w := operatorRequest(s.PublicHandler(), http.MethodPost, mcpPath, token, mcpRPCBody(t, "tools/list", nil))
	requireRateLimit(t, w, "mcp_rate_limited", "1")
}

func TestPublisherPublicationRateLimitPerCatalog(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	now := time.Now()
	s.now = func() time.Time { return now }
	for _, slug := range []string{"acme", "other"} {
		requireStatus(t, request(t, s, http.MethodPost, testPublisherCatalogs, "session-a", map[string]string{"slug": slug}), 201)
	}
	acme := testPublisherCatalogs + "/acme"
	invite := publisherInvite(t, s, acme, "session-a")
	requireStatus(t, request(t, s, http.MethodPost, publisherInviteAccept, "session-b", invite), 200)
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerB)
	source := map[string]string{"source_toml": publisherFixture(t, "music", "music")}
	publish := func(catalog, session string) *httptest.ResponseRecorder {
		return request(t, s, http.MethodPost, catalog+"/apps", session, source)
	}
	for range 5 {
		requireCode(t, publish(acme, "session-b"), 403, "publisher_orchestrator_required")
	}
	requireStatus(t, publish(acme, "session-a"), 201)
	for range 4 {
		requireStatus(t, publish(acme, "session-a"), 200)
	}
	requireRateLimit(t, publish(acme, "session-a"), "rate_limited", "6")
	failedAudits := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE outcome='failure'`)
	source["catalog"] = "acme"
	requireRateLimit(t, request(t, s, http.MethodPost, "/api/admin/apps", "session-a", source), "rate_limited", "6")
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE outcome='failure'`) != failedAudits {
		t.Fatal("rate-limited admin publication created a failure audit")
	}
	delete(source, "catalog")
	requireStatus(t, publish(testPublisherCatalogs+"/other", "session-a"), 201)
}
