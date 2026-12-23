package controlplane

import (
	"encoding/json"
	"strings"
	"testing"
	"uuid"

	"github.com/golang-jwt/jwt/v5"
)

func TestMCPPublisherLifecycle(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerB)

	auth := newMCPAuth(t)
	p := s.params
	p.PublicAPIURL = "https://api.example"
	p.SupabaseURL = auth.url
	p.ControlCenterMCPOAuthClientID = operatorTestClient
	p.TelemetryEnabled = false
	server := New(s.db, p, s.logger)
	requireNoError(t, server.ConfigureMCP(t.Context()))
	handler := server.PublicHandler()
	token := func(user string) string {
		return auth.token(t, "key-1", auth.key("key-1"), jwt.MapClaims{
			"sub": user, "aud": server.mcpURL(), "client_id": operatorTestClient,
			"session_id": mcpTestSession(t, s, user, operatorTestClient),
		})
	}
	admin, publisher := token(ownerA), token(ownerB)
	call := func(session, name string, args map[string]any, wantError string) json.RawMessage {
		t.Helper()
		body := mcpRPCBody(t, "tools/call", map[string]any{"name": name, "arguments": args})
		response := operatorRequest(handler, "POST", mcpPath, session, body)
		requireStatus(t, response, 200)
		var reply struct {
			Result struct {
				IsError bool            `json:"isError"`
				Data    json.RawMessage `json:"structuredContent"`
			}
			Error json.RawMessage
		}
		requireNoError(t, json.Unmarshal(response.Body.Bytes(), &reply))
		if reply.Error != nil || reply.Result.IsError != (wantError != "") ||
			(wantError != "" && !strings.Contains(response.Body.String(), wantError)) ||
			(wantError == "" && reply.Result.Data == nil) {
			t.Fatalf("%s returned %s, expected error %q", name, response.Body.String(), wantError)
		}
		return reply.Result.Data
	}
	check := func(body json.RawMessage, want string) {
		t.Helper()
		if !strings.Contains(string(body), want) {
			t.Fatalf("missing %s in %s", want, body)
		}
	}
	call(publisher, "create_publisher_catalog", map[string]any{"slug": "Acme"}, "publisher_orchestrator_required")
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerB, orchB)
	call(publisher, "create_publisher_catalog", map[string]any{"slug": "Acme"}, "")
	call(admin, "create_publisher_catalog", map[string]any{"slug": "ACME"}, "catalog_slug_unavailable")
	check(call(publisher, "list_publisher_catalogs", map[string]any{}, ""), `"slug":"acme"`)
	check(call(admin, "list_publisher_catalogs", map[string]any{}, ""), `"catalogs":[]`)
	catalog := map[string]any{"catalog": "acme"}
	call(admin, "list_publisher_members", catalog, "publisher_access_required")
	check(call(publisher, "list_publisher_members", catalog, ""), "b@example.invalid")

	source := publisherFixture(t, "Music", "Visual")
	args := map[string]any{"catalog": "ACME", "source_toml": source}
	call(admin, "validate_publisher_app", args, "publisher_access_required")
	call(admin, "publish_publisher_app", args, "publisher_access_required")
	call(publisher, "publish_publisher_app", map[string]any{"catalog": "", "source_toml": source}, "catalog_not_found")
	call(publisher, "publish_publisher_app", map[string]any{
		"catalog": "acme", "source_toml": publisherFixture(t, "Music", "other/visual"),
	}, "apps[0].name")
	check(call(publisher, "validate_publisher_app", args, ""), `"name":"acme/visual"`)
	large := source + "\n#"
	large += strings.Repeat("<", (256<<10)-len(large))
	check(call(publisher, "validate_publisher_app", map[string]any{"catalog": "acme", "source_toml": large}, ""), `"name":"acme/visual"`)

	readChange := func(data json.RawMessage) CatalogRevision {
		t.Helper()
		var change struct{ Revision CatalogRevision }
		requireNoError(t, json.Unmarshal(data, &change))
		if change.Revision.CatalogPath != "acme/music" || change.Revision.Publisher != "acme" || change.Revision.PublishedBy != "" {
			t.Fatalf("incorrect publication %s", data)
		}
		return change.Revision
	}
	first := readChange(call(publisher, "publish_publisher_app", args, ""))
	check(call(publisher, "list_publisher_apps", map[string]any{"catalog": "acme"}, ""), first.RevisionID)
	workload := map[string]any{"catalog": "acme", "name": "MUSIC"}
	check(call(publisher, "get_publisher_app", workload, ""), first.RevisionID)
	call(admin, "get_publisher_app", workload, "publisher_access_required")
	workload["revision_id"] = first.RevisionID
	check(call(publisher, "get_publisher_app_revision", workload, ""), `"source_toml":`)
	call(admin, "get_publisher_app_revision", workload, "publisher_access_required")

	args["name"] = "music"
	args["source_toml"] = strings.Replace(source, `app_version = "1"`, `app_version = "2"`, 1)
	call(publisher, "publish_publisher_app", args, "invalid_precondition")
	args["expected_head_revision_id"] = first.RevisionID
	second := readChange(call(publisher, "publish_publisher_app", args, ""))
	if first.RevisionID == second.RevisionID {
		t.Fatal("update returned the original revision")
	}
	args["source_toml"] = strings.Replace(source, `app_version = "1"`, `app_version = "3"`, 1)
	call(publisher, "publish_publisher_app", args, "stale_head")

	workload["expected_state_version"] = 1
	call(admin, "retire_publisher_app_revision", workload, "publisher_access_required")
	invite := publisherInvite(t, s, testPublisherCatalogs+"/acme", "session-b")
	signed := request(t, s, "POST", publisherInviteAccept, "session-a", invite)
	requireStatus(t, signed, 200)
	check(call(admin, "list_publisher_members", catalog, ""), "a@example.invalid")
	tombstone := call(admin, "retire_publisher_app_revision", workload, "")
	check(tombstone, `"version":2`)
	if strings.Contains(string(tombstone), `"retired_by"`) {
		t.Fatal(string(tombstone))
	}
	requireStatus(t, request(t, s, "DELETE", testPublisherCatalogs+"/acme/members/"+ownerA, "session-b", nil), 204)
	call(admin, "list_publisher_members", catalog, "publisher_access_required")
	check(call(publisher, "retire_publisher_app_revision", workload, ""), `"changed":false`)
	delete(workload, "expected_state_version")
	call(admin, "get_publisher_app_revision", workload, "publisher_access_required")
	for _, action := range []string{"catalog.create", "app.create", "app.publish"} {
		var total int
		requireNoError(t, s.db.QueryRow(`SELECT count(*) FROM lpcc.admin_audit_events
		 WHERE actor_id=$1 AND action=$2 AND outcome='success'`, ownerB, action).Scan(&total))
		if total != 1 {
			t.Fatalf("%s recorded %d successful publisher audit events", action, total)
		}
	}
}

func TestMCPPublisherToolsRequireNewOAuthClient(t *testing.T) {
	s := newTestServer(t)
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 23))
	s.params.PublicAPIURL = "https://api.example"
	s.params.ControlCenterMCPOAuthClientID = operatorTestClient
	execSQL(t, s.db, `INSERT INTO lpcc.operator_mcp_oauth(client_id,resource) VALUES($1,$2)`,
		operatorTestClient, s.mcpURL())
	execSQL(t, s.db, `CREATE TABLE auth.oauth_clients(id uuid PRIMARY KEY)`)
	execSQL(t, s.db, `INSERT INTO auth.oauth_clients(id) VALUES($1)`, mcpClient)
	requireNoError(t, Migrate(t.Context(), s.db))
	requireNoError(t, s.ConfigureMCP(t.Context()))
	if s.mcp.publisherTools {
		t.Fatal("the previously configured client gained publisher access")
	}
	s.params.ControlCenterMCPOAuthClientID = mcpClient
	requireNoError(t, s.ConfigureMCP(t.Context()))
	if s.mcp.publisherTools {
		t.Fatal("a previously registered inactive client gained publisher access")
	}
	s.params.ControlCenterMCPOAuthClientID = uuid.New().String()
	requireNoError(t, s.ConfigureMCP(t.Context()))
	if !s.mcp.publisherTools {
		t.Fatal("the new OAuth client cannot access publisher tools")
	}
}
