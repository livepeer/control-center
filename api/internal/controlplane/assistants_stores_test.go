package controlplane

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.yaml.in/yaml/v3"
)

// assistantService returns the environment deploy/compose.yaml gives one of
// the MCP servers, so that the test runs them as the deployment does.
func assistantService(t *testing.T, name string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../../../deploy/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatal(err)
	}
	environment := compose.Services[name].Environment
	if len(environment) == 0 {
		t.Fatal("deploy/compose.yaml has no environment for", name)
	}
	return environment
}

// startAssistantServer runs an MCP server with the deployment's settings,
// pointed at this test's vmauth in place of the deployment's.
func startAssistantServer(t *testing.T, binary, service, gateway string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	home := t.TempDir()
	environment, pointed := assistantService(t, service), 0
	cmd := exec.Command(binary)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home}
	for name, value := range environment {
		switch {
		case name == "MCP_LISTEN_ADDR":
			value = address
		case strings.HasSuffix(name, "_INSTANCE_ENTRYPOINT"):
			if !strings.HasPrefix(value, "http://vmauth:8427/") {
				t.Fatalf("%s must reach the stores through vmauth, not %s", service, value)
			}
			value, pointed = gateway+strings.TrimPrefix(value, "http://vmauth:8427"), pointed+1
		}
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	if pointed != 1 {
		t.Fatalf("%s names %d stores", service, pointed)
	}
	output, err := os.CreateTemp(home, "mcp-*.log")
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			text, _ := os.ReadFile(output.Name())
			if len(text) > 4000 {
				text = text[len(text)-4000:]
			}
			t.Logf("%s output:\n%s", service, text)
		}
	})
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if resp, err := http.Get("http://" + address + "/health/liveness"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return "http://" + address
			}
		}
	}
	t.Fatal(service, "did not become healthy")
	return ""
}

// TestAssistantSeesOnlyWhatThePersonMaySee runs the whole way an assistant's
// question takes: this API's gateway, the pinned MCP servers with the
// deployment's settings, the pinned vmauth with deploy/vmauth.yaml, and the
// pinned stores. It calls every tool the servers offer for a member, an
// administrator and someone with no orchestrator, and checks whose data each
// answer holds.
func TestAssistantSeesOnlyWhatThePersonMaySee(t *testing.T) {
	vmauth, vmBinary, vlBinary := os.Getenv("VMAUTH_BINARY"), os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	binaries := map[string]string{telemetryMetrics: os.Getenv("MCP_METRICS_BINARY"), telemetryLogs: os.Getenv("MCP_LOGS_BINARY")}
	if vmauth == "" || vmBinary == "" || vlBinary == "" || binaries[telemetryMetrics] == "" || binaries[telemetryLogs] == "" {
		t.Skip("set VMAUTH_BINARY, VICTORIAMETRICS_BINARY, VICTORIALOGS_BINARY, MCP_METRICS_BINARY and MCP_LOGS_BINARY to the pinned releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)
	markers := seedReaderStores(t, metricsURL, logsURL, now)
	shows := func(text string) string {
		var named []string
		for name, marks := range markers {
			for _, mark := range marks {
				if strings.Contains(text, mark) {
					named = append(named, name)
					break
				}
			}
		}
		sort.Strings(named)
		return strings.Join(named, "+")
	}

	auth := newReaderIssuer(t, nil)
	token := func(client, metricsFilter, logsFilter string) string {
		return auth.sign(t, auth.key, jwt.MapClaims{"iss": auth.url, "aud": "authenticated", "role": "authenticated", "sub": "person-" + metricsFilter, "client_id": client,
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
			"vm_access": map[string]any{"metrics_extra_filters": []string{metricsFilter}, "logs_extra_filters": []string{logsFilter}}})
	}
	// The filters lpcc.app_session_claims writes for each kind of person.
	member := token(assistantClient, `{orchestrator=~"`+orchA+`"}`, `orchestrator:in("`+orchA+`")`)
	administrator := token(assistantClient, `{__name__!=""}`, "*")
	nobody := token(assistantClient, `{orchestrator="-"}`, `orchestrator:="-"`)

	stores := &gatewayUpstream{}
	gateway := startReadGateway(t, vmauth, map[string]string{"TELEMETRY_TOKEN_ISSUER": auth.url, "GRAFANA_OAUTH_CLIENT_ID": gatewayClient, "ASSISTANT_OAUTH_CLIENT_ID": assistantClient,
		"TELEMETRY_METRICS_URL": stores.front(t, metricsURL), "TELEMETRY_LOGS_URL": stores.front(t, logsURL)})

	p := testParams()
	p.SupabaseURL, p.PublicAPIURL, p.TelemetryEnabled = strings.TrimSuffix(auth.url, "/auth/v1"), "https://api.example", true
	p.AssistantClientID = assistantClient
	p.AssistantMetricsURL = startAssistantServer(t, binaries[telemetryMetrics], "mcp-metrics", gateway)
	p.AssistantLogsURL = startAssistantServer(t, binaries[telemetryLogs], "mcp-logs", gateway)
	api := httptest.NewServer(New(nil, p, nil).PublicHandler())
	t.Cleanup(api.Close)

	// ask sends one request the way an assistant does and returns the HTTP
	// status, the answer's text and whether the answer is an error.
	ask := func(kind, session, method string, params any) (int, string, bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, _ := http.NewRequest("POST", api.URL+"/mcp/"+kind, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+session)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var answer struct {
			Result struct {
				Content []struct {
					Text     string
					Resource struct{ Text string }
				} `json:"content"`
				IsError bool                    `json:"isError"`
				Tools   []struct{ Name string } `json:"tools"`
			} `json:"result"`
			Error *struct{ Message string } `json:"error"`
		}
		if resp.StatusCode != 200 || json.Unmarshal(raw, &answer) != nil {
			return resp.StatusCode, string(raw), true
		}
		var text []string
		for _, part := range answer.Result.Content {
			text = append(text, part.Text, part.Resource.Text)
		}
		for _, tool := range answer.Result.Tools {
			text = append(text, tool.Name)
		}
		if answer.Error != nil {
			return 200, answer.Error.Message, true
		}
		return 200, strings.Join(text, "\n"), answer.Result.IsError
	}
	call := func(kind, session, tool string, arguments map[string]any) (string, bool) {
		t.Helper()
		status, text, failed := ask(kind, session, "tools/call", map[string]any{"name": tool, "arguments": arguments})
		if status != 200 {
			t.Fatalf("%s %s answered %d: %s", kind, tool, status, text)
		}
		return text, failed
	}

	start, end := now.Add(-time.Hour).UTC().Format(time.RFC3339), now.Add(time.Minute).UTC().Format(time.RFC3339)
	type toolCase struct {
		arguments map[string]any
		// Whose data an administrator's answer holds. A member's holds A's
		// and nobody's holds none, whatever the tool.
		administrator string
		// For tools whose answers name no owner: what a member's answer must
		// hold to show that the tool worked at all.
		holds string
	}
	tools := map[string]map[string]toolCase{
		telemetryMetrics: {
			"query":        {map[string]any{"query": "last_over_time(up[10m])"}, "A+B+api+secrets", ""},
			"query_range":  {map[string]any{"query": "up", "start": start, "end": end, "step": "1m"}, "A+B+api+secrets", ""},
			"series":       {map[string]any{"match": "up", "start": start, "end": end}, "A+B+api+secrets", ""},
			"labels":       {map[string]any{"start": start, "end": end}, "A+B+api+secrets", ""},
			"label_values": {map[string]any{"label_name": "orchestrator", "start": start, "end": end}, "A+B+secrets", ""},
			"metrics":      {map[string]any{"start": start, "end": end}, "", `"up"`},
			// Answered from the server's own copy of the documentation.
			"documentation": {map[string]any{"query": "rate"}, "", "rate"},
		},
		telemetryLogs: {
			"query": {map[string]any{"query": "*", "start": start, "end": end}, "A+B+secrets", ""},
			"hits":  {map[string]any{"query": "*", "start": start, "end": end, "step": "1h", "field": []string{"orchestrator"}}, "A+B+secrets", ""},
			// A field with one value is left out unless asked for, and a member here has one log line.
			"facets":              {map[string]any{"query": "*", "start": start, "end": end, "keep_const_fields": true}, "A+B+secrets", ""},
			"stats_query":         {map[string]any{"query": "_time:1h | stats by (orchestrator) count() rows"}, "A+B+secrets", ""},
			"stats_query_range":   {map[string]any{"query": "* | stats by (orchestrator) count() rows", "start": start, "end": end, "step": "1h"}, "A+B+secrets", ""},
			"field_names":         {map[string]any{"query": "*", "start": start, "end": end}, "A+B+secrets", ""},
			"field_values":        {map[string]any{"query": "*", "start": start, "end": end, "field": "orchestrator"}, "A+B+secrets", ""},
			"stream_field_names":  {map[string]any{"query": "*", "start": start, "end": end}, "A+B+secrets", ""},
			"stream_field_values": {map[string]any{"query": "*", "start": start, "end": end, "field": "node_id"}, "A+B+secrets", ""},
			"stream_ids":          {map[string]any{"query": "*", "start": start, "end": end}, "A+B+secrets", ""},
			"streams":             {map[string]any{"query": "*", "start": start, "end": end}, "A+B+secrets", ""},
			"documentation":       {map[string]any{"query": "stats"}, "", "stats"},
		},
	}
	for _, kind := range telemetryKinds {
		if status, text, failed := ask(kind, member, "initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
			"clientInfo": map[string]string{"name": "test", "version": "0"}}); status != 200 || failed {
			t.Fatal(kind, "initialize:", status, text)
		}
		// The servers offer exactly the tools this test calls. A release that
		// adds one has to be looked at before it is let through.
		_, listed, _ := ask(kind, member, "tools/list", nil)
		var want []string
		for name := range tools[kind] {
			want = append(want, name)
		}
		sort.Strings(want)
		got := strings.Split(listed, "\n")
		sort.Strings(got)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("%s offers the tools %v, and this test knows %v", kind, got, want)
		}
		for name, c := range tools[kind] {
			for _, person := range []struct {
				who, session, sees string
			}{{"a member", member, "A"}, {"an administrator", administrator, c.administrator}, {"someone with no orchestrator", nobody, ""}} {
				text, failed := call(kind, person.session, name, c.arguments)
				if failed {
					t.Fatalf("%s %s failed for %s: %s", kind, name, person.who, text)
				}
				sees := person.sees
				if c.administrator == "" {
					sees = "" // This tool's answers name no owner.
				}
				if got := shows(text); got != sees {
					t.Fatalf("%s %s shows %s the data of %q, want %q:\n%s", kind, name, person.who, got, sees, text)
				}
				// The documentation is the server's own and the same for everybody.
				// What comes from a store is there for those who may read some of
				// it, and not for someone who may read nothing: not even a name.
				if wanted := person.session != nobody || name == "documentation"; c.holds != "" && strings.Contains(text, c.holds) != wanted {
					t.Fatalf("%s %s answered %s with %q: %v, want %v:\n%s", kind, name, person.who, c.holds, !wanted, wanted, text)
				}
			}
		}
	}

	// What a member asks for cannot widen what they see.
	for name, c := range map[string]struct {
		kind, tool string
		arguments  map[string]any
		sees       string
	}{
		"another orchestrator's series":         {telemetryMetrics, "query", map[string]any{"query": `last_over_time(up{orchestrator="` + orchB + `"}[10m])`}, ""},
		"every series beside their own":         {telemetryMetrics, "query", map[string]any{"query": `last_over_time(up[10m]) or last_over_time(up{orchestrator=~".+"}[10m])`}, "A"},
		"series without an orchestrator":        {telemetryMetrics, "query", map[string]any{"query": `last_over_time(up{orchestrator=""}[10m])`}, ""},
		"another orchestrator's series by name": {telemetryMetrics, "series", map[string]any{"match": `{orchestrator="` + orchB + `"}`, "start": start, "end": end}, ""},
		"another orchestrator's label values":   {telemetryMetrics, "label_values", map[string]any{"label_name": "orchestrator", "match": `{orchestrator="` + orchB + `"}`, "start": start, "end": end}, ""},
		"another orchestrator's logs":           {telemetryLogs, "query", map[string]any{"query": `orchestrator:=` + fmt.Sprintf("%q", orchB), "start": start, "end": end}, ""},
		"every orchestrator's logs":             {telemetryLogs, "query", map[string]any{"query": `orchestrator:* or *`, "start": start, "end": end}, "A"},
		"logs under another tenant":             {telemetryLogs, "query", map[string]any{"query": "*", "start": start, "end": end, "tenant": "1:0"}, ""},
		"another orchestrator's field values":   {telemetryLogs, "field_values", map[string]any{"query": `orchestrator:=` + fmt.Sprintf("%q", orchB), "start": start, "end": end, "field": "orchestrator"}, ""},
	} {
		text, _ := call(c.kind, member, c.tool, c.arguments)
		if got := shows(text); got != c.sees {
			t.Fatalf("a member asking for %s sees the data of %q, want %q:\n%s", name, got, c.sees, text)
		}
	}

	// Each tool that is switched off is unknown to the server, whoever asks.
	before, _ := stores.seen()
	for kind, names := range map[string][]string{
		telemetryMetrics: {"active_queries", "alerts", "downsampling_filters_debug", "explain_query", "export", "flags", "metric_relabel_debug", "metric_statistics",
			"metrics_metadata", "prettify_query", "retention_filters_debug", "rules", "test_rules", "top_queries", "tsdb_status", "tenants"},
		telemetryLogs: {"flags"},
	} {
		for _, name := range names {
			if text, failed := call(kind, administrator, name, map[string]any{"query": "up", "topN": 5}); !failed || shows(text) != "" {
				t.Fatalf("%s %s is switched off and still answered: %s", kind, name, text)
			}
		}
	}
	requests, filtered := stores.seen()
	if len(requests) != len(before) {
		t.Fatal("a tool that is switched off reached a store:", requests[len(before):])
	}
	// Every request that reached a store carried the filter of the person asked for.
	if filtered != len(requests) || len(requests) == 0 {
		t.Fatalf("%d of %d requests reached a store without a filter", len(requests)-filtered, len(requests))
	}

	// A token that Auth issued to Grafana is no way in for an assistant.
	if status, text, _ := ask(telemetryMetrics, token(gatewayClient, `{__name__!=""}`, "*"), "tools/list", nil); status != 401 {
		t.Fatal("a token issued to Grafana was let through:", status, text)
	}
}

// TestReadGatewayKeepsAssistantsAndGrafanaApart runs deploy/vmauth.yaml on the
// pinned vmauth and checks which app's tokens it lets through, with the
// assistants' client ID set, and with the word the Compose file gives it
// while there are no assistants.
//
// The Compose file never leaves either client ID empty or out: vmauth takes an
// empty one to mean an app whose ID is empty, and keeps the name of a value it
// is not given at all as written in its rules.
func TestReadGatewayKeepsAssistantsAndGrafanaApart(t *testing.T) {
	vmauth, vmBinary, vlBinary := os.Getenv("VMAUTH_BINARY"), os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	if vmauth == "" || vmBinary == "" || vlBinary == "" {
		t.Skip("set VMAUTH_BINARY, VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY to the pinned releases")
	}
	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)
	markers := seedReaderStores(t, metricsURL, logsURL, now)
	auth := newReaderIssuer(t, nil)
	// A member of orchestrator A, signed in to the app that client names. nil leaves the claim out.
	issued := func(client any, access map[string]any) string {
		claims := jwt.MapClaims{"iss": auth.url, "aud": "authenticated", "role": "authenticated", "sub": ownerA,
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix()}
		if client != nil {
			claims["client_id"] = client
		}
		if access != nil {
			claims["vm_access"] = access
		}
		return auth.sign(t, auth.key, claims)
	}
	metricsFilter, logsFilter := []string{`{orchestrator=~"` + orchA + `"}`}, []string{`orchestrator:in("` + orchA + `")`}
	session := func(client any) string {
		return issued(client, map[string]any{"metrics_extra_filters": metricsFilter, "logs_extra_filters": logsFilter})
	}
	// What the Compose file gives vmauth for a client ID that is not set.
	unset := map[string]string{}
	for _, setting := range []string{"GRAFANA_OAUTH_CLIENT_ID", "ASSISTANT_OAUTH_CLIENT_ID"} {
		given := assistantService(t, "vmauth")[setting]
		word, found := strings.CutPrefix(given, "${"+setting+":-")
		word, closed := strings.CutSuffix(word, "}")
		if !found || !closed || word == "" || strings.ContainsAny(word, "${}") {
			t.Fatalf("the Compose file must give vmauth a word that is no client ID while %s is not set, not %q", setting, given)
		}
		unset[setting] = word
	}
	for name, c := range map[string]struct {
		assistants string
		lets       bool
	}{
		"with the assistants' client ID":     {assistantClient, true},
		"with the word that is no client ID": {unset["ASSISTANT_OAUTH_CLIENT_ID"], false},
	} {
		gateway := startReadGateway(t, vmauth, map[string]string{"TELEMETRY_TOKEN_ISSUER": auth.url, "GRAFANA_OAUTH_CLIENT_ID": gatewayClient,
			"ASSISTANT_OAUTH_CLIENT_ID": c.assistants, "TELEMETRY_METRICS_URL": metricsURL, "TELEMETRY_LOGS_URL": logsURL})
		read := func(token, path string) (int, string) {
			req, _ := http.NewRequest("GET", gateway+path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			var owners []string
			for owner, marks := range markers {
				for _, mark := range marks {
					if bytes.Contains(body, []byte(mark)) {
						owners = append(owners, owner)
						break
					}
				}
			}
			sort.Strings(owners)
			return resp.StatusCode, strings.Join(owners, "+")
		}
		for _, path := range []string{"/metrics/api/v1/query?query=last_over_time(up[10m])", "/logs/select/logsql/query?query=*"} {
			// Grafana's tokens work whatever the assistants' setting is.
			if status, sees := read(session(gatewayClient), path); status != 200 || sees != "A" {
				t.Fatalf("%s, a token issued to Grafana got %d and the data of %q on %s", name, status, sees, path)
			}
			status, sees := read(session(assistantClient), path)
			if c.lets && (status != 200 || sees != "A") {
				t.Fatalf("%s, a token issued to the assistants got %d and the data of %q on %s", name, status, sees, path)
			}
			if !c.lets && (status != 401 || sees != "") {
				t.Fatalf("%s, a token issued to the assistants got %d and the data of %q on %s", name, status, sees, path)
			}
			// No setting makes a token of no app, or of another app, pass as an assistant's.
			for app, client := range map[string]any{"no app": nil, "another app": "4c1d0a52-other",
				"an app whose ID only contains the assistants'": "x" + assistantClient + "x", "an app whose ID only starts as the assistants'": assistantClient + "-2"} {
				if status, sees := read(session(client), path); status != 401 || sees != "" {
					t.Fatalf("%s, a token issued to %s got %d and the data of %q on %s", name, app, status, sees, path)
				}
			}
			// An assistant's token that does not say what it may read shows nothing:
			// vmauth adds no filter for one that is missing or empty.
			for lack, access := range map[string]map[string]any{
				"nothing about what it may read": nil,
				"no metrics filter":              {"logs_extra_filters": logsFilter},
				"no logs filter":                 {"metrics_extra_filters": metricsFilter},
				"an empty metrics filter":        {"metrics_extra_filters": []string{""}, "logs_extra_filters": logsFilter},
				"an empty logs filter":           {"metrics_extra_filters": metricsFilter, "logs_extra_filters": []string{""}},
			} {
				if status, sees := read(issued(assistantClient, access), path); status != 401 || sees != "" {
					t.Fatalf("%s, an assistant's token with %s got %d and the data of %q on %s", name, lack, status, sees, path)
				}
			}
		}
	}
}
