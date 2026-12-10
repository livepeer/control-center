package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	assistantClient = "0a1b2c3d-assistants"
	grafanaClient   = "9f8e7d6c-grafana"
)

// assistantAuth stands in for Auth: it publishes the keys it signs with, and
// a test can change them or take it away.
type assistantAuth struct {
	url string

	mu    sync.Mutex
	keys  map[string]any // kid to private key
	down  bool
	asked int
	// hold, when set, keeps Auth from answering until it is closed.
	hold chan struct{}
}

func (a *assistantAuth) timesAsked() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked
}

func newAssistantAuth(t *testing.T) *assistantAuth {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := &assistantAuth{keys: map[string]any{"key-1": key}}
	encode := base64.RawURLEncoding.EncodeToString
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v1/.well-known/jwks.json" {
			w.WriteHeader(404)
			return
		}
		auth.mu.Lock()
		auth.asked++
		hold := auth.hold
		auth.mu.Unlock()
		if hold != nil {
			<-hold
		}
		auth.mu.Lock()
		defer auth.mu.Unlock()
		if auth.down {
			w.WriteHeader(503)
			return
		}
		var published []map[string]string
		for kid, key := range auth.keys {
			switch key := key.(type) {
			case *ecdsa.PrivateKey:
				published = append(published, map[string]string{"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": kid,
					"x": encode(key.X.FillBytes(make([]byte, 32))), "y": encode(key.Y.FillBytes(make([]byte, 32)))})
			case *rsa.PrivateKey:
				published = append(published, map[string]string{"kty": "RSA", "alg": "RS256", "kid": kid,
					"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes())})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": published})
	}))
	t.Cleanup(server.Close)
	auth.url = server.URL
	return auth
}

// token is one that Auth would issue to the assistants' client for a member,
// changed as the test asks. A nil value removes a claim.
func (a *assistantAuth) token(t *testing.T, kid string, signer any, change jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{"iss": a.url + "/auth/v1", "sub": "person-a", "aud": "authenticated", "role": "authenticated", "client_id": assistantClient,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"vm_access": map[string]any{"metrics_extra_filters": []string{`{orchestrator=~"0xa"}`}, "logs_extra_filters": []string{`orchestrator:in("0xa")`}}}
	for name, value := range change {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	var method jwt.SigningMethod = jwt.SigningMethodES256
	switch signer.(type) {
	case *rsa.PrivateKey:
		method = jwt.SigningMethodRS256
	case []byte:
		method = jwt.SigningMethodHS256
	}
	signed := jwt.NewWithClaims(method, claims)
	signed.Header["kid"] = kid
	out, err := signed.SignedString(signer)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (a *assistantAuth) key(kid string) any {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys[kid]
}

// assistantUpstream stands in for an MCP server and keeps what reached it.
type assistantUpstream struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (u *assistantUpstream) start(t *testing.T) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.requests, u.bodies = append(u.requests, r), append(u.bodies, string(body))
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func (u *assistantUpstream) seen() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

func assistantServer(t *testing.T) (*Server, *assistantAuth, map[string]*assistantUpstream) {
	t.Helper()
	auth := newAssistantAuth(t)
	upstreams := map[string]*assistantUpstream{telemetryMetrics: {}, telemetryLogs: {}}
	p := testParams()
	p.SupabaseURL, p.PublicAPIURL, p.TelemetryEnabled = auth.url, "https://api.example", true
	p.AssistantClientID = assistantClient
	p.AssistantMetricsURL, p.AssistantLogsURL = upstreams[telemetryMetrics].start(t), upstreams[telemetryLogs].start(t)
	return New(nil, p, nil), auth, upstreams
}

// settleAssistantKeys waits for a read of Auth's keys that a token started
// and did not wait for.
func settleAssistantKeys(t *testing.T, s *Server) {
	t.Helper()
	s.assistants.keyMu.Lock()
	reading := s.assistants.reading
	s.assistants.keyMu.Unlock()
	if reading == nil {
		return
	}
	select {
	case <-reading:
	case <-time.After(10 * time.Second):
		t.Fatal("a read of Auth's keys was started and never ended")
	}
}

func assistantCall(s *Server, method, path, token string, more map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range more {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(w, r)
	return w
}

func TestAssistantAccessIsOffUntilConfigured(t *testing.T) {
	p := testParams()
	s := New(nil, p, nil)
	for _, call := range [][2]string{{"GET", "/mcp/metrics"}, {"POST", "/mcp/metrics"}, {"POST", "/mcp/logs"},
		{"GET", "/.well-known/oauth-protected-resource/mcp/metrics"}, {"GET", "/.well-known/oauth-protected-resource/mcp/logs"}} {
		if w := assistantCall(s, call[0], call[1], "", nil); w.Code != 404 || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("%s %s answered %d %q while assistant access is off", call[0], call[1], w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "control_assistant") {
		t.Fatal("assistant counters are published while assistant access is off")
	}
}

func TestAssistantIsToldWhereToSignIn(t *testing.T) {
	s, auth, upstreams := assistantServer(t)
	for _, kind := range telemetryKinds {
		w := assistantCall(s, "POST", "/mcp/"+kind, "", nil)
		metadata := "https://api.example/.well-known/oauth-protected-resource/mcp/" + kind
		if want := `Bearer resource_metadata="` + metadata + `"`; w.Code != 401 || w.Header().Get("WWW-Authenticate") != want {
			t.Fatalf("%s without a token: %d %q, want 401 %q", kind, w.Code, w.Header().Get("WWW-Authenticate"), want)
		}
		w = assistantCall(s, "GET", strings.TrimPrefix(metadata, "https://api.example"), "", nil)
		var document struct {
			Resource string   `json:"resource"`
			Servers  []string `json:"authorization_servers"`
			Scopes   []string `json:"scopes_supported"`
			Methods  []string `json:"bearer_methods_supported"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &document); w.Code != 200 || err != nil {
			t.Fatal(w.Code, err, w.Body.String())
		}
		// The resource is the address the person gave their assistant, and the
		// sign-in service is the one this API itself uses.
		if document.Resource != "https://api.example/mcp/"+kind || len(document.Servers) != 1 || document.Servers[0] != auth.url+"/auth/v1" ||
			strings.Join(document.Scopes, " ") != "email" || strings.Join(document.Methods, " ") != "header" {
			t.Fatalf("%s resource document: %+v", kind, document)
		}
		if upstreams[kind].seen() != 0 {
			t.Fatal("a request without a token reached the MCP server")
		}
	}
	if w := assistantCall(s, "GET", "/.well-known/oauth-protected-resource/mcp/other", "", nil); w.Code != 404 {
		t.Fatal("a resource that does not exist has a document", w.Code)
	}
	if w := assistantCall(s, "POST", "/mcp/other", "", nil); w.Code != 404 {
		t.Fatal("a resource that does not exist answered", w.Code)
	}
}

func TestAssistantReachesTheMCPServerWithThePersonsToken(t *testing.T) {
	s, auth, upstreams := assistantServer(t)
	token := auth.token(t, "key-1", auth.key("key-1"), nil)
	for _, kind := range telemetryKinds {
		w := assistantCall(s, "POST", "/mcp/"+kind+"?tenant=1", token, map[string]string{
			"Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2025-06-18", "Mcp-Session-Id": "abc",
			"Cookie": "session=1", "X-Forwarded-For": "203.0.113.9", "AccountID": "7", "ProjectID": "8", "Cf-Connecting-Ip": "203.0.113.9"})
		if w.Code != 200 || w.Body.String() != `{"jsonrpc":"2.0","id":1,"result":{}}` || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatal(kind, w.Code, w.Body.String())
		}
		up := upstreams[kind]
		if up.seen() != 1 {
			t.Fatalf("%s: %d requests reached its MCP server", kind, up.seen())
		}
		got := up.requests[0]
		if got.Method != "POST" || got.URL.Path != "/mcp" || got.URL.RawQuery != "" || up.bodies[0] != `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` {
			t.Fatalf("%s: the MCP server got %s %s %q", kind, got.Method, got.URL, up.bodies[0])
		}
		// The token goes on, so that the stores' gateway can apply it. Nothing
		// that names a tenant, a session or a network address does.
		if got.Header.Get("Authorization") != "Bearer "+token || got.Header.Get("Accept") != "application/json, text/event-stream" ||
			got.Header.Get("Mcp-Protocol-Version") != "2025-06-18" || got.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%s: headers the MCP server needs did not arrive: %v", kind, got.Header)
		}
		for _, name := range []string{"Cookie", "X-Forwarded-For", "AccountID", "ProjectID", "Cf-Connecting-Ip", "Mcp-Session-Id"} {
			if got.Header.Get(name) != "" {
				t.Fatalf("%s: %s reached the MCP server", kind, name)
			}
		}
	}
	// The other kind's server saw only its own request.
	if upstreams[telemetryMetrics].seen() != 1 || upstreams[telemetryLogs].seen() != 1 {
		t.Fatal("a request reached the wrong MCP server")
	}
	// Nothing is kept open, so there is nothing to listen to or to end.
	for _, method := range []string{"GET", "DELETE", "PUT", "OPTIONS"} {
		if w := assistantCall(s, method, "/mcp/metrics", token, nil); w.Code != 405 || w.Header().Get("Allow") != "POST" {
			t.Fatalf("%s answered %d, Allow %q", method, w.Code, w.Header().Get("Allow"))
		}
	}
	if upstreams[telemetryMetrics].seen() != 1 {
		t.Fatal("a request that was not a POST reached the MCP server")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range []string{`control_assistant_requests_total{kind="metrics",result="forwarded"} 1`, `control_assistant_requests_total{kind="logs",result="forwarded"} 1`,
		`control_assistant_requests_total{kind="metrics",result="invalid"} 4`, `control_assistant_requests_total{kind="logs",result="unauthorized"} 0`} {
		if !strings.Contains(w.Body.String(), line+"\n") {
			t.Fatalf("/metrics lacks %q:\n%s", line, w.Body.String())
		}
	}
}

func TestAssistantGatewayRefusesEveryOtherToken(t *testing.T) {
	s, auth, upstreams := assistantServer(t)
	key := auth.key("key-1").(*ecdsa.PrivateKey)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := elliptic.MarshalCompressed(elliptic.P256(), key.X, key.Y)
	unsigned := func() string {
		encode := base64.RawURLEncoding.EncodeToString
		return encode([]byte(`{"alg":"none","kid":"key-1"}`)) + "." + encode([]byte(`{"iss":"`+auth.url+`/auth/v1","sub":"person-a","client_id":"`+assistantClient+`","exp":4102444800}`)) + "."
	}
	for name, c := range map[string]struct {
		token  string
		status int
	}{
		"the console's own session":                             {auth.token(t, "key-1", key, jwt.MapClaims{"client_id": nil}), 401},
		"a token issued to Grafana":                             {auth.token(t, "key-1", key, jwt.MapClaims{"client_id": grafanaClient}), 401},
		"a client ID that only starts so":                       {auth.token(t, "key-1", key, jwt.MapClaims{"client_id": assistantClient + "-2"}), 401},
		"a client ID that is not text":                          {auth.token(t, "key-1", key, jwt.MapClaims{"client_id": 7}), 401},
		"a token that has run out":                              {auth.token(t, "key-1", key, jwt.MapClaims{"exp": time.Now().Add(-5 * time.Minute).Unix()}), 401},
		"a token that never runs out":                           {auth.token(t, "key-1", key, jwt.MapClaims{"exp": nil}), 401},
		"a token from another issuer":                           {auth.token(t, "key-1", key, jwt.MapClaims{"iss": "https://other.example/auth/v1"}), 401},
		"a token from no issuer":                                {auth.token(t, "key-1", key, jwt.MapClaims{"iss": nil}), 401},
		"a token that names nobody":                             {auth.token(t, "key-1", key, jwt.MapClaims{"sub": ""}), 401},
		"a token signed by someone else":                        {auth.token(t, "key-1", other, nil), 401},
		"a token naming an unknown key":                         {auth.token(t, "key-9", key, nil), 401},
		"a token naming no key":                                 {auth.token(t, "", key, nil), 401},
		"a token signed with the public key as a shared secret": {auth.token(t, "key-1", public, nil), 401},
		"a token signed by nobody":                              {unsigned(), 401},
		"something that is not a token":                         {"session-a", 401},
		// Auth signed these for the assistants, but its hook wrote no filters.
		"a token without what it may read": {auth.token(t, "key-1", key, jwt.MapClaims{"vm_access": nil}), 403},
		"a token with an empty filter": {auth.token(t, "key-1", key, jwt.MapClaims{"vm_access": map[string]any{
			"metrics_extra_filters": []string{`{orchestrator=~"0xa"}`}, "logs_extra_filters": []string{""}}}), 403},
		"a token with no filter listed": {auth.token(t, "key-1", key, jwt.MapClaims{"vm_access": map[string]any{
			"metrics_extra_filters": []string{}, "logs_extra_filters": []string{`orchestrator:in("0xa")`}}}), 403},
	} {
		w := assistantCall(s, "POST", "/mcp/metrics", c.token, nil)
		challenged := strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
		if w.Code != c.status || challenged != (c.status == 401) {
			t.Fatalf("%s answered %d %q, want %d: %s", name, w.Code, w.Header().Get("WWW-Authenticate"), c.status, w.Body.String())
		}
		if upstreams[telemetryMetrics].seen() != 0 {
			t.Fatalf("%s reached the MCP server", name)
		}
	}
	// A filter may be one text or a list of them.
	single := auth.token(t, "key-1", key, jwt.MapClaims{"vm_access": map[string]any{"metrics_extra_filters": `{orchestrator=~"0xa"}`, "logs_extra_filters": `orchestrator:in("0xa")`}})
	if w := assistantCall(s, "POST", "/mcp/metrics", single, nil); w.Code != 200 {
		t.Fatal("filters given as text were refused", w.Code, w.Body.String())
	}
}

func TestAssistantGatewayFollowsAuthsKeys(t *testing.T) {
	s, auth, _ := assistantServer(t)
	now := time.Now()
	first := auth.key("key-1")
	check := func(token string, at time.Time) int {
		t.Helper()
		_, err := s.assistantPerson(t.Context(), token, at)
		if err == nil {
			return 200
		}
		return errorDetails(err).status
	}
	settle := func() { t.Helper(); settleAssistantKeys(t, s) }
	// While Auth cannot be asked and no key is known, nothing can be said about a token.
	auth.mu.Lock()
	auth.down = true
	auth.mu.Unlock()
	if got := check(auth.token(t, "key-1", first, nil), now); got != 503 {
		t.Fatal("with Auth's keys unread, a token was answered", got)
	}
	// Asking again at once does not ask Auth again.
	if got := check(auth.token(t, "key-1", first, nil), now.Add(time.Second)); got != 503 || auth.asked != 1 {
		t.Fatal("a second token asked Auth again or was answered otherwise", got, auth.asked)
	}
	auth.mu.Lock()
	auth.down = false
	auth.mu.Unlock()
	now = now.Add(assistantKeysWait + time.Second)
	if got := check(auth.token(t, "key-1", first, nil), now); got != 200 {
		t.Fatal("a good token was refused once Auth answered", got)
	}

	// Auth starts signing with a new key, an RSA one, and keeps publishing the old.
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.keys["key-2"] = second
	auth.mu.Unlock()
	rotated := auth.token(t, "key-2", second, nil)
	asked := auth.asked
	if got := check(rotated, now.Add(time.Second)); got != 401 || auth.asked != asked {
		t.Fatal("an unknown key made the gateway ask Auth again at once", got, auth.asked-asked)
	}
	now = now.Add(assistantKeysWait + time.Second)
	if got := check(rotated, now); got != 200 {
		t.Fatal("a token signed with Auth's new key was refused", got)
	}
	// A token that names the new key but was signed with the old one is not Auth's.
	if got := check(auth.token(t, "key-2", first, nil), now); got != 401 {
		t.Fatal("a token signed with a key of another kind was accepted", got)
	}
	// A key too short to trust is not taken up.
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.keys["key-3"] = short
	auth.mu.Unlock()
	now = now.Add(assistantKeysWait + time.Second)
	if got := check(auth.token(t, "key-3", short, nil), now); got != 401 {
		t.Fatal("a token signed with a short key was accepted", got)
	}

	// Auth withdraws the first key: once the keys are read again, its tokens stop.
	auth.mu.Lock()
	delete(auth.keys, "key-1")
	auth.mu.Unlock()
	if got := check(auth.token(t, "key-1", first, nil), now.Add(time.Minute)); got != 200 {
		t.Fatal("a key was dropped before the keys were due to be read again", got)
	}
	// The keys are old now. The token that finds them so is answered from
	// them and does not wait for Auth; the next one is checked with the new.
	now = now.Add(assistantKeysTTL + time.Second)
	asked = auth.timesAsked()
	if got := check(auth.token(t, "key-1", first, nil), now); got != 200 {
		t.Fatal("a token whose key was known was not answered from the keys held", got)
	}
	if settle(); auth.timesAsked() != asked+1 {
		t.Fatal("old keys were not read again, or more than once:", auth.timesAsked()-asked)
	}
	if got := check(auth.token(t, "key-1", first, nil), now.Add(time.Second)); got != 401 {
		t.Fatal("a token signed with a withdrawn key was accepted", got)
	}
	// While Auth cannot be asked, the keys it published last still stand.
	auth.mu.Lock()
	auth.down = true
	auth.mu.Unlock()
	now = now.Add(assistantKeysTTL + time.Second)
	for _, at := range []time.Time{now, now.Add(time.Second), now.Add(assistantKeysWait + time.Second)} {
		if got := check(rotated, at); got != 200 {
			t.Fatal("a known key stopped working while Auth could not be asked", got)
		}
		settle()
	}
	// Auth may have started signing with a key it cannot tell anybody about
	// just now. A token that names an unknown key is not called bad meanwhile:
	// the person would sign in again and get one just like it.
	third, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth.mu.Lock()
	auth.keys["key-4"] = third
	auth.mu.Unlock()
	newest := auth.token(t, "key-4", third, nil)
	now = now.Add(assistantKeysWait + 2*time.Second)
	asked = auth.timesAsked()
	if got := check(newest, now); got != 503 || auth.timesAsked() != asked {
		t.Fatal("between tries, a token naming an unknown key was called bad or made the gateway ask Auth", got, auth.timesAsked()-asked)
	}
	now = now.Add(assistantKeysWait + time.Second)
	if got := check(newest, now); got != 503 || auth.timesAsked() != asked+1 {
		t.Fatal("after another failed try, a token naming an unknown key was called bad", got, auth.timesAsked()-asked)
	}
	// A token that names a key the gateway holds is still checked with it.
	if got := check(auth.token(t, "key-2", first, nil), now); got != 401 {
		t.Fatal("a badly signed token was not refused while Auth could not be asked", got)
	}
	// Once Auth answers, the new key is taken up, and a made-up key name is refused for what it is.
	auth.mu.Lock()
	auth.down = false
	auth.mu.Unlock()
	now = now.Add(assistantKeysWait + time.Second)
	if got := check(newest, now); got != 200 {
		t.Fatal("a token signed with Auth's newest key was refused once Auth answered", got)
	}
	if got := check(auth.token(t, "made-up", third, nil), now.Add(time.Second)); got != 401 {
		t.Fatal("a token naming a key Auth does not publish was not refused", got)
	}
}

func TestSlowKeysHoldUpOnlyThoseWhoNeedThem(t *testing.T) {
	s, auth, _ := assistantServer(t)
	now := time.Now()
	check := func(ctx context.Context, token string) int {
		_, err := s.assistantPerson(ctx, token, now)
		if err == nil {
			return 200
		}
		return errorDetails(err).status
	}
	known := auth.token(t, "key-1", auth.key("key-1"), nil)
	if got := check(t.Context(), known); got != 200 {
		t.Fatal("a good token was refused", got)
	}
	asked := func(times int, why string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); auth.timesAsked() < times; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(why)
			}
		}
	}
	slow := func() func() {
		hold := make(chan struct{})
		release := sync.OnceFunc(func() { close(hold) })
		t.Cleanup(release)
		auth.mu.Lock()
		auth.hold = hold
		auth.mu.Unlock()
		return release
	}
	settle := func() { t.Helper(); settleAssistantKeys(t, s) }

	// The keys grow old while Auth is slow. The token that finds them old
	// starts the read and does not wait for it, and neither does the next.
	release := slow()
	now = now.Add(assistantKeysTTL + time.Second)
	for i, why := range []string{"the token that found the keys old", "a token that came during the read"} {
		quick := make(chan int, 1)
		go func() { quick <- check(t.Context(), known) }()
		select {
		case got := <-quick:
			if got != 200 {
				t.Fatal(why, "was refused although its key is known:", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal(why, "waited for the read of Auth's keys although its key is known")
		}
		if i == 0 {
			asked(2, "old keys were not read again")
		}
	}
	release()
	if settle(); auth.timesAsked() != 2 {
		t.Fatal("old keys were read more than once:", auth.timesAsked())
	}

	// Auth starts signing with a new key, and is slow to say so.
	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	release = slow()
	auth.mu.Lock()
	auth.keys["key-2"] = second
	auth.mu.Unlock()
	rotated := auth.token(t, "key-2", second, nil)
	now = now.Add(assistantKeysWait + time.Second)

	// The first token signed with the new key makes the gateway read Auth's keys.
	gone, leave := context.WithCancel(t.Context())
	defer leave()
	answers := make(chan int, 2)
	go func() { answers <- check(gone, rotated) }()
	asked(3, "the gateway never asked Auth about the new key")
	// Its caller hangs up. The read goes on: everybody's tokens need the answer.
	leave()

	// Meanwhile a token whose key is known is answered at once.
	quick := make(chan int, 1)
	go func() { quick <- check(t.Context(), known) }()
	select {
	case got := <-quick:
		if got != 200 {
			t.Fatal("a token whose key is known was refused while Auth's keys were read", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a token whose key is known waited for the read of Auth's keys")
	}
	// Another token signed with the new key waits for that read: it is not
	// refused, and Auth is not asked a second time. This caller gives up first.
	brief, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if got := check(brief, rotated); got != 503 {
		t.Fatal("a token signed with the key being read was answered before Auth was", got)
	}
	go func() { answers <- check(t.Context(), rotated) }()
	select {
	case got := <-answers:
		t.Fatal("a token signed with the new key was answered before Auth was", got)
	case <-time.After(50 * time.Millisecond):
	}

	release()
	for range 2 {
		select {
		case got := <-answers:
			if got != 200 {
				t.Fatal("a token signed with Auth's new key was refused once Auth answered", got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a token signed with the new key was never answered")
		}
	}
	if got := check(t.Context(), rotated); got != 200 || auth.timesAsked() != 3 {
		t.Fatal("the new key was not kept, or Auth was asked more than once for it", got, auth.timesAsked())
	}
}

func TestAssistantBudgetIsPerPerson(t *testing.T) {
	s, auth, upstreams := assistantServer(t)
	key := auth.key("key-1")
	a, b := auth.token(t, "key-1", key, nil), auth.token(t, "key-1", key, jwt.MapClaims{"sub": "person-b"})
	// Time stands still, so that a slow machine refills nobody's budget.
	held := time.Now()
	s.assistants.clock = func() time.Time { return held }
	for i := 0; i < int(assistantBurst); i++ {
		if w := assistantCall(s, "POST", "/mcp/metrics", a, nil); w.Code != 200 {
			t.Fatalf("request %d within the budget answered %d", i+1, w.Code)
		}
	}
	// Both kinds of data draw on the one budget.
	w := assistantCall(s, "POST", "/mcp/logs", a, nil)
	if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
		t.Fatal("past the budget:", w.Code, w.Header().Get("Retry-After"))
	}
	if upstreams[telemetryLogs].seen() != 0 {
		t.Fatal("a request past the budget reached the MCP server")
	}
	if w := assistantCall(s, "POST", "/mcp/metrics", b, nil); w.Code != 200 {
		t.Fatal("one person's requests used up another's budget", w.Code)
	}
	// A refused token costs nobody anything: person B has used one request of their own.
	for i := 0; i < int(assistantBurst); i++ {
		assistantCall(s, "POST", "/mcp/metrics", auth.token(t, "key-1", key, jwt.MapClaims{"sub": "person-b", "client_id": grafanaClient}), nil)
	}
	for i := 1; i < int(assistantBurst); i++ {
		if w := assistantCall(s, "POST", "/mcp/metrics", b, nil); w.Code != 200 {
			t.Fatalf("refused tokens used up a person's budget: request %d answered %d", i+1, w.Code)
		}
	}
	if w := assistantCall(s, "POST", "/mcp/metrics", b, nil); w.Code != 429 {
		t.Fatal("a person's own requests past the budget answered", w.Code)
	}
	// Half a second later there is room for one more, and only one.
	held = held.Add(500 * time.Millisecond)
	if w := assistantCall(s, "POST", "/mcp/metrics", b, nil); w.Code != 200 {
		t.Fatal("the budget did not refill with time:", w.Code)
	}
	if w := assistantCall(s, "POST", "/mcp/metrics", b, nil); w.Code != 429 {
		t.Fatal("the budget refilled by more than time allows:", w.Code)
	}
	state, now := newAssistantState(), time.Now()
	for i := 0; i < int(assistantBurst); i++ {
		state.allow("person", now)
	}
	if ok, wait := state.allow("person", now); ok || wait != time.Second {
		t.Fatal("an empty budget allowed a request or named the wrong wait", ok, wait)
	}
	if ok, _ := state.allow("person", now.Add(time.Second)); !ok {
		t.Fatal("the budget did not refill")
	}
	// Many people do not grow the list of budgets without bound.
	for i := 0; i < 5000; i++ {
		state.allow("person-"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+time.Duration(i).String(), now.Add(time.Duration(i)*time.Second))
	}
	if len(state.budgets) > assistantPeople {
		t.Fatal("idle budgets are never forgotten:", len(state.budgets))
	}
}

func TestAssistantBudgetTimeNeverGoesBack(t *testing.T) {
	// A request is charged after its token is checked, which can take a while,
	// so one that arrived earlier can be charged later.
	state, now := newAssistantState(), time.Now()
	for i := 0; i < int(assistantBurst); i++ {
		state.allow("person", now)
	}
	if ok, _ := state.allow("person", now.Add(-10*time.Second)); ok {
		t.Fatal("a request that arrived earlier was allowed on a spent budget")
	}
	if ok, _ := state.allow("person", now); ok {
		t.Fatal("a request that arrived earlier gave the budget the same seconds a second time")
	}
	// Half a second later there is room for one more, and only one.
	if ok, _ := state.allow("person", now.Add(500*time.Millisecond)); !ok {
		t.Fatal("the budget did not refill with time")
	}
	if ok, _ := state.allow("person", now.Add(500*time.Millisecond)); ok {
		t.Fatal("the budget refilled by more than time allows")
	}
}

func TestAssistantBudgetsAreBounded(t *testing.T) {
	state, now := newAssistantState(), time.Now()
	name := func(i int) string { return fmt.Sprintf("person-%d", i) }
	for i := 0; i < assistantPeople; i++ {
		if ok, _ := state.allow(name(i), now); !ok {
			t.Fatalf("person %d was refused while there was room", i)
		}
	}
	// With everybody still asking, there is no budget to forget. A newcomer
	// waits, and is not added to the list.
	for _, at := range []time.Time{now, now.Add(100 * time.Millisecond)} {
		if ok, wait := state.allow("newcomer", at); ok || wait != time.Second || len(state.budgets) != assistantPeople {
			t.Fatal("a newcomer past the limit was let in, told a wrong wait or kept:", ok, wait, len(state.budgets))
		}
	}
	// Nobody already there loses anything by it: person 0 has spent one request.
	for i := 1; i < int(assistantBurst); i++ {
		if ok, _ := state.allow(name(0), now); !ok {
			t.Fatalf("a full list cost a person their budget: request %d was refused", i+1)
		}
	}
	if ok, _ := state.allow(name(0), now); ok {
		t.Fatal("a full list gave a person a new budget")
	}
	// Ten people keep asking. The rest go quiet for as long as a budget takes to fill.
	quiet := now.Add(time.Duration(assistantBurst/assistantRate) * time.Second)
	for i := 0; i < 10; i++ {
		for range 10 {
			state.allow(name(i), quiet.Add(-time.Second))
		}
	}
	if ok, _ := state.allow("newcomer", quiet); !ok {
		t.Fatal("a newcomer was refused although most people had gone quiet")
	}
	if len(state.budgets) != 11 {
		t.Fatal("the budgets kept are not those of the ten still asking and the newcomer:", len(state.budgets))
	}
	for i := 0; i < 10; i++ {
		if state.budgets[name(i)] == nil {
			t.Fatalf("person %d was still asking, and their budget was forgotten", i)
		}
	}
}

func TestAssistantGatewayFailures(t *testing.T) {
	s, auth, _ := assistantServer(t)
	token := auth.token(t, "key-1", auth.key("key-1"), nil)
	large := httptest.NewRequest("POST", "/mcp/metrics", strings.NewReader(strings.Repeat("x", assistantMaxBody+1)))
	large.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.PublicHandler().ServeHTTP(w, large)
	if w.Code != 413 {
		t.Fatal("a request larger than the limit answered", w.Code)
	}
	// The MCP server is away.
	p := s.params
	p.AssistantLogsURL = "http://127.0.0.1:1"
	away := New(nil, p, nil)
	if w := assistantCall(away, "POST", "/mcp/logs", token, nil); w.Code != 502 {
		t.Fatal("with the MCP server away the gateway answered", w.Code, w.Body.String())
	}
	// Each request is counted once, as what became of it, so the results add up to the requests.
	counted := func(server *Server, kind string) map[string]string {
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		found := map[string]string{}
		for _, line := range strings.Split(w.Body.String(), "\n") {
			if rest, ok := strings.CutPrefix(line, `control_assistant_requests_total{kind="`+kind+`",result="`); ok {
				if result, count, ok := strings.Cut(rest, `"} `); ok && count != "0" {
					found[result] = count
				}
			}
		}
		return found
	}
	if got := counted(s, telemetryMetrics); len(got) != 1 || got["invalid"] != "1" {
		t.Fatal("a request that was too large is not counted once, as invalid:", got)
	}
	if got := counted(away, telemetryLogs); len(got) != 1 || got["unavailable"] != "1" {
		t.Fatal("a request the MCP server never answered is not counted once, as unavailable:", got)
	}
	if w := assistantCall(away, "POST", "/mcp/metrics", token, nil); w.Code != 200 {
		t.Fatal("the MCP server that is there answered", w.Code)
	}
	if got := counted(away, telemetryMetrics); len(got) != 1 || got["forwarded"] != "1" {
		t.Fatal("a request the MCP server answered is not counted once, as forwarded:", got)
	}
}

func TestAssistantSettings(t *testing.T) {
	valid := func() Params {
		p := testParams()
		p.TelemetryEnabled, p.TelemetryMetricsURL, p.TelemetryLogsURL = true, "http://victoriametrics:8428", "http://victorialogs:9428"
		p.TelemetryTokenTTL, p.TelemetryMaxBodyBytes, p.TelemetryNodeRateBytes = time.Hour, 8<<20, 1<<20
		p.AssistantClientID, p.AssistantMetricsURL, p.AssistantLogsURL = assistantClient, "http://mcp-metrics:8080", "http://mcp-logs:8080"
		return p
	}
	if err := valid().validateAssistants(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change func(*Params)
		says   string
	}{
		"a client ID with a space":   {func(p *Params) { p.AssistantClientID = "a b" }, "AssistantClientID must be"},
		"telemetry off":              {func(p *Params) { p.TelemetryEnabled = false }, "requires TelemetryEnabled"},
		"no metrics server":          {func(p *Params) { p.AssistantMetricsURL = "" }, "AssistantMetricsURL and AssistantLogsURL"},
		"a logs server with a path":  {func(p *Params) { p.AssistantLogsURL = "http://mcp-logs:8080/mcp" }, "AssistantMetricsURL and AssistantLogsURL"},
		"one server for both":        {func(p *Params) { p.AssistantLogsURL = p.AssistantMetricsURL }, "AssistantMetricsURL and AssistantLogsURL"},
		"a server with a credential": {func(p *Params) { p.AssistantMetricsURL = "http://user:pass@mcp-metrics:8080" }, "AssistantMetricsURL and AssistantLogsURL"},
	} {
		p := valid()
		c.change(&p)
		if err := p.validateAssistants(); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Fatalf("%s: %v, want an error naming %q", name, err, c.says)
		}
	}
	// Off, nothing else about it is checked.
	off := valid()
	off.AssistantClientID, off.AssistantMetricsURL, off.TelemetryEnabled = "", "", false
	if err := off.validateAssistants(); err != nil {
		t.Fatal(err)
	}
}
