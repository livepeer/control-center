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
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	assistantClient = "14d9cc05-6350-43ae-83d5-dee892f3dd52"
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
	claims := jwt.MapClaims{"iss": a.url + "/auth/v1", "sub": ownerA, "aud": "https://api.example/mcp", "role": "authenticated", "client_id": assistantClient,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "session_id": ownerC,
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

func assistantServer(t *testing.T) (*Server, *assistantAuth) {
	t.Helper()
	auth := newAssistantAuth(t)
	p := testParams()
	p.SupabaseURL, p.ControlCenterMCPOAuthClientID = auth.url, assistantClient
	return New(nil, p, nil), auth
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

func TestAssistantGatewayFollowsAuthsKeys(t *testing.T) {
	s, auth := assistantServer(t)
	now := time.Now()
	first := auth.key("key-1")
	check := func(token string, at time.Time) int {
		t.Helper()
		_, err := s.assistantMCPUser(t.Context(), token, at)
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
	s, auth := assistantServer(t)
	now := time.Now()
	check := func(ctx context.Context, token string) int {
		_, err := s.assistantMCPUser(ctx, token, now)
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
	state, now := newAssistantState(), time.Now()
	for range int(assistantBurst) {
		state.allow(ownerA, now)
	}
	if ok, wait := state.allow(ownerA, now); ok || wait != time.Second {
		t.Fatal("a spent budget accepted a request or named the wrong wait", ok, wait)
	}
	if ok, _ := state.allow(ownerB, now); !ok {
		t.Fatal("one person's calls consumed another person's budget")
	}
	if ok, _ := state.allow(ownerA, now.Add(time.Second)); !ok {
		t.Fatal("the budget did not refill")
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

func TestAssistantSettings(t *testing.T) {
	p := testParams()
	p.ControlCenterMCPOAuthClientID = assistantClient
	if err := p.validateAssistants(); err != nil {
		t.Fatal(err)
	}
	p.TelemetryEnabled = true
	p.AssistantMetricsURL, p.AssistantLogsURL = "http://mcp-metrics:8080", "http://mcp-logs:8080"
	if err := p.validateAssistants(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Params){
		func(p *Params) { p.ControlCenterMCPOAuthClientID = "client ID" },
		func(p *Params) { p.PublicAPIURL = "http://api.example" },
		func(p *Params) { p.AssistantMetricsURL = p.AssistantLogsURL },
		func(p *Params) { p.AssistantLogsURL = "http://mcp-logs:8080/mcp" },
		func(p *Params) { p.AssistantTelemetryIssuer = "http://api:43812/public" },
	} {
		bad := p
		change(&bad)
		if bad.validateAssistants() == nil {
			t.Fatalf("invalid assistant settings were accepted")
		}
	}
}
