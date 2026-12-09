package controlplane

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// AssistantParams configure assistant access: an AI assistant that a person
// has connected asks the telemetry stores questions for that person. The
// assistant speaks the Model Context Protocol to this API, signs the person
// in with Auth as any other app does, and reaches the stores through two MCP
// servers that carry the person's own token on to the stores' gateway. The
// gateway there decides what the person may read; nothing here does.
type AssistantParams struct {
	AssistantClientID   string `env:"ASSISTANT_OAUTH_CLIENT_ID" optional:"true" descr:"Client ID Auth gave the AI assistants people connect; empty keeps assistant access off"`
	AssistantMetricsURL string `env:"ASSISTANT_METRICS_URL" default:"http://mcp-metrics:8080" descr:"Private base URL of the metrics MCP server"`
	AssistantLogsURL    string `env:"ASSISTANT_LOGS_URL" default:"http://mcp-logs:8080" descr:"Private base URL of the logs MCP server"`
}

var assistantClientPattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func (p Params) validateAssistants() error {
	if p.AssistantClientID == "" {
		return nil
	}
	if !assistantClientPattern.MatchString(p.AssistantClientID) {
		return errors.New("AssistantClientID must be the client ID Auth gave the assistants")
	}
	if !p.TelemetryEnabled {
		return errors.New("AssistantClientID requires TelemetryEnabled")
	}
	if !validTelemetryURL(p.AssistantMetricsURL) || !validTelemetryURL(p.AssistantLogsURL) || p.AssistantMetricsURL == p.AssistantLogsURL {
		return errors.New("AssistantMetricsURL and AssistantLogsURL must be two HTTP(S) origins without credentials, paths, query strings, or fragments")
	}
	return nil
}

// tokenIssuer is the issuer Auth names in every token.
func (p Params) tokenIssuer() string { return strings.TrimRight(p.SupabaseURL, "/") + "/auth/v1" }

const (
	// One person's assistant may ask this often. A burst covers an assistant
	// that looks around before it answers.
	assistantRate  = 2.0
	assistantBurst = 60.0
	// Budgets are kept for this many people at once. Only a person with a
	// good token gets one, so this is far more than ever ask together.
	assistantPeople   = 4096
	assistantMaxBody  = 1 << 20
	assistantKeysTTL  = 10 * time.Minute
	assistantKeysWait = 30 * time.Second
)

// errAssistantKeys means a token could not be checked because Auth's keys
// could not be read, which says nothing about the token.
var errAssistantKeys = errors.New("the sign-in service's keys are unavailable")

var assistantResults = []string{"forwarded", "unauthorized", "forbidden", "rate_limited", "invalid", "unavailable"}

// assistantState holds what the gateway keeps between requests: Auth's
// signing keys, each person's budget and the counters in /metrics.
type assistantState struct {
	// clock is the time, which a test can hold still.
	clock func() time.Time

	// keyMu guards Auth's keys. It is not held while they are read from Auth.
	keyMu   sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time
	tried   time.Time
	// failed says that the last read of Auth's keys failed, so the keys held
	// may no longer be all of Auth's.
	failed bool
	// reading is closed when the read of Auth's keys that is under way ends.
	// It is nil while none is.
	reading chan struct{}

	budgetMu sync.Mutex
	budgets  map[string]*telemetryBucket

	results map[[2]string]*atomic.Uint64
}

func newAssistantState() *assistantState {
	a := &assistantState{clock: time.Now, budgets: map[string]*telemetryBucket{}, results: map[[2]string]*atomic.Uint64{}}
	for _, kind := range telemetryKinds {
		for _, result := range assistantResults {
			a.results[[2]string{kind, result}] = new(atomic.Uint64)
		}
	}
	return a
}

// allow charges one request to the person's budget.
func (a *assistantState) allow(person string, now time.Time) (bool, time.Duration) {
	a.budgetMu.Lock()
	defer a.budgetMu.Unlock()
	// A request's time is taken when it arrives, and it is charged after its
	// token is checked, so requests can come here out of order. Time never
	// goes back for a budget: it would be credited twice for the same seconds.
	refill := func(b *telemetryBucket) {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens = math.Min(assistantBurst, b.tokens+elapsed*assistantRate)
			b.last = now
		}
	}
	b := a.budgets[person]
	if b == nil {
		// The budgets are looked through only to make room for somebody new.
		// A full budget is the same as none, so idle people cost nothing to forget.
		if len(a.budgets) >= assistantPeople {
			for key, idle := range a.budgets {
				if refill(idle); idle.tokens >= assistantBurst {
					delete(a.budgets, key)
				}
			}
		}
		// Everybody kept is still asking. The newcomer waits, and nobody's budget starts over.
		if len(a.budgets) >= assistantPeople {
			return false, time.Duration(math.Ceil(1/assistantRate)) * time.Second
		}
		b = &telemetryBucket{tokens: assistantBurst, last: now}
		a.budgets[person] = b
	}
	refill(b)
	if b.tokens < 1 {
		return false, time.Duration(math.Ceil((1-b.tokens)/assistantRate)) * time.Second
	}
	b.tokens--
	return true, 0
}

// assistantKey returns the key Auth signs with under kid. Auth's keys are
// read again when they are old, and when a token names a key not seen yet,
// which is how a rotated key arrives; the wait between tries keeps tokens
// with made-up key names from turning into requests to Auth.
//
// A slow Auth holds up only those who need its answer. A token whose key is
// known is answered from what Auth published last: when those keys are old,
// they are read again in the background, and a key Auth has withdrawn stops
// working once that read is in. A token that names an unknown key waits for
// the read, its own or the one under way. No lock is held during a read.
//
// An unknown key is called unknown only against keys that were read. After
// a read that failed, the answer is that the token cannot be checked.
func (s *Server) assistantKey(ctx context.Context, kid string, now time.Time) (crypto.PublicKey, error) {
	a := s.assistants
	a.keyMu.Lock()
	key, known := a.keys[kid]
	reading, mine := a.reading, false
	if stale := now.Sub(a.fetched) > assistantKeysTTL; reading == nil && (stale || !known) && now.Sub(a.tried) > assistantKeysWait {
		reading, mine = make(chan struct{}), true
		a.tried, a.reading = now, reading
	}
	a.keyMu.Unlock()
	switch {
	case mine && known:
		go s.readAssistantKeys(ctx, now, reading)
		return key, nil
	case mine:
		s.readAssistantKeys(ctx, now, reading)
	case known:
		return key, nil
	case reading != nil:
		select {
		case <-reading:
		case <-ctx.Done():
			return nil, errAssistantKeys
		}
	}
	a.keyMu.Lock()
	defer a.keyMu.Unlock()
	switch key, known = a.keys[kid]; {
	case known:
		return key, nil
	case len(a.keys) == 0 || a.failed:
		// Nothing can be said about the token: Auth's keys were never read,
		// or could not be read just now, and Auth may have started signing
		// with a new one meanwhile. Calling the token bad would send the
		// person to sign in again, for a token just like it.
		return nil, errAssistantKeys
	}
	return nil, errors.New("signed with an unknown key")
}

// readAssistantKeys reads Auth's keys and closes reading when that is over,
// whichever way it ends. A key Auth published earlier stands when it fails.
// It can run outside any request, where nothing else would catch a panic.
func (s *Server) readAssistantKeys(ctx context.Context, now time.Time, reading chan struct{}) {
	a := s.assistants
	var keys map[string]crypto.PublicKey
	err := errors.New("the read did not finish")
	defer func() {
		if stopped := recover(); stopped != nil {
			err = fmt.Errorf("the read stopped: %v", stopped)
			s.assistantWarning("reading the sign-in service's keys failed", "assistant.keys", err)
		}
		a.keyMu.Lock()
		if err == nil {
			a.keys, a.fetched = keys, now
		}
		a.failed, a.reading = err != nil, nil
		a.keyMu.Unlock()
		close(reading)
	}()
	if keys, err = s.fetchAssistantKeys(ctx); err != nil {
		s.assistantWarning("reading the sign-in service's keys failed", "assistant.keys", err)
	}
}

// fetchAssistantKeys asks Auth for its keys. Everybody's tokens are checked
// with the answer, so the request outlives the caller that started it.
func (s *Server) fetchAssistantKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.params.tokenIssuer()+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the sign-in service answered %d for its keys", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid, Kty, Crv, X, Y, N, E string
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<18)).Decode(&set); err != nil {
		return nil, err
	}
	decode := func(raw string) []byte {
		data, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || len(data) == 0 {
			return nil
		}
		return data
	}
	number := func(raw string) *big.Int {
		if data := decode(raw); data != nil {
			return new(big.Int).SetBytes(data)
		}
		return nil
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Kid == "" {
			continue
		}
		switch {
		case k.Kty == "EC" && k.Crv == "P-256":
			// A point as two 32-byte coordinates; parsing refuses one that is not on the curve.
			if x, y := decode(k.X), decode(k.Y); len(x) == 32 && len(y) == 32 {
				if key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...)); err == nil {
					keys[k.Kid] = key
				}
			}
		case k.Kty == "RSA":
			if n, e := number(k.N), number(k.E); n != nil && e != nil && e.IsInt64() && n.BitLen() >= 2048 {
				keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
			}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the sign-in service published no usable key")
	}
	return keys, nil
}

// assistantPerson checks a token an assistant sent and returns whom it acts
// for. Only a token that Auth signed and issued to the assistants' client
// passes: the console's own sessions and tokens issued to any other app are
// refused, as every other route of this API refuses a token issued to an app.
func (s *Server) assistantPerson(ctx context.Context, token string, now time.Time) (string, error) {
	var claims struct {
		jwt.RegisteredClaims
		ClientID string `json:"client_id"`
		Access   struct {
			Metrics json.RawMessage `json:"metrics_extra_filters"`
			Logs    json.RawMessage `json:"logs_extra_filters"`
		} `json:"vm_access"`
	}
	_, err := jwt.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("names no key")
		}
		return s.assistantKey(ctx, kid, now)
	}, jwt.WithValidMethods([]string{"ES256", "RS256"}), jwt.WithIssuer(s.params.tokenIssuer()), jwt.WithExpirationRequired(),
		jwt.WithLeeway(30*time.Second), jwt.WithTimeFunc(func() time.Time { return now }))
	if errors.Is(err, errAssistantKeys) {
		return "", problem(http.StatusServiceUnavailable, "assistant_unavailable", "Sign-in cannot be checked just now. Try again shortly.")
	}
	if err != nil {
		return "", problem(http.StatusUnauthorized, "assistant_token_refused", "Sign in again.")
	}
	if claims.ClientID != s.params.AssistantClientID || claims.Subject == "" {
		return "", problem(http.StatusUnauthorized, "assistant_token_refused", "Sign in again.")
	}
	// Auth adds what the person may read when it issues the token. Without
	// that the stores' gateway would refuse every question, so say why here.
	if noFilter(claims.Access.Metrics) || noFilter(claims.Access.Logs) {
		return "", problem(http.StatusForbidden, "assistant_access_not_ready", "This account's token does not say what it may read. Ask an administrator to check the sign-in service's token hook.")
	}
	return claims.Subject, nil
}

// noFilter reports whether a claim that should list filters lists none.
func noFilter(raw json.RawMessage) bool {
	var one string
	var many []string
	switch {
	case json.Unmarshal(raw, &one) == nil:
		return one == ""
	case json.Unmarshal(raw, &many) == nil:
		for _, filter := range many {
			if filter == "" {
				return true
			}
		}
		return len(many) == 0
	}
	return true
}

func (s *Server) assistantResourceURL(kind string) string {
	return strings.TrimRight(s.params.PublicAPIURL, "/") + "/mcp/" + kind
}

// assistantMetadataURL is where an assistant reads which sign-in service
// protects the resource (RFC 9728).
func (s *Server) assistantMetadataURL(kind string) string {
	return strings.TrimRight(s.params.PublicAPIURL, "/") + "/.well-known/oauth-protected-resource/mcp/" + kind
}

func (s *Server) assistantKind(r *http.Request) (string, bool) {
	kind := r.PathValue("kind")
	return kind, s.params.AssistantClientID != "" && (kind == telemetryMetrics || kind == telemetryLogs)
}

// assistantResource tells an assistant where people sign in for one of the
// two resources. The assistant finds this address in the 401 it gets first.
func (s *Server) assistantResource(w http.ResponseWriter, r *http.Request) {
	kind, ok := s.assistantKind(r)
	if !ok {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	respond(w, http.StatusOK, map[string]any{
		"resource":                 s.assistantResourceURL(kind),
		"resource_name":            "Livepeer Control Center " + kind,
		"authorization_servers":    []string{s.params.tokenIssuer()},
		"bearer_methods_supported": []string{"header"},
		// What the consent page tells the person the assistant learns.
		"scopes_supported": []string{"email"},
	})
}

// assistant is the gateway: it checks the token, charges the person's budget
// and hands the request to the MCP server for the kind of data asked for.
func (s *Server) assistant(upstreams map[string]*httputil.ReverseProxy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind, ok := s.assistantKind(r)
		if !ok {
			fail(w, http.StatusNotFound, "not found")
			return
		}
		count := func(result string) { s.assistants.results[[2]string{kind, result}].Add(1) }
		// The MCP servers answer each request on its own and keep nothing
		// open, so there is nothing to listen to and nothing to end.
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			count("invalid")
			fail(w, http.StatusMethodNotAllowed, "Send requests with POST.")
			return
		}
		token := bearer(r)
		challenge := `Bearer resource_metadata="` + s.assistantMetadataURL(kind) + `"`
		if token == "" {
			w.Header().Set("WWW-Authenticate", challenge)
			count("unauthorized")
			fail(w, http.StatusUnauthorized, "Sign in to use this.")
			return
		}
		now := s.assistants.clock()
		person, err := s.assistantPerson(r.Context(), token, now)
		if err != nil {
			switch errorDetails(err).status {
			case http.StatusUnauthorized:
				w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
				count("unauthorized")
			case http.StatusForbidden:
				count("forbidden")
			default:
				count("unavailable")
			}
			s.respondError(w, err)
			return
		}
		if allowed, wait := s.assistants.allow(person, now); !allowed {
			w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())))
			count("rate_limited")
			s.respondError(w, problem(http.StatusTooManyRequests, "assistant_rate_limited", "Too many requests. Try again shortly."))
			return
		}
		// The way to the MCP server counts the request, once: as forwarded
		// when the server answered, and as what went wrong when it did not.
		r.Body = http.MaxBytesReader(w, r.Body, assistantMaxBody)
		upstreams[kind].ServeHTTP(w, r)
	}
}

// assistantUpstreams builds the way to each MCP server. A request reaches it
// with the person's token and what the protocol itself needs, and nothing
// else the assistant or the network in between added.
func (s *Server) assistantUpstreams() map[string]*httputil.ReverseProxy {
	upstreams := map[string]*httputil.ReverseProxy{}
	for kind, raw := range map[string]string{telemetryMetrics: s.params.AssistantMetricsURL, telemetryLogs: s.params.AssistantLogsURL} {
		target, err := url.Parse(raw)
		if err != nil {
			continue // PreValidate rejects this before serving.
		}
		upstreams[kind] = &httputil.ReverseProxy{
			Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(target)
				r.Out.URL.Path, r.Out.URL.RawPath, r.Out.URL.RawQuery = "/mcp", "", ""
				r.Out.Host = target.Host
				r.Out.Header = http.Header{}
				for _, name := range []string{"Authorization", "Content-Type", "Accept", "Mcp-Protocol-Version"} {
					if value := r.In.Header.Get(name); value != "" {
						r.Out.Header.Set(name, value)
					}
				}
			},
			ModifyResponse: func(*http.Response) error {
				s.assistants.results[[2]string{kind, "forwarded"}].Add(1)
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				var tooLarge *http.MaxBytesError
				if errors.As(err, &tooLarge) {
					s.assistants.results[[2]string{kind, "invalid"}].Add(1)
					fail(w, http.StatusRequestEntityTooLarge, "The request is too large.")
					return
				}
				s.assistants.results[[2]string{kind, "unavailable"}].Add(1)
				s.assistantWarning("assistant request failed", AdminAction("assistant.upstream."+kind), err)
				fail(w, http.StatusBadGateway, "Assistant access is temporarily unavailable.")
			},
		}
	}
	return upstreams
}

func (s *Server) assistantWarning(message string, action AdminAction, err error) {
	if s.logger != nil {
		s.logLimited(message, action, "", err)
	}
}

func (s *Server) assistantMetricsText() string {
	if s.params.AssistantClientID == "" {
		return ""
	}
	var b strings.Builder
	for _, kind := range telemetryKinds {
		for _, result := range assistantResults {
			fmt.Fprintf(&b, "control_assistant_requests_total{kind=%q,result=%q} %d\n", kind, result, s.assistants.results[[2]string{kind, result}].Load())
		}
	}
	return b.String()
}
