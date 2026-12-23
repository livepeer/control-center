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
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MCPParams configure the Control Center MCP and its private telemetry backends.
type MCPParams struct {
	ControlCenterMCPOAuthClientID string `env:"CONTROL_CENTER_MCP_OAUTH_CLIENT_ID" optional:"true" descr:"OAuth client ID for MCP. Leave empty to disable MCP."`
	MCPMetricsURL                 string `env:"MCP_METRICS_URL" default:"http://mcp-metrics:8080" descr:"Private base URL of the metrics MCP server"`
	MCPLogsURL                    string `env:"MCP_LOGS_URL" default:"http://mcp-logs:8080" descr:"Private base URL of the logs MCP server"`
	MCPTelemetryIssuer            string `env:"MCP_TELEMETRY_ISSUER" default:"http://api:43812/internal/mcp-telemetry" descr:"Private issuer URL for delegated MCP telemetry tokens"`
}

var mcpClientPattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func (p Params) validateMCP() error {
	if p.ControlCenterMCPOAuthClientID == "" {
		return nil
	}
	if !mcpClientPattern.MatchString(p.ControlCenterMCPOAuthClientID) {
		return errors.New("ControlCenterMCPOAuthClientID must be a valid MCP OAuth client ID")
	}
	if !validTelemetryURL(p.PublicAPIURL) || !strings.HasPrefix(p.PublicAPIURL, "https://") {
		return errors.New("ControlCenterMCPOAuthClientID requires PublicAPIURL to be an HTTPS origin")
	}
	if !p.TelemetryEnabled {
		return nil
	}
	if !validTelemetryURL(p.MCPMetricsURL) || !validTelemetryURL(p.MCPLogsURL) || p.MCPMetricsURL == p.MCPLogsURL {
		return errors.New("MCPMetricsURL and MCPLogsURL must be two HTTP(S) origins without credentials, paths, query strings, or fragments")
	}
	if err := validateMCPTelemetryIssuer(p.MCPTelemetryIssuer); err != nil {
		return err
	}
	return nil
}

// tokenIssuer is the issuer Auth names in every token.
func (p Params) tokenIssuer() string { return strings.TrimRight(p.SupabaseURL, "/") + "/auth/v1" }

const (
	// One budget covers all MCP requests from the same user.
	mcpRate  = 2.0
	mcpBurst = 60.0
	// Budgets are kept for this many people at once. Only a person with a
	// good token gets one, so this is far more than ever ask together.
	mcpPeople   = 4096
	mcpMaxBody  = 1 << 20
	mcpKeysTTL  = 10 * time.Minute
	mcpKeysWait = 30 * time.Second
)

// errMCPKeys means a token could not be checked because Auth's keys
// could not be read, which says nothing about the token.
var errMCPKeys = errors.New("the sign-in service's keys are unavailable")

var mcpResults = []string{"forwarded", "unauthorized", "forbidden", "rate_limited", "invalid", "unavailable"}

// mcpState holds what the gateway keeps between requests: Auth's
// signing keys, each person's budget and the counters in /metrics.
type mcpState struct {
	publisherTools bool // Set during ConfigureMCP, before serving requests.
	// clock is the time, which a test can hold still.
	clock   func() time.Time
	backend *http.Client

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

	mcpBudget
	results map[string]*atomic.Uint64
}

type mcpBudget struct {
	budgetMu sync.Mutex
	budgets  map[string]*telemetryBucket
}

func newMCPState() *mcpState {
	a := &mcpState{clock: time.Now, mcpBudget: mcpBudget{budgets: map[string]*telemetryBucket{}}, results: map[string]*atomic.Uint64{}}
	for _, result := range mcpResults {
		a.results[result] = new(atomic.Uint64)
	}
	return a
}

// allow charges one request to the person's budget.
func (a *mcpBudget) allow(person string, now time.Time) (bool, time.Duration) {
	a.budgetMu.Lock()
	defer a.budgetMu.Unlock()
	if a.budgets == nil {
		a.budgets = make(map[string]*telemetryBucket)
	}
	// A request's time is taken when it arrives, and it is charged after its
	// token is checked, so requests can come here out of order. Time never
	// goes back for a budget: it would be credited twice for the same seconds.
	refill := func(b *telemetryBucket) {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens = math.Min(mcpBurst, b.tokens+elapsed*mcpRate)
			b.last = now
		}
	}
	b := a.budgets[person]
	if b == nil {
		// The budgets are looked through only to make room for somebody new.
		// A full budget is the same as none, so idle people cost nothing to forget.
		if len(a.budgets) >= mcpPeople {
			for key, idle := range a.budgets {
				if refill(idle); idle.tokens >= mcpBurst {
					delete(a.budgets, key)
				}
			}
		}
		// Everybody kept is still asking. The newcomer waits, and nobody's budget starts over.
		if len(a.budgets) >= mcpPeople {
			return false, time.Duration(math.Ceil(1/mcpRate)) * time.Second
		}
		b = &telemetryBucket{tokens: mcpBurst, last: now}
		a.budgets[person] = b
	}
	refill(b)
	if b.tokens < 1 {
		return false, time.Duration(math.Ceil((1-b.tokens)/mcpRate)) * time.Second
	}
	b.tokens--
	return true, 0
}

// mcpKey returns the key Auth signs with under kid. Auth's keys are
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
func (s *Server) mcpKey(ctx context.Context, kid string, now time.Time) (crypto.PublicKey, error) {
	a := s.mcp
	a.keyMu.Lock()
	key, known := a.keys[kid]
	reading, mine := a.reading, false
	if stale := now.Sub(a.fetched) > mcpKeysTTL; reading == nil && (stale || !known) && now.Sub(a.tried) > mcpKeysWait {
		reading, mine = make(chan struct{}), true
		a.tried, a.reading = now, reading
	}
	a.keyMu.Unlock()
	switch {
	case mine && known:
		go s.readMCPKeys(ctx, now, reading)
		return key, nil
	case mine:
		s.readMCPKeys(ctx, now, reading)
	case known:
		return key, nil
	case reading != nil:
		select {
		case <-reading:
		case <-ctx.Done():
			return nil, errMCPKeys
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
		return nil, errMCPKeys
	}
	return nil, errors.New("signed with an unknown key")
}

// readMCPKeys reads Auth's keys and closes reading when that is over,
// whichever way it ends. A key Auth published earlier stands when it fails.
// It can run outside any request, where nothing else would catch a panic.
func (s *Server) readMCPKeys(ctx context.Context, now time.Time, reading chan struct{}) {
	a := s.mcp
	var keys map[string]crypto.PublicKey
	err := errors.New("the read did not finish")
	defer func() {
		if stopped := recover(); stopped != nil {
			err = fmt.Errorf("the read stopped: %v", stopped)
			s.mcpWarning("reading the sign-in service's keys failed", "mcp.keys", err)
		}
		a.keyMu.Lock()
		if err == nil {
			a.keys, a.fetched = keys, now
		}
		a.failed, a.reading = err != nil, nil
		a.keyMu.Unlock()
		close(reading)
	}()
	if keys, err = s.fetchMCPKeys(ctx); err != nil {
		s.mcpWarning("reading the sign-in service's keys failed", "mcp.keys", err)
	}
}

// fetchMCPKeys asks Auth for its keys. Everybody's tokens are checked
// with the answer, so the request outlives the caller that started it.
func (s *Server) fetchMCPKeys(ctx context.Context) (map[string]crypto.PublicKey, error) {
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

func (s *Server) mcpWarning(message string, action AdminAction, err error) {
	if s.logger != nil {
		s.logLimited(message, action, "", err)
	}
}

func (s *Server) mcpMetricsText() string {
	if s.params.ControlCenterMCPOAuthClientID == "" {
		return ""
	}
	var b strings.Builder
	for _, result := range mcpResults {
		fmt.Fprintf(&b, "control_mcp_requests_total{kind=\"mcp\",result=%q} %d\n", result, s.mcp.results[result].Load())
	}
	return b.String()
}
