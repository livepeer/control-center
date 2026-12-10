package secretservice

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/golang-jwt/jwt/v5"
	protocol "github.com/livepeer/control-center/secrets"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestIssuanceHasNoStorageOrVaultDependency(t *testing.T) {
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", SupabaseURL: "https://auth.example"})
	now := time.Date(2026, 11, 12, 1, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/auth/v1/user" {
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"11111111-1111-4111-8111-111111111111"}`)), Header: http.Header{}}, nil
	})
	s.Metadata = &testMetadata{machine: protocol.Machine{Owner: testOwner}}
	seen := map[string]bool{}
	for range 100 {
		req := httptest.NewRequest("POST", "/v1/enrollment-grants?orchestrator_address="+testOwner, nil)
		req.Header.Set("Authorization", "Bearer operator-session")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var v struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		c, e := s.grant(v.Token, false)
		if e != nil || seen[c.ID] || c.ExpiresAt.Sub(now) != time.Hour {
			t.Fatal("invalid repeated grant", e)
		}
		seen[c.ID] = true
	}
	if s.DB != nil {
		t.Fatal("issuance must not allocate storage")
	}
	for _, tc := range []struct {
		token, address string
		status         int
	}{
		{"", testOwner, 401}, {"operator-session", "invalid", 400}, {"operator-session", "0x2222222222222222222222222222222222222222", 403},
	} {
		req := httptest.NewRequest("POST", "/v1/enrollment-grants?orchestrator_address="+tc.address, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		reply := httptest.NewRecorder()
		s.Handler().ServeHTTP(reply, req)
		if reply.Code != tc.status {
			t.Fatal(reply.Code, reply.Body.String())
		}
	}
	w := httptest.NewRecorder()
	s.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range []string{"\nsecrets_setup_grants_issued_total 100\n", "\nsecrets_setup_grants_rejected_total 3\n"} {
		if !strings.Contains(w.Body.String(), line) {
			t.Fatal("issuance metrics must have fixed cardinality", w.Body.String())
		}
	}
}
func TestGrantExpiryAudienceScopeAndRollover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New(nil, Config{SigningKey: strings.Repeat("a", 32), SigningKeyID: "a"})
		s.Now = time.Now
		raw, _, e := s.Grant(testUser, testOwner)
		if e != nil {
			t.Fatal(e)
		}
		s.Config.SigningKeys = map[string]string{"a": s.Config.SigningKey}
		s.Config.SigningKeyID = "b"
		s.Config.SigningKey = strings.Repeat("b", 32)
		if _, e = s.grant(raw, false); e != nil {
			t.Fatal("old key rejected", e)
		}
		time.Sleep(time.Hour)
		now := time.Now()
		if _, e = s.grant(raw, false); e == nil {
			t.Fatal("expired grant accepted")
		}
		if _, e = s.grant(raw, true); e != nil {
			t.Fatal("revocation cannot inspect signed expiry", e)
		}
		c := claims{jwt.RegisteredClaims{Issuer: issuer, Subject: "11111111-1111-4111-8111-111111111111", Audience: jwt.ClaimStrings{"other"}, ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)), IssuedAt: jwt.NewNumericDate(now), ID: ident()}, "machines:enroll", testOwner}
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
		token.Header["kid"] = "b"
		bad, _ := token.SignedString([]byte(s.Config.SigningKey))
		if _, e = s.grant(bad, true); e == nil {
			t.Fatal("wrong audience accepted")
		}
	})
}
func TestMalformedAndCredentialBearingBodiesAreNotEchoed(t *testing.T) {
	s := New(nil, Config{})
	req := httptest.NewRequest("POST", "/v1/machines/enroll", bytes.NewBufferString(`{"secret":"credential-sentinel"}`))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if strings.Contains(w.Body.String(), "credential-sentinel") {
		t.Fatal("credential echoed")
	}
}

func TestDatabaseOutageMustBeUnavailable(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	s := New(db, Config{PublicURL: "https://secrets.example"})
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	id := &testIdentity{Identity: protocol.Identity{NodeID: "test-node", Generation: 1}, key: key}
	w := call(t, s, "/v1/runtime/batch", "POST", "", map[string]any{"assignments": []any{}}, id)
	if w.Code != 503 {
		t.Fatalf("database failure returned %d %s; runtime interprets this as a permanent denial", w.Code, w.Body.String())
	}
}

func TestMetadataAvailabilityAndExplicitEligibility(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{403, `{"error":"metadata principal required"}`, protocol.ErrUnavailable},
		{404, `{"error":"not found"}`, protocol.ErrUnavailable},
		{200, `{"node_id":"node"}`, protocol.ErrUnavailable},
		{200, `{"node_id":"wrong","active":false}`, protocol.ErrUnavailable},
		{200, `not JSON`, protocol.ErrUnavailable},
		{200, `{"node_id":"node","active":false}`, protocol.ErrDenied},
		{200, `{"node_id":"node","orchestrator_address":"owner","active":true}`, nil},
	} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer metadata-token" {
				t.Error("metadata callback lost its bearer token")
			}
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		s := New(nil, Config{ControlURL: api.URL, ControlToken: "metadata-token"})
		_, err := s.Metadata.Machine(context.Background(), "node", nil)
		api.Close()
		if !errors.Is(err, tc.want) {
			t.Fatal(tc.status, tc.body, err)
		}
	}
}

// A session that Auth issued to another app is refused before Auth is asked.
func TestSessionIssuedToAnotherAppIsRefused(t *testing.T) {
	s := New(nil, Config{SigningKey: strings.Repeat("k", 32), SigningKeyID: "v1", SupabaseURL: "https://auth.example"})
	asked := 0
	s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		asked++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"11111111-1111-4111-8111-111111111111"}`)), Header: http.Header{}}, nil
	})
	s.Metadata = &testMetadata{machine: protocol.Machine{Owner: testOwner}}
	encode := base64.RawURLEncoding.EncodeToString
	post := func(token string) int {
		req := httptest.NewRequest("POST", "/v1/enrollment-grants?orchestrator_address="+testOwner, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w.Code
	}
	own := encode([]byte(`{"alg":"ES256"}`)) + "." + encode([]byte(`{"sub":"u","role":"authenticated"}`)) + ".signature"
	app := encode([]byte(`{"alg":"ES256"}`)) + "." + encode([]byte(`{"sub":"u","role":"authenticated","client_id":"another-app"}`)) + ".signature"
	if code := post(own); code != 200 || asked != 1 {
		t.Fatal("the console's own session", code, asked)
	}
	if code := post(app); code != 401 || asked != 1 {
		t.Fatal("another app's session", code, asked)
	}
}
