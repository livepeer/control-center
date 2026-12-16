package secretservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/livepeer/control-center/runtime/secretclient"
	"github.com/livepeer/control-center/schema"
	protocol "github.com/livepeer/control-center/secrets"
)

func TestSignedRequestBindingAndDurableReplayProtection(t *testing.T) {
	s, key, m, _ := dbService(t)
	id := enrolled(t, s, key, m)
	now := time.Now().Truncate(time.Second)
	s.Now = func() time.Time { return now }
	body := []byte(`{"assignments":[]}`)
	original := httptest.NewRequest("POST", s.Config.PublicURL+"/v1/runtime/batch", bytes.NewReader(body))
	if e := protocol.SignRequest(original, body, id.Identity, key, now); e != nil {
		t.Fatal(e)
	}
	replay := func() *http.Request {
		r := original.Clone(t.Context())
		r.Body = io.NopCloser(bytes.NewReader(body))
		return r
	}
	serve := func(s *Service, r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.authenticated(s.batchVersions)(w, r)
		return w
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) {
			token, _, err := jwt.NewParser().ParseUnverified(r.Header.Get("Authorization")[7:], &protocol.RequestClaims{})
			if err != nil {
				t.Fatal(err)
			}
			delete(token.Header, "kid")
			raw, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+raw)
		},
		func(r *http.Request) { r.Method = "GET" },
		func(r *http.Request) { r.URL.Path = "/v1/runtime/resolve" },
		func(r *http.Request) { r.URL.RawQuery = "other=1" },
		func(r *http.Request) { r.Body = io.NopCloser(bytes.NewBufferString(`{}`)) },
		func(r *http.Request) { r.Header.Del("Authorization"); r.Header.Set("Client-Cert", "forged") },
		func(r *http.Request) {
			r.URL.Host = "another-service.example"
			_ = protocol.SignRequest(r, body, id.Identity, key, now)
		},
		func(r *http.Request) {
			_, wrong, _ := ed25519.GenerateKey(rand.Reader)
			_ = protocol.SignRequest(r, body, id.Identity, wrong, now)
		},
	} {
		r := replay()
		mutate(r)
		if w := serve(s, r); w.Code != 401 || !bytes.Contains(w.Body.Bytes(), []byte(`"code":"proof_refused"`)) {
			t.Fatal("invalid proof must be retryable", w.Code, w.Body.String())
		}
	}
	replica := New(s.DB, s.Config)
	replica.Metadata, replica.Now = s.Metadata, s.Now
	results := make(chan int, 8)
	for i := range 8 {
		go func() { results <- serve([]*Service{s, replica}[i%2], replay()).Code }()
	}
	accepted := 0
	for range 8 {
		switch code := <-results; code {
		case 200:
			accepted++
		case 401:
		default:
			t.Fatal("unexpected authentication result", code)
		}
	}
	if accepted != 1 {
		t.Fatal("replay accepted or invalid proof consumed the nonce", accepted)
	}
	if w := serve(New(s.DB, s.Config), replay()); w.Code != 401 {
		t.Fatal("restart revived a used proof", w.Code)
	}
	now = now.Add(2 * protocol.RequestLifetime)
	if e := s.Collect(t.Context()); e != nil {
		t.Fatal(e)
	}
	var retained int
	if e := s.DB.QueryRow(`SELECT count(*) FROM lpsecrets.request_nonces`).Scan(&retained); e != nil || retained != 0 {
		t.Fatal("expired nonce state retained", retained, e)
	}
	if w := serve(s, replay()); w.Code != 401 {
		t.Fatal("nonce cleanup revived an expired proof", w.Code)
	}
}

func TestRuntimeClientThroughTerminatingTLSProxy(t *testing.T) {
	s, key, m, vault := dbService(t)
	id := enrolled(t, s, key, m)
	var wire = make(chan []byte, 4)
	var recipients = make(chan []byte, 16)
	var tamperRecipient atomic.Bool
	// legacy answers hybrid recipient keys as a service from before hybrid
	// delivery did: a signed invalid_recipient_key refusal. refuseAll refuses
	// X25519 keys the same way.
	var legacy, refuseAll atomic.Bool
	// forgeRefusal makes the edge itself refuse, without a service signature;
	// replayRefusal makes it answer with the last signed refusal it saw.
	var forgeRefusal, replayRefusal atomic.Bool
	type reply struct {
		signature string
		body      []byte
	}
	var refusal atomic.Pointer[reply]
	var offset atomic.Int64
	var replay atomic.Bool
	var forged atomic.Bool
	s.Now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if replay.Load() {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				t.Error(e)
			}
			first := r.Clone(r.Context())
			first.Body = io.NopCloser(bytes.NewReader(body))
			s.Handler().ServeHTTP(httptest.NewRecorder(), first)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		if legacy.Load() && r.URL.Path == "/v1/runtime/resolve" {
			body, _ := io.ReadAll(r.Body)
			var request protocol.DeliveryRequest
			_ = json.Unmarshal(body, &request)
			if protocol.KEMName(protocol.RecipientKEM(request.RecipientKey)) == "mlkem768-x25519" || refuseAll.Load() {
				refusal := []byte(`{"code":"invalid_recipient_key","error":"invalid_recipient_key"}` + "\n")
				w.Header().Set(protocol.ServiceSignatureHeader, protocol.SignServiceResponse(s.Config.IdentityKey, s.Config.PublicURL, r, body, refusal, 400))
				w.WriteHeader(400)
				_, _ = w.Write(refusal)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		s.Handler().ServeHTTP(w, r)
	}))
	defer origin.Close()
	u, _ := url.Parse(origin.URL)
	proxy := httputil.NewSingleHostReverseProxy(u)
	proxy.Transport = http.DefaultTransport
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.URL.Path == "/v1/runtime/resolve" && response.StatusCode == 400 {
			raw, e := io.ReadAll(response.Body)
			if e != nil {
				return e
			}
			response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(raw))
			refusal.Store(&reply{response.Header.Get(protocol.ServiceSignatureHeader), raw})
		}
		if response.Request.URL.Path == "/v1/runtime/resolve" && response.StatusCode == 200 {
			raw, e := io.ReadAll(response.Body)
			if e != nil {
				return e
			}
			response.Body.Close()
			response.Body = io.NopCloser(bytes.NewReader(raw))
			wire <- raw
		}
		if forged.Load() {
			response.StatusCode = 403
			response.Body.Close()
			response.Body = io.NopCloser(bytes.NewBufferString(`{"code":"identity_refused"}`))
			response.ContentLength = -1
			response.Header.Del("Content-Length")
		}
		return nil
	}
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/runtime/resolve" {
			raw, _ := io.ReadAll(r.Body)
			var request protocol.DeliveryRequest
			_ = json.Unmarshal(raw, &request)
			if tamperRecipient.Load() {
				other, _ := protocol.HybridKEM().GenerateKey()
				request.RecipientKey = other.PublicKey().Bytes()
				raw, _ = json.Marshal(request)
			} else {
				select {
				case recipients <- request.RecipientKey:
				default:
					t.Error("runtime kept retrying delivery")
				}
			}
			if forgeRefusal.Load() {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"code":"invalid_recipient_key","error":"invalid_recipient_key"}`))
				return
			}
			if saved := refusal.Load(); replayRefusal.Load() && saved != nil {
				w.Header().Set(protocol.ServiceSignatureHeader, saved.signature)
				w.WriteHeader(400)
				_, _ = w.Write(saved.body)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
			r.ContentLength = int64(len(raw))
		}
		proxy.ServeHTTP(w, r)
	}))
	defer edge.Close()
	s.Config.PublicURL = edge.URL
	id.Service = s.trust()
	previous := http.DefaultTransport
	http.DefaultTransport = edge.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	dir := t.TempDir()
	raw, _ := json.Marshal(id.Identity)
	for name, data := range map[string][]byte{"key.pem": protocol.PrivatePEM(key), "identity.json": raw, "url": []byte(edge.URL)} {
		if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	client := &secretclient.Client{Directory: dir}
	if e := client.Activate(t.Context()); e != nil {
		t.Fatal(e)
	}
	// Provision one value, then exercise the real runtime through an HTTPS
	// terminator that can inspect and modify both directions of traffic.
	rawDefinition, e := osReadFixture()
	if e != nil {
		t.Fatal(e)
	}
	definition, e := schema.DecodeCanonical(rawDefinition)
	if e != nil {
		t.Fatal(e)
	}
	definition.Container.Secrets = []schema.SecretEnvironment{{Name: "API_TOKEN", Secret: "lp-app-provider", Key: "token"}}
	canonical, _ := schema.CanonicalBytes(definition)
	assignment := schema.AppAssignment{RevisionRef: schema.RevisionRef{RevisionID: "22222222-2222-4222-8222-222222222222", Digest: schema.Digest(canonical)}, Generation: 1, ActivationGeneration: 1, Desired: "present", StartAllowed: true, Revision: &schema.ResolvedRevision{Definition: definition}}
	m.machine.Assignments = []schema.AppAssignment{assignment}
	binding := protocol.Binding{Owner: testOwner, ID: ident(), Name: "lp-app-provider", Key: "token", Version: ident()}
	encrypted, dek, e := protocol.Encrypt(binding, []byte("proxy-confidential-value"))
	if e != nil {
		t.Fatal(e)
	}
	wrapped, e := vault.Wrap(t.Context(), testOwner, dek)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`INSERT INTO lpsecrets.secrets(id,orchestrator_address,name,key,head) VALUES($1,$2,$3,$4,$5)`, binding.ID, testOwner, binding.Name, binding.Key, binding.Version); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`INSERT INTO lpsecrets.versions(id,secret_id,base_revision,nonce,ciphertext,wrapped_key) VALUES($1,$2,1,$3,$4,$5)`, binding.Version, binding.ID, encrypted.Nonce, encrypted.Ciphertext, wrapped); e != nil {
		t.Fatal(e)
	}
	in := protocol.ResolveRequest{RevisionID: assignment.RevisionID, Generation: 1, Activation: 1, Digest: assignment.Digest}
	for range 2 {
		values, e := client.Resolve(t.Context(), in)
		if e != nil || len(values.Values) != 1 {
			t.Fatal("HPKE delivery failed through TLS edge", e)
		}
		value, e := protocol.Decrypt(values.Values[0].Ciphertext, values.Values[0].DataKey)
		if e != nil || string(value) != "proxy-confidential-value" {
			t.Fatal("runtime decryption failed", e)
		}
		raw := <-wire
		if bytes.Contains(raw, []byte(`"data_key"`)) || bytes.Contains(raw, []byte("proxy-confidential-value")) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(dek))) {
			t.Fatal("edge observed usable key or value")
		}
		var sealed protocol.VersionSet
		if json.Unmarshal(raw, &sealed) != nil || protocol.KEMName(protocol.SealedKEM(sealed.Values[0].SealedKey)) != "mlkem768-x25519" {
			t.Fatal("missing hybrid encrypted delivery")
		}
	}
	first, second := <-recipients, <-recipients
	if bytes.Equal(first, second) || protocol.KEMName(protocol.RecipientKEM(first)) != "mlkem768-x25519" {
		t.Fatal("temporary recipient key reused or not hybrid")
	}
	// A service from before hybrid delivery refuses the hybrid key in a signed
	// reply, and the runtime retries once with X25519.
	legacy.Store(true)
	values, e := client.Resolve(t.Context(), in)
	if e != nil || len(values.Values) != 1 {
		t.Fatal("no X25519 fallback for a service without hybrid delivery", e)
	}
	if value, e := protocol.Decrypt(values.Values[0].Ciphertext, values.Values[0].DataKey); e != nil || string(value) != "proxy-confidential-value" {
		t.Fatal("runtime decryption failed after fallback", e)
	}
	var classical protocol.VersionSet
	if json.Unmarshal(<-wire, &classical) != nil || protocol.KEMName(protocol.SealedKEM(classical.Values[0].SealedKey)) != "x25519" {
		t.Fatal("fallback delivery was not sealed to X25519")
	}
	if protocol.KEMName(protocol.RecipientKEM(<-recipients)) != "mlkem768-x25519" || protocol.KEMName(protocol.RecipientKEM(<-recipients)) != "x25519" {
		t.Fatal("fallback did not try the hybrid key first")
	}
	// A service that also refuses the X25519 key ends the attempt: one retry.
	refuseAll.Store(true)
	if _, e = client.Resolve(t.Context(), in); !errors.Is(e, protocol.ErrUnavailable) {
		t.Fatal("refused X25519 retry did not fail", e)
	}
	if protocol.KEMName(protocol.RecipientKEM(<-recipients)) != "mlkem768-x25519" || protocol.KEMName(protocol.RecipientKEM(<-recipients)) != "x25519" || len(recipients) != 0 {
		t.Fatal("runtime did not stop after one X25519 retry")
	}
	refuseAll.Store(false)
	legacy.Store(false)
	// An intermediary can neither forge that refusal nor replay a signed one
	// to force X25519.
	for _, attack := range []*atomic.Bool{&forgeRefusal, &replayRefusal} {
		attack.Store(true)
		if _, e = client.Resolve(t.Context(), in); !errors.Is(e, protocol.ErrUnavailable) {
			t.Fatal("unsigned or replayed refusal accepted", e)
		}
		attack.Store(false)
		if protocol.KEMName(protocol.RecipientKEM(<-recipients)) != "mlkem768-x25519" || len(recipients) != 0 {
			t.Fatal("unsigned or replayed refusal downgraded the runtime to X25519")
		}
	}
	before := vault.calls.Load()
	tamperRecipient.Store(true)
	if _, e = client.Resolve(t.Context(), in); !errors.Is(e, protocol.ErrUnavailable) {
		t.Fatal("substituted recipient key accepted", e)
	}
	if vault.calls.Load() != before {
		t.Fatal("substituted recipient key reached Vault")
	}
	tamperRecipient.Store(false)
	for _, fault := range []string{"expired", "future", "replay", "forged-denial"} {
		switch fault {
		case "expired":
			offset.Store(int64(time.Minute))
		case "future":
			offset.Store(-int64(31 * time.Second))
		case "replay":
			replay.Store(true)
		case "forged-denial":
			forged.Store(true)
		}
		if _, _, e := client.VersionsAll(t.Context(), nil); !errors.Is(e, protocol.ErrUnavailable) {
			t.Fatal("proof rejection became permanent identity denial", fault, e)
		}
		offset.Store(0)
		replay.Store(false)
		forged.Store(false)
		if _, _, e := client.VersionsAll(t.Context(), nil); e != nil {
			t.Fatal("fresh proof could not recover", fault, e)
		}
	}
	for _, fault := range []string{"retired", "encryption", "revoked"} {
		m.machine.Active = fault != "retired"
		m.machine.EncryptionReady = fault != "encryption"
		if fault == "revoked" {
			if w := call(t, s, "/v1/machines/"+id.NodeID+"/revoke", "POST", "operator", nil, nil); w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		if _, _, e := client.VersionsAll(t.Context(), nil); !errors.Is(e, protocol.ErrDenied) {
			t.Fatal("ineligible identity authorized through proxy", fault, e)
		}
	}
}

func TestBatchRevocationAfterProofConsumesNonce(t *testing.T) {
	s, key, m, _ := dbService(t)
	id := enrolled(t, s, key, m)
	body := []byte(`{"assignments":[]}`)
	original := httptest.NewRequest("POST", s.Config.PublicURL+"/v1/runtime/batch", bytes.NewReader(body))
	if err := protocol.SignRequest(original, body, id.Identity, key, s.Now()); err != nil {
		t.Fatal(err)
	}
	observer, err := s.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	var before int
	if err := observer.QueryRowContext(t.Context(), `SELECT count(*) FROM lpsecrets.request_nonces WHERE node_id=$1`, id.NodeID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.authenticated(func(w http.ResponseWriter, r *http.Request) {
		// A separate connection must see consumption before handler authorization.
		var consumed int
		if err := observer.QueryRowContext(t.Context(), `SELECT count(*) FROM lpsecrets.request_nonces WHERE node_id=$1`, id.NodeID).Scan(&consumed); err != nil || consumed != before+1 {
			t.Fatal("nonce not durable before handler", consumed, before, err)
		}
		if _, err := s.DB.Exec(`UPDATE lpsecrets.identities SET revoked=true WHERE node_id=$1`, id.NodeID); err != nil {
			t.Fatal(err)
		}
		s.batchVersions(w, r)
	})(w, original)
	if w.Code != 403 || !bytes.Contains(w.Body.Bytes(), []byte(`"code":"identity_refused"`)) {
		t.Fatal("batch reused identity from proof verification", w.Code, w.Body.String())
	}
	replica := New(s.DB, s.Config)
	replica.Metadata = m
	replay := original.Clone(t.Context())
	replay.Body = io.NopCloser(bytes.NewReader(body))
	w = httptest.NewRecorder()
	replica.authenticated(replica.batchVersions)(w, replay)
	if w.Code != 401 || !bytes.Contains(w.Body.Bytes(), []byte(`"code":"proof_refused"`)) {
		t.Fatal("failed authorization revived proof after restart", w.Code, w.Body.String())
	}
}
