package controlplane

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// grafanaPerson is what the sign-in service knows about someone and puts in
// the token it issues to Grafana for them: the role and filters that
// lpcc.app_session_claims would write. An empty role stands for a token that
// function could not finish.
type grafanaPerson struct {
	email, role   string
	metrics, logs string
}

// grafanaSignIn stands in for the sign-in service's side of signing a person
// in to another app: it sends the browser back with a code, exchanges the code
// for tokens, and renews them. It issues tokens for whoever `person` returns
// at that moment, as the real one issues them for whoever is signed in.
type grafanaSignIn struct {
	t        *testing.T
	issuer   *readerIssuer
	secret   string
	lifetime time.Duration

	mu       sync.Mutex
	person   *grafanaPerson
	codes    map[string]grafanaGrant
	renewals map[string]*grafanaPerson
	asked    []url.Values
	renewed  int
}

type grafanaGrant struct {
	person    *grafanaPerson
	challenge string
	redirect  string
}

func (s *grafanaSignIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	random := func() string {
		b := make([]byte, 16)
		rand.Read(b)
		return hex.EncodeToString(b)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/auth/v1/oauth/authorize":
		q := r.URL.Query()
		s.asked = append(s.asked, q)
		code := random()
		s.codes[code] = grafanaGrant{s.person, q.Get("code_challenge"), q.Get("redirect_uri")}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	case "/auth/v1/oauth/token":
		// Grafana is registered to send its secret in the Authorization header.
		id, secret, ok := r.BasicAuth()
		if !ok || id != gatewayClient || secret != s.secret || r.ParseForm() != nil {
			w.WriteHeader(401)
			return
		}
		var person *grafanaPerson
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			grant, known := s.codes[r.PostForm.Get("code")]
			delete(s.codes, r.PostForm.Get("code"))
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !known || grant.challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != grant.challenge || r.PostForm.Get("redirect_uri") != grant.redirect {
				w.WriteHeader(400)
				return
			}
			person = grant.person
		case "refresh_token":
			person = s.renewals[r.PostForm.Get("refresh_token")]
			delete(s.renewals, r.PostForm.Get("refresh_token"))
			if person == nil {
				w.WriteHeader(400)
				return
			}
			s.renewed++
		default:
			w.WriteHeader(400)
			return
		}
		now := time.Now()
		common := jwt.MapClaims{"iss": s.issuer.url, "sub": "user-of-" + person.email, "email": person.email,
			"iat": now.Add(-time.Second).Unix(), "exp": now.Add(s.lifetime).Unix()}
		access := jwt.MapClaims{"aud": "authenticated", "role": "authenticated", "client_id": gatewayClient}
		identity := jwt.MapClaims{"aud": gatewayClient, "email_verified": true}
		for name, value := range common {
			access[name], identity[name] = value, value
		}
		// The console's claims are in the access token only, as with the real hook.
		if person.role != "" {
			access["grafana_role"] = person.role
			access["vm_access"] = map[string]any{"metrics_extra_filters": []string{person.metrics}, "logs_extra_filters": []string{person.logs}}
		}
		renewal := random()
		s.renewals[renewal] = person
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": s.issuer.sign(s.t, s.issuer.key, access), "id_token": s.issuer.sign(s.t, s.issuer.key, identity),
			"refresh_token": renewal, "token_type": "bearer", "expires_in": int(s.lifetime / time.Second)})
	case "/auth/v1/oauth/userinfo":
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var claims jwt.MapClaims
		if _, _, err := jwt.NewParser().ParseUnverified(token, &claims); err != nil {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"sub": claims["sub"], "email": claims["email"], "email_verified": true})
	default:
		w.WriteHeader(404)
	}
}

// grafanaBrowser is one person's browser as far as Grafana can tell: it keeps
// the cookies Grafana sets and follows no redirect by itself.
type grafanaBrowser struct {
	t       *testing.T
	base    string
	cookies map[string]string
}

func (b *grafanaBrowser) do(method, target string, body any) (int, http.Header, []byte) {
	b.t.Helper()
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			b.t.Fatal(err)
		}
		payload = bytes.NewReader(data)
	}
	if strings.HasPrefix(target, "/") {
		target = b.base + target
	}
	req, err := http.NewRequest(method, target, payload)
	if err != nil {
		b.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Grafana marks its cookies for HTTPS only; this browser reaches it directly.
	if strings.HasPrefix(target, b.base) {
		var pairs []string
		for name, value := range b.cookies {
			pairs = append(pairs, name+"="+value)
		}
		sort.Strings(pairs)
		req.Header.Set("Cookie", strings.Join(pairs, "; "))
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if strings.HasPrefix(target, b.base) {
		for _, cookie := range resp.Cookies() {
			if cookie.MaxAge < 0 || cookie.Value == "" {
				delete(b.cookies, cookie.Name)
			} else {
				b.cookies[cookie.Name] = cookie.Value
			}
		}
	}
	return resp.StatusCode, resp.Header, data
}

// TestGrafanaShowsEachPersonTheirOwnData is opt-in: it needs Docker and the
// Grafana image built from this repository. It runs that image in console
// sign-in mode against a stand-in for the sign-in service, with the real
// vmauth and stores behind it, signs people in the way a browser does, and
// checks what each of them can see and do.
func TestGrafanaShowsEachPersonTheirOwnData(t *testing.T) {
	image, vmauth, vmBinary, vlBinary := os.Getenv("TELEMETRY_GRAFANA_IMAGE"), os.Getenv("VMAUTH_BINARY"), os.Getenv("VICTORIAMETRICS_BINARY"), os.Getenv("VICTORIALOGS_BINARY")
	docker, err := exec.LookPath("docker")
	if image == "" || vmauth == "" || vmBinary == "" || vlBinary == "" || err != nil {
		t.Skip("set TELEMETRY_GRAFANA_IMAGE to an image built from deploy/Dockerfile.grafana, and VMAUTH_BINARY, VICTORIAMETRICS_BINARY and VICTORIALOGS_BINARY, with Docker available")
	}

	// Without the settings for its sign-in, the image must not start at all.
	secretDir := t.TempDir()
	os.Chmod(secretDir, 0o755)
	secretFile := filepath.Join(secretDir, "client-secret")
	if err := os.WriteFile(secretFile, []byte("grafana-client-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	complete := map[string]string{"GRAFANA_SIGN_IN": "console", "GRAFANA_ROOT_URL": "https://grafana.test", "TELEMETRY_TOKEN_ISSUER": "https://project.example/auth/v1",
		"GRAFANA_OAUTH_CLIENT_ID": gatewayClient, "GRAFANA_STORES_URL": "http://127.0.0.1:1", "GRAFANA_SIGNOUT_URL": "https://console.test/"}
	for name, c := range map[string]struct {
		change map[string]string
		says   string
	}{
		"an unknown sign-in":          {map[string]string{"GRAFANA_SIGN_IN": "open"}, "Set GRAFANA_SIGN_IN to access or console."},
		"no address of its own":       {map[string]string{"GRAFANA_ROOT_URL": ""}, "Set GRAFANA_ROOT_URL"},
		"a plain address of its own":  {map[string]string{"GRAFANA_ROOT_URL": "http://grafana.test"}, "Set GRAFANA_ROOT_URL"},
		"no sign-in service":          {map[string]string{"TELEMETRY_TOKEN_ISSUER": ""}, "Set TELEMETRY_TOKEN_ISSUER"},
		"a plain sign-in service":     {map[string]string{"TELEMETRY_TOKEN_ISSUER": "http://project.example/auth/v1"}, "Set TELEMETRY_TOKEN_ISSUER"},
		"a sign-in service elsewhere": {map[string]string{"TELEMETRY_TOKEN_ISSUER": "https://project.example/other"}, "Set TELEMETRY_TOKEN_ISSUER"},
		"no client ID":                {map[string]string{"GRAFANA_OAUTH_CLIENT_ID": ""}, "Set GRAFANA_OAUTH_CLIENT_ID"},
		"a client ID with a space":    {map[string]string{"GRAFANA_OAUTH_CLIENT_ID": "a b"}, "Set GRAFANA_OAUTH_CLIENT_ID"},
		"no client secret":            {map[string]string{"GRAFANA_OAUTH_CLIENT_SECRET_FILE": "/run/secrets/missing"}, "Put the client secret"},
		"no gateway":                  {map[string]string{"GRAFANA_STORES_URL": "victoriametrics:8428"}, "Set GRAFANA_STORES_URL"},
		"nowhere to sign out to":      {map[string]string{"GRAFANA_SIGNOUT_URL": ""}, "Set GRAFANA_SIGNOUT_URL"},
		"a plain sign-out address":    {map[string]string{"GRAFANA_SIGNOUT_URL": "http://console.test/"}, "Set GRAFANA_SIGNOUT_URL"},
		"Access without its settings": {map[string]string{"GRAFANA_SIGN_IN": "access"}, "Set CF_ACCESS_TEAM_DOMAIN"},
	} {
		args := []string{"run", "--rm", "--network", "none", "-v", secretFile + ":/run/secrets/grafana-oauth-client-secret:ro"}
		for key, value := range complete {
			if replaced, ok := c.change[key]; ok {
				value = replaced
			}
			args = append(args, "-e", key+"="+value)
		}
		for key, value := range c.change {
			if _, ok := complete[key]; !ok {
				args = append(args, "-e", key+"="+value)
			}
		}
		output, err := exec.Command(docker, append(args, image)...).CombinedOutput()
		// Each case is wrong in one way only, so the message must be about that one.
		if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || !bytes.HasPrefix(bytes.TrimSpace(output), []byte(c.says)) {
			t.Fatalf("%s: the image must refuse to start and say %q: %v\n%s", name, c.says, err, output)
		}
	}

	metricsURL, logsURL := startVictoria(t, vmBinary), startVictoria(t, vlBinary)
	now := time.Now().Truncate(time.Second)
	markers := seedReaderStores(t, metricsURL, logsURL, now)
	shows := func(body []byte) string {
		var named []string
		for name, marks := range markers {
			for _, mark := range marks {
				if bytes.Contains(body, []byte(mark)) {
					named = append(named, name)
					break
				}
			}
		}
		sort.Strings(named)
		return strings.Join(named, "+")
	}

	signIn := &grafanaSignIn{t: t, secret: "grafana-client-secret", lifetime: time.Hour, codes: map[string]grafanaGrant{}, renewals: map[string]*grafanaPerson{}}
	signIn.issuer = newReaderIssuer(t, signIn)
	stores := &gatewayUpstream{}
	gateway := startReadGateway(t, vmauth, map[string]string{"TELEMETRY_TOKEN_ISSUER": signIn.issuer.url, "GRAFANA_OAUTH_CLIENT_ID": gatewayClient,
		"TELEMETRY_METRICS_URL": stores.front(t, metricsURL), "TELEMETRY_LOGS_URL": stores.front(t, logsURL)})
	// What Grafana asks the gateway for, allowed or not.
	var askedMu sync.Mutex
	asked := map[string]int{}
	gatewayURL, _ := url.Parse(gateway)
	toGateway := httputil.NewSingleHostReverseProxy(gatewayURL)
	toGateway.ModifyResponse = func(resp *http.Response) error {
		askedMu.Lock()
		asked[fmt.Sprintf("%s %s -> %d", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode)]++
		askedMu.Unlock()
		return nil
	}
	gatewayFront := httptest.NewServer(toGateway)
	t.Cleanup(gatewayFront.Close)

	grafanaAddress := freeAddress(t)
	_, grafanaPort, _ := strings.Cut(grafanaAddress, ":")
	name := "lpcc-grafana-test-" + strings.ReplaceAll(grafanaAddress, ":", "-")
	container := exec.Command(docker, "run", "--rm", "--name", name, "--network", "host", "--user", "65532:65532", "--read-only",
		"--tmpfs", "/tmp:uid=65532,gid=65532,mode=0700", "--tmpfs", "/var/lib/grafana:uid=65532,gid=65532,mode=0700",
		"-v", secretFile+":/run/secrets/grafana-oauth-client-secret:ro",
		"-e", "GRAFANA_SIGN_IN=console", "-e", "GRAFANA_ROOT_URL=https://grafana.test", "-e", "GRAFANA_SIGNOUT_URL=https://console.test/",
		"-e", "TELEMETRY_TOKEN_ISSUER="+signIn.issuer.url, "-e", "GRAFANA_OAUTH_CLIENT_ID="+gatewayClient, "-e", "GRAFANA_STORES_URL="+gatewayFront.URL,
		"-e", "GF_SERVER_HTTP_ADDR=127.0.0.1", "-e", "GF_SERVER_HTTP_PORT="+grafanaPort, "-e", "GF_LOG_LEVEL=warn", image)
	logFile, err := os.CreateTemp(t.TempDir(), "grafana-*.log")
	if err != nil {
		t.Fatal(err)
	}
	container.Stdout, container.Stderr = logFile, logFile
	if err := container.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command(docker, "rm", "-f", name).Run()
		container.Wait()
		if t.Failed() {
			text, _ := os.ReadFile(logFile.Name())
			if len(text) > 6000 {
				text = text[len(text)-6000:]
			}
			t.Log("Grafana output:\n" + string(text))
		}
	})
	base := "http://" + grafanaAddress
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if resp, err := http.Get(base + "/api/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Grafana did not become healthy")
		}
	}

	// enter signs a person in the way a browser does and returns that browser.
	// signedIn is false when Grafana turned the person away.
	enter := func(person *grafanaPerson) (browser *grafanaBrowser, signedIn bool) {
		t.Helper()
		signIn.mu.Lock()
		signIn.person = person
		signIn.mu.Unlock()
		browser = &grafanaBrowser{t: t, base: base, cookies: map[string]string{}}
		status, header, _ := browser.do("GET", "/login/generic_oauth", nil)
		authorize := header.Get("Location")
		if status != 302 || !strings.HasPrefix(authorize, signIn.issuer.url+"/oauth/authorize?") {
			t.Fatal("Grafana must send the person to the sign-in service", status, authorize)
		}
		status, header, _ = browser.do("GET", authorize, nil)
		back, err := url.Parse(header.Get("Location"))
		if status != 302 || err != nil || back.Scheme+"://"+back.Host+back.Path != "https://grafana.test/login/generic_oauth" {
			t.Fatal("the sign-in service must send the person back to Grafana", status, header.Get("Location"))
		}
		status, header, _ = browser.do("GET", "/login/generic_oauth?"+back.RawQuery, nil)
		_, signedIn = browser.cookies["grafana_session"]
		if status != 302 {
			t.Fatal("after sign-in Grafana must send the person on", status, header.Get("Location"))
		}
		return browser, signedIn
	}
	metricsQuery := map[string]any{"from": "now-1h", "to": "now", "queries": []map[string]any{{"refId": "A", "datasource": map[string]string{"type": "prometheus", "uid": "victoriametrics"},
		"expr": "last_over_time(up[10m])", "instant": true, "intervalMs": 60000, "maxDataPoints": 100}}}
	logsQuery := map[string]any{"from": "now-1h", "to": "now", "queries": []map[string]any{{"refId": "A", "datasource": map[string]string{"type": "victoriametrics-logs-datasource", "uid": "victorialogs"},
		"expr": "*", "queryType": "instant", "maxLines": 100, "intervalMs": 60000, "maxDataPoints": 100}}}
	sees := func(browser *grafanaBrowser, query map[string]any) string {
		t.Helper()
		status, _, body := browser.do("POST", "/api/ds/query", query)
		if status != 200 {
			return fmt.Sprintf("status %d", status)
		}
		return shows(body)
	}

	// Nobody is signed in to begin with, and Grafana sends them to sign in.
	anonymous := &grafanaBrowser{t: t, base: base, cookies: map[string]string{}}
	if status, _, _ := anonymous.do("POST", "/api/ds/query", metricsQuery); status != 401 {
		t.Fatal("a query without a sign-in answered", status)
	}
	if status, header, _ := anonymous.do("GET", "/", nil); status != 302 || !strings.HasPrefix(header.Get("Location"), "/login") {
		t.Fatal("a visitor must be sent to sign in", status, header.Get("Location"))
	}

	member := &grafanaPerson{email: "member@example.test", role: "Editor", metrics: `{orchestrator=~"` + orchA + `"}`, logs: `orchestrator:in("` + orchA + `")`}
	administrator := &grafanaPerson{email: "admin@example.test", role: "Admin", metrics: `{__name__!=""}`, logs: "*"}
	nobody := &grafanaPerson{email: "nobody@example.test", role: "Viewer", metrics: `{orchestrator="-"}`, logs: `orchestrator:="-"`}

	for _, c := range []struct {
		person            *grafanaPerson
		inMetrics, inLogs string
	}{
		{member, "A", "A"},
		{administrator, "A+B+api+secrets", "A+B+secrets"},
		{nobody, "", ""},
	} {
		browser, signedIn := enter(c.person)
		if !signedIn {
			t.Fatal(c.person.email, "was not signed in")
		}
		var user struct {
			Login, Email   string
			IsGrafanaAdmin bool
		}
		var orgs []struct{ Role string }
		_, _, body := browser.do("GET", "/api/user", nil)
		json.Unmarshal(body, &user)
		_, _, body = browser.do("GET", "/api/user/orgs", nil)
		json.Unmarshal(body, &orgs)
		if user.Email != c.person.email || user.IsGrafanaAdmin || len(orgs) != 1 || orgs[0].Role != c.person.role {
			t.Fatalf("%s signed in as %+v with roles %+v, want role %s", c.person.email, user, orgs, c.person.role)
		}
		if got := sees(browser, metricsQuery); got != c.inMetrics {
			t.Fatalf("%s sees %q in metrics, want %q", c.person.email, got, c.inMetrics)
		}
		if got := sees(browser, logsQuery); got != c.inLogs {
			t.Fatalf("%s sees %q in logs, want %q", c.person.email, got, c.inLogs)
		}
	}
	// How Grafana asked for the sign-in: its own client, a one-time proof, and no more than sign-in and email.
	signIn.mu.Lock()
	request := signIn.asked[0]
	signIn.mu.Unlock()
	if request.Get("client_id") != gatewayClient || request.Get("code_challenge_method") != "S256" || request.Get("code_challenge") == "" ||
		request.Get("scope") != "openid email" || request.Get("redirect_uri") != "https://grafana.test/login/generic_oauth" || request.Get("response_type") != "code" {
		t.Fatal("unexpected sign-in request", request)
	}

	// A token the console could not finish has no role, and Grafana lets nobody in without one.
	if _, signedIn := enter(&grafanaPerson{email: "unfinished@example.test"}); signedIn {
		t.Fatal("a person without a role was signed in")
	}

	// An editor can go no further than their own data, whatever they ask Grafana to fetch.
	editor, _ := enter(member)
	refusedByGateway := func(what, method, path string, body any) {
		t.Helper()
		before, _ := stores.seen()
		status, _, answer := editor.do(method, path, body)
		if after, _ := stores.seen(); len(after) != len(before) {
			t.Fatalf("%s: %s %s reached a store as %q", what, method, path, after[len(after)-1])
		}
		if status/100 == 2 && shows(answer) != "" && shows(answer) != "A" {
			t.Fatalf("%s: %s %s answered %d and shows %q", what, method, path, status, shows(answer))
		}
	}
	for _, path := range []string{
		"/api/datasources/proxy/uid/victoriametrics/api/v1/admin/tsdb/delete_series?match[]=up",
		"/api/datasources/proxy/uid/victoriametrics/api/v1/status/tsdb",
		"/api/datasources/proxy/uid/victoriametrics/api/v1/export?match[]=up",
		"/api/datasources/proxy/uid/victoriametrics/federate?match[]=up",
		"/api/datasources/proxy/uid/victoriametrics/../logs/insert/jsonline",
		"/api/datasources/proxy/uid/victorialogs/insert/jsonline",
		"/api/datasources/proxy/uid/victorialogs/select/vmui/",
		"/api/datasources/proxy/uid/victorialogs/internal/force_flush",
	} {
		for _, method := range []string{"GET", "POST"} {
			refusedByGateway("through Grafana's own proxy", method, path, nil)
		}
	}
	for _, path := range []string{
		"/api/datasources/proxy/uid/victoriametrics/api/v1/series?match[]=up&extra_filters[]=" + url.QueryEscape(`{orchestrator="`+orchB+`"}`),
		"/api/datasources/proxy/uid/victoriametrics/api/v1/series?match[]=" + url.QueryEscape(`{orchestrator="`+orchB+`"}`),
		"/api/datasources/proxy/uid/victorialogs/select/logsql/query?query=" + url.QueryEscape(`orchestrator:="`+orchB+`"`) + "&extra_filters=*",
	} {
		if status, _, body := editor.do("GET", path, nil); strings.Trim(shows(body), "A") != "" {
			t.Fatalf("an editor asking for another orchestrator through %s got %d showing %q", path, status, shows(body))
		}
	}
	// Someone else's token, sent where Grafana lets a caller name one, gets nothing either:
	// it would have to be a token the sign-in service issued, and then it shows what that token allows.
	if got := sees(editor, logsQuery); got != "A" {
		t.Fatal("the editor's own view changed", got)
	}
	// An editor can do an editor's work: save a dashboard of their own.
	var saved struct{ UID string }
	if status, _, body := editor.do("POST", "/api/dashboards/db", map[string]any{"dashboard": map[string]any{"title": "My fleet", "panels": []any{}}, "overwrite": false}); status != 200 || json.Unmarshal(body, &saved) != nil || saved.UID == "" {
		t.Fatal("an editor could not save a dashboard", status, string(body))
	}
	for what, attempt := range map[string]func() int{
		"adding a data source": func() int {
			status, _, _ := editor.do("POST", "/api/datasources", map[string]any{"name": "direct", "type": "prometheus", "access": "proxy", "url": metricsURL})
			return status
		},
		"changing a data source": func() int {
			status, _, _ := editor.do("PUT", "/api/datasources/uid/victoriametrics", map[string]any{"name": "VictoriaMetrics", "type": "prometheus", "access": "proxy", "url": metricsURL})
			return status
		},
		"publishing a snapshot": func() int {
			// Of their own dashboard, which they may read: only the setting stands in the way.
			status, _, _ := editor.do("POST", "/api/snapshots", map[string]any{"dashboard": map[string]any{"uid": saved.UID, "title": "My fleet", "panels": []any{}}, "name": "My fleet", "expires": 3600})
			return status
		},
		"adding a contact point": func() int {
			status, _, _ := editor.do("POST", "/api/v1/provisioning/contact-points", map[string]any{"name": "hook", "type": "webhook", "settings": map[string]string{"url": metricsURL + "/api/v1/admin/tsdb/delete_series"}})
			return status
		},
		"creating an organisation": func() int {
			status, _, _ := editor.do("POST", "/api/orgs", map[string]string{"name": "mine"})
			return status
		},
	} {
		if status := attempt(); status/100 == 2 {
			t.Fatalf("an editor succeeded in %s (%d)", what, status)
		}
	}

	// An administrator may add a data source, but Grafana's proxy goes only to the gateway.
	admin, _ := enter(administrator)
	status, _, body := admin.do("POST", "/api/datasources", map[string]any{"name": "direct", "uid": "direct", "type": "prometheus", "access": "proxy", "url": metricsURL})
	if status != 200 {
		t.Fatal("an administrator could not add a data source", status, string(body))
	}
	if status, _, body := admin.do("GET", "/api/datasources/proxy/uid/direct/api/v1/series?match[]=up", nil); status/100 == 2 || shows(body) != "" {
		t.Fatal("Grafana's proxy went around the gateway", status, shows(body))
	}

	// What a person may read follows their token. When the token runs out
	// Grafana renews it, and the renewed one says what the console knows now.
	signIn.mu.Lock()
	// Grafana renews a token some seconds before it runs out, so "short" still has to outlast that margin.
	signIn.lifetime = 25 * time.Second
	signIn.mu.Unlock()
	changing := &grafanaPerson{email: "changing@example.test", role: "Editor", metrics: member.metrics, logs: member.logs}
	short, _ := enter(changing)
	if got := sees(short, metricsQuery); got != "A" {
		t.Fatal("before the change the person sees", got)
	}
	signIn.mu.Lock()
	changing.metrics, changing.logs = `{orchestrator=~"`+orchA+`|`+orchB+`"}`, `orchestrator:in("`+orchA+`","`+orchB+`")`
	renewedBefore := signIn.renewed
	signIn.lifetime = time.Hour
	signIn.mu.Unlock()
	for deadline := time.Now().Add(70 * time.Second); ; time.Sleep(time.Second) {
		metricsNow, logsNow := sees(short, metricsQuery), sees(short, logsQuery)
		if metricsNow == "A+B" && logsNow == "A+B" {
			break
		}
		// Until the renewal the old token is used or refused; it never shows more than it allowed.
		if strings.Trim(metricsNow, "A") != "" && !strings.HasPrefix(metricsNow, "status ") && metricsNow != "A+B" {
			t.Fatal("while its token was running out the person saw", metricsNow)
		}
		if time.Now().After(deadline) {
			t.Fatal("the renewed token never took effect; the person sees", metricsNow, logsNow)
		}
	}
	signIn.mu.Lock()
	if signIn.renewed == renewedBefore {
		t.Fatal("Grafana did not renew the token")
	}
	signIn.mu.Unlock()

	// Signing out leads to the console, not back into Grafana.
	if status, header, _ := admin.do("GET", "/logout", nil); status != 302 || header.Get("Location") != "https://console.test/" {
		t.Fatal("sign-out went to", status, header.Get("Location"))
	}
	if status, _, _ := admin.do("POST", "/api/ds/query", metricsQuery); status != 401 {
		t.Fatal("a signed-out browser still got an answer", status)
	}

	askedMu.Lock()
	var lines []string
	for line, count := range asked {
		lines = append(lines, fmt.Sprintf("%4d  %s", count, line))
	}
	askedMu.Unlock()
	sort.Strings(lines)
	t.Log("what Grafana asked the gateway for:\n" + strings.Join(lines, "\n"))
	if _, filtered := stores.seen(); filtered == 0 {
		t.Fatal("no filtered request reached a store")
	}
	if requests, filtered := stores.seen(); filtered != len(requests) {
		t.Fatalf("%d of %d requests reached a store without a filter", len(requests)-filtered, len(requests))
	}
}

// TestGrafanaAccessSignInIsUnchanged is opt-in like the test above. A
// deployment that sets nothing new must come up exactly as before: behind
// Cloudflare Access, with no other way to sign in. It lets in whoever holds an
// assertion from this team for this application, as an editor, and nobody else.
func TestGrafanaAccessSignInIsUnchanged(t *testing.T) {
	image := os.Getenv("TELEMETRY_GRAFANA_IMAGE")
	docker, err := exec.LookPath("docker")
	if image == "" || err != nil {
		t.Skip("set TELEMETRY_GRAFANA_IMAGE to an image built from deploy/Dockerfile.grafana, with Docker available")
	}
	// The team's stand-in. Nothing tells the image where it is: Grafana asks
	// for the certificates at the address the image works out from the team
	// name, and a proxy that leads only to that name brings the request here.
	const team = "example-team"
	const teamHost = team + ".cloudflareaccess.com"
	audience := strings.Repeat("ab", 32)
	teamKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != teamHost || r.URL.Path != "/cdn-cgi/access/certs" {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "team-key",
			"n": base64.RawURLEncoding.EncodeToString(teamKey.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(teamKey.E)).Bytes())}}})
	}))
	// Its certificate is for the team's name, and Grafana is told to trust it
	// for these certificates only.
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: teamHost}, DNSNames: []string{teamHost},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	certs.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsKey}}}
	certs.StartTLS()
	t.Cleanup(certs.Close)
	trustDir := t.TempDir()
	os.Chmod(trustDir, 0o755)
	trustFile := filepath.Join(trustDir, "team.pem")
	if err := os.WriteFile(trustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	var proxyMu sync.Mutex
	var elsewhere []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != teamHost+":443" {
			proxyMu.Lock()
			elsewhere = append(elsewhere, r.Method+" "+r.Host)
			proxyMu.Unlock()
			w.WriteHeader(403)
			return
		}
		upstream, err := net.Dial("tcp", certs.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(502)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() {
			io.Copy(upstream, client)
			upstream.Close()
		}()
		go func() {
			io.Copy(client, upstream)
			client.Close()
		}()
	}))
	t.Cleanup(proxy.Close)

	address := freeAddress(t)
	_, port, _ := strings.Cut(address, ":")
	name := "lpcc-grafana-access-test-" + port
	container := exec.Command(docker, "run", "--rm", "--name", name, "--network", "host", "--user", "65532:65532", "--read-only",
		"--tmpfs", "/tmp:uid=65532,gid=65532,mode=0700", "--tmpfs", "/var/lib/grafana:uid=65532,gid=65532,mode=0700",
		"-v", trustFile+":/etc/grafana/test-team.pem:ro", "-e", "GF_AUTH_JWT_TLS_CLIENT_CA=/etc/grafana/test-team.pem", "-e", "HTTPS_PROXY="+proxy.URL,
		"-e", "GRAFANA_ROOT_URL=https://grafana.test", "-e", "CF_ACCESS_TEAM_DOMAIN="+team, "-e", "CF_ACCESS_AUD="+audience,
		"-e", "GF_SERVER_HTTP_ADDR=127.0.0.1", "-e", "GF_SERVER_HTTP_PORT="+port, "-e", "GF_LOG_LEVEL=warn", image)
	logFile, err := os.CreateTemp(t.TempDir(), "grafana-*.log")
	if err != nil {
		t.Fatal(err)
	}
	container.Stdout, container.Stderr = logFile, logFile
	if err := container.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command(docker, "rm", "-f", name).Run()
		container.Wait()
		if t.Failed() {
			text, _ := os.ReadFile(logFile.Name())
			if len(text) > 6000 {
				text = text[len(text)-6000:]
			}
			t.Log("Grafana output:\n" + string(text))
		}
	})
	browser := &grafanaBrowser{t: t, base: "http://" + address, cookies: map[string]string{}}
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if resp, err := http.Get(browser.base + "/api/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("Grafana did not become healthy")
		}
	}
	// assertion is what Access hands Grafana for a person it has let through.
	assertion := func(signer *rsa.PrivateKey, change jwt.MapClaims) string {
		now := time.Now()
		claims := jwt.MapClaims{"iss": "https://" + teamHost, "aud": []string{audience}, "sub": "access-person-1", "email": "admin@example.test",
			"type": "app", "iat": now.Add(-time.Second).Unix(), "nbf": now.Add(-time.Second).Unix(), "exp": now.Add(time.Hour).Unix()}
		for name, value := range change {
			claims[name] = value
		}
		signed := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		signed.Header["kid"] = "team-key"
		out, err := signed.SignedString(signer)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// with asks Grafana as Access would pass the request on. It keeps no
	// cookies, so every answer depends on the assertion alone.
	with := func(assertion, path string) (int, []byte) {
		req, _ := http.NewRequest("GET", browser.base+path, nil)
		if assertion != "" {
			req.Header.Set("Cf-Access-Jwt-Assertion", assertion)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	// No assertion from Access, no entry; and the console's sign-in is not on offer.
	if status, _ := with("", "/api/user"); status != 401 {
		t.Fatal("a request without an Access assertion answered", status)
	}
	if status, header, _ := browser.do("GET", "/login/generic_oauth", nil); status == 302 && strings.Contains(header.Get("Location"), "/oauth/authorize") {
		t.Fatal("Access mode offers the console's sign-in", header.Get("Location"))
	}
	var settings struct {
		Oauth map[string]any `json:"oauth"`
	}
	_, _, body := browser.do("GET", "/api/frontend/settings", nil)
	if err := json.Unmarshal(body, &settings); err != nil || len(settings.Oauth) != 0 {
		t.Fatal("Access mode must offer no other sign-in", settings.Oauth, err)
	}

	// The team's assertion for this application lets its person in, as an editor.
	admitted := assertion(teamKey, nil)
	var person struct {
		Email, Login   string
		IsGrafanaAdmin bool
	}
	status, body := with(admitted, "/api/user")
	if err := json.Unmarshal(body, &person); status != 200 || err != nil || person.Email != "admin@example.test" || person.Login != "admin@example.test" || person.IsGrafanaAdmin {
		t.Fatalf("the team's assertion must sign its person in, and not as a server administrator: %d %s", status, body)
	}
	var orgs []struct{ Role string }
	status, body = with(admitted, "/api/user/orgs")
	if err := json.Unmarshal(body, &orgs); status != 200 || err != nil || len(orgs) != 1 || orgs[0].Role != "Editor" {
		t.Fatalf("a person Access lets through must be an editor: %d %s", status, body)
	}
	// Signing in leaves nothing behind that works without the assertion.
	if status, _ := with("", "/api/user"); status != 401 {
		t.Fatal("after a sign-in, a request without an Access assertion answered", status)
	}

	// Every other assertion is refused, each wrong in one way only.
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"email":"admin@example.test"}`)) + "."
	for name, refused := range map[string]string{
		"one signed by nobody":               unsigned,
		"one signed with someone else's key": assertion(otherKey, nil),
		"one for another application":        assertion(teamKey, jwt.MapClaims{"aud": []string{strings.Repeat("cd", 32)}}),
		"one from another team":              assertion(teamKey, jwt.MapClaims{"iss": "https://other-team.cloudflareaccess.com"}),
		"one that has run out":               assertion(teamKey, jwt.MapClaims{"exp": time.Now().Add(-10 * time.Minute).Unix()}),
		"one that names nobody":              assertion(teamKey, jwt.MapClaims{"sub": "", "email": ""}),
	} {
		if status, body := with(refused, "/api/user"); status != 401 {
			t.Fatalf("%s answered %d %s", name, status, body)
		}
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if len(elsewhere) != 0 {
		t.Fatal("Grafana asked for other addresses than the team's certificates:", elsewhere)
	}
}
