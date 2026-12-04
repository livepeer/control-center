package tunnel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"golang.org/x/sync/errgroup"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Manager) Run(ctx context.Context, interval time.Duration, after func()) {
	if s.provider == nil {
		return
	}
	start, ticks := time.Now(), time.Tick(interval)
	var fast <-chan time.Time
	if poll := s.params.TunnelStatusTTL / 6; poll > 0 && poll < interval {
		fast = time.Tick(poll)
	}
	run := func(full, urgentOnly bool) {
		var retryAt time.Time
		if fast != nil {
			retryAt = start.Add(time.Since(start).Truncate(interval) + interval)
		}
		if e := s.reconcile(ctx, full, urgentOnly, retryAt); e != nil && ctx.Err() == nil {
			s.logger.Error("tunnel reconciliation failed", "reason", "reconcile_failed")
		}
		if full && after != nil {
			after()
		}
	}
	run(true, false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			run(true, false)
		case <-fast:
			run(false, false)
		case <-s.urgentWake:
			run(false, true)
		}
	}
}
func (s *Manager) Reconcile(ctx context.Context) error {
	return s.reconcile(ctx, true, false, time.Time{})
}

type tunnelJob struct {
	Machine
	revision int64
}

func (s *Manager) tunnelJobs(ctx context.Context, full, urgentOnly bool) ([]tunnelJob, error) {
	rows, e := s.db.QueryContext(ctx, `SELECT e.node_id,e.install_dir,e.k3s_version,e.credential_version,e.retired_at IS NOT NULL,COALESCE(s.revision,0)
 FROM lpcc.enrollments e LEFT JOIN lpcc.machine_states s USING(node_id)
 CROSS JOIN LATERAL (SELECT CASE WHEN e.retired_at IS NOT NULL AND s.state->>'cleanup_complete'='true' THEN 3
  WHEN s.state->>'compromised'='true' THEN 0
  WHEN e.retired_at IS NOT NULL OR s.rollout->>'lifecycle'='draining' OR s.state->>'rotate_tunnel'='true' THEN 1 ELSE 2 END AS priority) job
 WHERE (e.retired_at IS NOT NULL OR EXISTS(SELECT FROM lpcc.machines m WHERE m.node_id=e.node_id))
 AND (s.node_id IS NULL OR s.next_attempt_at<=now()) AND ($1 OR job.priority<3) AND (NOT $2 OR job.priority=0)
 ORDER BY job.priority,
 CASE WHEN e.retired_at IS NULL THEN NULLIF(s.state->>'verified_at','0001-01-01T00:00:00Z') END COLLATE "C" NULLS LAST,
 s.next_attempt_at NULLS FIRST,e.node_id`, full, urgentOnly)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var jobs []tunnelJob
	for rows.Next() {
		var job tunnelJob
		if e = rows.Scan(&job.NodeID, &job.InstallDir, &job.K3sVersion, &job.CredentialVersion, &job.Terminal, &job.revision); e != nil {
			return nil, e
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

func (s *Manager) reconcile(ctx context.Context, full, urgentOnly bool, retryAt time.Time) error {
	if s.provider == nil {
		return nil
	}
	jobs, err := s.tunnelJobs(ctx, full, urgentOnly)
	if err != nil {
		return err
	}
	var urgent []tunnelJob
	// The wake bypasses this interval. Periodic reads also see requests from other replicas.
	nextUrgentCheck := time.Now().Add(time.Second)
	const limit = 10
	done := make(chan string, limit)
	running := make(map[string]bool, limit)
	attempted := make(map[string]int64)
	var workers errgroup.Group
	for ctx.Err() == nil {
		if len(running) < limit {
			select {
			case <-s.urgentWake:
				nextUrgentCheck = time.Time{}
			default:
			}
			if !time.Now().Before(nextUrgentCheck) {
				urgent, err = s.tunnelJobs(ctx, false, true)
				if err != nil {
					break
				}
				nextUrgentCheck = time.Now().Add(time.Second)
			}
			var job tunnelJob
			for _, candidate := range urgent {
				if !running[candidate.NodeID] && attempted[candidate.NodeID] != candidate.revision {
					job = candidate
					break
				}
			}
			for job.NodeID == "" && len(jobs) > 0 {
				candidate := jobs[0]
				jobs = jobs[1:]
				if _, seen := attempted[candidate.NodeID]; !seen {
					job = candidate
				}
			}
			if job.NodeID != "" {
				running[job.NodeID], attempted[job.NodeID] = true, job.revision
				workers.Go(func() error {
					defer func() { done <- job.NodeID }()
					return s.reconcileMachine(ctx, job.Machine, retryAt)
				})
				continue
			}
		}
		if len(running) == 0 {
			break
		}
		select {
		case <-ctx.Done():
		case node := <-done:
			delete(running, node)
		case <-s.urgentWake:
			nextUrgentCheck = time.Time{}
		}
	}
	reconcileErr := errors.Join(err, workers.Wait())
	if err != nil || ctx.Err() != nil || !full {
		return errors.Join(reconcileErr, ctx.Err())
	}
	return errors.Join(reconcileErr, s.reconcileUnusedCertificates(ctx))
}

func (s *Manager) reconcileMachine(ctx context.Context, m Machine, retryAt time.Time) error {
	pass, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	safe := false
	if !m.Terminal {
		var err error
		safe, err = s.SecureRuntime(pass, m)
		if err != nil {
			return err
		}
		if !safe {
			state, _, err := s.Load(pass, m.NodeID)
			if err != nil || state.TunnelID == "" && state.Lifecycle != "draining" {
				return nil
			}
		}
	}
	l, err := s.claimTunnel(pass, m)
	if errors.Is(err, errRoutingMigrationRequired) {
		s.logger.Error("machine routing requires external migration", "node_id", m.NodeID, "reason", "routing_migration_required")
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	if l.Machine.Terminal {
		err = l.cleanup(pass)
	} else if err = l.sweepAbsentResources(pass, false); err != nil {
		// Retained absent intents also collect provider results that arrive late.
	} else if l.state.Lifecycle == "draining" {
		err = nil // Machine configuration owns drain completion and retirement.
	} else if l.state.Lifecycle != "active" {
		err = errTunnelFenced
	} else if !safe {
		l.state.Ready = false
		l.state.Reason = "runtime_offline"
		err = l.maintainCredentials(pass)
		if err == nil {
			err = l.save(pass)
		}
	} else {
		err = l.provision(pass)
	}
	if err != nil && !errors.Is(err, errTunnelFenced) {
		l.state.Ready = false
		l.state.Reason = "provisioning_pending"
		if !safe && !l.Machine.Terminal {
			l.state.Reason = "runtime_offline"
		}
		if errors.Is(err, ErrResourceConflict) && safe {
			l.state.Reason = "ownership_conflict"
		}
		_ = l.save(pass)
	}
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	l.retryAt = retryAt
	l.finish(finish, err != nil)
	return nil
}

func (l *tunnelLease) provision(ctx context.Context) error {
	p := l.s.params
	existingTunnel := l.state.TunnelID != ""
	if existingTunnel && l.state.IngressVersion != 1 {
		return errors.New("existing machine requires the separate ingress migration")
	}
	if existingTunnel {
		if e := l.maintainCredentials(ctx); e != nil {
			return e
		}
	}
	if l.state.AccountID != p.CloudflareAccountID || l.state.ZoneID != p.CloudflareZoneID {
		return errors.New("retire the previous provider scope before changing account or zone")
	}
	desired := RoutingFor(l.Machine.NodeID, p.CloudflareBaseDomain)
	if l.state.Target != "" && l.state.Target != desired.ServiceURL {
		l.state.State.CancelTarget()
		l.state.Ready = false
		if err := l.save(ctx); err != nil {
			return err
		}
	}
	keepCertificates := []string{wildcardHost(l.state.ProxyURLTemplate), wildcardHost(desired.ProxyURLTemplate)}
	// Predecessor routes can outlive endpoint staging. Their DNS intents keep
	// coverage until retirePredecessorRoutes releases it after route cleanup.
	for _, resource := range l.state.Resources {
		if resource.Kind == "dns" && strings.HasPrefix(resource.Host, "*.") {
			keepCertificates = append(keepCertificates, resource.Host)
		}
	}
	if err := l.releaseCertificates(ctx, keepCertificates...); err != nil {
		return err
	}
	certificateReady, err := l.ensureCertificate(ctx, desired.ProxyURLTemplate)
	if err != nil {
		return err
	}
	if !certificateReady {
		l.state.Ready = false
		l.state.Reason = "certificate_pending"
		return l.save(ctx)
	}
	if waiting, e := l.stageEndpoints(ctx, desired); e != nil || waiting {
		return e
	}
	tunnel, e := l.ensure(ctx, "tunnel", "tunnel", "", "")
	if e != nil {
		return e
	}
	l.state.TunnelID = tunnel.ID
	if !existingTunnel {
		if e = l.maintainCredentials(ctx); e != nil {
			return e
		}
	}
	rules := ingressFor(desired.RoutingState)
	version, e := l.provider.Configure(ctx, tunnel.ID, rules)
	if e != nil {
		return e
	}
	if !l.state.sameClientEndpoints(desired.RoutingState) || l.state.DiscoveryURL != desired.DiscoveryURL {
		l.state.ServiceURL = desired.ServiceURL
		l.state.ProxyURLTemplate = desired.ProxyURLTemplate
		l.state.DiscoveryURL = desired.DiscoveryURL
		l.state.SourceGeneration++
		l.state.EndpointGeneration++
	}
	l.state.IngressDigest = ingressHash(rules)
	l.state.AppliedIngress = rules
	l.state.ProviderVersion = version
	l.state.Reason = "runtime_pending"
	if e = l.save(ctx); e != nil {
		return e
	}
	if waiting, e := l.gateNodeConfiguration(ctx); e != nil || waiting {
		return e
	}
	runtime, at, e := l.s.report(ctx, l.Machine, "runtime")
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if !runtime.Ready || runtime.Generation != l.state.Generation || runtime.ConfigDigest != l.desiredDigest() || time.Since(at) > p.TunnelStatusTTL {
		l.state.Ready = false
		return l.save(ctx)
	}
	expectedIngress := l.desired(l.state).IngressConfigDigest()
	if expectedIngress == "" || !runtime.IngressReady || runtime.IngressConfigDigest != expectedIngress {
		l.state.Ready = false
		l.state.Reason = "ingress_pending"
		return l.save(ctx)
	}
	connector, at, e := l.s.report(ctx, l.Machine, "connector")
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if !connector.Ready || connector.Generation != l.state.Generation || connector.TokenGeneration != l.state.CredentialGeneration || connector.ProviderVersion != version || time.Since(at) > p.TunnelStatusTTL {
		l.state.Ready = false
		return l.save(ctx)
	}
	prefix := "g" + strconv.FormatInt(l.state.EndpointGeneration, 10) + "-"
	hosts := []string{endpointHost(l.state.ServiceURL), endpointHost(l.state.DiscoveryURL), "*." + l.Machine.NodeID + "." + p.CloudflareBaseDomain}
	for i, host := range hosts {
		if _, e = l.ensure(ctx, prefix+"dns-"+strconv.Itoa(i), "dns", host, tunnel.ID); e != nil {
			return e
		}
	}
	if l.s.signDiscovery == nil {
		return errors.New("discovery signer is unavailable")
	}
	credential, e := l.s.signDiscovery(l.Machine.NodeID)
	if e != nil {
		return e
	}
	verify := l.s.endpointVerifier
	if verify == nil {
		verify = l.s.verifyEndpoints
	}
	if e = verify(ctx, l.state.RoutingState, credential); e != nil {
		l.state.Ready = false
		l.state.Reason = "tls_or_route_pending"
		return l.save(ctx)
	}
	l.state.Ready = p.CloudflareIngressApproved
	l.state.ReadyGeneration = l.state.Generation
	l.state.VerifiedAt = time.Now().UTC()
	l.state.IngressAuthDigest = l.desired(l.state).IngressConfigDigest()
	l.state.Reason = "ingress_validation_required"
	if l.state.Ready {
		l.state.Reason = "ready"
		l.state.VerifiedGeneration = l.state.SourceGeneration
	}
	if e = l.retirePreviousEndpoints(ctx); e != nil {
		return e
	}
	return l.save(ctx)
}

// Security maintenance is independent of adapter freshness and endpoint rollout.
// It operates only on this enrollment's already-owned tunnel state.
func (l *tunnelLease) maintainCredentials(ctx context.Context) error {
	err := l.rotateConnector(ctx)
	if err != nil && !errors.Is(err, errTunnelFenced) {
		l.state.RotationReason = "connector_rotation_failed"
	}
	return err
}

func (l *tunnelLease) rotateConnector(ctx context.Context) error {
	if !l.state.RotateTunnel {
		return nil
	}
	token, e := l.provider.ConnectorToken(ctx, l.state.TunnelID)
	if e != nil {
		return e
	}
	h := sha256.Sum256([]byte(token))
	fingerprint := hex.EncodeToString(h[:])
	if !l.state.RotationStarted {
		l.state.TokenFingerprint = fingerprint
		l.state.RotationStarted = true
		if e = l.save(ctx); e != nil {
			return e
		}
	}
	if fingerprint == l.state.TokenFingerprint {
		if e = l.provider.RotateConnector(ctx, l.state.TunnelID); e != nil {
			return e
		}
		token, e = l.provider.ConnectorToken(ctx, l.state.TunnelID)
		if e != nil {
			return e
		}
		h = sha256.Sum256([]byte(token))
		fingerprint = hex.EncodeToString(h[:])
	}
	if fingerprint == l.state.TokenFingerprint {
		return errors.New("connector rotation outcome pending")
	}
	if l.state.Compromised {
		if e = l.provider.Disconnect(ctx, l.state.TunnelID); e != nil {
			return e
		}
	}
	l.state.CredentialGeneration++
	l.state.Generation++
	l.state.RotateTunnel = false
	l.state.RotationStarted = false
	l.state.Compromised = false
	l.state.TokenFingerprint = ""
	l.state.RotationReason = ""
	l.state.Ready = false
	if l.state.Lifecycle == "removed" {
		l.state.ConnectorRevoked = true
	}
	return l.save(ctx)
}
func (l *tunnelLease) retirePreviousEndpoints(ctx context.Context) error {
	prefix := "g" + strconv.FormatInt(l.state.EndpointGeneration, 10) + "-"
	var keys []string
	for key, r := range l.state.Resources {
		if r.Kind == "dns" && !r.Absent && !strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := l.retireResource(ctx, key); err != nil {
			return err
		}
	}
	return l.releaseCertificates(ctx, wildcardHost(l.state.ProxyURLTemplate))
}
func (l *tunnelLease) cleanup(ctx context.Context) error {
	if !l.state.Compromised && !l.state.ConnectorRevoked {
		pending, err := machineapps.Pending(ctx, l.s.db, l.Machine.NodeID)
		if err != nil {
			return err
		}
		if pending {
			if l.state.Reason != "app_cleanup_pending" {
				l.state.Ready = false
				l.state.Reason = "app_cleanup_pending"
				return l.save(ctx)
			}
			return nil
		}
	}
	if l.state.CleanupComplete {
		complete, e := l.auditCompletedCleanup(ctx)
		if e != nil || complete {
			return e
		}
	}
	l.state.Lifecycle = "removed"
	l.state.Ready = false
	l.state.Reason = "removing"
	if e := l.save(ctx); e != nil {
		return e
	}
	// A deny-only remote config and connection teardown protect even cached DNS.
	if l.state.TunnelID != "" && !l.state.CleanupComplete {
		tunnel := l.state.Resources["tunnel"]
		found, e := l.provider.FindOwned(ctx, tunnel)
		if e != nil {
			return e
		}
		present := false
		for _, r := range found {
			if r.ID == l.state.TunnelID {
				present = true
			}
		}
		if present {
			if _, e := l.provider.Configure(ctx, l.state.TunnelID, []IngressRule{{Service: "http_status:404"}}); e != nil {
				var f *ProviderError
				if !errors.As(e, &f) || f.Status != 404 {
					return e
				}
			}
			if !l.state.ConnectorRevoked {
				l.state.RotateTunnel = true
				l.state.Compromised = true
				if e = l.save(ctx); e != nil {
					return e
				}
				if e = l.rotateConnector(ctx); e != nil {
					return e
				}
			}
			if e := l.provider.Disconnect(ctx, l.state.TunnelID); e != nil {
				return e
			}
		}
	}
	for _, kind := range []string{"dns", "tunnel"} {
		var keys []string
		for key, r := range l.state.Resources {
			if r.Kind == kind {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			if e := l.retireResource(ctx, key); e != nil {
				return e
			}
		}
	}
	if err := l.releaseCertificates(ctx, ""); err != nil {
		return err
	}
	l.state.CleanupComplete = true
	l.state.Reason = "removed"
	return l.save(ctx)
}

func (s *Manager) verifyEndpoints(ctx context.Context, state RoutingState, credential string) error {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return verifyEndpointClient(ctx, state, credential, client)
}

func verifyEndpointClient(ctx context.Context, state RoutingState, credential string, client *http.Client) error {
	// Only the configured discovery HTTPS origin may receive the bearer.
	discoveryHost := endpointHost(state.DiscoveryURL)
	for _, raw := range []string{state.ServiceURL, state.DiscoveryURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("invalid protected endpoint")
		}
	}
	// Enforce redirect rejection even for injected test transports.
	copy := *client
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &copy
	get := func(raw, method string, auth bool) (int, json.RawMessage, error) {
		req, e := http.NewRequestWithContext(ctx, method, raw, nil)
		if e != nil {
			return 0, nil, e
		}
		if auth {
			if req.URL.User != nil || req.URL.Scheme != "https" || req.URL.Host != discoveryHost || credential == "" {
				return 0, nil, errors.New("request is outside protected endpoint scope")
			}
			req.Header.Set("Authorization", "Bearer "+credential)
		}

		res, e := client.Do(req)
		if e != nil {
			return 0, nil, errors.New("HTTPS endpoint unavailable")
		}
		defer res.Body.Close()
		var b json.RawMessage
		if res.StatusCode == 200 {
			dec := json.NewDecoder(http.MaxBytesReader(nil, res.Body, 1<<20))
			if e = dec.Decode(&b); e != nil {
				return res.StatusCode, nil, errors.New("invalid endpoint response")
			}
		}
		return res.StatusCode, b, nil
	}
	code, b, e := get(state.DiscoveryURL, "GET", true)
	if e != nil || code != 200 {
		return errors.New("authorized discovery is not ready")
	}
	var records []struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(b, &records) != nil || len(records) != 1 || records[0].Address != state.ServiceURL {
		return errors.New("discovery address mismatch")
	}
	code, _, e = get(state.DiscoveryURL, "GET", false)
	if e != nil || code != 401 {
		return errors.New("discovery ingress bearer protection is not verified")
	}
	originalBearer := credential
	credential += "invalid"
	code, _, e = get(state.DiscoveryURL, "GET", true)
	credential = originalBearer
	if e != nil || code != 401 {
		return errors.New("invalid discovery bearer was not rejected")
	}
	// This route accepts POST only. GET exercises public Node routing
	// without reserving a session or requiring an installed app.
	apiProbe := strings.TrimRight(state.ServiceURL, "/") + "/apps/lpcc-readiness/session"
	code, _, e = get(apiProbe, "GET", false)
	if e != nil || code != http.StatusMethodNotAllowed {
		return errors.New("public API is not ready")
	}
	code, _, e = get(strings.TrimSuffix(state.DiscoveryURL, "/discovery")+"/apps/lpcc-readiness/session", "GET", true)
	if e != nil || code != 404 {
		return errors.New("discovery route isolation is not verified")
	}
	hosts := []string{state.ServiceURL, strings.Replace(state.ProxyURLTemplate, "{proxy}", "lpcc-readiness", 1)}
	for _, host := range hosts {
		for _, check := range []struct {
			path            string
			allowBadRequest bool
		}{
			{"/discovery", false}, {"/%64iscovery", true}, {"/./discovery", true}, {"//discovery", true},
			{"/apps/x/app/../../discovery", true}, {"/ai/trickle/private/0", false}, {"/runners/heartbeat", false},
			{"/runner/x/session/y/channels", false}, {"/metrics", false}, {"/readyz", false},
		} {
			path := check.path
			method := "GET"
			if strings.Contains(path, "runners") || strings.Contains(path, "channels") {
				method = "POST"
			}
			u, e := url.Parse(host)
			if e != nil {
				return e
			}
			probe, e := url.ParseRequestURI(path)
			if e != nil {
				return e
			}
			u.Path = probe.Path
			u.RawPath = probe.RawPath
			code, _, e = get(u.String(), method, false)
			if e != nil || code != 404 && !(check.allowBadRequest && code == 400) {
				return fmt.Errorf("public route isolation is not verified")
			}
		}
	}
	return nil
}
