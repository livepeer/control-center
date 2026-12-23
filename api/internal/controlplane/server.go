package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fleet "github.com/livepeer/control-center/api/internal/controlplane/discovery"
	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/api/internal/controlplane/tunnel"
	"github.com/livepeer/control-center/api/internal/migrations"
	"github.com/livepeer/control-center/runtime/contract"
	protocol "github.com/livepeer/control-center/secrets"
)

//go:embed migrations/*.sql
var MigrationFiles embed.FS

type Machine struct {
	PublicKey           string     `json:"public_key,omitempty"`
	Signature           []byte     `json:"signature,omitempty"`
	NodeID              string     `json:"node_id"`
	OrchestratorAddress string     `json:"-"`
	EnrolledByUserID    string     `json:"-"`
	Fingerprint         string     `json:"fingerprint"`
	Hostname            string     `json:"hostname"`
	InstallDir          string     `json:"install_dir"`
	K3sVersion          string     `json:"k3s_version"`
	CreatedAt           time.Time  `json:"created_at"`
	LastConfigFetchAt   *time.Time `json:"last_config_fetch_at"`
	CredentialVersion   int64      `json:"-"`
	Terminal            bool       `json:"-"`
	tunnelEligible      bool
	DevelopmentHTTP     bool `json:"development_http,omitempty"`
}

type Server struct {
	now                   func() time.Time
	grantsIssued          atomic.Uint64
	grantsRejected        atomic.Uint64
	db                    *sql.DB
	params                Params
	logger                *slog.Logger
	client                *http.Client
	build                 func(machineconfig.Desired) ([]byte, string, error)
	machineReport         func(context.Context, machineconfig.Machine, string) (machineconfig.Report, time.Time, error)
	denialMu              sync.Mutex
	denials               map[diagnosticBucket]denialWindow
	reportLogMu           sync.Mutex
	reportLogs            map[reportLogKey]denialWindow
	machineExchangeCounts sync.Map
	// reportLogsSwept is when reportWarn last evicted finished windows.
	reportLogsSwept time.Time
	tunnels         *tunnel.Manager
	configs         *machineconfig.Manager
	discovery       *fleet.Manager
	telemetry       *telemetryState
	telemetryReads  *telemetryReader
	mcp             *mcpState
	mcpTelemetry    *mcpTelemetrySigner
	reconcileWake   chan struct{}
	// fleetRefreshWake wakes telemetry and discovery membership refreshes,
	// which run apart from the slower per-machine configuration pass.
	fleetRefreshWake chan struct{}
	configPass       passTimer
	activeCheck      func(context.Context, string) (bool, error)

	grantRegistrationBudget, registrationBudget, enrollmentGrantBudget requestBudget
	catalogCreationBudget, appDefinitionBudget, publicationBudget      requestBudget
}

func New(db *sql.DB, p Params, logger *slog.Logger) *Server {
	_ = p.loadJWTKeys() // Serve startup validates this; direct embeddings fail closed when keys are unavailable.
	s := &Server{db: db, params: p, logger: logger, build: machineconfig.Build, telemetry: newTelemetryState(), reconcileWake: make(chan struct{}, 1), fleetRefreshWake: make(chan struct{}, 1), client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	s.telemetryReads = newTelemetryReader(s.telemetry.transport)
	s.mcp = newMCPState()
	s.enrollmentGrantBudget = requestBudget{refillEvery: 12 * time.Second, burst: 5}
	s.registrationBudget = requestBudget{refillEvery: 30 * time.Second, burst: 10}
	s.grantRegistrationBudget = requestBudget{refillEvery: 30 * time.Second, burst: 10}
	s.catalogCreationBudget = requestBudget{refillEvery: 12 * time.Minute, burst: 2}
	s.appDefinitionBudget = requestBudget{refillEvery: 2 * time.Second, burst: 10}
	s.publicationBudget = requestBudget{refillEvery: 6 * time.Second, burst: 5}
	// Use the enclosing request's deadline for telemetry queries.
	s.mcp.backend = &http.Client{CheckRedirect: s.client.CheckRedirect}
	s.mcpTelemetry = newMCPTelemetrySigner(p)
	s.configs = s.newConfigurationManager()
	s.tunnels = s.newTunnelManager(tunnel.Dependencies{})
	return s
}

func Migrate(ctx context.Context, db *sql.DB) error {
	files, err := fs.Sub(MigrationFiles, "migrations")
	if err != nil {
		return err
	}
	return migrations.Up(ctx, db, files)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if s.db.PingContext(ctx) != nil {
			fail(w, 503, "database unavailable")
			return
		}
		respond(w, 200, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		settings := map[string]any{"supabase_url": s.params.SupabaseURL, "supabase_publishable_key": s.params.SupabasePublishableKey}
		if clientID := s.params.ControlCenterMCPOAuthClientID; clientID != "" {
			settings["mcp"] = map[string]any{"url": s.mcpURL(), "client_id": clientID, "telemetry_enabled": s.params.TelemetryEnabled}
		}
		respond(w, 200, settings)
	})
	mux.HandleFunc("GET /api/operator/config", s.operatorConfig)
	mux.HandleFunc("GET /api/operator/apps", s.operatorApps)
	mux.HandleFunc("PUT /api/operator/apps/{name}/policy", s.operatorPolicy)
	mux.HandleFunc("GET /internal/deployment", s.localDeployment)
	mux.HandleFunc("GET /internal/secrets/nodes/{node_id}", s.secretMachine)
	mux.HandleFunc("POST /internal/secrets/nodes/{node_id}", s.secretMachine)
	mux.HandleFunc("POST /api/bootstrap-token", s.bootstrapToken)
	mux.HandleFunc("POST /api/bootstrap-token/revoke", s.revokeEnrollmentGrant)
	mux.HandleFunc("GET /metrics", s.enrollmentMetrics)
	mux.HandleFunc("GET /api/orchestrators", s.listOrchestrators)
	mux.HandleFunc("POST /api/orchestrators/challenge", s.orchestratorChallenge)
	mux.HandleFunc("POST /api/orchestrators", s.createOrchestrator)
	mux.HandleFunc("GET /api/orchestrators/retirements", s.listOrchestratorRetirements)
	mux.HandleFunc("POST /api/orchestrators/{address}/retirement", s.retireOrchestrator(false, false))
	mux.HandleFunc("POST /api/orchestrators/{address}/retirement/force", s.retireOrchestrator(false, true))
	mux.HandleFunc("GET /api/orchestrators/{address}/members", s.listMembers)
	mux.HandleFunc("DELETE /api/orchestrators/{address}/members/{user_id}", s.removeMember)
	mux.HandleFunc("POST /api/orchestrators/{address}/invitations", s.issueInvitation)
	mux.HandleFunc("POST /api/orchestrator-invitations/preview", s.previewInvitation)
	mux.HandleFunc("POST /api/orchestrator-invitations/accept", s.acceptInvitation)
	mux.HandleFunc("GET /internal/users/{user_id}/orchestrators/{address}", s.orchestratorMembership)
	mux.HandleFunc("GET /api/machines", s.listMachines)
	mux.HandleFunc("GET /api/machines/telemetry", s.fleetTelemetry)
	mux.HandleFunc("GET /api/machines/telemetry/performance", s.fleetPerformance)
	mux.HandleFunc("GET /api/machines/telemetry/events", s.fleetEvents)
	mux.HandleFunc("GET /api/machines/telemetry/session", s.fleetSession)
	mux.HandleFunc("GET /api/machines/{node_id}/status", s.observedState)
	mux.HandleFunc("GET /api/machines/{node_id}/telemetry/metrics", s.machineTelemetryMetrics)
	mux.HandleFunc("GET /api/machines/{node_id}/telemetry/logs", s.machineTelemetryLogs)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("GET /api/admin/overview", s.administration)
	mux.HandleFunc("GET /api/admin/orchestrators", s.adminRead(s.listAdminOrchestrators))
	mux.HandleFunc("GET /api/admin/orchestrators/blocklist", s.adminRead(s.listOrchestratorBlocks))
	mux.HandleFunc("PUT /api/admin/orchestrators/blocklist/{address}", s.adminMutation("orchestrator.block", s.prepareOrchestratorBlock(false)))
	mux.HandleFunc("DELETE /api/admin/orchestrators/blocklist/{address}", s.adminMutation("orchestrator.unblock", s.prepareOrchestratorBlock(true)))
	mux.HandleFunc("POST /api/admin/orchestrators/{address}/retirement", s.retireOrchestrator(true, false))
	mux.HandleFunc("POST /api/admin/orchestrators/{address}/retirement/force", s.retireOrchestrator(true, true))
	mux.HandleFunc("GET /api/admin/administrators", s.adminRead(s.listAdministrators))
	mux.HandleFunc("GET /api/admin/deployment", s.adminRead(s.deployment))
	mux.HandleFunc("POST /api/admin/administrators", s.adminMutation("administrator.grant", s.prepareGrant))
	mux.HandleFunc("DELETE /api/admin/administrators/{grant_id}", s.adminMutation("administrator.revoke", s.prepareRevoke))
	mux.HandleFunc("GET /api/admin/machines", s.adminRead(s.fleetMachines))
	mux.HandleFunc("GET /discovery", s.discoveryHTTP)
	mux.HandleFunc("GET /api/admin/discovery", s.adminRead(func(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
		respond(w, http.StatusOK, s.DiscoveryStatus())
	}))
	mux.HandleFunc("DELETE /api/admin/machines/{node_id}", s.adminMutation("machine.remove", s.prepareMachineRemoval))
	mux.HandleFunc("POST /api/admin/machines/{node_id}/tunnel/rotate", s.adminMutation(tunnelRotateAction, s.prepareTunnelRotation))
	mux.HandleFunc("POST /api/admin/machines/{node_id}/drain/retry", s.adminMutation("machine.drain.retry", s.prepareDrain(false)))
	mux.HandleFunc("POST /api/admin/machines/{node_id}/drain/force", s.adminMutation("machine.drain.force", s.prepareDrain(true)))
	mux.HandleFunc("GET /api/admin/apps", s.adminRead(s.listApps))
	mux.HandleFunc("POST /api/admin/apps/validate", s.adminRead(s.validateApp))
	mux.HandleFunc("POST /api/admin/apps/{name}/validate", s.adminRead(s.validateApp))
	mux.HandleFunc("POST /api/admin/apps", s.adminMutation("app.create", s.preparePublication))
	mux.HandleFunc("GET /api/admin/apps/{name}", s.adminRead(s.inspectApp))
	mux.HandleFunc("POST /api/admin/apps/{name}/revisions", s.adminMutation("app.publish", s.preparePublication))
	mux.HandleFunc("GET /api/admin/apps/{name}/revisions/{revision_id}", s.adminRead(s.inspectAppRevision))
	mux.HandleFunc("POST /api/admin/apps/{name}/revisions/{revision_id}/retire", s.adminMutation("app.retire", s.prepareRetireApp))
	const publisherCatalogs = "/api/publisher/catalogs"
	const publisherCatalogPath = publisherCatalogs + "/{catalog}"
	const publisherApps = publisherCatalogPath + "/apps"
	mux.HandleFunc("GET "+publisherCatalogPath+"/members", s.listPublisherMembers)
	mux.HandleFunc("DELETE "+publisherCatalogPath+"/members/{user_id}", s.auditedMutation("publisher.member.remove", false, s.preparePublisherRemoval))
	mux.HandleFunc("POST "+publisherCatalogPath+"/invitations", s.auditedMutation("publisher.invitation.issue", false, s.preparePublisherInvitation))
	mux.HandleFunc("POST /api/publisher-invitations/preview", s.previewPublisherInvitation)
	mux.HandleFunc("POST /api/publisher-invitations/accept", s.auditedMutation("publisher.invitation.accept", false, s.preparePublisherAcceptance))
	mux.HandleFunc("POST /api/admin/publisher/catalogs/{catalog}/recover", s.adminMutation("publisher.member.recover", s.preparePublisherRecovery))
	mux.HandleFunc("GET "+publisherCatalogs, s.publisherRead(s.listPublisherCatalogs))
	mux.HandleFunc("POST "+publisherCatalogs, s.auditedMutation("catalog.create", false, s.prepareCreateCatalog))
	mux.HandleFunc("GET "+publisherApps, s.publisherRead(s.listApps))
	mux.HandleFunc("POST "+publisherApps+"/validate", s.validatePublisherApp)
	mux.HandleFunc("POST "+publisherApps+"/{name}/validate", s.validatePublisherApp)
	mux.HandleFunc("POST "+publisherApps, s.auditedMutation("app.create", false, s.preparePublication))
	mux.HandleFunc("GET "+publisherApps+"/{name}", s.publisherRead(s.inspectApp))
	mux.HandleFunc("GET "+publisherApps+"/{name}/revisions/{revision_id}", s.publisherRead(s.inspectAppRevision))
	mux.HandleFunc("POST "+publisherApps+"/{name}/revisions", s.auditedMutation("app.publish", false, s.preparePublication))
	mux.HandleFunc("POST "+publisherApps+"/{name}/revisions/{revision_id}/retire", s.auditedMutation("app.retire", false, s.prepareRetireApp))
	mux.HandleFunc("GET /api/admin/machines/{node_id}/apps", s.adminRead(s.listAssignments))
	mux.HandleFunc("GET /api/admin/machines/{node_id}/apps/{revision_id}", s.adminRead(s.inspectAssignment))
	mux.HandleFunc("PUT /api/admin/machines/{node_id}/apps/{revision_id}", s.adminMutation("assignment.put", s.prepareAssignment))
	mux.HandleFunc("DELETE /api/admin/machines/{node_id}/apps/{revision_id}", s.adminMutation("assignment.remove", s.prepareAssignment))
	mux.HandleFunc("POST /api/admin/machines/{node_id}/apps/{revision_id}/replace", s.adminMutation("assignment.replace", s.prepareAssignment))
	mux.HandleFunc("POST /v1/nodes/{node_id}/apps/{revision_id}/status", s.assignmentStatus)
	mux.HandleFunc("POST /v1/nodes/register", s.register)
	mux.HandleFunc("GET /v1/nodes/{node_id}/config", s.machineExchange("config_get", s.configuration))
	mux.HandleFunc("POST /v1/nodes/{node_id}/onchain/credentials", s.onchainCredentials)
	mux.HandleFunc("POST /internal/redemption/authorize", s.redemptionAuthorize)
	mux.HandleFunc("POST /v1/nodes/{node_id}/credentials/refresh", s.refreshCredentials)
	mux.HandleFunc("POST /v1/nodes/{node_id}/tunnel/connector-token", s.connectorToken)
	mux.HandleFunc("POST /v1/nodes/{node_id}/status", s.machineExchange("status", s.machineStatus))
	mux.HandleFunc("POST /v1/nodes/{node_id}/check-in", s.machineExchange("check_in", s.machineCheckIn))
	mux.HandleFunc("POST /v1/nodes/{node_id}/removal-ack", s.removalAck)
	mux.HandleFunc("POST /v1/nodes/{node_id}/telemetry/token", s.telemetryToken)
	mux.HandleFunc("POST /v1/nodes/{node_id}/telemetry/metrics", s.telemetryIngest(telemetryMetrics))
	mux.HandleFunc("POST /v1/nodes/{node_id}/telemetry/logs", s.telemetryIngest(telemetryLogs))
	mux.HandleFunc("POST /internal/telemetry/"+secretsHostTelemetryID+"/metrics", s.secretsHostTelemetryIngest(telemetryMetrics))
	mux.HandleFunc("POST /internal/telemetry/"+secretsHostTelemetryID+"/logs", s.secretsHostTelemetryIngest(telemetryLogs))
	mux.HandleFunc("GET "+mcpMetadataRoot, s.mcpMetadata)
	mux.HandleFunc("GET "+mcpMetadataPath, s.mcpMetadata)
	mux.Handle(mcpPath, s.mcpHandler())
	mux.HandleFunc("GET "+mcpTelemetryPath+"/.well-known/openid-configuration", s.mcpTelemetryDiscovery)
	mux.HandleFunc("GET "+mcpTelemetryPath+"/jwks", s.mcpTelemetryJWKS)
	routes := s.cors(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		routes.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) operatorConfig(w http.ResponseWriter, r *http.Request) {
	if _, err := s.user(r.Context(), bearer(r)); err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, 200, map[string]string{"public_api_url": s.params.PublicAPIURL, "secrets_url": s.params.SecretsURL, "mode": s.params.networkMode(),
		// Empty while MCP is off.
		"mcp_client_id": s.params.ControlCenterMCPOAuthClientID})
}

func (s *Server) bootstrapToken(w http.ResponseWriter, r *http.Request) {
	owner, err := s.user(r.Context(), bearer(r))
	if err == nil {
		err = s.checkRequestBudget(&s.enrollmentGrantBudget, owner.ID)
	}
	if err != nil {
		s.grantsRejected.Add(1)
		s.respondError(w, err)
		return
	}
	var in struct {
		Address string `json:"orchestrator_address"`
	}
	if boundedInput(r, &in, 4096) != nil {
		s.respondError(w, problem(400, "invalid_orchestrator", "Choose an orchestrator."))
		return
	}
	address, err := protocol.OrchestratorAddress(in.Address)
	if err != nil {
		s.respondError(w, problem(400, "invalid_orchestrator", "Choose an orchestrator."))
		return
	}
	yes, err := member(r.Context(), s.db, owner.ID, address)
	if err != nil {
		s.respondError(w, err)
		return
	}
	if !yes {
		s.respondError(w, problem(403, "orchestrator_access_required", "Orchestrator access is required."))
		return
	}
	if s.params.networkMode() == "onchain" {
		active, e := s.checkActive(r.Context(), address)
		if e != nil {
			s.respondError(w, problem(503, "chain_unavailable", "Could not verify orchestrator activity. Try again."))
			return
		}
		if !active {
			s.respondError(w, problem(403, "orchestrator_inactive", "Orchestrator is not active on chain."))
			return
		}
	}
	// The chain lookup can outlive membership. Hold authorization through signing
	// so a committed removal prevents issuance and serializes with consumption.
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer tx.Rollback()
	if err = lockMembership(r.Context(), tx, owner.ID, address); err != nil {
		s.respondError(w, err)
		return
	}
	token, expires, err := s.params.signEnrollment(owner.ID, address, s.currentTime())
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 500, "could not issue enrollment token")
		return
	}
	s.grantsIssued.Add(1)
	respond(w, 200, map[string]any{"token": token, "expires_at": expires})
}

func (s *Server) listMachines(w http.ResponseWriter, r *http.Request) {
	owner, err := s.user(r.Context(), bearer(r))
	if err != nil {
		s.respondError(w, err)
		return
	}
	address, err := s.orchestrator(r, owner.ID)
	if err != nil {
		s.respondError(w, err)
		return
	}
	machines, err := s.observedMachineList(r.Context(), address, false)
	if err != nil {
		s.databaseError(w, err)
		return
	}
	respond(w, 200, map[string]any{"machines": machines})
}

var fingerprintPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var installDirPattern = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)
var versionPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$`)

func validMachine(m Machine) bool {
	if !fingerprintPattern.MatchString(m.Fingerprint) || len(m.Hostname) == 0 || len(m.Hostname) > 253 || strings.ContainsAny(m.Hostname, "\r\n\x00") {
		return false
	}
	if !installDirPattern.MatchString(m.InstallDir) || strings.HasSuffix(m.InstallDir, "/") {
		return false
	}
	for _, part := range strings.Split(m.InstallDir, "/")[1:] {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return versionPattern.MatchString(m.K3sVersion)
}

const orchestratorMachineLimit = 5

func (s *Server) checkOrchestratorMachineCapacity(ctx context.Context, tx *sql.Tx, address string) error {
	// New enrollments for one orchestrator share this lock across replicas. In
	// READ COMMITTED the separate count sees enrollments committed while waiting.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,17243))`, address); err != nil {
		return err
	}
	var used int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM lpcc.enrollments e
 LEFT JOIN lpcc.machine_states s USING(node_id)
 WHERE e.orchestrator_address=$1 AND (e.retired_at IS NULL OR (NOT $2 AND s.state->>'cleanup_complete' IS DISTINCT FROM 'true'))`, address, s.params.DevelopmentHTTP).Scan(&used)
	if err == nil && used >= orchestratorMachineLimit {
		return problem(http.StatusConflict, "orchestrator_machine_limit", "This orchestrator is at its machine enrollment limit.")
	}
	return err
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	grant, err := s.params.enrollmentGrant(bearer(r), s.currentTime(), false)
	if err != nil {
		fail(w, 401, err.Error())
		return
	}
	if err = s.checkRequestBudget(&s.grantRegistrationBudget, grant.ID); err != nil {
		s.respondError(w, err)
		return
	}
	var m Machine
	if appInput(r, &m) != nil {
		fail(w, 400, "invalid machine registration")
		return
	}
	if !validMachine(m) {
		fail(w, 400, "invalid machine metadata")
		return
	}
	if m.DevelopmentHTTP != s.params.DevelopmentHTTP {
		fail(w, 403, "enrollment transport does not match the deployment")
		return
	}
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		fail(w, 500, "cannot generate node identity")
		return
	}
	m.NodeID = strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:]))
	owner := grant.OrchestratorAddress
	m.OrchestratorAddress = owner
	m.EnrolledByUserID = grant.Subject
	newNodeID := m.NodeID
	pub, e := protocol.PublicKey(m.PublicKey)
	if e != nil || !ed25519.Verify(pub, protocol.RegistrationProof(bearer(r), m.Fingerprint, m.Hostname, m.InstallDir, m.K3sVersion, m.PublicKey, m.DevelopmentHTTP), m.Signature) {
		fail(w, 403, "runtime key proof required")
		return
	}
	tx, err := s.db.BeginTx(r.Context(), &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		s.databaseError(w, err)
		return
	}
	defer tx.Rollback()
	if err = s.acceptEnrollmentGrant(r.Context(), tx, grant); err != nil {
		s.respondError(w, err)
		return
	}
	if err = s.checkRequestBudget(&s.registrationBudget, owner); err != nil {
		s.respondError(w, err)
		return
	}
	// An active installation retains its ID on retry. A retired installation gets
	// a fresh ID; its retained cleanup records remain scoped to the previous ID.
	row := tx.QueryRowContext(r.Context(), `INSERT INTO lpcc.machines(node_id,fingerprint,orchestrator_address,enrolled_by_user_id,hostname,install_dir,k3s_version,credential_version,tunnel_eligible) VALUES($1,$2,$3,$4,$5,$6,$7,1,$8)
 ON CONFLICT(fingerprint) DO UPDATE SET hostname=EXCLUDED.hostname,updated_at=now()
 WHERE lpcc.machines.orchestrator_address=EXCLUDED.orchestrator_address AND lpcc.machines.fingerprint=EXCLUDED.fingerprint
	 AND lpcc.machines.install_dir=EXCLUDED.install_dir AND lpcc.machines.k3s_version=EXCLUDED.k3s_version
	 AND lpcc.machines.tunnel_eligible=EXCLUDED.tunnel_eligible
 RETURNING node_id,credential_version`, m.NodeID, m.Fingerprint, owner, m.EnrolledByUserID, m.Hostname, m.InstallDir, m.K3sVersion, !m.DevelopmentHTTP)
	err = row.Scan(&m.NodeID, &m.CredentialVersion)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 409, "machine already registered with a different owner, installation, or transport")
		return
	}
	if err != nil {
		s.databaseError(w, err)
		return
	}
	if m.NodeID == newNodeID {
		if err = s.checkOrchestratorMachineCapacity(r.Context(), tx, owner); err != nil {
			s.respondError(w, err)
			return
		}
	}
	// A random collision with a retained node must fail, never reuse cleanup state.
	if err = tx.QueryRowContext(r.Context(), `INSERT INTO lpcc.enrollments(node_id,orchestrator_address,enrolled_by_user_id,fingerprint,hostname,install_dir,k3s_version,credential_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
 ON CONFLICT(node_id) DO UPDATE SET hostname=EXCLUDED.hostname
 WHERE lpcc.enrollments.retired_at IS NULL AND lpcc.enrollments.orchestrator_address=EXCLUDED.orchestrator_address AND lpcc.enrollments.fingerprint=EXCLUDED.fingerprint
 RETURNING node_id`, m.NodeID, m.OrchestratorAddress, m.EnrolledByUserID, m.Fingerprint, m.Hostname, m.InstallDir, m.K3sVersion, m.CredentialVersion).Scan(&m.NodeID); err != nil {
		s.databaseError(w, err)
		return
	}
	if m.NodeID != newNodeID {
		var public string
		e := tx.QueryRowContext(r.Context(), `SELECT public_key FROM lpcc.secret_machines WHERE node_id=$1 FOR UPDATE`, m.NodeID).Scan(&public)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			s.databaseError(w, e)
			return
		}
		if public != m.PublicKey {
			fail(w, 409, "existing installation requires its bound key")
			return
		}
	}
	if _, e := tx.ExecContext(r.Context(), `INSERT INTO lpcc.secret_machines(node_id,public_key) VALUES($1,$2) ON CONFLICT(node_id) DO NOTHING`, m.NodeID, m.PublicKey); e != nil {
		s.databaseError(w, e)
		return
	}
	config, changed, err := s.syncOnchainConfig(r.Context(), tx, m.Fingerprint, owner)
	if err == nil && changed && m.NodeID != newNodeID {
		err = s.configs.FenceConfigUpdate(r.Context(), tx, m.NodeID)
	}
	if err != nil {
		s.databaseError(w, err)
		return
	}
	// Render without reads: this handler holds a transaction, and a new
	// enrollment has no runtime report yet.
	desired := s.configs.Render(configurationMachine(m), machineconfig.InitialState(false), nil, machineconfig.Observation{Onchain: config, ReportError: sql.ErrNoRows})
	data, digest, err := s.build(desired)
	if err != nil {
		fail(w, 503, "configuration generation failed")
		return
	}
	// Preserve an existing bundle; the backend reconciler owns later updates.
	if _, err := tx.ExecContext(r.Context(), `INSERT INTO lpcc.machine_configs(node_id,bundle,sha256) VALUES($1,$2,$3) ON CONFLICT(node_id) DO NOTHING`, m.NodeID, data, digest); err != nil {
		s.databaseError(w, err)
		return
	}
	if m.NodeID == newNodeID {
		if _, err = tx.ExecContext(r.Context(), `INSERT INTO lpcc.enrollment_audit(actor_user_id,orchestrator_address,action,target) VALUES($1,$2,'machine.enroll',$3)`, grant.Subject, owner, m.NodeID); err != nil {
			s.databaseError(w, err)
			return
		}
	}
	if !s.currentTime().Before(grant.ExpiresAt.Time) {
		fail(w, 401, "enrollment grant expired")
		return
	}
	if err := tx.Commit(); err != nil {
		s.databaseError(w, err)
		return
	}
	respond(w, 200, s.machineCredentials(m))
}

func (s *Server) machineCredentials(m Machine) map[string]any {
	return map[string]any{"node_id": m.NodeID, "credential_version": m.CredentialVersion, "token": s.enrollmentToken(m), "config_url": strings.TrimRight(s.params.PublicAPIURL, "/") + "/v1/nodes/" + m.NodeID + "/config"}
}

func (s *Server) configuration(w *machineExchangeWriter, r *http.Request) {
	m, err := s.authenticateMachine(r.Context(), r.PathValue("node_id"), bearer(r), true)
	if err != nil {
		w.result.recordDBError("enrollment_snapshot", err)
		s.respondError(w, err)
		return
	}
	var digest string
	var data []byte
	if m.Terminal {
		err = s.db.QueryRowContext(r.Context(), `SELECT terminal_bundle,terminal_sha256 FROM lpcc.enrollments WHERE node_id=$1 AND terminal_bundle IS NOT NULL`, m.NodeID).Scan(&data, &digest)
	} else {
		// The target row's credential fence is rechecked after any concurrent refresh
		// or retirement releases its lock. A missing bundle must not mark a fetch.
		err = s.db.QueryRowContext(r.Context(), `UPDATE lpcc.machines m SET last_config_fetch_at=now()
 FROM lpcc.machine_configs c WHERE m.node_id=$1 AND m.credential_version=$2
 AND m.orchestrator_address=$3 AND c.node_id=m.node_id
 RETURNING c.bundle,c.sha256`, m.NodeID, m.CredentialVersion, m.OrchestratorAddress).Scan(&data, &digest)
	}
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "machine configuration not found")
		return
	}
	if err != nil {
		w.result.recordDBError("config_get", err)
		s.databaseError(w, err)
		return
	}
	if m.Terminal {
		if _, err := s.db.ExecContext(r.Context(), `UPDATE lpcc.machines SET last_config_fetch_at=now() WHERE node_id=$1`, m.NodeID); err != nil {
			w.result.recordDBError("config_get", err)
			s.databaseError(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("ETag", `"`+digest+`"`)
	w.Header().Set("X-Livepeer-Node-ID", m.NodeID)
	if m.Terminal {
		pending, err := machineapps.Pending(r.Context(), s.db, m.NodeID)
		if err != nil {
			w.result.recordDBError("config_get", err)
			s.databaseError(w, err)
			return
		}
		if !pending {
			w.Header().Set("X-Livepeer-App-Cleanup-Ready", "true")
		}
	}
	w.Header().Set("X-Livepeer-Credential-Version", strconv.FormatInt(m.CredentialVersion, 10))
	w.Header().Set("X-Livepeer-Terminal", strconv.FormatBool(m.Terminal))
	if !m.Terminal {
		w.Header().Set(contract.CheckInHeader, contract.CheckInVersion)
	}
	w.WriteHeader(200)
	w.Write(data)
}

func (s *Server) databaseError(w http.ResponseWriter, err error) {
	if diagnosticReason(err) == lockTimeoutReason {
		s.logLimitedAt(slog.LevelError, "database operation failed", "database.failure", "", err)
	} else {
		s.logger.Error("database operation failed", "error", err)
	}
	fail(w, 503, "database temporarily unavailable")
}
func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]string{"error": message})
}
