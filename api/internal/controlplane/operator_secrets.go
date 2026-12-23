package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/schema"
	protocol "github.com/livepeer/control-center/secrets"
)

func (s *Server) secretMachine(w http.ResponseWriter, r *http.Request) {
	if s.params.SecretsMetadataToken == "" || !hmac.Equal([]byte(bearer(r)), []byte(s.params.SecretsMetadataToken)) {
		fail(w, 403, "metadata principal required")
		return
	}
	node := r.PathValue("node_id")
	// Writes retain their enrollment and proof checks before reading the response.
	if r.Method == "POST" {
		m, e := s.machineEnrollment(r.Context(), node)
		if e != nil && errorDetails(e).status >= 500 {
			fail(w, 503, "unavailable")
			return
		}
		if e != nil || m.Terminal || m.tunnelEligible == s.params.DevelopmentHTTP {
			respond(w, 200, protocol.Machine{NodeID: node, Owner: m.OrchestratorAddress})
			return
		}

		var in protocol.MachineBinding
		if boundedInput(r, &in, 16384) != nil || in.NodeID != node || in.Owner != m.OrchestratorAddress {
			fail(w, 400, "invalid enrollment")
			return
		}
		if in.ResetKey != "" { // Idempotent clear of the exact durably retired key.
			_, e = s.db.ExecContext(r.Context(), `UPDATE lpcc.secret_machines SET public_key='' WHERE node_id=$1 AND public_key=$2`, node, in.ResetKey)
			if e != nil {
				fail(w, 503, "unavailable")
				return
			}
		} else if in.Activate && in.AdmissionReady {
			res, err := s.db.ExecContext(r.Context(), `UPDATE lpcc.secret_machines SET managed=true WHERE node_id=$1 AND public_key=$2 AND encryption_ready AND EXISTS(SELECT FROM lpcc.machine_reports r JOIN lpcc.enrollments e USING(node_id) WHERE r.node_id=$1 AND r.credential_version=e.credential_version AND r.received_at>now()-interval '2 minutes' AND r.report->'apps'->>'secrets_protocol'='1')`, node, in.PublicKey)
			if err != nil {
				fail(w, 503, "unavailable")
				return
			}
			n, _ := res.RowsAffected()
			if n != 1 {
				fail(w, 409, "identity conflict")
				return
			}
		} else {
			pub, err := protocol.PublicKey(in.PublicKey)
			if err != nil || !in.EncryptionReady || !in.ValidProof() || !ed25519.Verify(pub, protocol.Proof(node, in.PublicKey), in.Signature) {
				fail(w, 403, "key proof required")
				return
			}
			if !hmacEqual(in.ManagementProof, protocol.EnrollmentProof(s.enrollmentToken(m), node, in.PublicKey, in.Nonce)) {
				fail(w, 403, "machine proof required")
				return
			}
			var capable bool
			if s.db.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT FROM lpcc.machine_reports WHERE node_id=$1 AND component IN ('runner','app-reconciler') AND credential_version=$2 AND received_at>now()-interval '2 minutes' AND report->'apps'->>'secrets_protocol'='1')`, node, m.CredentialVersion).Scan(&capable) != nil || !capable {
				fail(w, 409, "supported runtime capability required")
				return
			}
			res, err := s.db.ExecContext(r.Context(), `INSERT INTO lpcc.secret_machines(node_id,public_key,managed,encryption_ready) VALUES($1,$2,false,$3) ON CONFLICT(node_id) DO UPDATE SET public_key=EXCLUDED.public_key,encryption_ready=EXCLUDED.encryption_ready WHERE lpcc.secret_machines.public_key='' OR lpcc.secret_machines.public_key=EXCLUDED.public_key`, node, in.PublicKey, in.EncryptionReady)
			if err != nil {
				fail(w, 503, "unavailable")
				return
			}
			n, _ := res.RowsAffected()
			if n != 1 {
				fail(w, 409, "identity conflict")
				return
			}
		}
	}
	out, err := s.secretMachineMetadata(r.Context(), s.db, node)
	if err != nil {
		fail(w, 503, "unavailable")
		return
	}
	respond(w, 200, out)
}

func (s *Server) secretMachineMetadata(ctx context.Context, q machineapps.Querier, node string) (protocol.Machine, error) {
	out := protocol.Machine{NodeID: node}
	// Only the secrets service consumes this projection. Runtime snapshots retain
	// full pinned definitions; authorization needs only their secret declarations.
	rows, err := q.QueryContext(ctx, `SELECT e.orchestrator_address::text,e.retired_at IS NOT NULL OR active.tunnel_eligible IS DISTINCT FROM $2,
 COALESCE(m.public_key,''),COALESCE(m.managed,false),COALESCE(m.encryption_ready,false),
 COALESCE(g.generation,0),COALESCE(s.apps_generation,0),v.revision_id::text,COALESCE(p.denied,false),
 CASE WHEN v.intent->'revision' IS NULL OR v.intent->'revision'='null'::jsonb THEN v.intent
 ELSE jsonb_set(v.intent,'{revision,definition}',jsonb_build_object('container',
 jsonb_build_object('secrets',v.intent#>'{revision,definition,container,secrets}'))) END,
 `+machineapps.StartAllowedSQL+`,COALESCE(`+machineapps.RemovalCompleteSQL+`,false),
 CASE WHEN s.apps_generation>0 AND v.intent->>'desired'='absent' AND NOT `+machineapps.RemovalCompleteSQL+`
 THEN convert_from(r.canonical,'UTF8')::jsonb#>'{container,secrets}' END,
 COALESCE(r.digest=v.intent->>'digest',false)
 FROM lpcc.enrollments e
 LEFT JOIN lpcc.machines active USING(node_id)
 LEFT JOIN lpcc.secret_machines m USING(node_id)
 LEFT JOIN lpcc.operator_policy_generation g ON g.orchestrator_address=e.orchestrator_address
 LEFT JOIN lpcc.machine_states s USING(node_id)
 LEFT JOIN lpcc.machine_app_heads v ON v.node_id=e.node_id AND e.retired_at IS NULL
 LEFT JOIN lpcc.app_revisions r ON r.revision_id=v.revision_id
 LEFT JOIN lpcc.operator_app_policy p ON p.orchestrator_address=e.orchestrator_address AND p.app_name=r.app_name
 WHERE e.node_id=$1 ORDER BY v.revision_id`, node, !s.params.DevelopmentHTTP)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var inactive, denied, allowed, completed, digestMatches bool
		var gen int64
		var revision sql.NullString
		var raw, refs []byte
		if err = rows.Scan(&out.Owner, &inactive, &out.PublicKey, &out.Managed, &out.EncryptionReady,
			&out.PolicyGeneration, &gen, &revision, &denied, &raw, &allowed, &completed, &refs, &digestMatches); err != nil {
			return out, err
		}
		if inactive {
			return protocol.Machine{NodeID: node, Owner: out.Owner}, nil
		}
		out.Active = true
		if out.Assignments == nil {
			out.Assignments = []schema.AppAssignment{}
		}
		if denied {
			out.DeniedRevisions = append(out.DeniedRevisions, revision.String)
		}
		if gen == 0 || raw == nil || completed {
			continue
		}
		var a schema.AppAssignment
		if err = json.Unmarshal(raw, &a); err != nil {
			return out, err
		}
		a.StartAllowed = allowed
		out.Assignments = append(out.Assignments, a)
		if a.Desired == "absent" {
			if !digestMatches {
				return out, errors.New("cleanup revision digest mismatch")
			}
			consumer := protocol.SecretConsumer{RevisionID: a.RevisionID}
			if len(refs) > 0 {
				if err = json.Unmarshal(refs, &consumer.References); err != nil {
					return out, err
				}
			}
			if len(consumer.References) > 0 {
				out.Consumers = append(out.Consumers, consumer)
			}
		}
	}
	return out, rows.Err()
}

func (s *Server) operatorApps(w http.ResponseWriter, r *http.Request) {
	u, e := s.user(r.Context(), bearer(r))
	if e != nil {
		s.respondError(w, e)
		return
	}
	address, e := s.orchestrator(r, u.ID)
	if e != nil {
		s.respondError(w, e)
		return
	}
	catalog, e := s.operatorAppCatalog(r.Context(), address, true)
	if e != nil {
		s.databaseError(w, e)
		return
	}
	type appUsage struct {
		node      string
		canonical []byte
		consuming bool
	}
	usageByApp := map[string][]appUsage{}
	if len(catalog) > 0 {
		names := make([]string, 0, len(catalog))
		for _, app := range catalog {
			names = append(names, app.Name)
		}
		usage, err := s.db.QueryContext(r.Context(), `SELECT r.app_name,v.node_id,r.canonical,(v.intent->>'desired'='present' OR c.received_at IS NULL) FROM lpcc.machine_app_heads v JOIN lpcc.machines m USING(node_id) JOIN lpcc.app_revisions r USING(revision_id) LEFT JOIN lpcc.machine_app_requests q ON q.node_id=v.node_id AND q.revision_id=v.revision_id LEFT JOIN lpcc.machine_app_completions c ON c.node_id=v.node_id AND c.revision_id=v.revision_id AND c.generation=v.generation WHERE m.orchestrator_address=$1 AND r.app_name=ANY($2) AND (v.intent->>'desired'='present' OR c.received_at IS NULL OR q.intent->>'desired'='present') ORDER BY v.node_id,v.revision_id`, address, names)
		if err != nil {
			s.databaseError(w, err)
			return
		}
		for usage.Next() {
			var name string
			var item appUsage
			if e = usage.Scan(&name, &item.node, &item.canonical, &item.consuming); e != nil {
				break
			}
			usageByApp[name] = append(usageByApp[name], item)
		}
		if e == nil {
			e = usage.Err()
		}
		usage.Close()
		if e != nil {
			s.databaseError(w, e)
			return
		}
	}
	out := []map[string]any{}
	for _, app := range catalog {
		name, raw, denied, gen := app.Name, app.canonical, app.Denied, app.Generation
		d, e := schema.DecodeCanonical(raw)
		if e != nil {
			s.databaseError(w, e)
			return
		}
		machines := []string{}
		requestedMachines := []string{}
		seenMachines := map[string]bool{}
		seenRequested := map[string]bool{}
		aliases := append([]schema.App(nil), d.Apps...)
		references := []schema.SecretEnvironment{}
		for _, item := range usageByApp[name] {
			node, consuming := item.node, item.consuming
			pinned, err := schema.DecodeCanonical(item.canonical)
			if err != nil {
				s.databaseError(w, err)
				return
			}
			if !seenRequested[node] {
				requestedMachines = append(requestedMachines, node)
				seenRequested[node] = true
			}
			if consuming && !seenMachines[node] {
				machines = append(machines, node)
				seenMachines[node] = true
			}
			for _, ref := range pinned.Container.Secrets {
				duplicate := false
				for _, r := range references {
					if r == ref {
						duplicate = true
					}
				}
				if !duplicate {
					references = append(references, ref)
				}
			}
			for _, alias := range pinned.Apps {
				duplicate := false
				for _, a := range aliases {
					if a.Name == alias.Name {
						duplicate = true
					}
				}
				if !duplicate {
					aliases = append(aliases, alias)
				}
			}
		}
		if len(requestedMachines) == 0 {
			references = d.Container.Secrets
		}

		out = append(out, map[string]any{"machines": machines, "requested_machines": requestedMachines, "name": name, "aliases": aliases, "secrets": references, "catalog_secrets": d.Container.Secrets, "denied": denied, "generation": gen})
	}
	respond(w, 200, map[string]any{"apps": out})
}

type operatorCatalogApp struct {
	Name       string `json:"name"`
	Denied     bool   `json:"denied"`
	Generation int64  `json:"generation"`
	canonical  []byte
}

func (s *Server) operatorAppCatalog(ctx context.Context, address string, withRevision bool) ([]operatorCatalogApp, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.app_name, CASE WHEN $2 THEN r.canonical END,
 COALESCE(p.denied, false), COALESCE(p.generation, 0)
 FROM lpcc.apps a JOIN lpcc.app_revisions r ON r.revision_id=a.head_revision_id
 LEFT JOIN lpcc.operator_app_policy p ON p.orchestrator_address=$1 AND p.app_name=r.app_name
 ORDER BY r.app_name`, address, withRevision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []operatorCatalogApp{}
	for rows.Next() {
		var app operatorCatalogApp
		if err := rows.Scan(&app.Name, &app.canonical, &app.Denied, &app.Generation); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

func (s *Server) operatorPolicy(w http.ResponseWriter, r *http.Request) {
	u, e := s.user(r.Context(), bearer(r))
	if e != nil {
		s.respondError(w, e)
		return
	}
	address, e := protocol.OrchestratorAddress(r.URL.Query().Get("orchestrator_address"))
	if e != nil {
		s.respondError(w, problem(400, "invalid_orchestrator", "Choose an orchestrator."))
		return
	}
	name := r.PathValue("name")
	var in operatorPolicyChange
	if boundedInput(r, &in, 4096) != nil {
		fail(w, 400, "invalid policy")
		return
	}
	out, e := s.setOperatorAppPolicy(r.Context(), u.ID, address, name, in)
	if e != nil {
		p := errorDetails(e)
		switch p.reason {
		case "policy_conflict", "app_not_found", "assignment_limit", "policy_pending":
			fail(w, p.status, p.message)
		case "unavailable":
			var lockErr operatorPolicyLockError
			if errors.As(e, &lockErr) {
				s.respondError(w, e)
			} else {
				s.databaseError(w, e)
			}
		default:
			s.respondError(w, e)
		}
		return
	}
	respond(w, 200, out)
}

type operatorPolicyChange struct {
	Denied   bool  `json:"denied"`
	Expected int64 `json:"expected_generation"`
}

type operatorPolicyResult struct {
	Generation int64 `json:"generation"`
	Changed    bool  `json:"changed"`
}

// Policy lock failures use the REST endpoint's structured error response.
type operatorPolicyLockError struct{ error }

func (e operatorPolicyLockError) Unwrap() error { return e.error }

func (s *Server) setOperatorAppPolicy(ctx context.Context, user, address, name string, in operatorPolicyChange) (operatorPolicyResult, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return operatorPolicyResult{}, e
	}
	defer tx.Rollback()
	// Take the policy lock before membership and orchestrator locks, as retirement does.
	if _, e = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(1129073483,2)`); e != nil {
		return operatorPolicyResult{}, operatorPolicyLockError{e}
	}
	if e = lockMembership(ctx, tx, user, address); e != nil {
		return operatorPolicyResult{}, operatorPolicyLockError{e}
	}
	if !schema.ValidName(name) {
		return operatorPolicyResult{}, problem(404, "app_not_found", "app not found")
	}
	name = strings.ToLower(name)
	var gen int64
	var denied bool
	e = tx.QueryRowContext(ctx, `SELECT generation,denied FROM lpcc.operator_app_policy WHERE orchestrator_address=$1 AND app_name=$2 FOR UPDATE`, address, name).Scan(&gen, &denied)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return operatorPolicyResult{}, e
	}
	if gen != in.Expected {
		return operatorPolicyResult{}, problem(409, "policy_conflict", "policy conflict")
	}
	var exists bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM lpcc.apps WHERE name=$1)`, name).Scan(&exists) != nil || !exists {
		return operatorPolicyResult{}, problem(404, "app_not_found", "app not found")
	}
	if gen > 0 && denied == in.Denied {
		return operatorPolicyResult{Generation: gen}, nil
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO lpcc.operator_app_policy VALUES($1,$2,$3,1) ON CONFLICT(orchestrator_address,app_name) DO UPDATE SET denied=EXCLUDED.denied,generation=lpcc.operator_app_policy.generation+1`, address, name, in.Denied)
	if e == nil {
		_, e = tx.ExecContext(ctx, `INSERT INTO lpcc.operator_policy_generation(orchestrator_address) VALUES($1) ON CONFLICT(orchestrator_address) DO UPDATE SET generation=lpcc.operator_policy_generation.generation+1`, address)
	}
	if e != nil {
		return operatorPolicyResult{}, e
	}
	nodes, e := lockOrchestratorMachines(ctx, tx, address)
	if e != nil {
		return operatorPolicyResult{}, e
	}
	for _, node := range nodes {
		if e = applyOwnerPolicy(ctx, tx, node, name, in.Denied); e != nil {
			if errors.Is(e, machineapps.ErrRequestedBudget) {
				return operatorPolicyResult{}, problem(409, "assignment_limit", "requested assignments exceed machine limits")
			}
			return operatorPolicyResult{}, e
		}
	}
	action := AdminAction("orchestrator.policy.allow")
	if in.Denied {
		action = "orchestrator.policy.deny"
	}
	if e = writeAudit(ctx, tx, "user", user, action, AdminTarget{Kind: "orchestrator_policy", ID: address + "/" + name, Revision: revisionString(gen + 1)}, "success", "changed"); e != nil {
		return operatorPolicyResult{}, e
	}
	if tx.Commit() != nil {
		return operatorPolicyResult{}, problem(503, "policy_pending", "policy pending")
	}
	s.requestReconcile()
	return operatorPolicyResult{Generation: gen + 1, Changed: true}, nil
}
func applyOwnerPolicy(ctx context.Context, tx *sql.Tx, node, name string, denied bool) error {
	if !denied {
		lifecycle, e := lockAppMachine(ctx, tx, node)
		if e != nil {
			return e
		}
		if lifecycle != "active" {
			return nil
		}
	}
	heads, e := machineapps.Heads(ctx, tx, node)
	if e != nil {
		return e
	}
	if !denied {
		// The assignment was admitted when it was made and kept its resources
		// while denied, so allowing it again does not check them, or one offline
		// machine would keep the operator from allowing the app on all others.
		// For apps that use GPUs, Runtime waits when the machine has lost some,
		// and it cannot have gone back to a release that cannot run them: it is
		// released with Control Center, and one that old cannot read such apps.
		if e = machineapps.CheckRequestedBudget(node, heads); e != nil {
			return e
		}
		for _, h := range heads {
			if h.AppName == name && h.Desired == "absent" && h.CompletedAt == nil {
				return nil
			}
		}
	}
	changed := false
	for _, h := range heads {
		if h.AppName != name {
			continue
		}
		a := h.AppAssignment
		if denied && a.Desired == "present" {
			a = a.Absent()
			a.Generation++
		} else if !denied && a.Desired == "absent" && h.Requested != nil && h.Requested.Desired == "present" {
			a = *h.Requested
			a.Generation = h.Generation + 1
			a.ActivationGeneration = a.Generation
			a.Replacement = nil
			a.StartAfter = nil
			a.StartAllowed = true
		} else {
			continue
		}
		if e = machineapps.AppendEffective(ctx, tx, node, "operator-policy", a); e != nil {
			return e
		}
		changed = true
	}
	if changed {
		return machineapps.Bump(ctx, tx, node)
	}
	return nil
}

func hmacEqual(a, b string) bool { return a != "" && hmac.Equal([]byte(a), []byte(b)) }
