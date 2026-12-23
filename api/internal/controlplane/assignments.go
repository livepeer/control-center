package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
	"github.com/livepeer/control-center/schema"
)

func appInput(r *http.Request, out any) error {
	return boundedInput(r, out, 16384)
}
func appID(id string) bool {
	v, e := uuid.Parse(id)
	return e == nil && v != (uuid.UUID{}) && v.String() == id
}
func appConflict() error {
	return problem(409, "assignment_changed", "Assignment changed. Refresh before retrying.")
}

type assignmentInput struct {
	Digest   string `json:"digest"`
	Expected *int64 `json:"expected_generation"`
	Replicas *int   `json:"replicas"`
	Target   *struct {
		RevisionID string `json:"revision_id"`
		Digest     string `json:"digest"`
		Expected   *int64 `json:"expected_generation"`
		Replicas   *int   `json:"replicas"`
	} `json:"target"`
}

var errAppMachineNotFound = problem(404, "machine_not_found", "Machine not found.")

// Lock the live enrollment before state/history, shared with configuration
// publication and credential changes. The policy lock is already held.
func lockAppMachine(ctx context.Context, tx *sql.Tx, node string) (string, error) {
	var present int
	started := time.Now()
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, node).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errAppMachineNotFound
	}
	if err != nil {
		return "", lockAttemptError(err, "machine_row", started)
	}
	started = time.Now()
	_, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_states(node_id,state) VALUES($1,'{}') ON CONFLICT DO NOTHING`, node)
	if err != nil {
		return "", lockAttemptError(err, "machine_state_init", started)
	}
	var lifecycle string
	started = time.Now()
	err = tx.QueryRowContext(ctx, `SELECT rollout->>'lifecycle' FROM lpcc.machine_states WHERE node_id=$1 FOR UPDATE`, node).Scan(&lifecycle)
	return lifecycle, lockAttemptError(err, "machine_state_row", started)
}

func optionalHead(ctx context.Context, q machineapps.Querier, node, id string) (machineapps.Version, error) {
	v, err := machineapps.Head(ctx, q, node, id)
	if errors.Is(err, sql.ErrNoRows) {
		return machineapps.Version{}, nil
	}
	return v, err
}

func appendAssignment(ctx context.Context, tx *sql.Tx, node, actor string, a schema.AppAssignment) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	started := time.Now()
	if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_app_requests(node_id,revision_id,intent) VALUES($1,$2,$3) ON CONFLICT(node_id,revision_id) DO UPDATE SET intent=EXCLUDED.intent`, node, a.RevisionID, string(raw)); err != nil {
		return lockAttemptError(err, "assignment_intent_write", started)
	}
	var denied bool
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(p.denied,false) FROM lpcc.enrollments m JOIN lpcc.app_revisions r ON r.revision_id=$2 LEFT JOIN lpcc.operator_app_policy p ON p.orchestrator_address=m.orchestrator_address AND p.app_name=r.app_name WHERE m.node_id=$1`, node, a.RevisionID).Scan(&denied)
	if err != nil {
		return err
	}
	if denied {
		a = a.Absent()
	}
	return machineapps.AppendEffective(ctx, tx, node, actor, a)
}

func sameIntent(a, b schema.AppAssignment) bool {
	// StartAllowed is a derived permission. Compare the durable prerequisite.
	a.StartAllowed = false
	b.StartAllowed = false
	return reflect.DeepEqual(a, b)
}
func retryMatches(v machineapps.Version, expected int64, want schema.AppAssignment) bool {
	if expected < 0 || expected == math.MaxInt64 {
		return false
	}
	if v.Generation != expected && v.Generation != expected+1 {
		return false
	}
	want.Generation = v.Generation
	actual := v.AppAssignment
	if want.Desired == "present" && v.Requested != nil && v.Requested.Generation == v.Generation {
		actual = *v.Requested
	}
	return sameIntent(actual, want)
}

func (s *Server) prepareAssignment(r *http.Request, _ UserIdentity) (AdminApply, error) {
	var in assignmentInput
	if err := appInput(r, &in); err != nil {
		return nil, err
	}
	node, id, method := r.PathValue("node_id"), r.PathValue("revision_id"), r.Method
	replace := method == "POST"
	if !appID(id) || in.Expected == nil || *in.Expected < 0 || *in.Expected == math.MaxInt64 || (!replace && in.Target != nil) || (method == "DELETE" && (in.Digest != "" || in.Replicas != nil)) {
		return nil, problem(400, "invalid_precondition", "Provide a revision UUID and expected_generation.")
	}
	if replace && (in.Digest != "" || in.Replicas != nil || in.Target == nil || !appID(in.Target.RevisionID) || in.Target.RevisionID == id || in.Target.Expected == nil || *in.Target.Expected < 0 || *in.Target.Expected == math.MaxInt64) {
		return nil, problem(400, "invalid_replacement", "Provide a distinct target revision and its expected_generation.")
	}
	return func(ctx context.Context, tx *sql.Tx, u UserIdentity) (AdminChange, error) {
		lifecycle, err := lockAppMachine(ctx, tx, node)
		if err != nil {
			return AdminChange{}, err
		}
		if lifecycle != "active" {
			return AdminChange{}, problem(409, "machine_inactive", "Machine removal is in progress.")
		}
		// The machine lock above serializes changes, so this is what a change
		// that can add work is compared against. Removal only releases it.
		var before []machineapps.Version
		if method != "DELETE" {
			if before, err = machineapps.PresentHeads(ctx, tx, node); err != nil {
				return AdminChange{}, err
			}
		}
		old, err := optionalHead(ctx, tx, node, id)
		if err != nil {
			return AdminChange{}, err
		}
		affected := []string{id}
		changed := false
		// startsGPUs is a change that stops instances before others start that
		// use GPUs. endsReplacement is one that does so by scaling down.
		startsGPUs, endsReplacement := false, false
		if method == "DELETE" || replace {
			if old.Generation == 0 {
				return AdminChange{}, problem(404, "assignment_not_found", "Assignment not found.")
			}
			removal := old.AppAssignment.Absent()
			if old.Desired == "present" {
				removal.Generation++
			}
			if replace {
				if old.Replacement != nil {
					done, e := machineapps.CleanupComplete(ctx, tx, node, schema.AppStartAfter{RevisionID: old.Replacement.RevisionID, Generation: old.Replacement.Generation})
					if e != nil {
						return AdminChange{}, e
					}
					if !done {
						return AdminChange{}, problem(409, "replacement_blocked", "Wait for rolling source cleanup.")
					}
				}
				if old.StartAfter != nil {
					done, e := machineapps.CleanupComplete(ctx, tx, node, *old.StartAfter)
					if e != nil {
						return AdminChange{}, e
					}
					if !done {
						return AdminChange{}, problem(409, "replacement_blocked", "Wait for the existing replacement prerequisite.")
					}
				}
				targetID := in.Target.RevisionID
				affected = append(affected, targetID)
				target, e := optionalHead(ctx, tx, node, targetID)
				if e != nil {
					return AdminChange{}, e
				}
				ref := schema.RevisionRef{RevisionID: targetID, Digest: in.Target.Digest}
				// Exact replacement retry must not bypass generation/target identity checks.
				if old.Desired == "absent" {
					current := old.Generation == *in.Expected && target.Generation == *in.Target.Expected
					desiredReplicas := 0
					if target.Revision != nil {
						desiredReplicas = target.Revision.Definition.Instances.Replicas
					}
					if current {
						desiredReplicas = target.Replicas
					}
					if in.Target.Replicas != nil {
						desiredReplicas = *in.Target.Replicas
					}
					retry := old.Generation == *in.Expected+1 && target.Generation == *in.Target.Expected+1 && target.ActivationGeneration == target.Generation
					if (!current && !retry) || target.Desired != "present" || target.RevisionRef != ref || !replacementMatches(target.AppAssignment, id, old.Generation) || target.Replicas != desiredReplicas {
						return AdminChange{}, appConflict()
					}
				} else {
					if old.Generation != *in.Expected || target.Generation != *in.Target.Expected {
						return AdminChange{}, appConflict()
					}
					if target.Generation != 0 && (target.Desired != "absent" || target.CompletedAt == nil) {
						return AdminChange{}, problem(409, "target_assigned", "Target must be unassigned or fully removed.")
					}
					revision, e := revisionForBinding(ctx, tx, nil, ref, node)
					if e != nil {
						return AdminChange{}, e
					}
					if revision.Name != old.Revision.Name {
						return AdminChange{}, problem(400, "app_name_mismatch", "Replace with a revision of the same app.")
					}
					n := revision.Definition.Instances.Replicas
					if in.Target.Replicas != nil {
						n = *in.Target.Replicas
					}
					if schema.ValidateReplicaCount(n) != nil {
						return AdminChange{}, problem(400, "invalid_replicas", "Replicas must be between 1 and 100.")
					}
					a := schema.AppAssignment{RevisionRef: ref, Generation: target.Generation + 1, ActivationGeneration: target.Generation + 1, Desired: "present", Revision: &revision.ResolvedRevision, Replicas: n, Cleanup: schema.CleanupPolicy(revision.Definition), StartAfter: &schema.AppStartAfter{RevisionID: id, Generation: removal.Generation}}
					if old.Replicas == n && n > 1 {
						a.StartAfter = nil
						a.StartAllowed = true
						a.Replacement = &schema.AppReplacement{RevisionID: id, ActivationGeneration: old.ActivationGeneration, Generation: removal.Generation, Replicas: n}
					}
					if e = appendAssignment(ctx, tx, node, u.ID, removal); e == nil {
						e = appendAssignment(ctx, tx, node, u.ID, a)
					}
					if e != nil {
						return AdminChange{}, e
					}
					changed = true
					startsGPUs = revision.Definition.Resources.GPU != nil
				}
			} else {
				if old.Desired == "absent" {
					if !retryMatches(old, *in.Expected, removal) {
						return AdminChange{}, appConflict()
					}
					if old.Requested != nil && old.Requested.Desired == "present" {
						removal.Generation = old.Generation + 1
						if err = appendAssignment(ctx, tx, node, u.ID, removal); err != nil {
							return AdminChange{}, err
						}
						changed = true
					}
				} else {
					if old.Generation != *in.Expected {
						return AdminChange{}, appConflict()
					}
					if err = appendAssignment(ctx, tx, node, u.ID, removal); err != nil {
						return AdminChange{}, err
					}
					changed = true
				}
			}
		} else {
			ref := schema.RevisionRef{RevisionID: id, Digest: in.Digest}
			// Read/verify immutable content before deciding whether a request is a retry.
			revision, e := loadPinnedRevision(ctx, tx, ref)
			if e != nil {
				return AdminChange{}, e
			}
			// Omitted fields describe the expected version, not a concurrent head.
			base := old
			if old.Generation != *in.Expected {
				if old.Generation != *in.Expected+1 {
					return AdminChange{}, appConflict()
				}
				base = machineapps.Version{}
				if *in.Expected > 0 {
					base, e = machineapps.AtGeneration(ctx, tx, node, id, *in.Expected)
					if e != nil {
						return AdminChange{}, e
					}
				}
			}
			n := revision.Definition.Instances.Replicas
			if base.Desired == "present" {
				n = base.Replicas
			}
			if in.Replicas != nil {
				n = *in.Replicas
			}
			if schema.ValidateReplicaCount(n) != nil {
				return AdminChange{}, problem(400, "invalid_replicas", "Replicas must be between 1 and 100.")
			}
			a := schema.AppAssignment{RevisionRef: ref, Generation: *in.Expected + 1, ActivationGeneration: *in.Expected + 1, Desired: "present", Cleanup: schema.CleanupPolicy(revision.Definition), Revision: &revision.ResolvedRevision, Replicas: n, StartAllowed: true}
			if base.Desired == "present" {
				a.ActivationGeneration = base.ActivationGeneration
				a.Replacement = base.Replacement
				if base.Replacement != nil && n != base.Replicas {
					done, e := machineapps.CleanupComplete(ctx, tx, node, schema.AppStartAfter{RevisionID: base.Replacement.RevisionID, Generation: base.Replacement.Generation})
					if e != nil {
						return AdminChange{}, e
					}
					// Scaling down ends a replacement that cannot go on: the source
					// stops, and the target starts on what that frees. A retry finds
					// the change saved, whatever the reports say by then.
					if !done && old.Generation == *in.Expected {
						stuck := false
						if n < base.Replicas {
							if stuck, e = waitsForResources(ctx, tx, node, base); e != nil {
								return AdminChange{}, e
							}
						}
						if !stuck {
							return AdminChange{}, problem(409, "replacement_blocked", "Wait for rolling source cleanup before scaling. Replicas can be reduced sooner only while Runtime reports that the replacement waits for resources.")
						}
						startsGPUs, endsReplacement = revision.Definition.Resources.GPU != nil, true
					}
					a.Replacement = nil
				}
				a.StartAfter = base.StartAfter
				a.StartAllowed = base.StartAllowed
			}
			if old.Generation > 0 && retryMatches(old, *in.Expected, a) { /* no-op */
			} else {
				if old.Generation != *in.Expected {
					return AdminChange{}, appConflict()
				}
				if old.Desired == "absent" && old.CompletedAt == nil {
					return AdminChange{}, problem(409, "cleanup_pending", "Wait for Runtime cleanup before reassignment.")
				}
				var current *schema.RevisionRef
				if old.Desired == "present" {
					current = &old.RevisionRef
				}
				if _, e = revisionForBinding(ctx, tx, current, ref, node); e != nil {
					return AdminChange{}, e
				}
				if e = appendAssignment(ctx, tx, node, u.ID, a); e != nil {
					return AdminChange{}, e
				}
				changed = true
			}
		}
		if changed {
			if method != "DELETE" {
				heads, err := machineapps.Heads(ctx, tx, node)
				if err != nil || machineapps.CheckRequestedBudget(node, heads) != nil {
					return AdminChange{}, problem(400, "assignment_limit", "Requested assignments exceed the machine limits.")
				}
				if err = checkResources(ctx, tx, node, before, heads, startsGPUs, endsReplacement); err != nil {
					return AdminChange{}, err
				}
			}
			if err = machineapps.Bump(ctx, tx, node); err != nil {
				return AdminChange{}, err
			}
			set, e := machineapps.Snapshot(ctx, tx, node)
			if e != nil {
				return AdminChange{}, e
			}
			if e = schema.CheckAssignmentBudget(*set); e != nil {
				return AdminChange{}, problem(400, "assignment_limit", "Assignments exceed the machine count, runner count, or delivery size limit.")
			}
		}
		sort.Strings(affected)
		versions := []machineapps.Version{}
		for _, key := range affected {
			v, e := machineapps.Head(ctx, tx, node, key)
			if e != nil {
				return AdminChange{}, e
			}
			if v.StartAfter != nil {
				v.StartAllowed, e = machineapps.CleanupComplete(ctx, tx, node, *v.StartAfter)
				if e != nil {
					return AdminChange{}, e
				}
			}
			versions = append(versions, v)
		}
		auditRevision := ""
		for _, v := range versions {
			if v.RevisionID == id {
				auditRevision = strconv.FormatInt(v.Generation, 10)
			}
		}
		if replace {
			for _, v := range versions {
				if v.RevisionID != id {
					auditRevision += ":" + v.RevisionID + ":" + strconv.FormatInt(v.Generation, 10)
				}
			}
		}
		status := 200
		if changed {
			status = 202
		}
		return AdminChange{Target: AdminTarget{Kind: "machine_app", ID: node + ":" + id, Revision: auditRevision}, Changed: changed, Status: status, Body: map[string]any{"changed": changed, "node_id": node, "assignments": versions}}, nil
	}, nil
}

// checkResources refuses a change that raises the machine's requested app
// resources above the budget its Runtime last reported. Without a fresh
// budget the change is accepted, and Runtime refuses work that does not fit.
//
// A change that starts instances with GPUs needs more: a Runtime that reports
// GPUs, since an older one cannot run such apps and would stop applying any app
// change, and GPUs that apps can use now and after the next host update.
//
// A change that ends a replacement which waits for resources stops the source,
// so what is left must fit, although it needs less than before.
// It does not count what sources of other replacements hold beyond their
// targets: two that wait for each other's GPUs could then never be ended.
func checkResources(ctx context.Context, tx *sql.Tx, node string, before, after []machineapps.Version, startsGPUs, endsReplacement bool) error {
	budget, gpus, err := machineCapacity(ctx, tx, node)
	if err != nil {
		return err
	}
	requested, wanted := machineapps.Requested(before), machineapps.Requested(after)
	startsGPUs = startsGPUs || machineapps.GPUs(wanted) > machineapps.GPUs(requested)
	if endsReplacement {
		requested = machineapps.Resources{}
	}
	if startsGPUs {
		if gpus == nil {
			return problem(409, "gpu_capacity_unknown", "The machine has not reported its GPUs in the last two minutes, so apps that use GPUs cannot start on it.")
		}
		if !gpus.Usable {
			message := "Apps cannot use this machine's GPUs now (" + gpus.Reason + "). "
			switch gpus.Reason {
			case gpuDriverUnknown:
				message += "Runtime did not report its NVIDIA driver version, so it is unknown whether gVisor supports it. Check on the host that the driver is loaded, such as with nvidia-smi."
			case gpuUpdatePending:
				message += "It first has to take the pending host update, which installs the gVisor release that its NVIDIA driver was checked against."
			case machineconfig.GPUReasonDriverUnsupported:
				message += "The gVisor release that Control Center installs does not support its NVIDIA driver. Install and hold a supported driver; the machine's status page lists them."
			default:
				message += "Its status page says what to do."
			}
			return problem(409, "gpu_unusable", message)
		}
	}
	if budget == nil {
		if endsReplacement {
			return problem(409, "replacement_blocked", "Runtime has not reported this machine's resources in the last two minutes, so it is unknown whether the fewer replicas fit. The previous revision would stop for them.")
		}
		return nil
	}
	short := machineapps.Shortages(requested, wanted, *budget)
	if s := machineapps.GPUShortage(wanted, *budget); startsGPUs && s != nil {
		short = append(short, *s)
	}
	if len(short) == 0 {
		return nil
	}
	p := &apiProblem{status: 409, reason: "insufficient_resources"}
	messages := []string{}
	for _, r := range short {
		messages = append(messages, r.String())
		p.fields = append(p.fields, schema.FieldError{Path: "resources." + r.Resource, Code: "insufficient", Message: r.String()})
	}
	p.message = "Not enough resources on this machine. " + strings.Join(messages, " ")
	return p
}

// gpuAdmission says whether apps that use GPUs can start on a machine, and why
// not. How many GPUs are left is the budget's part.
type gpuAdmission struct {
	Usable bool   `json:"usable"`
	Reason string `json:"reason,omitempty"`
}

const (
	// gpuDriverUnknown is a machine with GPUs for apps whose report does not
	// name their driver, so gVisor's support for it is unknown.
	gpuDriverUnknown = "gpu_driver_unknown"
	// gpuUpdatePending is a machine that runs another gVisor release than the
	// one whose drivers Control Center knows, until its next host update.
	gpuUpdatePending = "gpu_host_update_pending"
)

// freshReport reads a component's report from the machine's current enrollment.
// It returns nil when what the report says was observed over two minutes ago, or
// at an unknown time, however recently it arrived.
func freshReport(ctx context.Context, q machineapps.Querier, node, component string) (*machineconfig.Report, error) {
	var raw []byte
	var received time.Time
	err := q.QueryRowContext(ctx, `SELECT r.report || COALESCE(r.observation,'{}'::jsonb),r.received_at FROM lpcc.machine_reports r JOIN lpcc.enrollments e USING(node_id)
 WHERE r.node_id=$1 AND r.component=$2 AND r.credential_version=e.credential_version AND e.retired_at IS NULL`, node, component).Scan(&raw, &received)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var report machineconfig.Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if machineconfig.ObservationTime(report, received).Before(time.Now().Add(-2 * time.Minute)) {
		return nil, nil
	}
	return &report, nil
}

// waitsForResources says whether Runtime reports that this version of an
// assignment cannot start instances for lack of GPUs or other resources.
func waitsForResources(ctx context.Context, q machineapps.Querier, node string, v machineapps.Version) (bool, error) {
	report, err := freshReport(ctx, q, node, "runner")
	if err != nil || report == nil || report.Apps == nil {
		return false, err
	}
	return slices.ContainsFunc(report.Apps.Assignments, func(a contract.AssignmentStatus) bool {
		return a.RevisionID == v.RevisionID && a.Generation == v.Generation && (a.Reason == "gpu_unavailable" || a.Reason == "resource_refused")
	}), nil
}

// machineCapacity returns the machine's app resources budget, as
// machineapps.Budget does, and whether apps can use its GPUs. The latter is nil
// without a fresh report of both.
func machineCapacity(ctx context.Context, q machineapps.Querier, node string) (*machineapps.Resources, *gpuAdmission, error) {
	budget, err := machineapps.Budget(ctx, q, node)
	if err != nil || budget == nil || budget.GPUs == nil {
		return budget, nil, err
	}
	runner, err := freshReport(ctx, q, node, "runner")
	if err != nil || runner == nil {
		return budget, nil, err
	}
	report, err := freshReport(ctx, q, node, "runtime")
	if err != nil || report == nil {
		return budget, nil, err
	}
	// The two reports are sent apart, so after losing a GPU one of them can
	// still count it.
	if s := report.GPUSupport; s != nil && s.Allocatable != nil && int64(*s.Allocatable) < *budget.GPUs {
		n := int64(*s.Allocatable)
		budget.GPUs = &n
	}
	return budget, gpusUsable(*report, *budget.GPUs), nil
}

func gpusUsable(report machineconfig.Report, count int64) *gpuAdmission {
	if state := machineconfig.GPUState(report); state != nil && !state.Usable {
		return &gpuAdmission{Reason: state.Reason}
	}
	driver := ""
	if report.GPUs != nil {
		driver = report.GPUs.DriverVersion
	}
	switch {
	case driver != "" && !gvisor.SupportsNVIDIADriver(driver):
		// The next host update installs a gVisor release without this driver.
		return &gpuAdmission{Reason: machineconfig.GPUReasonDriverUnsupported}
	case count > 0 && !machineconfig.GPUCapable(report.Software):
		// The device plugin is not delivered, or about to be removed.
		return &gpuAdmission{Reason: machineconfig.GPUReasonSupportOff}
	case count > 0 && driver == "":
		return &gpuAdmission{Reason: gpuDriverUnknown}
	case count > 0 && machineconfig.InstalledGVisor(report.Software) != gvisor.Version():
		return &gpuAdmission{Reason: gpuUpdatePending}
	}
	return &gpuAdmission{Usable: true}
}

// capacity is the machine's app resources budget, when fresh, what its present
// assignments request, and whether apps can use its GPUs.
func capacity(ctx context.Context, q machineapps.Querier, node string) (map[string]any, error) {
	heads, err := machineapps.PresentHeads(ctx, q, node)
	if err != nil {
		return nil, err
	}
	budget, gpus, err := machineCapacity(ctx, q, node)
	if err != nil {
		return nil, err
	}
	return map[string]any{"budget": budget, "requested": machineapps.Requested(heads), "gpus": gpus}, nil
}

func (s *Server) listAssignments(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	ctx := r.Context()
	node := r.PathValue("node_id")
	// One snapshot, so the page and the capacity totals agree.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer tx.Rollback()
	var last *time.Time
	var gen, published int64
	var failure *string
	err = tx.QueryRowContext(ctx, `SELECT m.last_config_fetch_at,COALESCE(s.apps_generation,0),
 COALESCE((SELECT max(apps_generation) FROM lpcc.machine_app_deliveries WHERE node_id=m.node_id),0),s.apps_error
 FROM lpcc.machines m LEFT JOIN lpcc.machine_states s USING(node_id) WHERE m.node_id=$1`, node).Scan(&last, &gen, &published, &failure)
	if errors.Is(err, sql.ErrNoRows) {
		err = problem(404, "machine_not_found", "Machine not found.")
	}
	if err != nil {
		s.respondError(w, err)
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	after := r.URL.Query().Get("after_revision_id")
	if after != "" && !appID(after) {
		s.respondError(w, problem(400, "invalid_cursor", "Invalid revision cursor."))
		return
	}
	// Read all current heads through a bounded database page, including completed history.
	// Repeat the node filter outside the page to keep evidence lookups indexed.
	rows, err := tx.QueryContext(ctx, `WITH page AS (
 SELECT * FROM lpcc.machine_app_heads WHERE node_id=$1 AND ($2='' OR revision_id::text>$2) ORDER BY revision_id LIMIT $3
 ) SELECT `+machineapps.VersionColumns+` FROM (
 SELECT h.node_id,h.revision_id,h.generation,h.actor_id,h.created_at,
 CASE WHEN h.intent->>'start_after' IS NULL THEN h.intent ELSE h.intent || jsonb_build_object('start_allowed',EXISTS(
 SELECT FROM lpcc.machine_app_completions prerequisite WHERE prerequisite.node_id=$1
 AND prerequisite.revision_id=(h.intent->'start_after'->>'source_revision_id')::uuid
 AND prerequisite.generation=(h.intent->'start_after'->>'source_removal_generation')::bigint
 AND prerequisite.phase='removed')) END AS intent
 FROM page h) v `+machineapps.VersionJoins+` WHERE v.node_id=$1 ORDER BY v.revision_id`, node, after, limit+1)
	if err != nil {
		s.respondError(w, err)
		return
	}
	versions, err := machineapps.ReadVersions(rows)
	if err != nil {
		s.respondError(w, err)
		return
	}
	var next *string
	if len(versions) > limit {
		versions = versions[:limit]
		next = &versions[len(versions)-1].RevisionID
	}
	resources, err := capacity(ctx, tx, node)
	if err != nil {
		s.respondError(w, err)
		return
	}
	// Release the connection before writing to a possibly slow client.
	_ = tx.Rollback()
	respond(w, 200, map[string]any{"assignments": versions, "apps_generation": gen, "published_generation": published, "delivery_error": failure, "last_config_fetch_at": last, "next_after_revision_id": next, "capacity": resources})
}

func (s *Server) inspectAssignment(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	ctx := r.Context()
	node, id := r.PathValue("node_id"), r.PathValue("revision_id")
	if !appID(id) {
		s.respondError(w, problem(400, "invalid_revision_id", "Provide a revision UUID."))
		return
	}
	head, err := machineapps.Head(ctx, s.db, node, id)
	if errors.Is(err, sql.ErrNoRows) {
		err = problem(404, "assignment_not_found", "Assignment not found.")
	}
	if err != nil {
		s.respondError(w, err)
		return
	}
	if head.StartAfter != nil {
		head.StartAllowed, err = machineapps.CleanupComplete(ctx, s.db, node, *head.StartAfter)
		if err != nil {
			s.respondError(w, err)
			return
		}
	}
	revision, err := loadPinnedRevision(ctx, s.db, head.RevisionRef)
	if err != nil {
		s.respondError(w, err)
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	before := int64(math.MaxInt64)
	if raw := r.URL.Query().Get("before_generation"); raw != "" {
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 1 {
			s.respondError(w, problem(400, "invalid_cursor", "Invalid generation cursor."))
			return
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+machineapps.VersionColumns+` FROM lpcc.machine_app_versions v `+machineapps.VersionJoins+` WHERE v.node_id=$1 AND v.revision_id=$2 AND v.generation<$3 ORDER BY v.generation DESC LIMIT $4`, node, id, before, limit+1)
	if err != nil {
		s.respondError(w, err)
		return
	}
	history, err := machineapps.ReadVersions(rows)
	if err != nil {
		s.respondError(w, err)
		return
	}
	var next *int64
	if len(history) > limit {
		history = history[:limit]
		next = &history[len(history)-1].Generation
	}
	respond(w, 200, map[string]any{"assignment": head, "revision": revision, "history": history, "next_before_generation": next})
}

type assignmentReport struct {
	NodeID               string `json:"node_id"`
	CredentialVersion    int64  `json:"credential_version"`
	Generation           int64  `json:"generation"`
	ActivationGeneration int64  `json:"activation_generation"`
	AppsDigest           string `json:"apps_digest"`
	Phase                string `json:"phase"`
	Reason               string `json:"reason"`
}

func (s *Server) assignmentStatus(w http.ResponseWriter, r *http.Request) {
	m, err := s.authenticateMachine(r.Context(), r.PathValue("node_id"), bearer(r), true)
	if err != nil {
		s.respondError(w, err)
		return
	}
	var report assignmentReport
	if err = appInput(r, &report); err != nil {
		s.respondError(w, err)
		return
	}
	id := r.PathValue("revision_id")
	if !appID(id) || report.NodeID != m.NodeID || report.CredentialVersion != m.CredentialVersion || report.Generation < 1 || report.ActivationGeneration < 1 || !digestRefPattern(report.AppsDigest) || (report.Phase != "applied" && report.Phase != "failed" && report.Phase != "removed") {
		s.respondError(w, problem(409, "invalid_app_status", "Status does not match an enrolled assignment."))
		return
	}
	reasons := map[string]bool{"reconcile_failed": true, "invalid_definition": true, "image_pull_failed": true, "startup_failed": true, "isolation_refused": true, "resource_refused": true, "cleanup_failed": true, "registration_cleanup_failed": true}
	if report.Phase == "failed" && !reasons[report.Reason] || report.Phase != "failed" && report.Reason != "" {
		s.respondError(w, problem(400, "invalid_reason", "Use a documented diagnostic classification."))
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer tx.Rollback()
	// Live publication locks the machine first; retired nodes lock only
	// their retained enrollment and cannot block or mutate a replacement node's intents.
	var present int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, m.NodeID).Scan(&present)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.respondError(w, err)
		return
	}
	var version int64
	var terminal bool
	err = tx.QueryRowContext(ctx, `SELECT credential_version,retired_at IS NOT NULL FROM lpcc.enrollments WHERE node_id=$1 FOR NO KEY UPDATE`, m.NodeID).Scan(&version, &terminal)
	if err != nil {
		s.respondError(w, err)
		return
	}
	if version != m.CredentialVersion || terminal != m.Terminal {
		s.respondError(w, problem(409, "enrollment_changed", "Enrollment changed during reporting."))
		return
	}
	accept := func(status string) {
		if !m.Terminal {
			if err := machineconfig.RecordContact(ctx, tx, m.NodeID); err != nil {
				s.respondError(w, err)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			s.respondError(w, err)
			return
		}
		if status == "accepted" && report.Phase == "removed" {
			s.requestReconcile()
		}
		respond(w, 200, map[string]string{"status": status})
	}
	var receiptDigest string
	err = tx.QueryRowContext(ctx, `SELECT apps_digest FROM lpcc.machine_app_completions WHERE node_id=$1 AND revision_id=$2 AND generation=$3 AND activation_generation=$4 AND phase=$5`, m.NodeID, id, report.Generation, report.ActivationGeneration, report.Phase).Scan(&receiptDigest)
	recorded := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.respondError(w, err)
		return
	}
	if recorded && receiptDigest == report.AppsDigest {
		accept("already_recorded")
		return
	}
	if m.Terminal && !recorded && report.Phase != "removed" {
		s.respondError(w, problem(403, "terminal_status_only", "Retired credentials authorize cleanup acknowledgements and recorded completion retries only."))
		return
	}
	var membership []byte
	err = tx.QueryRowContext(ctx, `SELECT entries FROM lpcc.machine_app_deliveries WHERE node_id=$1 AND apps_digest=$2 AND (NOT $3 OR terminal) LIMIT 1`, m.NodeID, report.AppsDigest, m.Terminal && !recorded).Scan(&membership)
	if errors.Is(err, sql.ErrNoRows) {
		err = problem(409, "unknown_delivery", "Status must refer to a published app configuration.")
	}
	if err != nil {
		s.respondError(w, err)
		return
	}
	var entries []schema.AppAssignment
	if err = json.Unmarshal(membership, &entries); err != nil {
		s.respondError(w, err)
		return
	}
	var member *schema.AppAssignment
	for i := range entries {
		a := &entries[i]
		if a.RevisionID == id && a.Generation == report.Generation && a.ActivationGeneration == report.ActivationGeneration {
			member = a
			break
		}
	}
	if member == nil || (report.Phase == "applied" && (member.Desired != "present" || !member.StartAllowed)) || (report.Phase == "removed" && member.Desired != "absent") {
		s.respondError(w, problem(409, "invalid_transition", "Status is not permitted by the published assignment."))
		return
	}
	if recorded {
		accept("already_recorded")
		return
	}
	head, err := machineapps.Head(ctx, tx, m.NodeID, id)
	if err != nil {
		s.respondError(w, err)
		return
	}
	if head.Generation != report.Generation || head.ActivationGeneration != report.ActivationGeneration {
		s.respondError(w, appConflict())
		return
	}
	if head.CompletedAt != nil {
		accept("already_recorded")
		return
	}
	if report.Phase == "failed" {
		_, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_app_diagnostics(node_id,revision_id,generation,reason) VALUES($1,$2,$3,$4) ON CONFLICT(node_id,revision_id) DO UPDATE SET generation=EXCLUDED.generation,reason=EXCLUDED.reason,received_at=now() WHERE lpcc.machine_app_diagnostics.generation<=EXCLUDED.generation`, m.NodeID, id, report.Generation, report.Reason)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO lpcc.machine_app_completions(node_id,revision_id,generation,activation_generation,phase,apps_digest) VALUES($1,$2,$3,$4,$5,$6)`, m.NodeID, id, report.Generation, report.ActivationGeneration, report.Phase, report.AppsDigest)
		if err == nil && report.Phase == "removed" && !m.Terminal {
			err = machineapps.Bump(ctx, tx, m.NodeID)
		}
	}
	if err != nil {
		s.respondError(w, err)
		return
	}
	accept("accepted")
}
func digestRefPattern(s string) bool {
	return len(s) == 71 && s[:7] == "sha256:" && fingerprintPattern.MatchString(s[7:])
}

func replacementMatches(a schema.AppAssignment, id string, generation int64) bool {
	if a.StartAfter != nil {
		return *a.StartAfter == (schema.AppStartAfter{RevisionID: id, Generation: generation})
	}
	return a.Replacement != nil && a.Replacement.RevisionID == id && a.Replacement.Generation == generation
}
