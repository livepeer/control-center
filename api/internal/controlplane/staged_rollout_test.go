package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/api/internal/controlplane/tunnel"
	"github.com/livepeer/control-center/runtime/contract"
)

// release makes the API start with another Node image, as a deployment does.
func release(t *testing.T, s *Server, digit string) {
	t.Helper()
	s.params.MachineRollout = "staged"
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat(digit, 64)
	if s.tunnels != nil && s.tunnels.Enabled() {
		configureTestTunnels(t, s)
	} else {
		s.configs = s.newConfigurationManager()
	}
	s.rolloutChecked.Store(false)
	requireNoError(t, s.reconcile(t.Context()))
	s.rolloutChecked.Store(true)
}

func rolloutState(t *testing.T, s *Server, node string) machineconfig.State {
	t.Helper()
	r, err := (machineconfig.Store{DB: s.db}).Load(t.Context(), node)
	requireNoError(t, err)
	return r.State
}

func changeRollout(t *testing.T, s *Server, change func(tx *sql.Tx) ([]string, error)) ([]string, error) {
	t.Helper()
	tx, err := s.db.BeginTx(t.Context(), nil)
	requireNoError(t, err)
	defer tx.Rollback()
	nodes, err := change(tx)
	if err == nil {
		requireNoError(t, tx.Commit())
	}
	return nodes, err
}

func admit(t *testing.T, s *Server, nodes ...string) {
	t.Helper()
	_, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, nodes) })
	requireNoError(t, err)
	requireNoError(t, s.reconcile(t.Context()))
}

func activeOnchainMachine(t *testing.T) (*Server, map[string]string) {
	t.Helper()
	s, _, c := onchainMachine(t)
	reportOnchainReady(t, s, c)
	requireNoError(t, s.reconcile(t.Context()))
	if !onchainMetadata(t, s, c["node_id"]).OnchainActive {
		t.Fatal("the machine does not serve before the release")
	}
	return s, c
}

func TestStagedReleaseKeepsOnchainMachineServing(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	before, manifest := publishedMachineConfiguration(t, s, node)
	for _, digit := range []string{"d", "e"} {
		release(t, s, digit)
		// A waiting machine goes on reporting the workload that it runs.
		reportOnchainReady(t, s, c)
		requireNoError(t, s.reconcile(t.Context()))
		after, held := publishedMachineConfiguration(t, s, node)
		if after.DrainRequested || !after.OnchainActive || after.ConfigDigest != before.ConfigDigest || after.Generation != before.Generation || held != manifest {
			t.Fatalf("release %s disturbed a waiting machine: drain=%t active=%t same digest=%t generation %d -> %d", digit, after.DrainRequested, after.OnchainActive, after.ConfigDigest == before.ConfigDigest, before.Generation, after.Generation)
		}
		if state := rolloutState(t, s, node); !state.Waiting() || state.RolloutReason != "" || state.PendingConfigDigest != "" {
			t.Fatal("the machine does not wait", state.RolloutReason, state.PendingConfigDigest)
		}
	}

	admit(t, s, node)
	if m := onchainMetadata(t, s, node); !m.DrainRequested || m.OnchainActive || m.Generation != before.Generation+1 {
		t.Fatal("an admitted machine did not start to drain")
	}
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	if _, updated := publishedMachineConfiguration(t, s, node); !strings.Contains(updated, s.params.RuntimeNodeImage) {
		t.Fatal("the drained machine did not get the release")
	}
	reportOnchainPodReady(t, s, c, "updated-pod", "c")
	requireNoError(t, s.reconcile(t.Context()))
	if m := onchainMetadata(t, s, node); m.DrainRequested || !m.OnchainActive {
		t.Fatal("the updated machine did not take work again")
	}
	if state := rolloutState(t, s, node); state.WaitingDigest != "" || state.AdmittedDigest != "" || state.HeldOrchestrator != "" {
		t.Fatal("the finished update left rollout state behind")
	}
}

func TestStagedReleaseThatIsTakenBackEndsTheWait(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	image := s.params.RuntimeNodeImage
	release(t, s, "d")
	if !rolloutState(t, s, node).Waiting() {
		t.Fatal("the machine does not wait")
	}
	s.params.RuntimeNodeImage = image
	s.configs = s.newConfigurationManager()
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainReady(t, s, c)
	requireNoError(t, s.reconcile(t.Context()))
	if state := rolloutState(t, s, node); state.WaitingDigest != "" || state.HeldOrchestrator != "" || state.DrainRequested {
		t.Fatal("returning to the running release left the machine waiting")
	}
	if !onchainMetadata(t, s, node).OnchainActive {
		t.Fatal("returning to the running release stopped the machine")
	}
}

func TestStagedOnchainSettingsWait(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	before := onchainMetadata(t, s, node)
	s.params.MachineRollout = "staged"
	s.configs = s.newConfigurationManager()
	template, err := s.loadOnchainTemplate()
	requireNoError(t, err)
	template.TicketFaceValue = "2000"
	writeOnchainTemplate(t, s, template)
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainReady(t, s, c)
	requireNoError(t, s.reconcile(t.Context()))
	after := onchainMetadata(t, s, node)
	if after.DrainRequested || !after.OnchainActive || after.Onchain.Generation != before.Onchain.Generation || after.Onchain.TicketFaceValue != before.Onchain.TicketFaceValue {
		t.Fatal("changed fleet settings reached a machine that waits", after.DrainRequested, after.OnchainActive, after.Onchain.TicketFaceValue)
	}
	admit(t, s, node)
	if !onchainMetadata(t, s, node).DrainRequested {
		t.Fatal("an admitted machine did not start to drain for the settings")
	}
}

func TestNewerReleaseDuringAnUpdateGoesOn(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	release(t, s, "d")
	admit(t, s, node)
	for _, step := range []string{"draining", "applying"} {
		if step == "applying" {
			reportRuntime(t, s, c, "runner", true)
			requireNoError(t, s.reconcile(t.Context()))
			if rolloutState(t, s, node).ApplyingConfigDigest == "" {
				t.Fatal("the machine does not apply the release")
			}
		}
		release(t, s, map[string]string{"draining": "e", "applying": "f"}[step])
		if state := rolloutState(t, s, node); state.Waiting() || state.WaitingDigest != "" || !state.DrainRequested {
			t.Fatal("a newer release stopped a machine while it was " + step)
		}
	}
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainPodReady(t, s, c, "updated-pod", "c")
	requireNoError(t, s.reconcile(t.Context()))
	m, manifest := publishedMachineConfiguration(t, s, node)
	if m.DrainRequested || !m.OnchainActive || !strings.Contains(manifest, s.params.RuntimeNodeImage) {
		t.Fatal("the machine did not finish on the newest release")
	}
}

func TestPausedRolloutStartsNoFurtherMachine(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	readyTunnel(t, s, c)
	node := c["node_id"]
	release(t, s, "d")
	driveTunnels(t, s)
	sources, err := s.tunnels.DiscoverySources(t.Context())
	if err != nil || len(sources) != 1 || !sources[0].Ready {
		t.Fatal("a waiting machine left discovery", sources, err)
	}

	// Admitted, but not yet picked up by a reconciliation.
	admitOnly := func(nodes ...string) error {
		_, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, nodes) })
		return err
	}
	requireNoError(t, admitOnly(node))
	paused, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.PauseRollout(t.Context(), tx) })
	if err != nil || len(paused) != 1 {
		t.Fatal("pause", paused, err)
	}
	requireNoError(t, s.reconcile(t.Context()))
	if state := rolloutState(t, s, node); state.DrainRequested || !state.Waiting() || state.PausedDigest == "" {
		t.Fatal("a paused machine started to drain")
	}
	if err := admitOnly(node); !errors.Is(err, machineconfig.ErrRolloutPaused) {
		t.Fatal("a paused rollout admitted a machine", err)
	}
	resumed, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.ResumeRollout(t.Context(), tx) })
	if err != nil || len(resumed) != 1 {
		t.Fatal("resume", resumed, err)
	}
	requireNoError(t, s.reconcile(t.Context()))
	if !rolloutState(t, s, node).DrainRequested {
		t.Fatal("a resumed machine did not start to drain")
	}
	// It updates now: there is nothing to pause or admit.
	if paused, err = changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.PauseRollout(t.Context(), tx) }); err != nil || len(paused) != 0 {
		t.Fatal("paused a machine that already updates", paused, err)
	}
	if err := admitOnly(node); !errors.Is(err, machineconfig.ErrMachineNotWaiting) {
		t.Fatal("admitted a machine that already updates", err)
	}
}

func TestAutomaticRolloutStillDrainsAtOnce(t *testing.T) {
	s, c := activeOnchainMachine(t)
	release(t, s, "d")
	s.params.MachineRollout = "automatic"
	s.configs = s.newConfigurationManager()
	requireNoError(t, s.reconcile(t.Context()))
	if state := rolloutState(t, s, c["node_id"]); !state.DrainRequested || state.WaitingDigest != "" {
		t.Fatal("leaving the staged mode did not update a waiting machine")
	}
}

func TestWaitingMachineCanStillBeRemoved(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	release(t, s, "d")
	adminA(t, s)
	requireStatus(t, request(t, s, "DELETE", "/api/admin/machines/"+node, "session-a", map[string]any{}), 202)
	requireNoError(t, s.reconcile(t.Context()))
	if m := onchainMetadata(t, s, node); !m.DrainRequested || m.OnchainActive {
		t.Fatal("removal did not drain a waiting machine")
	}
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	if count(t, s, `SELECT count(*) FROM lpcc.machines`) != 0 {
		t.Fatal("removal of a waiting machine did not complete")
	}
}

func TestAdmissionEndsWithItsRelease(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	release(t, s, "d")
	_, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, []string{node}) })
	requireNoError(t, err)
	// Another release arrives before the machine starts, and is taken back.
	release(t, s, "e")
	release(t, s, "d")
	if state := rolloutState(t, s, node); !state.Waiting() || state.AdmittedDigest != "" {
		t.Fatal("an admission outlived its release")
	}
}

func TestRolloutAdministration(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	previous := buildRevision
	buildRevision = "revision-b"
	t.Cleanup(func() { buildRevision = previous })
	adminA(t, s)
	overview := func() (mode string, update machineUpdate) {
		t.Helper()
		var body struct {
			Rollout  machineRollout
			Machines []struct{ Update *machineUpdate }
		}
		w := request(t, s, "GET", "/api/admin/overview", "session-a", nil)
		requireStatus(t, w, 200)
		requireNoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		if len(body.Machines) != 1 || body.Machines[0].Update == nil || body.Rollout.Revision != "revision-b" {
			t.Fatal("overview lacks the rollout", w.Body.String())
		}
		return body.Rollout.Mode, *body.Machines[0].Update
	}
	post := func(action, session string, body map[string]any) (int, string) {
		t.Helper()
		w := request(t, s, "POST", "/api/admin/rollout/"+action, session, body)
		return w.Code, w.Body.String()
	}
	expect := func(want string) {
		t.Helper()
		if _, update := overview(); update.State != want {
			t.Fatalf("machine is %q, want %q", update.State, want)
		}
		if text := s.machineUpdateMetricsText(t.Context()); !strings.Contains(text, `control_machine_updates{state="`+want+`"} 1`+"\n") {
			t.Fatal("metric for "+want, text)
		}
	}
	if mode, _ := overview(); mode != "automatic" {
		t.Fatal("default mode", mode)
	}
	expect("current")
	release(t, s, "d")
	expect("waiting")
	s.rolloutChecked.Store(false)
	if code, body := post("admit", "session-a", map[string]any{"revision": "revision-b", "node_ids": []string{node}}); code != 409 || !strings.Contains(body, "rollout_unchecked") {
		t.Fatal("admitted a machine before it was compared with the release", code, body)
	}
	s.rolloutChecked.Store(true)
	if mode, _ := overview(); mode != "staged" {
		t.Fatal("staged mode", mode)
	}

	chosen := map[string]any{"revision": "revision-b", "node_ids": []string{node}}
	all := map[string]any{"revision": "revision-b"}
	for _, tc := range []struct {
		name, action, session string
		body                  map[string]any
		code                  int
		want                  string
	}{
		{"another user", "admit", "session-b", chosen, 403, ""},
		{"signed out", "pause", "", all, 401, ""},
		{"page from before the deployment", "admit", "session-a", map[string]any{"revision": "revision-a", "node_ids": []string{node}}, 409, "rollout_changed"},
		{"no machine", "admit", "session-a", all, 400, "machines_required"},
		{"unknown machine", "admit", "session-a", map[string]any{"revision": "revision-b", "node_ids": []string{node, "unknown"}}, 409, "machine_not_waiting"},
		{"pause with machines", "pause", "session-a", chosen, 400, "machines_not_allowed"},
		{"nothing to pause", "pause", "session-a", all, 202, `{"node_ids":[]}`},
	} {
		if code, body := post(tc.action, tc.session, tc.body); code != tc.code || !strings.Contains(body, tc.want) {
			t.Fatal(tc.name, code, body)
		}
		expect("waiting")
	}

	audited := func(action string) int {
		t.Helper()
		var n int
		requireNoError(t, s.db.QueryRow(`SELECT count(*) FROM lpcc.admin_audit_events WHERE action=$1 AND target_kind='machine' AND target_id=$2 AND outcome='success'`, action, node).Scan(&n))
		return n
	}
	for _, step := range []struct{ action, state string }{{"admit", "admitted"}, {"admit", "admitted"}, {"pause", "paused"}, {"resume", "admitted"}} {
		body := all
		if step.action == "admit" {
			body = chosen
		}
		if code, text := post(step.action, "session-a", body); code != 202 {
			t.Fatal(step.action, code, text)
		}
		expect(step.state)
		if step.state == "paused" {
			if code, text := post("admit", "session-a", chosen); code != 409 || !strings.Contains(text, "rollout_paused") {
				t.Fatal("admit while paused", code, text)
			}
		}
		if n := audited("rollout." + step.action); n != 1 {
			t.Fatalf("%s was audited %d times for the machine, want once", step.action, n)
		}
	}
	requireNoError(t, s.reconcile(t.Context()))
	expect("updating")
	if _, update := overview(); update.Reason != "drain_pending" || update.Since == nil {
		t.Fatal("updating machine", update)
	}
	// Owners do not see how the fleet is updated.
	if w := request(t, s, "GET", "/api/machines?orchestrator_address="+orchA, "session-a", nil); w.Code != 200 || strings.Contains(w.Body.String(), `"update"`) {
		t.Fatal("owner list", w.Code, w.Body.String())
	}
}

func TestMachineRolloutSetting(t *testing.T) {
	for value, valid := range map[string]bool{"": true, "automatic": true, "staged": true, "manual": false} {
		err := (&Params{Mode: "offchain", MachineRollout: value}).PreValidate()
		if refused := err != nil && strings.Contains(err.Error(), "MachineRollout"); refused == valid {
			t.Fatalf("%q: %v", value, err)
		}
	}
}

// The pinned machines are onchain under an API with the pins that a published
// build has, so releases carry a host update. pinnedMachine serves already.
func enrolledPinnedMachine(t *testing.T) (*Server, map[string]string) {
	t.Helper()
	k3s, image, digest := buildK3sRelease, buildK3sUpgradeImage, buildRuntimeDigest
	t.Cleanup(func() { buildK3sRelease, buildK3sUpgradeImage, buildRuntimeDigest = k3s, image, digest })
	buildK3sRelease, buildK3sUpgradeImage = "v1.37.2+k3s1", "rancher/k3s-upgrade@sha256:"+strings.Repeat("9", 64)
	s := newTestServer(t)
	onchainSettings(t, s)
	pinRuntime(s, "1")
	s.params.MachineRollout = "staged"
	s.configs = s.newConfigurationManager()
	return s, enroll(t, s, ownerA, strings.Repeat("a", 64))
}

func pinnedMachine(t *testing.T) (*Server, map[string]string) {
	t.Helper()
	s, c := enrolledPinnedMachine(t)
	reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	if m := onchainMetadata(t, s, c["node_id"]); !m.OnchainActive || m.DrainRequested {
		t.Fatal("the machine does not serve before the release", rolloutState(t, s, c["node_id"]))
	}
	return s, c
}

func pinRuntime(s *Server, digit string) {
	buildRuntimeDigest = "sha256:" + strings.Repeat(digit, 64)
	s.params.RuntimeImage = "registry.invalid/runtime@" + buildRuntimeDigest
}

func receipt(digit string) contract.SoftwareIdentity {
	at := time.Now().UTC().Add(-time.Minute)
	return contract.SoftwareIdentity{Component: "host-components", Scope: "installed", Version: strings.Repeat(digit, 64), RecordedAt: &at}
}

func bundleFile(t *testing.T, s *Server, node, name string) string {
	t.Helper()
	var data []byte
	requireNoError(t, s.db.QueryRow(`SELECT bundle FROM lpcc.machine_configs WHERE node_id=$1`, node).Scan(&data))
	return archiveFiles(t, data)[name]
}

func TestStagedHostUpdateWaitsAndFinishes(t *testing.T) {
	s, c := pinnedMachine(t)
	node := c["node_id"]
	plan := bundleFile(t, s, node, "upgrade-plan/plan.yaml")
	if !strings.Contains(plan, strings.Repeat("1", 64)) {
		t.Fatal("the fixture has no host update plan")
	}
	pinRuntime(s, "2")
	release(t, s, "d")
	reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	if m := onchainMetadata(t, s, node); m.DrainRequested || !m.OnchainActive || bundleFile(t, s, node, "upgrade-plan/plan.yaml") != plan {
		t.Fatal("a waiting machine got the host update", m.DrainRequested, m.OnchainActive)
	}
	admit(t, s, node)
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	if !strings.Contains(bundleFile(t, s, node, "upgrade-plan/plan.yaml"), strings.Repeat("2", 64)) {
		t.Fatal("the drained machine did not get the host update")
	}
	// Node is ready before the host update has recorded its receipt.
	reportOnchainPodReady(t, s, c, "updated-pod", "c", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	if onchainMetadata(t, s, node).OnchainActive || rolloutState(t, s, node).UpdateState() != "updating" {
		t.Fatal("the machine serves before its host update is verified")
	}
	// A newer release must not leave it there.
	pinRuntime(s, "3")
	release(t, s, "e")
	if state := rolloutState(t, s, node); state.WaitingDigest != "" || !state.DrainRequested {
		t.Fatal("a newer release stopped the host update")
	}
	reportRuntime(t, s, c, "runner", true)
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainPodReady(t, s, c, "newest-pod", "d", receipt("3"))
	requireNoError(t, s.reconcile(t.Context()))
	if m := onchainMetadata(t, s, node); !m.OnchainActive || m.DrainRequested || rolloutState(t, s, node).UpdateState() != "current" {
		t.Fatal("the machine did not finish on the newest release")
	}
}

func TestSilentMachineIsNotAdmitted(t *testing.T) {
	s, c := pinnedMachine(t)
	node := c["node_id"]
	silence := func() {
		execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '1 hour',report=jsonb_set(report,'{observed_at}',to_jsonb(now()-interval '1 hour')),observation=NULL WHERE node_id=$1`, node)
		requireNoError(t, s.reconcile(t.Context()))
	}
	for _, digit := range []string{"d", "e"} {
		silence()
		pinRuntime(s, map[string]string{"d": "2", "e": "3"}[digit])
		release(t, s, digit)
		if state := rolloutState(t, s, node); state.UpdateState() != "unverified" || state.DrainRequested {
			t.Fatalf("a silent machine is %q", state.UpdateState())
		}
		if _, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, []string{node}) }); !errors.Is(err, machineconfig.ErrMachineNotWaiting) {
			t.Fatal("admitted a machine that does not report", err)
		}
		reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
		requireNoError(t, s.reconcile(t.Context()))
		if state := rolloutState(t, s, node); state.UpdateState() != "waiting" || !onchainMetadata(t, s, node).OnchainActive {
			t.Fatalf("a machine that reports again is %q", state.UpdateState())
		}
	}
}

// What concerns one machine does not wait for the rollout.
func TestStagedRolloutLetsSingleMachineChangesPass(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, s *Server, c map[string]string)
	}{
		{"invalidated host", func(t *testing.T, s *Server, c map[string]string) {
			broken := receipt("1")
			broken.Component = "host-components-repair"
			reportOnchainPodReady(t, s, c, "node-pod", "a", broken)
		}},
		{"missing host receipt", func(t *testing.T, s *Server, c map[string]string) {
			reportOnchainPodReady(t, s, c, "node-pod", "a", contract.SoftwareIdentity{Component: "host-components-missing", Scope: "installed"})
		}},
		{"receipt of another release", func(t *testing.T, s *Server, c map[string]string) {
			reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("0"))
		}},
		{"credential refresh", func(t *testing.T, s *Server, c map[string]string) {
			execSQL(t, s.db, `UPDATE lpcc.machines SET credential_version=2 WHERE node_id=$1`, c["node_id"])
			execSQL(t, s.db, `UPDATE lpcc.enrollments SET credential_version=2 WHERE node_id=$1`, c["node_id"])
			requireNoError(t, s.reconcile(t.Context()))
			execSQL(t, s.db, `UPDATE lpcc.machine_reports SET credential_version=2,received_at=now(),report=jsonb_set(jsonb_set(report,'{credential_version}','2'),'{observed_at}',to_jsonb(now())) WHERE node_id=$1`, c["node_id"])
		}},
	} {
		for _, outstanding := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, release outstanding %t", tc.name, outstanding), func(t *testing.T) {
				s, c := pinnedMachine(t)
				if outstanding {
					pinRuntime(s, "2")
					release(t, s, "d")
					if !rolloutState(t, s, c["node_id"]).Waiting() {
						t.Fatal("the machine does not wait")
					}
				}
				tc.change(t, s, c)
				requireNoError(t, s.reconcile(t.Context()))
				if state := rolloutState(t, s, c["node_id"]); state.UpdateState() != "updating" || state.WaitingDigest != "" {
					t.Fatalf("the machine is %q", state.UpdateState())
				}
			})
		}
	}
}

func TestStagedEndpointChangeAndItsCancellation(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	readyTunnel(t, s, c)
	node := c["node_id"]
	domain := s.params.CloudflareBaseDomain
	release(t, s, "d")
	if !rolloutState(t, s, node).Waiting() {
		t.Fatal("the machine does not wait")
	}
	pending := stageEndpointChange(t, s, node)
	if !pending.DrainRequested || pending.Target == "" || pending.WaitingDigest != "" {
		t.Fatal("an endpoint change waited for the rollout", pending.State)
	}
	requireNoError(t, s.reconcile(t.Context()))
	if m, _ := publishedMachineConfiguration(t, s, node); !m.DrainRequested {
		t.Fatal("the endpoint drain was not published")
	}
	// Taken back, it must not carry the release to the machine.
	s.params.CloudflareBaseDomain = domain
	configureTestTunnels(t, s)
	driveTunnels(t, s)
	requireNoError(t, s.reconcile(t.Context()))
	state := rolloutState(t, s, node)
	m, _ := publishedMachineConfiguration(t, s, node)
	if !state.Waiting() || state.DrainRequested || m.DrainRequested {
		t.Fatal("a cancelled endpoint change drains the machine for the release", state.UpdateState(), m.DrainRequested)
	}
	reportRuntime(t, s, c, "runtime", true)
	reportRuntime(t, s, c, "connector", true)
	driveTunnels(t, s)
	if tunnel, _, err := s.loadTunnel(t.Context(), node); err != nil || !tunnel.Ready {
		t.Fatal("the waiting machine's tunnel is not ready", tunnel.Reason, err)
	}
}

func TestStartingToWaitKeepsTheTunnelReady(t *testing.T) {
	s, _ := tunnelTestServer(t)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	readyTunnel(t, s, c)
	s.params.MachineRollout = "staged"
	s.params.RuntimeNodeImage = "registry.invalid/node@sha256:" + strings.Repeat("d", 64)
	configureTestTunnels(t, s)
	// The tunnel worker sees the release before the configuration pass.
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET next_attempt_at=now()`)
	// Discovery can read the tunnel at any time, also while it is verified.
	verify, duringVerification := testTunnelDeps(s).VerifyEndpoints, false
	testTunnelDeps(s).VerifyEndpoints = func(ctx context.Context, r tunnel.RoutingState, credential string) error {
		state, _, err := s.loadTunnel(ctx, c["node_id"])
		duringVerification = err == nil && state.Waiting() && state.Ready
		return verify(ctx, r, credential)
	}
	configureTestTunnels(t, s)
	requireNoError(t, s.tunnels.Reconcile(t.Context()))
	if !duringVerification {
		t.Fatal("starting to wait made the tunnel unready for a moment")
	}
	state, _, err := s.loadTunnel(t.Context(), c["node_id"])
	if err != nil || !state.Waiting() || !state.Ready {
		t.Fatal("starting to wait made the tunnel unready", state.Waiting(), state.Ready, state.Reason, err)
	}
	// The age of the oldest verification covers machines that wait.
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET state=jsonb_set(state,'{verified_at}',to_jsonb(now()-interval '1 hour'))`)
	_, value, found := strings.Cut(s.tunnels.Metrics(t.Context()), "control_tunnel_verification_max_age_seconds ")
	value, _, _ = strings.Cut(value, "\n")
	if age, err := strconv.ParseFloat(value, 64); !found || err != nil || age < 3600 {
		t.Fatal("a waiting machine is missing from the tunnel metrics", value, err)
	}
}

func TestReadinessFollowsTheSettingsThatAWaitingMachineServes(t *testing.T) {
	s, c := activeOnchainMachine(t)
	s.params.MachineRollout = "staged"
	s.configs = s.newConfigurationManager()
	template, err := s.loadOnchainTemplate()
	requireNoError(t, err)
	template.TicketFaceValue = "2000"
	writeOnchainTemplate(t, s, template)
	requireNoError(t, s.reconcile(t.Context()))
	reportOnchainReady(t, s, c)
	machines, err := s.observedMachineList(t.Context(), "", true)
	requireNoError(t, err)
	if len(machines) != 1 || machines[0].Update.State != "waiting" || machines[0].ReadinessEvidence.Onchain == nil || machines[0].ReadinessEvidence.Onchain.State != "ready" {
		t.Fatal("a waiting machine that serves is not shown as ready", machines[0].Update, machines[0].ReadinessEvidence.Onchain)
	}
}

// A machine that never served has nothing to protect, whatever the release changes.
func TestUnreadyOnchainMachineTakesTheRelease(t *testing.T) {
	for _, k3s := range []string{"v1.37.2+k3s1", "v1.37.3+k3s1"} {
		t.Run(k3s, func(t *testing.T) {
			s, c := enrolledPinnedMachine(t)
			node := c["node_id"]
			// Its host is verified, so only its Node keeps it from serving.
			reportOnchainPodUnready(t, s, c)
			requireNoError(t, s.reconcile(t.Context()))
			if m := onchainMetadata(t, s, node); m.DrainRequested || m.OnchainActive {
				t.Fatal("fixture", m.DrainRequested, m.OnchainActive)
			}
			buildK3sRelease = k3s
			pinRuntime(s, "2")
			release(t, s, "d")
			reportOnchainPodUnready(t, s, c)
			requireNoError(t, s.reconcile(t.Context()))
			if state := rolloutState(t, s, node); state.WaitingDigest != "" || state.UpdateState() != "updating" {
				t.Fatalf("a machine that never served is %q", state.UpdateState())
			}
		})
	}
}

func reportOnchainPodUnready(t *testing.T, s *Server, c map[string]string) {
	t.Helper()
	node := c["node_id"]
	m := onchainMetadata(t, s, node)
	r := currentReport(t, s, node, machineconfig.Report{NodeID: node, CredentialVersion: 1, Component: "runtime", Generation: m.Generation, ConfigDigest: m.ConfigDigest, K3sVersion: "v1.37.2+k3s1", Reason: "onchain_not_ready", Software: []contract.SoftwareIdentity{receipt("1")}})
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+node+"/status", c["token"], r), 200)
}

func TestPauseFencesAReconciliationInProgress(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	release(t, s, "d")
	store := machineconfig.Store{DB: s.db}
	_, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, []string{node}) })
	requireNoError(t, err)
	lease, err := store.Claim(t.Context(), machineconfig.Machine{NodeID: node, CredentialVersion: 1}, nil, false)
	requireNoError(t, err)
	defer lease.Release(t.Context())
	// It read the admission; the pause comes before it saves the drain.
	_, err = changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.PauseRollout(t.Context(), tx) })
	requireNoError(t, err)
	lease.State.DrainRequested = true
	if err = lease.Save(t.Context()); !errors.Is(err, machineconfig.ErrFenced) {
		t.Fatal("a reconciliation overwrote the pause", err)
	}
	if state := rolloutState(t, s, node); state.UpdateState() != "paused" {
		t.Fatalf("the machine is %q", state.UpdateState())
	}
}

func TestFirstEndpointDoesNotWait(t *testing.T) {
	s, _ := tunnelTestServer(t)
	s.params.MachineRollout = "staged"
	configureTestTunnels(t, s)
	c := enroll(t, s, ownerA, strings.Repeat("9", 64))
	// It fails unless the machine moves from its private address to the public one.
	readyTunnel(t, s, c)
	if state := rolloutState(t, s, c["node_id"]); state.UpdateState() != "current" {
		t.Fatalf("a new machine is %q", state.UpdateState())
	}
}

// Until a pass has gone over the machines, no machine can be admitted.
func TestRolloutIsCheckedByACompletedPass(t *testing.T) {
	s, _ := activeOnchainMachine(t)
	broken := enroll(t, s, ownerA, strings.Repeat("b", 64))
	requireNoError(t, s.reconcile(t.Context()))
	s.params.ConfigReconcileInterval = time.Hour
	// The pass fails before it reads the fleet.
	execSQL(t, s.db, `ALTER TABLE lpcc.enrollments RENAME COLUMN install_dir TO unavailable`)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.Reconcile(ctx) }()
	defer func() { cancel(); <-done }()
	wait := func(what string, reached func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !reached(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for " + what)
			}
		}
	}
	wait("the failed pass", func() bool { return s.configPass.last.Load() != nil })
	time.Sleep(100 * time.Millisecond)
	if s.machineRollout().Checked {
		t.Fatal("a pass that read no machine counts as a comparison")
	}
	execSQL(t, s.db, `ALTER TABLE lpcc.enrollments RENAME COLUMN unavailable TO install_dir`)
	// One machine that always fails does not hold up the others.
	execSQL(t, s.db, `UPDATE lpcc.machine_states SET rollout=jsonb_set(rollout,'{generation}','"broken"') WHERE node_id=$1`, broken["node_id"])
	var partial *machineconfig.PartialError
	if err := s.configs.Reconcile(t.Context()); !errors.As(err, &partial) || partial.Failed != 1 {
		t.Fatal("fixture", err)
	}
	s.reconcileWake <- struct{}{}
	wait("the completed pass", func() bool { return s.machineRollout().Checked })
}

func TestSilentAdmittedMachineCanBePaused(t *testing.T) {
	s, c := pinnedMachine(t)
	node := c["node_id"]
	pinRuntime(s, "2")
	release(t, s, "d")
	reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	admitOnly := func() ([]string, error) {
		return changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.Admit(t.Context(), tx, []string{node}) })
	}
	if nodes, err := admitOnly(); err != nil || len(nodes) != 1 {
		t.Fatal("admit", nodes, err)
	}
	execSQL(t, s.db, `UPDATE lpcc.machine_reports SET received_at=now()-interval '1 hour',report=jsonb_set(report,'{observed_at}',to_jsonb(now()-interval '1 hour')),observation=NULL WHERE node_id=$1`, node)
	requireNoError(t, s.reconcile(t.Context()))
	expect := func(want string) {
		t.Helper()
		if state := rolloutState(t, s, node); state.UpdateState() != want || state.RolloutReason != "lifecycle_observation_failed" || state.DrainRequested {
			t.Fatalf("the machine is %q (%s), want %q", state.UpdateState(), state.RolloutReason, want)
		}
	}
	expect("admitted")
	if nodes, err := admitOnly(); err != nil || len(nodes) != 0 {
		t.Fatal("admitted a machine twice", nodes, err)
	}
	if nodes, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.PauseRollout(t.Context(), tx) }); err != nil || len(nodes) != 1 {
		t.Fatal("pause", nodes, err)
	}
	expect("paused")
	if _, err := admitOnly(); !errors.Is(err, machineconfig.ErrRolloutPaused) {
		t.Fatal("a paused silent machine does not hold the rollout", err)
	}
	if nodes, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return s.configs.ResumeRollout(t.Context(), tx) }); err != nil || len(nodes) != 1 {
		t.Fatal("resume", nodes, err)
	}
	expect("admitted")
	reportOnchainPodReady(t, s, c, "node-pod", "a", receipt("1"))
	requireNoError(t, s.reconcile(t.Context()))
	if !rolloutState(t, s, node).DrainRequested {
		t.Fatal("an admitted machine did not start when it reported again")
	}
}

// A machine whose first host update is not verified yet has work to finish.
func TestMachineThatStillInstallsTakesTheRelease(t *testing.T) {
	k3s, image, digest := buildK3sRelease, buildK3sUpgradeImage, buildRuntimeDigest
	t.Cleanup(func() { buildK3sRelease, buildK3sUpgradeImage, buildRuntimeDigest = k3s, image, digest })
	buildK3sRelease, buildK3sUpgradeImage = "v1.37.2+k3s1", "rancher/k3s-upgrade@sha256:"+strings.Repeat("9", 64)
	s := newTestServer(t)
	pinRuntime(s, "1")
	s.params.MachineRollout = "staged"
	s.configs = s.newConfigurationManager()
	c := enroll(t, s, ownerA, strings.Repeat("a", 64))
	report := func() {
		t.Helper()
		m, _ := publishedMachineConfiguration(t, s, c["node_id"])
		r := currentReport(t, s, c["node_id"], machineconfig.Report{NodeID: c["node_id"], CredentialVersion: 1, Component: "runtime", Generation: m.Generation, ConfigDigest: m.ConfigDigest, K3sVersion: "v1.37.2+k3s1", Ready: true, Reason: "ready"})
		requireStatus(t, request(t, s, "POST", "/v1/nodes/"+c["node_id"]+"/status", c["token"], r), 200)
		requireNoError(t, s.reconcile(t.Context()))
	}
	report()
	if m, _ := publishedMachineConfiguration(t, s, c["node_id"]); !m.DrainRequested || m.DrainTarget != "" {
		t.Fatal("fixture", m.DrainRequested, m.DrainTarget)
	}
	pinRuntime(s, "2")
	release(t, s, "d")
	report()
	if state := rolloutState(t, s, c["node_id"]); state.WaitingDigest != "" || !state.DrainRequested {
		t.Fatalf("a machine that still installs is %q", state.UpdateState())
	}
}

// A release that changes nothing for a machine keeps the admission to what it
// waits for, and a pause outlives any release.
func TestAdmissionAndPauseAcrossReleases(t *testing.T) {
	s, c := activeOnchainMachine(t)
	node := c["node_id"]
	change := func(action func(*machineconfig.Manager, context.Context, *sql.Tx) ([]string, error)) {
		t.Helper()
		if nodes, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return action(s.configs, t.Context(), tx) }); err != nil || len(nodes) != 1 {
			t.Fatal(nodes, err)
		}
	}
	admitOnly := func(m *machineconfig.Manager, ctx context.Context, tx *sql.Tx) ([]string, error) {
		return m.Admit(ctx, tx, []string{node})
	}
	expect := func(want string) {
		t.Helper()
		if state := rolloutState(t, s, node); state.UpdateState() != want {
			t.Fatalf("the machine is %q, want %q", state.UpdateState(), want)
		}
	}
	release(t, s, "d")
	change(admitOnly)
	change((*machineconfig.Manager).PauseRollout)
	release(t, s, "d")
	expect("paused")
	release(t, s, "e")
	expect("paused")
	if _, err := changeRollout(t, s, func(tx *sql.Tx) ([]string, error) { return admitOnly(s.configs, t.Context(), tx) }); !errors.Is(err, machineconfig.ErrRolloutPaused) {
		t.Fatal("a newer release ended the pause", err)
	}
	// The admission was for the release before.
	change((*machineconfig.Manager).ResumeRollout)
	expect("waiting")
	requireNoError(t, s.reconcile(t.Context()))
	expect("waiting")

	change(admitOnly)
	change((*machineconfig.Manager).PauseRollout)
	change((*machineconfig.Manager).ResumeRollout)
	expect("admitted")
	// The same workload, as in a release for the console only.
	release(t, s, "e")
	expect("updating")
}
