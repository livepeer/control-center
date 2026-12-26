package controlplane

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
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
	requireNoError(t, s.reconcile(t.Context()))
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
	if !strings.Contains(s.tunnels.Metrics(t.Context()), "control") {
		t.Fatal("no tunnel metrics")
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
