package controlplane

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"uuid"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"
)

const blocklistAPI = "/api/admin/orchestrators/blocklist"

func unblockBody(t *testing.T, s *Server, address, reason string) map[string]string {
	t.Helper()
	var id string
	requireNoError(t, s.db.QueryRow(activeOrchestratorBlock, address).Scan(&id))
	return map[string]string{"block_id": id, "reason": reason}
}

func TestOrchestratorBlockRetiresFleet(t *testing.T) {
	s, provider := tunnelTestServer(t)
	adminA(t, s)
	fingerprint := strings.Repeat("b", 64)
	machine := enroll(t, s, ownerB, fingerprint)
	readyTunnel(t, s, machine)
	unrelated := enroll(t, s, ownerA, strings.Repeat("a", 64))
	grant, _, err := s.params.signEnrollment(ownerB, orchB, s.currentTime())
	requireNoError(t, err)
	invite := invitation(t, s, "session-b", orchB)
	path := blocklistAPI + "/" + orchB
	reason := map[string]string{"reason": "Incident response"}
	for _, method := range []string{"PUT", "DELETE"} {
		requireStatus(t, request(t, s, method, path, "session-b", reason), 403)
	}
	requireStatus(t, request(t, s, "GET", blocklistAPI, "session-b", nil), 403)
	requireStatus(t, request(t, s, "PUT", path, "session-a", reason), 204)

	active := request(t, s, "GET", "/api/orchestrators", "session-b", nil)
	requireStatus(t, active, 200)
	if strings.Contains(active.Body.String(), orchB) || count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, unrelated["node_id"]) != 1 {
		t.Fatal("block did not remove only the targeted workspace and machines")
	}
	requireStatus(t, request(t, s, "POST", "/api/bootstrap-token", "session-b", map[string]string{"orchestrator_address": orchB}), 403)
	for _, f := range []string{fingerprint, strings.Repeat("c", 64)} {
		requireStatus(t, request(t, s, "POST", "/v1/nodes/register", grant, registrationBody(ownerB, f, grant)), 403)
	}
	requireStatus(t, request(t, s, "POST", "/v1/nodes/"+machine["node_id"]+"/credentials/refresh", grant, map[string]any{
		"fingerprint": fingerprint, "install_dir": "/opt/livepeer", "operation_id": uuid.New().String(), "expected_credential_version": 1, "management_proof": machine["token"],
	}), 403)
	requireStatus(t, request(t, s, "POST", "/api/orchestrator-invitations/accept", "session-a", map[string]string{"token": invite}), 403)
	driveTunnels(t, s)
	config := request(t, s, "GET", "/v1/nodes/"+machine["node_id"]+"/config", machine["token"], nil)
	requireStatus(t, config, 200)
	if config.Header().Get("X-Livepeer-Terminal") != "true" {
		t.Fatal("blocked machine did not receive terminal configuration")
	}
	if len(provider.resources) != 0 {
		t.Fatal("blocked machine's tunnel was not cleaned up")
	}

	history := request(t, s, "GET", "/api/admin/orchestrators", "session-a", nil)
	requireStatus(t, history, 200)
	requireStatus(t, request(t, s, "DELETE", path, "session-a", unblockBody(t, s, orchB, "Incident resolved")), 204)
	requireStatus(t, request(t, s, "POST", "/api/orchestrators", "session-b", map[string]string{"address": orchB}), 409)
	requireStatus(t, request(t, s, "POST", "/v1/nodes/register", grant, registrationBody(ownerB, fingerprint, grant)), 403)
	requireStatus(t, request(t, s, "POST", "/api/admin/administrators", "session-a", map[string]string{"email": "b@example.invalid"}), 201)
	requireStatus(t, request(t, s, "PUT", path, "session-b", map[string]string{"reason": "Another block"}), 204)
	reblocked := request(t, s, "GET", "/api/admin/orchestrators", "session-a", nil)
	requireStatus(t, reblocked, 200)
	if reblocked.Body.String() != history.Body.String() ||
		count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire' AND target_id=$1 AND outcome='success'`, orchB) != 1 {
		t.Fatal("reblocking rewrote the original immediate retirement")
	}
}

func TestOrchestratorBlockUnclaimedAddress(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	address := "0x" + strings.Repeat("ab", 20)
	path := blocklistAPI + "/" + address
	for _, method := range []string{"PUT", "DELETE"} {
		requireStatus(t, request(t, s, method, path, "session-a", map[string]string{"reason": "  "}), 400)
	}
	requireStatus(t, request(t, s, "PUT", blocklistAPI+"/0x"+strings.Repeat("AB", 20), "session-a", map[string]string{"reason": "  Initial block  "}), 204)
	requireStatus(t, request(t, s, "PUT", path, "session-a", map[string]string{"reason": "Duplicate block"}), 204)
	w := request(t, s, "GET", blocklistAPI, "session-a", nil)
	requireStatus(t, w, 200)
	var inventory struct{ Blocks []orchestratorBlock }
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &inventory))
	if len(inventory.Blocks) != 1 || inventory.Blocks[0].BlockID == "" || inventory.Blocks[0].Address != address || inventory.Blocks[0].Reason != "Initial block" ||
		inventory.Blocks[0].BlockedBy != ownerA || inventory.Blocks[0].BlockedByEmail != "a@example.invalid" || inventory.Blocks[0].BlockedAt.IsZero() {
		t.Fatal(w.Body.String())
	}
	for _, id := range []string{"", "0", "bad"} {
		requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]string{"block_id": id, "reason": "Review complete"}), 400)
	}
	for _, reason := range []string{strings.Repeat("界", 501), "invalid\x00reason"} {
		requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]string{"block_id": inventory.Blocks[0].BlockID, "reason": reason}), 400)
	}
	claim := map[string]string{"address": address}
	requireStatus(t, request(t, s, "POST", "/api/orchestrators", "session-b", claim), 403)
	requireStatus(t, request(t, s, "DELETE", path, "session-a", map[string]string{"block_id": inventory.Blocks[0].BlockID, "reason": "Initial unblock"}), 204)
	retry := map[string]string{"block_id": inventory.Blocks[0].BlockID, "reason": "Duplicate unblock"}
	requireStatus(t, request(t, s, "DELETE", path, "session-a", retry), 204)
	w = request(t, s, "GET", blocklistAPI, "session-a", nil)
	requireStatus(t, w, 200)
	if strings.Contains(w.Body.String(), address) || count(t, s, `SELECT count(*) FROM lpcc.orchestrator_blocks WHERE address=$1
 AND blocked_by=$2 AND unblocked_by=$2 AND unblocked_at>=blocked_at AND block_reason='Initial block' AND unblock_reason='Initial unblock'`, address, ownerA) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE target_id=$1 AND outcome='success'`, address) != 2 {
		t.Fatal("block lifecycle or audit did not survive retries")
	}
	requireStatus(t, request(t, s, "PUT", path, "session-a", map[string]string{"reason": strings.Repeat("界", 500)}), 204)
	requireStatus(t, request(t, s, "DELETE", path, "session-a", retry), 409)
	requireStatus(t, request(t, s, "POST", "/api/orchestrators", "session-b", claim), 403)
	requireStatus(t, request(t, s, "DELETE", path, "session-a", unblockBody(t, s, address, "Remove new block")), 204)
	requireStatus(t, request(t, s, "POST", "/api/orchestrators", "session-b", claim), 201)
	if err := rollbackMigrationsThrough(t.Context(), s.db, 15); err == nil || !strings.Contains(err.Error(), "orchestrator blocklist records must be retained") {
		t.Fatalf("expected rollback protection for unblocked records, got %v", err)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.orchestrator_blocks WHERE address=$1 AND unblocked_at IS NOT NULL`, address) != 2 {
		t.Fatal("refused rollback lost block history")
	}
}

func TestOrchestratorBlockRejectsOnchainProof(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	s.params.Mode = "onchain"
	checks := 0
	s.activeCheck = func(context.Context, string) (bool, error) { checks++; return true, nil }
	key, err := crypto.GenerateKey()
	requireNoError(t, err)
	address := strings.ToLower(crypto.PubkeyToAddress(key.PublicKey).Hex())
	challenge := map[string]string{"address": address}
	w := request(t, s, "POST", "/api/orchestrators/challenge", "session-b", challenge)
	requireStatus(t, w, 200)
	var issued map[string]string
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &issued))
	sig, err := crypto.Sign(accounts.TextHash([]byte(issued["challenge"])), key)
	requireNoError(t, err)
	s.activeCheck = func(context.Context, string) (bool, error) {
		requireStatus(t, request(t, s, "PUT", blocklistAPI+"/"+address, "session-a", map[string]string{"reason": "Blocked proof"}), 204)
		return true, nil
	}
	requireStatus(t, request(t, s, "POST", "/api/orchestrators/challenge", "session-b", challenge), 403)
	s.activeCheck = func(context.Context, string) (bool, error) { checks++; return true, nil }
	requireStatus(t, request(t, s, "POST", "/api/orchestrators/challenge", "session-b", challenge), 403)
	w = request(t, s, "POST", "/api/orchestrators", "session-b", map[string]string{"challenge": issued["challenge"], "signature": "0x" + hex.EncodeToString(sig)})
	requireStatus(t, w, 403)
	if !strings.Contains(w.Body.String(), `"code":"orchestrator_blocked"`) {
		t.Fatal(w.Body.String())
	}
	if checks != 1 {
		t.Fatal("blocked challenge or claim reached the chain activity check")
	}
}

func TestOrchestratorBlockCompletesGracefulRetirement(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	machine := enroll(t, s, ownerB, strings.Repeat("b", 64))
	requireStatus(t, request(t, s, "GET", "/v1/nodes/"+machine["node_id"]+"/config", machine["token"], nil), 200)
	retire := "/api/orchestrators/" + orchB + "/retirement"
	assertRetirement(t, request(t, s, "POST", retire, "session-b", map[string]string{"mode": "graceful"}), "retiring", 1, 1)
	path := blocklistAPI + "/" + orchB
	reason := map[string]string{"reason": "Force removal"}
	requireStatus(t, request(t, s, "PUT", path, "session-a", reason), 204)
	assertRetirement(t, request(t, s, "POST", retire, "session-b", map[string]string{"mode": "graceful"}), "retired", 1, 0)
	requireStatus(t, request(t, s, "DELETE", path, "session-a", unblockBody(t, s, orchB, "Review complete")), 204)
	requireStatus(t, request(t, s, "PUT", path, "session-a", map[string]string{"reason": "Later block"}), 204)
	if count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1 AND retirement_mode='graceful' AND retirement_forced_by=$2 AND retirement_force_reason='Force removal'`, orchB, ownerA) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire.force' AND target_id=$1`, orchB) != 1 {
		t.Fatal("blocking an already retired workspace changed retirement history")
	}
}

func TestOrchestratorBlockRollsBackWithAudit(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	machine := enroll(t, s, ownerB, strings.Repeat("b", 64))
	execSQL(t, s.db, `ALTER TABLE lpcc.admin_audit_events ADD CHECK (action<>'orchestrator.block' OR outcome<>'success')`)
	requireStatus(t, request(t, s, "PUT", blocklistAPI+"/"+orchB, "session-a", map[string]string{"reason": "Test rollback"}), 503)
	if count(t, s, `SELECT count(*) FROM lpcc.orchestrator_blocks`) != 0 ||
		count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE action='orchestrator.retire' AND target_id=$1`, orchB) != 0 ||
		count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1 AND retirement_requested_at IS NULL`, orchB) != 1 ||
		count(t, s, `SELECT count(*) FROM lpcc.machines WHERE node_id=$1`, machine["node_id"]) != 1 {
		t.Fatal("failed block audit committed part of the operation")
	}
}

func TestOrchestratorBlockRechecksAdministrator(t *testing.T) {
	s := newTestServer(t)
	id := adminA(t, s)
	tx, err := s.policyTx(t.Context())
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE lpcc.administrator_grants SET revoked_at=now(),revision=revision+1 WHERE grant_id=$1`, id)
	requireNoError(t, err)
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		result <- request(t, s, "PUT", blocklistAPI+"/"+orchB, "session-a", map[string]string{"reason": "Queued block"})
	}()
	waitForPolicyWaiters(t, s, 1)
	requireNoError(t, tx.Commit())
	requireStatus(t, <-result, 403)
	requireStatus(t, request(t, s, "GET", blocklistAPI, "session-a", nil), 403)
	if count(t, s, `SELECT count(*) FROM lpcc.orchestrator_blocks`) != 0 {
		t.Fatal("revoked administrator applied the block")
	}
}

func TestOrchestratorBlockSerializesWithClaims(t *testing.T) {
	for _, claimFirst := range []bool{false, true} {
		name := "block first"
		if claimFirst {
			name = "claim first"
		}
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			var database string
			requireNoError(t, s.db.QueryRow(`SELECT current_database()`).Scan(&database))
			execSQL(t, s.db, fmt.Sprintf(`ALTER DATABASE %q SET default_transaction_isolation='repeatable read'`, database))
			s.db.SetMaxIdleConns(0)
			address := "0x" + strings.Repeat("c", 40)
			tx, err := s.db.Begin()
			requireNoError(t, err)
			defer tx.Rollback()
			requireNoError(t, lockMembershipWriters(t.Context(), tx, address))
			claimResult := make(chan *httptest.ResponseRecorder, 1)
			blockResult := make(chan *httptest.ResponseRecorder, 1)
			claim := func() {
				claimResult <- request(t, s, "POST", "/api/orchestrators", "session-b", map[string]string{"address": address})
			}
			block := func() {
				blockResult <- request(t, s, "PUT", blocklistAPI+"/"+address, "session-a", map[string]string{"reason": "Concurrent claim"})
			}
			if claimFirst {
				go claim()
			} else {
				go block()
			}
			waitForStateLock(t, s, "%hashtextextended%17241%", 1)
			if claimFirst {
				go block()
			} else {
				go claim()
			}
			waitForStateLock(t, s, "%hashtextextended%17241%", 2)
			requireNoError(t, tx.Commit())
			requireStatus(t, <-blockResult, 204)
			if claimFirst {
				requireStatus(t, <-claimResult, 201)
				if count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1 AND retirement_mode='immediate'`, address) != 1 {
					t.Fatal("claim committed first and was not retired")
				}
			} else {
				requireStatus(t, <-claimResult, 403)
				if count(t, s, `SELECT count(*) FROM lpcc.orchestrators WHERE address=$1`, address) != 0 {
					t.Fatal("block committed first but a workspace was created")
				}
			}
		})
	}
}

func TestOrchestratorBlockSerializesWithRegistration(t *testing.T) {
	for _, registerFirst := range []bool{false, true} {
		name := "block first"
		if registerFirst {
			name = "register first"
		}
		t.Run(name, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			grant, _, err := s.params.signEnrollment(ownerB, orchB, s.currentTime())
			requireNoError(t, err)
			tx, err := s.db.Begin()
			requireNoError(t, err)
			defer tx.Rollback()
			if registerFirst {
				claims, err := s.params.enrollmentGrant(grant, s.currentTime(), false)
				requireNoError(t, err)
				requireNoError(t, lockEnrollmentGrant(t.Context(), tx, claims.ID))
			} else {
				machine := enroll(t, s, ownerB, strings.Repeat("a", 64))
				_, err := tx.Exec(`SELECT 1 FROM lpcc.machines WHERE node_id=$1 FOR UPDATE`, machine["node_id"])
				requireNoError(t, err)
			}
			registered := make(chan *httptest.ResponseRecorder, 1)
			blocked := make(chan *httptest.ResponseRecorder, 1)
			register := func() {
				registered <- request(t, s, "POST", "/v1/nodes/register", grant, registrationBody(ownerB, strings.Repeat("b", 64), grant))
			}
			block := func() {
				blocked <- request(t, s, "PUT", blocklistAPI+"/"+orchB, "session-a", map[string]string{"reason": "Concurrent registration"})
			}
			if registerFirst {
				go register()
			} else {
				go block()
			}
			waitForStateLock(t, s, "%", 1)
			if registerFirst {
				go block()
			} else {
				go register()
			}
			waitForStateLock(t, s, "%", 2)
			requireNoError(t, tx.Commit())
			requireStatus(t, <-blocked, 204)
			if registerFirst {
				requireStatus(t, <-registered, 200)
			} else {
				requireStatus(t, <-registered, 403)
			}
			if count(t, s, `SELECT count(*) FROM lpcc.machines WHERE orchestrator_address=$1`, orchB) != 0 ||
				count(t, s, `SELECT count(*) FROM lpcc.enrollments WHERE orchestrator_address=$1 AND retired_at IS NOT NULL`, orchB) != 1 {
				t.Fatal("block left an active enrollment or skipped retirement")
			}
		})
	}
}
