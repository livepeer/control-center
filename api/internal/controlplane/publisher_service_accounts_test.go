package controlplane

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

const serviceCatalog = testPublisherCatalogs + "/acme"

func addPublisherService(t *testing.T, s *Server, session, name string, canRetire bool) (publisherServiceAccount, publisherServiceCredential) {
	t.Helper()
	w := request(t, s, "POST", serviceCatalog+"/service-accounts", session, map[string]any{"name": name, "can_retire": canRetire})
	requireStatus(t, w, 201)
	var result struct {
		Account    publisherServiceAccount    `json:"service_account"`
		Credential publisherServiceCredential `json:"credential"`
	}
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	if result.Credential.Token == "" || result.Account.ID == "" || result.Credential.ID == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("credential was not issued with its identifiers and no-store")
	}
	return result.Account, result.Credential
}

func TestPublisherServiceAccountLifecycle(t *testing.T) {
	s := newTestServer(t)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-b", map[string]string{"slug": "other"}), 201)
	account, key := addPublisherService(t, s, "session-a", "release", false)
	accounts := serviceCatalog + "/service-accounts"
	apps := serviceCatalog + "/apps"
	body := map[string]string{"source_toml": publisherFixture(t, "music", "play")}
	listed := request(t, s, "GET", accounts, "session-a", nil)
	requireStatus(t, listed, 200)
	if !strings.Contains(listed.Body.String(), key.ID) || strings.Contains(listed.Body.String(), key.Token) {
		t.Fatal("account listing did not expose credential metadata without its token")
	}
	requireStatus(t, request(t, s, "GET", accounts+"?after_id="+account.ID, "session-a", nil), 200)
	requireStatus(t, request(t, s, "GET", accounts, "session-b", nil), 403)
	for _, route := range []string{accounts, serviceCatalog + "/members", "/api/admin/apps", "/api/machines"} {
		requireStatus(t, request(t, s, "GET", route, key.Token, nil), 401)
	}
	requireStatus(t, request(t, s, "POST", serviceCatalog+"/invitations", key.Token, nil), 401)
	requireStatus(t, request(t, s, "GET", testPublisherCatalogs+"/other/apps", key.Token, nil), 403)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs+"/other/apps", key.Token, body), 403)
	requireStatus(t, request(t, s, "GET", apps, publisherTokenPrefix+key.ID+"."+strings.Repeat("A", 43), nil), 401)
	requireStatus(t, request(t, s, "POST", apps+"/validate", key.Token, body), 200)
	first := readPublished(t, request(t, s, "POST", apps, key.Token, body), 201)
	requireStatus(t, request(t, s, "GET", apps+"/music", key.Token, nil), 200)
	if first.PublishedBy != "" || count(t, s, `SELECT count(*) FROM lpcc.app_revisions r JOIN lpcc.admin_audit_events e
	 ON e.target_id=r.revision_id::text WHERE r.revision_id=$1 AND r.published_by=$2 AND r.published_by_kind='service_account'
	 AND e.actor_id=$2::text AND e.actor_kind='service_account' AND e.action='app.create'`, first.RevisionID, account.ID) != 1 {
		t.Fatal("publication lost service-account attribution or exposed its ID")
	}

	body["source_toml"] = strings.Replace(body["source_toml"], `app_version = "1"`, `app_version = "2"`, 1)
	body["expected_head_revision_id"] = first.RevisionID
	revisions := apps + "/music/revisions"
	next := readPublished(t, request(t, s, "POST", revisions, key.Token, body), 201)
	body["source_toml"] = strings.Replace(body["source_toml"], `app_version = "2"`, `app_version = "3"`, 1)
	requireCode(t, request(t, s, "POST", revisions, key.Token, body), 409, "stale_head")
	retirement := revisions + "/" + next.RevisionID + "/retire"
	requireStatus(t, request(t, s, "POST", retirement, key.Token, map[string]int{"expected_state_version": 1}), 403)
	cleanup, cleanupKey := addPublisherService(t, s, "session-a", "cleanup", true)
	requireStatus(t, request(t, s, "POST", retirement, cleanupKey.Token, map[string]int{"expected_state_version": 1}), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.app_revision_state WHERE revision_id=$1 AND retired_by_kind='service_account'
	 AND retired_by=$2`, next.RevisionID, cleanup.ID) != 1 {
		t.Fatal("retirement lost service-account attribution")
	}

	credentials := accounts + "/" + account.ID + "/credentials"
	rotated := request(t, s, "POST", credentials, "session-a", nil)
	requireStatus(t, rotated, 201)
	var fresh publisherServiceCredential
	requireNoError(t, json.Unmarshal(rotated.Body.Bytes(), &fresh))
	if count(t, s, `SELECT count(*) FROM lpcc.publisher_service_credentials
	 WHERE credential_id=$1 AND expires_at BETWEEN clock_timestamp() AND clock_timestamp()+interval '1 hour'`, key.ID) != 1 {
		t.Fatal("rotation did not shorten the old credential's lifetime")
	}
	requireStatus(t, request(t, s, "GET", apps, key.Token, nil), 200)
	requireStatus(t, request(t, s, "GET", apps, fresh.Token, nil), 200)
	requireStatus(t, request(t, s, "DELETE", credentials+"/"+key.ID, "session-a", nil), 204)
	requireStatus(t, request(t, s, "GET", apps, key.Token, nil), 401)
	requireStatus(t, request(t, s, "GET", apps, fresh.Token, nil), 200)
	requireStatus(t, request(t, s, "DELETE", accounts+"/"+account.ID, "session-a", nil), 204)
	requireStatus(t, request(t, s, "GET", apps, fresh.Token, nil), 401)
	requireStatus(t, request(t, s, "POST", credentials, "session-a", nil), 409)
}

func TestPublisherServiceAccountStewardship(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
	account, credential := addPublisherService(t, s, "session-a", "release", false)
	accounts := serviceCatalog + "/service-accounts"
	execSQL(t, s.db, `UPDATE auth.users SET banned_until=now()+interval '1 day' WHERE id=$1`, ownerA)
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", credential.Token, nil), 403)
	requireStatus(t, request(t, s, "POST", accounts, "session-a", map[string]string{"name": "banned"}), 403)
	requireStatus(t, request(t, s, "POST", accounts+"/"+account.ID+"/credentials", "session-a", nil), 403)
	execSQL(t, s.db, `UPDATE auth.users SET is_anonymous=true,banned_until=now()-interval '1 day' WHERE id=$1`, ownerA)
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", credential.Token, nil), 403)
	execSQL(t, s.db, `UPDATE auth.users SET is_anonymous=false WHERE id=$1`, ownerA)
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", credential.Token, nil), 200)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-b", publisherInvite(t, s, serviceCatalog, "session-a")), 200)
	publish := func(name string) *httptest.ResponseRecorder {
		return request(t, s, "POST", serviceCatalog+"/apps", credential.Token,
			map[string]string{"source_toml": publisherFixture(t, name, name)})
	}
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerA)
	requireStatus(t, publish("music"), 201) // B still qualifies while A remains on the team.
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerA, orchA)
	requireStatus(t, request(t, s, "DELETE", serviceCatalog+"/members/"+ownerA, "session-a", nil), 204)
	requireStatus(t, publish("video"), 201)
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerB)
	requireCode(t, publish("audio"), 403, "publisher_orchestrator_required") // A is no longer on the team.
	execSQL(t, s.db, `UPDATE auth.users SET banned_until=now()+interval '1 day' WHERE id=$1`, ownerB)
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", credential.Token, nil), 403)
	requireStatus(t, request(t, s, "POST", "/api/admin/publisher/catalogs/acme/recover", "session-a",
		map[string]string{"email": "a@example.invalid"}), 204)
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", credential.Token, nil), 401)
}

func TestPublisherServiceAccountRechecksQueuedPublication(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		code  string
	}{
		{"revoked", `UPDATE lpcc.publisher_service_credentials SET revoked_at=clock_timestamp()`, "publisher_access_required"},
		{"expired", `UPDATE lpcc.publisher_service_credentials SET expires_at=clock_timestamp()`, "publisher_access_required"},
		{"disabled", `UPDATE lpcc.publisher_service_accounts SET disabled_at=clock_timestamp()`, "publisher_access_required"},
		{"ineligible", `UPDATE lpcc.orchestrators SET retirement_requested_at=now(),retirement_requested_by=claimed_by_user_id,
		 retirement_mode='graceful',retirement_reason='test',retirement_machine_count=0`, "publisher_orchestrator_required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
			_, credential := addPublisherService(t, s, "session-a", "release", false)
			tx, err := s.policyTx(t.Context())
			requireNoError(t, err)
			defer tx.Rollback()
			body := map[string]string{"source_toml": publisherFixture(t, "music", "play")}
			written := make(chan *httptest.ResponseRecorder, 1)
			go func() { written <- request(t, s, "POST", serviceCatalog+"/apps", credential.Token, body) }()
			waitForPolicyWaiters(t, s, 1)
			_, err = tx.Exec(tc.query)
			requireNoError(t, err)
			requireNoError(t, tx.Commit())
			requireCode(t, <-written, 403, tc.code)
			if count(t, s, `SELECT count(*) FROM lpcc.app_revisions`) != 0 {
				t.Fatal("queued publication wrote a revision")
			}
		})
	}
}

func TestPublisherServiceCredentialExpiresDuringEligibilityCheck(t *testing.T) {
	s := newTestServer(t)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
	_, credential := addPublisherService(t, s, "session-a", "release", false)
	blocker, err := s.db.BeginTx(t.Context(), nil)
	requireNoError(t, err)
	defer blocker.Rollback()
	_, err = blocker.Exec(`SELECT address FROM lpcc.orchestrators WHERE address=$1 FOR UPDATE`, orchA)
	requireNoError(t, err)
	body := map[string]string{"source_toml": publisherFixture(t, "music", "play")}
	written := make(chan *httptest.ResponseRecorder, 1)
	go func() { written <- request(t, s, "POST", serviceCatalog+"/apps", credential.Token, body) }()
	waitForStateLock(t, s, "%SELECT o.address FROM lpcc.publisher_catalogs%", 1)
	_, err = blocker.Exec(`UPDATE lpcc.publisher_service_credentials SET expires_at=clock_timestamp() WHERE credential_id=$1`, credential.ID)
	requireNoError(t, err)
	requireNoError(t, blocker.Commit())
	requireCode(t, <-written, 403, "publisher_access_required")
	if count(t, s, `SELECT count(*) FROM lpcc.app_revisions`) != 0 {
		t.Fatal("an expired credential wrote a revision after authorization waited")
	}
}

func TestPublisherServiceCredentialRotationLimit(t *testing.T) {
	s := newTestServer(t)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
	account, first := addPublisherService(t, s, "session-a", "release", false)
	credentials := serviceCatalog + "/service-accounts/" + account.ID + "/credentials"
	rotations := make(chan *httptest.ResponseRecorder, 3)
	for range 3 {
		go func() { rotations <- request(t, s, "POST", credentials, "session-a", nil) }()
	}
	rejected := 0
	for range 3 {
		w := <-rotations
		if w.Code == 409 {
			rejected++
			requireCode(t, w, 409, "publisher_credential_limit")
		} else {
			requireStatus(t, w, 201)
		}
	}
	if rejected != 1 {
		t.Fatalf("expected one rotation to reach the limit, got %d", rejected)
	}
	requireStatus(t, request(t, s, "GET", serviceCatalog+"/apps", first.Token, nil), 200)
	requireStatus(t, request(t, s, "DELETE", credentials+"/"+first.ID, "session-a", nil), 204)
	requireStatus(t, request(t, s, "POST", credentials, "session-a", nil), 201)

	execSQL(t, s.db, `UPDATE lpcc.publisher_service_credentials SET expires_at=clock_timestamp()
	 WHERE credential_id=(SELECT credential_id FROM lpcc.publisher_service_credentials
	 WHERE account_id=$1 AND revoked_at IS NULL ORDER BY expires_at,credential_id LIMIT 1)`, account.ID)
	requireStatus(t, request(t, s, "POST", credentials, "session-a", nil), 201)
}
