package controlplane

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const publisherInviteAccept = "/api/publisher-invitations/accept"

func publisherInvite(t *testing.T, s *Server, catalogPath, session string) map[string]string {
	t.Helper()
	res := request(t, s, "POST", catalogPath+"/invitations", session, nil)
	requireStatus(t, res, 200)
	var invite map[string]string
	requireNoError(t, json.Unmarshal(res.Body.Bytes(), &invite))
	return map[string]string{"token": invite["token"]}
}

func TestPublisherMembershipLifecycle(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	const catalog = testPublisherCatalogs + "/acme"
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "Acme"}), 201)
	requireStatus(t, request(t, s, "DELETE", catalog+"/members/"+ownerA, "session-a", nil), 409)
	requireStatus(t, request(t, s, "GET", catalog+"/members", "session-b", nil), 403)
	token := publisherInvite(t, s, catalog, "session-a")
	unused := publisherInvite(t, s, catalog, "session-a")

	preview := request(t, s, "POST", "/api/publisher-invitations/preview", "session-b", token)
	requireStatus(t, preview, 200)
	if !strings.Contains(preview.Body.String(), `"slug":"acme"`) {
		t.Fatal(preview.Body.String())
	}
	requireStatus(t, request(t, s, "POST", "/api/orchestrator-invitations/accept", "session-b", token), 400)
	orchToken := invitation(t, s, "session-a", orchA)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-b", map[string]string{"token": orchToken}), 400)

	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerB)
	denied := request(t, s, "POST", publisherInviteAccept, "session-b", token)
	requireStatus(t, denied, 403)
	if !strings.Contains(denied.Body.String(), "publisher_orchestrator_required") {
		t.Fatal(denied.Body.String())
	}
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerB, orchB)

	accepted := make(chan int, 2)
	for range 2 {
		go func() { accepted <- request(t, s, "POST", publisherInviteAccept, "session-b", token).Code }()
	}
	first, second := <-accepted, <-accepted
	if (first != 200 || second != 409) && (first != 409 || second != 200) {
		t.Fatalf("concurrent acceptance returned %d and %d", first, second)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.publisher_invitation_acceptances`) != 1 {
		t.Fatal("acceptance must be recorded once")
	}
	list := request(t, s, "GET", testPublisherCatalogs, "session-b", nil)
	requireStatus(t, list, 200)
	if !strings.Contains(list.Body.String(), `"slug":"acme"`) {
		t.Fatal(list.Body.String())
	}
	members := request(t, s, "GET", catalog+"/members", "session-b", nil)
	requireStatus(t, members, 200)
	if !strings.Contains(members.Body.String(), "a@example.invalid") || !strings.Contains(members.Body.String(), "b@example.invalid") {
		t.Fatal(members.Body.String())
	}
	requireStatus(t, request(t, s, "GET", "/api/orchestrators/"+orchA+"/members", "session-b", nil), 403)
	requireStatus(t, request(t, s, "GET", "/api/operator/apps?orchestrator_address="+orchA, "session-b", nil), 403)
	_ = publisherInvite(t, s, catalog, "session-b")

	apps := catalog + "/apps"
	source := map[string]string{"source_toml": publisherFixture(t, "Music", "Music")}
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerB)
	denied = request(t, s, "POST", apps, "session-b", source)
	requireStatus(t, denied, 403)
	if !strings.Contains(denied.Body.String(), "publisher_orchestrator_required") {
		t.Fatal(denied.Body.String())
	}
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerB, orchB)
	published := readPublished(t, request(t, s, "POST", apps, "session-b", source), 201)
	revisionPath := apps + "/music/revisions/" + published.RevisionID
	retired := request(t, s, "POST", revisionPath+"/retire", "session-a", map[string]int{"expected_state_version": 1})
	requireStatus(t, retired, 200)
	history := request(t, s, "GET", apps+"/music", "session-b", nil)
	requireStatus(t, history, 200)
	for _, body := range []string{retired.Body.String(), history.Body.String()} {
		if strings.Contains(body, `"published_by"`) || strings.Contains(body, `"retired_by"`) {
			t.Fatal(body)
		}
	}
	if published.Publisher != "acme" || !strings.Contains(retired.Body.String(), `"version":2`) {
		t.Fatal(retired.Body.String())
	}
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE target_id=$1
	 AND ((action='app.create' AND actor_id=$2) OR (action='app.retire' AND actor_id=$3))`, published.RevisionID, ownerB, ownerA) != 2 {
		t.Fatal("publication and retirement must retain their audit actors")
	}

	requireStatus(t, request(t, s, "DELETE", catalog+"/members/"+ownerB, "session-a", nil), 204)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-b", token), 409)
	requireStatus(t, request(t, s, "GET", revisionPath, "session-b", nil), 403)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-b", unused), 200)
	fromRemovedMember := publisherInvite(t, s, catalog, "session-a")
	requireStatus(t, request(t, s, "DELETE", catalog+"/members/"+ownerA, "session-b", nil), 204)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-a", fromRemovedMember), 403)
	requireStatus(t, request(t, s, "GET", revisionPath, "session-a", nil), 403)
	requireStatus(t, request(t, s, "GET", "/api/admin/apps/acme%2Fmusic/revisions/"+published.RevisionID, "session-a", nil), 200)
	requireStatus(t, request(t, s, "DELETE", catalog+"/members/"+ownerB, "session-b", nil), 409)
}

func TestPublisherMutationOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		retire      bool
		removeFirst bool
	}{
		{name: "remove_then_publish", removeFirst: true},
		{name: "publish_then_remove"},
		{name: "remove_then_retire", retire: true, removeFirst: true},
		{name: "retire_then_remove", retire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			const catalog = testPublisherCatalogs + "/acme"
			requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "Acme"}), 201)
			token := publisherInvite(t, s, catalog, "session-a")
			requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-b", token), 200)
			source := publisherFixture(t, "Music", "Music")
			first := readPublished(t, request(t, s, "POST", catalog+"/apps", "session-a", map[string]string{"source_toml": source}), 201)
			path := catalog + "/apps/music/revisions"
			var body any = map[string]string{
				"source_toml":               strings.Replace(source, `app_version = "1"`, `app_version = "2"`, 1),
				"expected_head_revision_id": first.RevisionID,
			}
			if tc.retire {
				path += "/" + first.RevisionID + "/retire"
				body = map[string]int{"expected_state_version": 1}
			}

			blocker, err := s.policyTx(t.Context())
			requireNoError(t, err)
			defer blocker.Rollback()
			written, removed := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
			write := func() { written <- request(t, s, "POST", path, "session-b", body) }
			remove := func() { removed <- request(t, s, "DELETE", catalog+"/members/"+ownerB, "session-a", nil) }
			firstWaiter, secondWaiter := write, remove
			if tc.removeFirst {
				firstWaiter, secondWaiter = remove, write
			}
			go firstWaiter()
			waitForPolicyWaiters(t, s, 1)
			go secondWaiter()
			waitForPolicyWaiters(t, s, 2)
			requireNoError(t, blocker.Commit())
			requireStatus(t, <-removed, 204)
			want, revisions, retired := 201, 2, 0
			if tc.retire {
				want, revisions, retired = 200, 1, 1
			}
			if tc.removeFirst {
				want, revisions, retired = 403, 1, 0
			}
			requireStatus(t, <-written, want)
			if count(t, s, `SELECT count(*) FROM lpcc.app_revisions`) != revisions ||
				count(t, s, `SELECT count(*) FROM lpcc.app_revision_state WHERE retired_at IS NOT NULL`) != retired {
				t.Fatal("revision state diverged from the serialized membership and app writes")
			}
		})
	}
}

func TestPublisherInvitationExpiryAfterWaiting(t *testing.T) {
	s := newTestServer(t)
	now := time.Now().Truncate(time.Second)
	var clock atomic.Int64
	clock.Store(now.Unix())
	s.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "Acme"}), 201)
	token := publisherInvite(t, s, testPublisherCatalogs+"/acme", "session-a")

	tx, err := s.policyTx(t.Context())
	requireNoError(t, err)
	defer tx.Rollback()
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- request(t, s, "POST", publisherInviteAccept, "session-b", token) }()
	waitForPolicyWaiters(t, s, 1)
	clock.Store(now.Add(invitationLifetime).Unix())
	requireNoError(t, tx.Commit())
	requireStatus(t, <-result, 400)
	if count(t, s, `SELECT count(*) FROM lpcc.publisher_invitation_acceptances`) != 0 {
		t.Fatal("expired invitation was consumed")
	}
}

func TestPublisherRecoveryPreservesCatalog(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	const catalog = testPublisherCatalogs + "/acme"
	const recover = "/api/admin/publisher/catalogs/acme/recover"
	email := map[string]string{"email": "a@example.invalid"}
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-b", map[string]string{"slug": "Acme"}), 201)
	rev := readPublished(t, request(t, s, "POST", catalog+"/apps", "session-b",
		map[string]string{"source_toml": publisherFixture(t, "Music", "Music")}), 201)
	requireStatus(t, request(t, s, "POST", recover, "session-b", email), 403)
	requireStatus(t, request(t, s, "POST", recover, "session-a", email), 409)
	unused := publisherInvite(t, s, catalog, "session-b")
	execSQL(t, s.db, `UPDATE auth.users SET deleted_at=now() WHERE id=$1`, ownerB)
	requireStatus(t, request(t, s, "POST", publisherInviteAccept, "session-a", unused), 403)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "Acme"}), 409)
	requireStatus(t, request(t, s, "POST", "/api/admin/publisher/catalogs/missing/recover", "session-a", email), 404)
	execSQL(t, s.db, `DELETE FROM lpcc.orchestrator_memberships WHERE user_id=$1`, ownerA)
	requireStatus(t, request(t, s, "POST", recover, "session-a", email), 403)
	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerA, orchA)
	requireStatus(t, request(t, s, "POST", recover, "session-a", email), 204)
	requireStatus(t, request(t, s, "POST", recover, "session-a", email), 409)
	got := request(t, s, "GET", catalog+"/apps/music/revisions/"+rev.RevisionID, "session-a", nil)
	requireStatus(t, got, 200)
	if !strings.Contains(got.Body.String(), rev.Digest) {
		t.Fatal(got.Body.String())
	}
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events
	 WHERE action='publisher.member.recover' AND outcome='success' AND actor_id=$1`, ownerA) != 1 {
		t.Fatal("recovery must be audited once")
	}
	assertRetirement(t, request(t, s, "POST", "/api/orchestrators/"+orchA+"/retirement", "session-a", map[string]string{
		"mode": "immediate", "reason": "Test publisher eligibility after retirement",
	}), "retired", 0, 0)
	denied := request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": publisherFixture(t, "music", "music")})
	requireStatus(t, denied, 403)
	if !strings.Contains(denied.Body.String(), "publisher_orchestrator_required") {
		t.Fatal(denied.Body.String())
	}
}
