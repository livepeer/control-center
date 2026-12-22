package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/schema"
)

const testPublisherCatalogs = "/api/publisher/catalogs"

func publisherFixture(t *testing.T, workload, publicName string) string {
	t.Helper()
	source := strings.Replace(registryFixture(t), `name = "whoami"`, fmt.Sprintf("name = %q", workload), 1)
	return source + fmt.Sprintf("\n[[apps]]\nname = %q\npath = \"/music\"\n[apps.price]\namount = \"0.001\"\n", publicName)
}

func readPublished(t *testing.T, w *httptest.ResponseRecorder, status int) CatalogRevision {
	t.Helper()
	requireStatus(t, w, status)
	var result struct{ Revision CatalogRevision }
	requireNoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	return result.Revision
}

func TestPublisherCatalogListing(t *testing.T) {
	s := newTestServer(t)
	s.params.PublisherCatalogsEnabled = true
	for _, tc := range []struct{ session, slug string }{
		{"session-a", "alpha"}, {"session-b", "beta"}, {"session-a", "zulu"},
	} {
		requireStatus(t, request(t, s, "POST", testPublisherCatalogs, tc.session, map[string]string{"slug": tc.slug}), 201)
	}
	requireStatus(t, request(t, s, "GET", testPublisherCatalogs, "", nil), 401)
	for _, tc := range []struct{ session, query, slug, next string }{
		{"session-a", "?limit=1", "alpha", "alpha"},
		{"session-a", "?limit=1&after_slug=ALPHA", "zulu", ""},
		{"session-b", "", "beta", ""},
	} {
		w := request(t, s, "GET", testPublisherCatalogs+tc.query, tc.session, nil)
		requireStatus(t, w, 200)
		var page struct {
			Catalogs []publisherCatalog `json:"catalogs"`
			Next     string             `json:"next_after_slug"`
		}
		requireNoError(t, json.Unmarshal(w.Body.Bytes(), &page))
		if len(page.Catalogs) != 1 || page.Catalogs[0].Slug != tc.slug || page.Next != tc.next {
			t.Fatalf("%s %s returned %s", tc.session, tc.query, w.Body.String())
		}
	}
}

func TestPublisherCatalogOwnership(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	failedBefore := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE outcome='failure'`)
	create := func(session, slug string) *httptest.ResponseRecorder {
		return request(t, s, "POST", testPublisherCatalogs, session, map[string]string{"slug": slug})
	}
	requireStatus(t, create("", "acme"), 401)
	requireStatus(t, create("session-a", "acme"), 503)
	s.params.PublisherCatalogsEnabled = true
	requireStatus(t, create("session-a", "Acme"), 201)
	requireStatus(t, create("session-b", "Other"), 201)

	statuses := make(chan int, 2)
	for i, slug := range []string{"Concurrent", "CONCURRENT"} {
		session := []string{"session-a", "session-b"}[i]
		go func() { statuses <- create(session, slug).Code }()
	}
	first, second := <-statuses, <-statuses
	if first+second != 201+409 || first != 201 && second != 201 {
		t.Fatalf("case variants returned %d and %d; want one creation and one conflict", first, second)
	}

	acme := testPublisherCatalogs + "/acme/apps"
	other := testPublisherCatalogs + "/other/apps"
	publish := func(path, session, source string) *httptest.ResponseRecorder {
		return request(t, s, "POST", path, session, map[string]string{"source_toml": source})
	}
	source := publisherFixture(t, "Music", "Music") + "\n[[container.secrets]]\nname = \"TOKEN\"\nsecret = \"lp-app-alpha\"\nkey = \"token\"\n"
	otherSource := strings.Replace(source, "lp-app-alpha", "lp-app-beta", 1)
	badNested := source + "\n[[apps]]\nname = \"Other/Video\"\npath = \"/video\"\n"
	for _, bad := range []struct{ source, field string }{
		{publisherFixture(t, "Other/Music", "music"), "name"},
		{badNested, "apps[1].name"},
		{source + "\n[[apps]]\nname = \"Acme/MUSIC\"\npath = \"/duplicate\"\n", "apps[1].name"},
		{registryFixture(t), "apps"},
	} {
		for _, path := range []string{acme + "/validate", acme} {
			w := publish(path, "session-a", bad.source)
			requireStatus(t, w, 400)
			if !strings.Contains(w.Body.String(), `"path":"`+bad.field+`"`) {
				t.Fatal(w.Body.String())
			}
		}
	}
	if count(t, s, `SELECT count(*) FROM lpcc.app_revisions`) != 0 || count(t, s, `SELECT count(*) FROM lpcc.apps`) != 0 {
		t.Fatal("invalid publication persisted catalog data")
	}
	requireStatus(t, publish(acme+"/validate", "session-b", source), 403)
	requireStatus(t, publish(acme, "session-b", source), 403)
	preview := publish(acme+"/validate", "session-a", source)
	requireStatus(t, preview, 200)
	a := readPublished(t, publish(acme, "session-a", source), 201)
	b := readPublished(t, publish(other, "session-b", otherSource), 201)
	if a.CatalogPath != "acme/music" || b.CatalogPath != "other/music" || a.Name != "music" || b.Name != "music" || a.RevisionID == b.RevisionID || a.Definition.Apps[0].Name != "acme/music" || b.Definition.Apps[0].Name != "other/music" || !strings.Contains(preview.Body.String(), a.Digest) {
		t.Fatalf("incorrect scoped publications: %q, %q", a.CatalogPath, b.CatalogPath)
	}
	if a.PublishedBy != ownerA || b.PublishedBy != ownerB || count(t, s, `SELECT count(*) FROM lpcc.apps WHERE app_name='music' AND owner_id IS NOT NULL`) != 2 {
		t.Fatal("publication owner or actor mismatch")
	}
	retry := readPublished(t, publish(acme, "session-a", strings.Replace(source, `name = "Music"
path =`, `name = "Acme/MUSIC"
path =`, 1)), 200)
	if retry.RevisionID != a.RevisionID {
		t.Fatal("normalized duplicate returned a different revision")
	}
	requireStatus(t, publish(acme, "session-b", source), 403)
	get := request(t, s, "GET", testPublisherCatalogs+"/ACME/apps/MuSiC", "session-a", nil)
	requireStatus(t, get, 200)
	if !strings.Contains(get.Body.String(), a.RevisionID) || strings.Contains(get.Body.String(), b.RevisionID) {
		t.Fatal(get.Body.String())
	}
	requireStatus(t, request(t, s, "GET", acme+"/music/revisions/"+b.RevisionID, "session-a", nil), 404)
	requireStatus(t, request(t, s, "GET", acme+"/music", "session-b", nil), 403)
	retire := acme + "/music/revisions/" + a.RevisionID + "/retire"
	requireStatus(t, request(t, s, "POST", retire, "session-b", map[string]int{"expected_state_version": 1}), 403)
	update := map[string]string{"source_toml": strings.Replace(source, `app_version = "1"`, `app_version = "2"`, 1), "expected_head_revision_id": a.RevisionID}
	requireStatus(t, request(t, s, "POST", acme+"/music/revisions", "session-b", update), 403)
	a2 := readPublished(t, request(t, s, "POST", acme+"/music/revisions", "session-a", update), 201)
	requireStatus(t, request(t, s, "POST", acme+"/music/revisions", "session-a", map[string]string{"source_toml": strings.Replace(source, `app_version = "1"`, `app_version = "3"`, 1), "expected_head_revision_id": a.RevisionID}), 409)

	adminPath := "/api/admin/apps/" + url.PathEscape("AcMe/MuSiC")
	requireStatus(t, request(t, s, "GET", adminPath+"/revisions/"+a2.RevisionID, "session-a", nil), 200)
	requireStatus(t, publish(adminPath+"/validate", "session-a", source), 200)
	foreignAdminPath := "/api/admin/apps/" + url.PathEscape("Other/MuSiC")
	requireStatus(t, request(t, s, "GET", foreignAdminPath, "session-a", nil), 200)
	requireStatus(t, publish(foreignAdminPath+"/validate", "session-a", otherSource), 403)
	requireStatus(t, request(t, s, "POST", foreignAdminPath+"/revisions", "session-a", map[string]string{"source_toml": otherSource, "expected_head_revision_id": b.RevisionID}), 403)
	requireStatus(t, request(t, s, "POST", foreignAdminPath+"/revisions/"+b.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 403)
	requireStatus(t, publish(acme, "session-b", "not TOML"), 403)
	if count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE outcome='failure'`) != failedBefore {
		t.Fatal("publisher failures and ownership denials generated audit writes")
	}
	requireStatus(t, publish("/api/admin/apps", "session-a", publisherFixture(t, "legacy", "OTHER/Music")), 409)
	machine := enroll(t, s, ownerA, strings.Repeat("a", 64))
	requireStatus(t, putApp(t, s, machine, a, 0, 2), 202)
	set, _, _ := appBundle(t, s, machine)
	assignment := findApp(t, set, a.RevisionID)
	if assignment.Replicas != 2 || assignment.Revision.Definition.Apps[0].Name != "acme/music" {
		t.Fatal("assignment did not deliver the qualified name and replica count")
	}
	replace := func(target CatalogRevision, status int) {
		t.Helper()
		requireStatus(t, request(t, s, "POST", appPath(machine, a)+"/replace", "session-a", map[string]any{
			"expected_generation": 1, "target": map[string]any{"revision_id": target.RevisionID, "digest": target.Digest, "expected_generation": 0},
		}), status)
	}
	replace(b, 400)
	replace(a2, 202)
	requireStatus(t, request(t, s, "POST", retire, "session-a", map[string]int{"expected_state_version": 1}), 200)
	requireStatus(t, publish(acme, "session-a", source), 409)
	policy := "/api/operator/apps/" + url.PathEscape("Acme/Music") + "/policy?orchestrator_address=" + orchA
	requireStatus(t, request(t, s, "PUT", policy, "session-a", map[string]any{"expected_generation": 0, "denied": true}), 200)
	requireStatus(t, putApp(t, s, machine, b, 0, 1), 202)
	headA, err := machineapps.Head(t.Context(), s.db, machine["node_id"], a2.RevisionID)
	requireNoError(t, err)
	headB, err := machineapps.Head(t.Context(), s.db, machine["node_id"], b.RevisionID)
	requireNoError(t, err)
	if headA.Desired != "absent" || headB.Desired != "present" {
		t.Fatalf("effective assignments after denial: acme=%s other=%s", headA.Desired, headB.Desired)
	}
	metadata, err := s.secretMachineMetadata(t.Context(), s.db, machine["node_id"])
	requireNoError(t, err)
	projection := findApp(t, schema.AppAssignmentSetV1{Entries: metadata.Assignments}, b.RevisionID)
	if refs := projection.Revision.Definition.Container.Secrets; len(refs) != 1 || refs[0].Secret != "lp-app-beta" || !projection.StartAllowed || slices.Contains(metadata.DeniedRevisions, b.RevisionID) || !slices.Contains(metadata.DeniedRevisions, a2.RevisionID) {
		t.Fatal("catalog policy or secret metadata leaked across workloads")
	}
	listing := request(t, s, "GET", "/api/operator/apps?orchestrator_address="+orchA, "session-a", nil)
	requireStatus(t, listing, 200)
	var view struct {
		Apps []struct {
			Name    string
			Denied  bool
			Secrets []schema.SecretEnvironment
		}
	}
	requireNoError(t, json.Unmarshal(listing.Body.Bytes(), &view))
	if len(view.Apps) != 2 || view.Apps[0].Name != "acme/music" || !view.Apps[0].Denied || len(view.Apps[0].Secrets) != 1 || view.Apps[0].Secrets[0].Secret != "lp-app-alpha" || view.Apps[1].Name != "other/music" || view.Apps[1].Denied || len(view.Apps[1].Secrets) != 1 || view.Apps[1].Secrets[0].Secret != "lp-app-beta" {
		t.Fatal("incorrect operator app policy or secret view", view)
	}
}

func TestPublisherMigrationLeavesLegacyAppsEditable(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	s.params.PublisherCatalogsEnabled = true
	machine := enroll(t, s, ownerA, strings.Repeat("a", 64))
	source := publisherFixture(t, "legacy", "Existing/Music")
	legacy := readPublished(t, request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": source}), 201)
	requireStatus(t, putApp(t, s, machine, legacy, 0, 2), 202)
	legacyPath := "/api/admin/apps/LEGACY/revisions"
	latestSource := strings.NewReplacer(`app_version = "1"`, `app_version = "2"`, "Existing/Music", "Current/Music").Replace(source)
	latest := readPublished(t, request(t, s, "POST", legacyPath, "session-a", map[string]string{"source_toml": latestSource, "expected_head_revision_id": legacy.RevisionID}), 201)
	requireStatus(t, request(t, s, "PUT", "/api/operator/apps/legacy/policy?orchestrator_address="+orchA, "session-a", map[string]any{"expected_generation": 0, "denied": false}), 200)

	// Reapply the migration to a legacy registry and its pinned assignment.
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 22))
	requireNoError(t, Migrate(t.Context(), s.db))
	if count(t, s, `SELECT count(*) FROM lpcc.apps WHERE name='legacy' AND owner_id IS NULL`) != 1 || count(t, s, `SELECT count(*) FROM lpcc.publisher_catalogs WHERE slug='existing' AND owner_user_id IS NULL`) != 1 {
		t.Fatal("legacy ownership or reservation changed")
	}
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-b", map[string]string{"slug": "ExIsTiNg"}), 409)
	if count(t, s, `SELECT count(*) FROM lpcc.operator_app_policy WHERE app_name='legacy' AND generation=1 AND NOT denied`) != 1 {
		t.Fatal("legacy operator policy changed during migration")
	}
	legacyRead := request(t, s, "GET", legacyPath+"/"+legacy.RevisionID, "session-a", nil)
	requireStatus(t, legacyRead, 200)
	if !strings.Contains(legacyRead.Body.String(), legacy.Digest) {
		t.Fatal(legacyRead.Body.String())
	}
	head, err := machineapps.Head(t.Context(), s.db, machine["node_id"], legacy.RevisionID)
	requireNoError(t, err)
	if head.Digest != legacy.Digest || head.Revision.Definition.Apps[0].Name != "Existing/Music" {
		t.Fatal("legacy pinned definition changed")
	}
	updated := map[string]string{"source_toml": strings.Replace(latestSource, `app_version = "2"`, `app_version = "3"`, 1), "expected_head_revision_id": latest.RevisionID}
	requireStatus(t, request(t, s, "POST", legacyPath, "session-b", updated), 403)
	revision := readPublished(t, request(t, s, "POST", legacyPath, "session-a", updated), 201)
	if revision.Definition.Apps[0].Name != "Current/Music" {
		t.Fatal("legacy admin publication rewrote the public name")
	}
	requireStatus(t, request(t, s, "POST", legacyPath+"/"+revision.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
}

func TestPublisherRollbackWaitsForCatalogCreation(t *testing.T) {
	s := newTestServer(t)
	tx, err := s.policyTx(t.Context())
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO lpcc.publisher_catalogs(slug,owner_user_id) VALUES('concurrent',$1)`, ownerA)
	requireNoError(t, err)
	rolledBack := make(chan error, 1)
	go func() { rolledBack <- rollbackMigrationsThrough(t.Context(), s.db, 22) }()
	waitForPolicyWaiters(t, s, 1)
	requireNoError(t, tx.Commit())
	if err := <-rolledBack; err == nil || !strings.Contains(err.Error(), "retain publisher catalog schema") {
		t.Fatalf("migration rollback returned %v", err)
	}
}
