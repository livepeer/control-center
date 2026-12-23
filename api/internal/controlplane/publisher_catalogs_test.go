package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/schema"
)

const testPublisherCatalogs = "/api/publisher/catalogs"

func TestPublisherCatalogLimitIncludesJoinedCatalogs(t *testing.T) {
	s := newTestServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	adminA(t, s)
	create := func(session, slug string) *httptest.ResponseRecorder {
		return request(t, s, "POST", testPublisherCatalogs, session, map[string]string{"slug": slug})
	}
	requireStatus(t, create("session-a", "alpha"), 201)
	requireStatus(t, create("session-a", "beta"), 201)
	requireStatus(t, create("session-b", "gamma"), 201)
	requireStatus(t, create("session-b", "delta"), 201)
	gamma := testPublisherCatalogs + "/gamma"
	delta := testPublisherCatalogs + "/delta"
	gammaInvite := publisherInvite(t, s, gamma, "session-b")
	deltaInvite := publisherInvite(t, s, delta, "session-b")
	accept := func(invite map[string]string) *httptest.ResponseRecorder {
		return request(t, s, "POST", publisherInviteAccept, "session-a", invite)
	}

	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, invite := range []map[string]string{gammaInvite, deltaInvite} {
		go func() { <-start; results <- accept(invite) }()
	}
	close(start)
	accepted, denied := <-results, <-results
	if accepted.Code != 200 {
		accepted, denied = denied, accepted
	}
	requireStatus(t, accepted, 200)
	requireCode(t, denied, 409, "publisher_catalog_limit")
	now = now.Add(12 * time.Minute)
	requireCode(t, create("session-a", "extra"), 409, "publisher_catalog_limit")
	if n := count(t, s, `SELECT count(*) FROM lpcc.publisher_catalogs WHERE slug='extra'`); n != 0 {
		t.Fatal("a denied creation reserved the slug")
	}
	joined, waiting := gamma, deltaInvite
	if strings.Contains(accepted.Body.String(), `"slug":"delta"`) {
		joined, waiting = delta, gammaInvite
	}
	requireStatus(t, request(t, s, "DELETE", joined+"/members/"+ownerA, "session-a", nil), 204)
	requireStatus(t, create("session-b", "epsilon"), 201)
	execSQL(t, s.db, `INSERT INTO lpcc.publisher_catalogs(slug) VALUES('empty')`)
	email := map[string]string{"email": "b@example.invalid"}
	requireCode(t, request(t, s, "POST", "/api/admin/publisher/catalogs/CONTROL-CENTER/recover", "session-a", email), 409, "catalog_not_recoverable")
	requireCode(t, request(t, s, "POST", "/api/admin/publisher/catalogs/empty/recover", "session-a", email), 409, "publisher_catalog_limit")
	requireStatus(t, accept(waiting), 200)
}

func TestPublisherWorkloadLimitAllowsRevisionsAndPublicEntries(t *testing.T) {
	s := newTestServer(t)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-a", map[string]string{"slug": "acme"}), 201)
	execSQL(t, s.db, `INSERT INTO lpcc.apps(name,catalog_id)
	 SELECT 'acme/fixture-'||n,catalog_id FROM lpcc.publisher_catalogs CROSS JOIN generate_series(1,19) n WHERE slug='acme'`)
	apps := testPublisherCatalogs + "/acme/apps"
	source := publisherFixture(t, "music", "play") + "\n[[apps]]\nname = \"stop\"\npath = \"/stop\"\n"
	create := func(source string) *httptest.ResponseRecorder {
		return request(t, s, "POST", apps, "session-a", map[string]string{"source_toml": source})
	}
	first := readPublished(t, create(source), 201)
	if got := readPublished(t, create(source), 200); got.RevisionID != first.RevisionID {
		t.Fatal("a retry at the limit changed the revision")
	}
	requireCode(t, create(publisherFixture(t, "another", "show")), 409, "catalog_workload_limit")
	updated := strings.Replace(source, `app_version = "1"`, `app_version = "2"`, 1)
	requireStatus(t, request(t, s, "POST", apps+"/music/revisions", "session-a", map[string]string{
		"source_toml": updated, "expected_head_revision_id": first.RevisionID,
	}), 201)
}

func publisherFixture(t *testing.T, workload, publicName string) string {
	t.Helper()
	source := strings.Replace(implicitRegistryFixture(t), `name = "whoami"`, fmt.Sprintf("name = %q", workload), 1)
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
	now := time.Now()
	s.now = func() time.Time { return now }
	adminA(t, s)
	failedBefore := count(t, s, `SELECT count(*) FROM lpcc.admin_audit_events WHERE outcome='failure'`)
	create := func(session, slug string) *httptest.ResponseRecorder {
		return request(t, s, "POST", testPublisherCatalogs, session, map[string]string{"slug": slug})
	}
	requireStatus(t, create("", "acme"), 401)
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
		{implicitRegistryFixture(t), "apps"},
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
	now = now.Add(time.Minute)
	requireStatus(t, publish(acme+"/validate", "session-b", source), 403)
	requireStatus(t, publish(acme, "session-b", source), 403)
	preview := publish(acme+"/validate", "session-a", source)
	requireStatus(t, preview, 200)
	a := readPublished(t, publish(acme, "session-a", source), 201)
	b := readPublished(t, publish(other, "session-b", otherSource), 201)
	if a.CatalogPath != "acme/music" || b.CatalogPath != "other/music" || a.Name != "music" || b.Name != "music" || a.RevisionID == b.RevisionID || a.Definition.Apps[0].Name != "acme/music" || b.Definition.Apps[0].Name != "other/music" || !strings.Contains(preview.Body.String(), a.Digest) {
		t.Fatalf("incorrect scoped publications: %q, %q", a.CatalogPath, b.CatalogPath)
	}
	if a.Publisher != "acme" || b.Publisher != "other" || a.PublishedBy != "" || b.PublishedBy != "" || count(t, s, `SELECT count(*) FROM lpcc.apps WHERE app_name='music' AND catalog_id IS NOT NULL`) != 2 {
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
	requireStatus(t, publish("/api/admin/apps", "session-a", publisherFixture(t, "another", "OTHER/Music")), 400)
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

func TestPublisherMigrationCatalogsExistingWorkloads(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	machine := enroll(t, s, ownerA, strings.Repeat("a", 64))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 23))
	type priorRevision struct {
		id, source, digest string
	}
	seed := func(name, source string, revision int) priorRevision {
		t.Helper()
		d, err := schema.ParseTOML([]byte(source))
		requireNoError(t, err)
		canonical, err := schema.CanonicalBytes(d)
		requireNoError(t, err)
		prior := priorRevision{uuid.New().String(), source, schema.Digest(canonical)}
		execSQL(t, s.db, `INSERT INTO lpcc.apps(name) VALUES($1) ON CONFLICT DO NOTHING`, name)
		execSQL(t, s.db, `INSERT INTO lpcc.app_revisions
		 (revision_id,app_name,revision,app_version,schema_version,canonical_format,canonical,digest,source_toml,published_by)
		 VALUES($1,$2,$3,$4,1,$5,$6,$7,$8,$9)`, prior.id, name, revision, d.AppVersion, schema.CanonicalFormat, canonical, prior.digest, source, ownerA)
		execSQL(t, s.db, `INSERT INTO lpcc.app_revision_state(revision_id) VALUES($1)`, prior.id)
		execSQL(t, s.db, `UPDATE lpcc.apps SET head_revision_id=$2,next_revision=$3 WHERE name=$1`, name, prior.id, revision+1)
		return prior
	}
	old := seed("audio", publisherFixture(t, "audio", "Existing/Music"), 1)
	current := seed("audio", strings.Replace(publisherFixture(t, "audio", "Current/Music"), `app_version = "1"`, `app_version = "2"`, 1), 2)
	bare := seed("whoami", implicitRegistryFixture(t), 1)
	mixed := seed("mixed", publisherFixture(t, "mixed", "Existing/Mix")+"\n[[apps]]\nname = \"Current/Video\"\npath = \"/video\"\n", 1)
	execSQL(t, s.db, `INSERT INTO lpcc.operator_app_policy(orchestrator_address,app_name,denied) VALUES($1,'audio',false)`, orchA)

	pinned := CatalogRevision{ResolvedRevision: schema.ResolvedRevision{RevisionRef: schema.RevisionRef{RevisionID: old.id, Digest: old.digest}}}
	requireStatus(t, putApp(t, s, machine, pinned, 0, 2), 202)
	requireNoError(t, Migrate(t.Context(), s.db))
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 23))
	if count(t, s, `SELECT count(*) FROM lpcc.apps WHERE name IN ('audio','whoami','mixed')`) != 3 ||
		count(t, s, `SELECT count(*) FROM lpcc.operator_app_policy WHERE app_name='audio' AND generation=1 AND NOT denied`) != 1 {
		t.Fatal("migration rollback did not restore workload and policy keys")
	}
	restored, err := machineapps.Head(t.Context(), s.db, machine["node_id"], old.id)
	requireNoError(t, err)
	if restored.AppName != "audio" || restored.Digest != old.digest || restored.Revision == nil {
		t.Fatal("migration rollback changed the pinned assignment")
	}
	requireNoError(t, Migrate(t.Context(), s.db))
	assignment, err := machineapps.Head(t.Context(), s.db, machine["node_id"], old.id)
	requireNoError(t, err)
	if assignment.AppName != "current/audio" || assignment.Digest != old.digest ||
		assignment.Revision == nil || assignment.Revision.Definition.Apps[0].Name != "Existing/Music" {
		t.Fatal("migration changed the pinned assignment")
	}
	for path, revision := range map[string]priorRevision{
		"current/audio": old, "control-center/whoami": bare, "control-center/mixed": mixed,
	} {
		got := request(t, s, "GET", "/api/admin/apps/"+url.PathEscape(path)+"/revisions/"+revision.id, "session-a", nil)
		requireStatus(t, got, 200)
		var actual CatalogRevision
		requireNoError(t, json.Unmarshal(got.Body.Bytes(), &actual))
		if actual.CatalogPath != path || actual.Digest != revision.digest || actual.SourceTOML != revision.source {
			t.Fatalf("migration changed revision %s: %s", path, got.Body.String())
		}
	}
	if count(t, s, `SELECT count(*) FROM lpcc.apps WHERE catalog_id IS NULL`) != 0 ||
		count(t, s, `SELECT count(*) FROM lpcc.operator_app_policy WHERE app_name='current/audio' AND generation=1 AND NOT denied`) != 1 {
		t.Fatal("migration lost catalog or policy")
	}
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-b", map[string]string{"slug": "ExIsTiNg"}), 409)
	requireStatus(t, request(t, s, "GET", testPublisherCatalogs+"/current/apps", "session-b", nil), 403)
	path := "/api/admin/apps/current%2Faudio/revisions"
	updated := map[string]string{"source_toml": strings.Replace(current.source, `app_version = "2"`, `app_version = "3"`, 1), "expected_head_revision_id": current.id}
	requireStatus(t, request(t, s, "POST", path, "session-b", updated), 403)
	duplicate := map[string]string{"source_toml": updated["source_toml"] + "\n[[apps]]\nname = \"music\"\npath = \"/duplicate\"\n", "expected_head_revision_id": current.id}
	validate := "/api/admin/apps/current%2Faudio/validate"
	for _, endpoint := range []string{validate, path} {
		got := request(t, s, "POST", endpoint, "session-a", duplicate)
		requireStatus(t, got, 400)
		if !strings.Contains(got.Body.String(), `"path":"apps[1].name"`) {
			t.Fatal(got.Body.String())
		}
	}
	revision := readPublished(t, request(t, s, "POST", path, "session-a", updated), 201)
	if revision.Definition.Apps[0].Name != "Current/Music" {
		t.Fatal("admin publication changed the discovery name")
	}
	requireStatus(t, request(t, s, "POST", validate, "session-a", updated), 409)
	bareSource := strings.Replace(bare.source, `app_version = "1"`, `app_version = "2"`, 1)
	for _, endpoint := range []string{"validate", "revisions"} {
		got := request(t, s, "POST", "/api/admin/apps/control-center%2Fwhoami/"+endpoint, "session-a",
			map[string]string{"source_toml": bareSource, "expected_head_revision_id": current.id})
		requireStatus(t, got, 409)
		if !strings.Contains(got.Body.String(), "stale_head") {
			t.Fatal(got.Body.String())
		}
	}
	bareRevision := readPublished(t, request(t, s, "POST", "/api/admin/apps/control-center%2Fwhoami/revisions", "session-a",
		map[string]string{"source_toml": bareSource, "expected_head_revision_id": bare.id}), 201)
	if len(bareRevision.Definition.Apps) != 0 || bareRevision.Definition.Name != "whoami" {
		t.Fatal("admin publication changed the implicit discovery name")
	}
	updated["source_toml"] = strings.Replace(updated["source_toml"], "Current/Music", "Other/Music", 1)
	updated["expected_head_revision_id"] = revision.RevisionID
	requireStatus(t, request(t, s, "POST", path, "session-a", updated), 400)
	path = "/api/admin/apps/control-center%2Fmixed/revisions"
	updated = map[string]string{"source_toml": strings.Replace(mixed.source, `app_version = "1"`, `app_version = "2"`, 1), "expected_head_revision_id": mixed.id}
	mixedRevision := readPublished(t, request(t, s, "POST", path, "session-a", updated), 201)
	if mixedRevision.Definition.Apps[0].Name != "Existing/Mix" || mixedRevision.Definition.Apps[1].Name != "Current/Video" {
		t.Fatal("admin publication changed mixed public names")
	}
	singlePrefix := strings.Replace(publisherFixture(t, "mixed", "Existing/Mix"), `app_version = "1"`, `app_version = "3"`, 1)
	readPublished(t, request(t, s, "POST", path, "session-a", map[string]string{
		"source_toml": singlePrefix, "expected_head_revision_id": mixedRevision.RevisionID,
	}), 201)
	if err := rollbackMigrationsThrough(t.Context(), s.db, 23); err == nil || !strings.Contains(err.Error(), "rollback would change a workload catalog") {
		t.Fatalf("catalog-changing rollback returned %v", err)
	}
	requireStatus(t, request(t, s, "GET", "/api/admin/apps/control-center%2Fmixed", "session-a", nil), 200)
	requireStatus(t, request(t, s, "POST", "/api/admin/publisher/catalogs/existing/recover", "session-a",
		map[string]string{"email": "b@example.invalid"}), 204)
	existing := testPublisherCatalogs + "/existing/apps"
	for _, name := range []string{"music", "EXISTING/Mix"} {
		input := map[string]string{"source_toml": publisherFixture(t, "audio", name)}
		for _, endpoint := range []string{existing + "/validate", existing} {
			denied := request(t, s, "POST", endpoint, "session-b", input)
			requireCode(t, denied, 400, "invalid_definition")
			if !strings.Contains(denied.Body.String(), "reserved by an existing workload") {
				t.Fatal(denied.Body.String())
			}
		}
	}
	readPublished(t, request(t, s, "POST", existing, "session-b",
		map[string]string{"source_toml": publisherFixture(t, "audio", "video")}), 201)
}

func TestRegistryBoundsCatalogValidationErrors(t *testing.T) {
	var source strings.Builder
	source.WriteString(publisherFixture(t, "music", "music"))
	for i := range schema.MaxValidationFields + 2 {
		fmt.Fprintf(&source, "\n[[apps]]\nname = \"other/music-%d\"\npath = \"/other-%d\"\n", i, i)
	}
	_, _, err := registryDefinition(source.String(), "acme", nil, nil)
	if got := errorDetails(err); got.reason != "invalid_definition" || len(got.fields) != schema.MaxValidationFields {
		t.Fatalf("catalog validation returned %s with %d fields", got.reason, len(got.fields))
	}
}

func TestRegistryRetainsExactPublicAppSpelling(t *testing.T) {
	current := publisherFixture(t, "music", "Acme/Music")
	prior, err := schema.ParseTOML([]byte(current + "\n[[apps]]\nname = \"acme/music\"\npath = \"/another\"\n"))
	requireNoError(t, err)
	d, _, err := registryDefinition(strings.Replace(current, "Acme/Music", "acme/music", 1), "acme", &prior, nil)
	requireNoError(t, err)
	if d.Apps[0].Name != "acme/music" {
		t.Fatal(d.Apps[0].Name)
	}
	for _, alias := range []string{"ACME/music", "music"} {
		_, _, err := registryDefinition(strings.Replace(current, "Acme/Music", alias, 1), "acme", &prior, nil)
		if errorDetails(err).reason != "invalid_definition" {
			t.Fatalf("ambiguous spelling %q returned %v", alias, err)
		}
	}
	prior, err = schema.ParseTOML([]byte(current))
	requireNoError(t, err)
	d, _, err = registryDefinition(strings.Replace(current, "Acme/Music", "music", 1), "acme", &prior, nil)
	requireNoError(t, err)
	if d.Apps[0].Name != "Acme/Music" {
		t.Fatal(d.Apps[0].Name)
	}
}

func TestPublisherRollbackWaitsForCatalogCreation(t *testing.T) {
	s := newTestServer(t)
	tx, err := s.policyTx(t.Context())
	requireNoError(t, err)
	defer tx.Rollback()
	_, err = tx.Exec(`WITH created AS (INSERT INTO lpcc.publisher_catalogs(slug) VALUES('concurrent') RETURNING catalog_id)
     INSERT INTO lpcc.publisher_memberships(catalog_id,user_id) SELECT catalog_id,$1 FROM created`, ownerA)
	requireNoError(t, err)
	rolledBack := make(chan error, 1)
	go func() { rolledBack <- rollbackMigrationsThrough(t.Context(), s.db, 23) }()
	waitForPolicyWaiters(t, s, 1)
	requireNoError(t, tx.Commit())
	if err := <-rolledBack; err == nil || !strings.Contains(err.Error(), "retain publisher catalog schema") {
		t.Fatalf("migration rollback returned %v", err)
	}
}

func TestPublisherRollbackKeepsCatalogAfterAccountDeletion(t *testing.T) {
	s := newTestServer(t)
	requireStatus(t, request(t, s, "POST", testPublisherCatalogs, "session-b", map[string]string{"slug": "empty"}), 201)
	execSQL(t, s.db, `DELETE FROM auth.users WHERE id=$1`, ownerB)
	if err := rollbackMigrationsThrough(t.Context(), s.db, 23); err == nil || !strings.Contains(err.Error(), "retain publisher catalog schema") {
		t.Fatalf("rollback discarded a reserved slug: %v", err)
	}
}

func TestQueuedAdministratorPublicationRejectsBannedAccount(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	source := registryFixture(t)
	lock, err := s.policyTx(t.Context())
	requireNoError(t, err)
	defer lock.Rollback()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": source})
	}()
	waitForPolicyWaiters(t, s, 1)
	_, err = lock.Exec(`UPDATE auth.users SET banned_until=now()+interval '1 hour' WHERE id=$1`, ownerA)
	requireNoError(t, err)
	requireNoError(t, lock.Commit())
	requireStatus(t, <-done, 403)
	if count(t, s, `SELECT count(*) FROM lpcc.apps`) != 0 {
		t.Fatal("an administrator published after being banned")
	}
}
