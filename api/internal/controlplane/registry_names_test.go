package controlplane

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/schema"
)

func TestCatalogNamesIgnoreCase(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	source := strings.Replace(registryFixture(t), `name = "whoami"`, `name = "Caption"`, 1)
	first := publishAssignmentRevision(t, s, source, "")
	machine := enroll(t, s, ownerA, strings.Repeat("a", 64))
	requireStatus(t, putApp(t, s, machine, first, 0, 1), 202)

	variant := strings.Replace(source, `name = "Caption"`, `name = "CAPTION"`, 1)
	retry, status := revisionResponse(t, s, variant, "", true)
	if status != 200 || retry.RevisionRef != first.RevisionRef || retry.Name != "Caption" {
		t.Fatal(status, retry)
	}
	newSource := strings.Replace(variant, "replicas = 2", "replicas = 3", 1)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": newSource}), 409)
	preview := request(t, s, "POST", "/api/admin/apps/validate", "session-a", map[string]string{"source_toml": newSource})
	requireStatus(t, preview, 200)
	var draft struct {
		Definition schema.DefinitionV1 `json:"definition"`
		Digest     string              `json:"digest"`
	}
	requireNoError(t, json.Unmarshal(preview.Body.Bytes(), &draft))
	if draft.Definition.Name != "Caption" {
		t.Fatal(preview.Body.String())
	}
	path := "/api/admin/apps/cApTiOn"
	publication := request(t, s, "POST", path+"/revisions", "session-a", map[string]string{
		"source_toml": newSource, "expected_head_revision_id": first.RevisionID,
	})
	requireStatus(t, publication, 201)
	var result struct{ Revision CatalogRevision }
	requireNoError(t, json.Unmarshal(publication.Body.Bytes(), &result))
	if result.Revision.Digest != draft.Digest || result.Revision.Name != "Caption" || result.Revision.SourceTOML != newSource {
		t.Fatal(publication.Body.String())
	}
	if count(t, s, `SELECT count(*) FROM lpcc.apps`) != 1 {
		t.Fatal("case variant created another entry")
	}
	if _, err := s.db.Exec(`INSERT INTO lpcc.apps(name) VALUES('caption')`); err == nil {
		t.Fatal("database accepted a case-only duplicate", err)
	}
	for _, suffix := range []string{"", "/revisions/" + first.RevisionID} {
		response := request(t, s, "GET", path+suffix, "session-a", nil)
		requireStatus(t, response, 200)
		if !strings.Contains(response.Body.String(), first.Digest) {
			t.Fatal(response.Body.String())
		}
	}
	requireStatus(t, request(t, s, "POST", path+"/revisions/"+first.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
	requireStatus(t, request(t, s, "PUT", "/api/operator/apps/CAPTION/policy?orchestrator_address="+orchA, "session-a", map[string]any{"denied": true, "expected_generation": 0}), 200)
	if count(t, s, `SELECT count(*) FROM lpcc.operator_app_policy WHERE app_name='Caption' AND denied`) != 1 {
		t.Fatal("policy did not use the canonical catalog name")
	}
	head, err := machineapps.Head(t.Context(), s.db, machine["node_id"], first.RevisionID)
	requireNoError(t, err)
	if head.Desired != "absent" {
		t.Fatal("case-insensitive policy did not affect the assigned revision", head.Desired)
	}
}

func TestCatalogEntriesCanSharePublicAppNames(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	source := registryFixture(t) + "\n[[apps]]\nname = \"Caption\"\npath = \"/caption\"\ncapacity = 1\n"
	for _, name := range []string{"caption", "another-provider"} {
		definition := strings.Replace(source, `name = "whoami"`, `name = "`+name+`"`, 1)
		requireStatus(t, request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": definition}), 201)
	}
}

func TestCatalogNameMigrationRejectsCaseDuplicates(t *testing.T) {
	s := newTestServer(t)
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 21))
	execSQL(t, s.db, `INSERT INTO lpcc.apps(name) VALUES ('Caption'), ('caption')`)
	if err := Migrate(t.Context(), s.db); err == nil || !strings.Contains(err.Error(), "apps_folded_name_key") {
		t.Fatalf("migration should reject case-only duplicate catalog names: %v", err)
	}
	execSQL(t, s.db, `DELETE FROM lpcc.apps WHERE name='caption'`)
	requireNoError(t, Migrate(t.Context(), s.db))
}
