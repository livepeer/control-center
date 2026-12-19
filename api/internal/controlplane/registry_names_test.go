package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/livepeer/control-center/api/internal/controlplane/machineapps"
	"github.com/livepeer/control-center/schema"
)

func namedCatalogSource(t *testing.T, name string, nestedNames ...string) string {
	t.Helper()
	var draft strings.Builder
	draft.WriteString(strings.Replace(registryFixture(t), `name = "whoami"`, fmt.Sprintf("name = %q", name), 1))
	for i, nestedName := range nestedNames {
		fmt.Fprintf(&draft, "\n[[apps]]\nname = %q\npath = \"/backend-%d\"\ncapacity = 1\n", nestedName, i)
	}
	return draft.String()
}

func TestCatalogNamesIgnoreCase(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	first := publishAssignmentRevision(t, s, namedCatalogSource(t, "Caption"), "")
	machine := enroll(t, s, ownerA, strings.Repeat("a", 64))
	requireStatus(t, putApp(t, s, machine, first, 0, 1), 202)

	variant := namedCatalogSource(t, "CAPTION")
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
	if _, err := s.db.Exec(`INSERT INTO lpcc.apps(name) VALUES('caption')`); err == nil || errorDetails(publicationNameProblem(err)).reason != "app_exists" {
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

func TestAppNameOwnership(t *testing.T) {
	for _, tc := range []struct {
		label, owner, other string
		claimed, attempted  []string
		path                string
	}{
		{"nested to nested", "Provider", "Alternative", []string{"video/Caption"}, []string{"clips", "VIDEO/caption"}, "apps[1].name"},
		{"standalone to nested", "Caption", "Alternative", nil, []string{"clips", "CAPTION"}, "apps[1].name"},
		{"shared name to nested", "Caption", "Alternative", []string{"subtitles"}, []string{"clips", "CAPTION"}, "apps[1].name"},
		{"nested to standalone", "Provider", "Caption", []string{"caption"}, nil, "name"},
		{"nested to shared name", "Provider", "Caption", []string{"caption"}, []string{"subtitles"}, "name"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s := newTestServer(t)
			adminA(t, s)
			first := publishAssignmentRevision(t, s, namedCatalogSource(t, tc.owner, tc.claimed...), "")
			changed := strings.Replace(first.SourceTOML, "replicas = 2", "replicas = 3", 1)
			requireStatus(t, request(t, s, "POST", "/api/admin/apps/"+strings.ToLower(tc.owner)+"/revisions", "session-a", map[string]string{
				"source_toml": changed, "expected_head_revision_id": first.RevisionID,
			}), 201)
			requireStatus(t, request(t, s, "POST", "/api/admin/apps/"+tc.owner+"/revisions/"+first.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
			for _, endpoint := range []string{"/api/admin/apps/validate", "/api/admin/apps"} {
				w := request(t, s, "POST", endpoint, "session-a", map[string]string{"source_toml": namedCatalogSource(t, tc.other, tc.attempted...)})
				requireStatus(t, w, 409)
				var conflict struct {
					Code   string
					Fields []schema.FieldError
				}
				requireNoError(t, json.Unmarshal(w.Body.Bytes(), &conflict))
				if conflict.Code != "app_name_conflict" || len(conflict.Fields) != 1 || conflict.Fields[0].Path != tc.path ||
					!strings.Contains(conflict.Fields[0].Message, tc.owner) {
					t.Fatal(w.Body.String())
				}
			}
			if count(t, s, `SELECT count(*) FROM lpcc.apps`) != 1 || count(t, s, `SELECT count(*) FROM lpcc.app_names`) != 1+len(tc.claimed) {
				t.Fatal("rejected publication left partial catalog data or claims")
			}
		})
	}

	s := newTestServer(t)
	adminA(t, s)
	for _, endpoint := range []string{"/api/admin/apps/validate", "/api/admin/apps"} {
		w := request(t, s, "POST", endpoint, "session-a", map[string]string{"source_toml": namedCatalogSource(t, "Provider", "Clip", "clip")})
		requireStatus(t, w, 409)
		if !strings.Contains(w.Body.String(), `"path":"apps[1].name"`) {
			t.Fatal(w.Body.String())
		}
	}
	source := namedCatalogSource(t, "Provider", "provider", "clip")
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/validate", "session-a", map[string]string{"source_toml": source}), 200)
	first := publishAssignmentRevision(t, s, source, "")
	if count(t, s, `SELECT count(*) FROM lpcc.app_names WHERE app_name='Provider'`) != 2 {
		t.Fatal("reusing the app's own name should hold a single claim")
	}
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/provider/revisions", "session-a", map[string]string{
		"source_toml": namedCatalogSource(t, "Provider", "replace-clip"), "expected_head_revision_id": first.RevisionID,
	}), 201)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/provider/revisions/"+first.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": namedCatalogSource(t, "Clip")}), 409)
}

func insertCatalogTestRevision(t *testing.T, db *sql.DB, source string) (CatalogRevision, error) {
	t.Helper()
	d, err := schema.ParseTOML([]byte(source))
	requireNoError(t, err)
	canonical, err := schema.CanonicalBytes(d)
	requireNoError(t, err)
	r := CatalogRevision{ResolvedRevision: schema.ResolvedRevision{
		RevisionRef: schema.RevisionRef{RevisionID: uuid.New().String(), Digest: schema.Digest(canonical)},
		Revision:    1, Name: d.Name, AppVersion: d.AppVersion, SchemaVersion: d.SchemaVersion, CanonicalFormat: schema.CanonicalFormat,
		Definition: d,
	}}
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.apps(name,next_revision) VALUES($1,2)`, r.Name); err != nil {
		return r, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.app_revisions(revision_id,app_name,revision,app_version,schema_version,canonical_format,canonical,digest,source_toml,published_by)
 VALUES($1,$2,1,$3,$4,$5,$6,$7,$8,$9)`, r.RevisionID, r.Name, r.AppVersion, r.SchemaVersion, r.CanonicalFormat, canonical, r.Digest, source, ownerA); err != nil {
		return r, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.app_revision_state(revision_id) VALUES($1)`, r.RevisionID); err != nil {
		return r, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE lpcc.apps SET head_revision_id=$1 WHERE name=$2`, r.RevisionID, r.Name); err != nil {
		return r, err
	}
	return r, tx.Commit()
}

func TestAppNameConcurrentDatabaseClaims(t *testing.T) {
	s := newTestServer(t)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, name := range []string{"First", "Second"} {
		source := namedCatalogSource(t, name, name+"-extra", "shared")
		go func() {
			<-start
			_, err := insertCatalogTestRevision(t, s.db, source)
			results <- err
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a == nil {
		a, b = b, a
	}
	if a == nil || b != nil || errorDetails(publicationNameProblem(a)).reason != "app_name_conflict" {
		t.Fatal(a, b)
	}
	if count(t, s, `SELECT count(*) FROM lpcc.app_names`) != 3 || count(t, s, `SELECT count(*) FROM lpcc.app_revisions`) != 1 {
		t.Fatal("concurrent claimant left partial data")
	}
}

func runAppNamePreflight(t *testing.T, db *sql.DB) []string {
	t.Helper()
	query, err := os.ReadFile("../../../tools/app-name-preflight.sql")
	requireNoError(t, err)
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	requireNoError(t, err)
	defer tx.Rollback()
	rows, err := tx.QueryContext(t.Context(), string(query))
	requireNoError(t, err)
	defer rows.Close()
	var conflicts []string
	for rows.Next() {
		var conflict, name string
		var entries, revisions any
		requireNoError(t, rows.Scan(&conflict, &name, &entries, &revisions))
		conflicts = append(conflicts, conflict+"/"+name)
	}
	requireNoError(t, rows.Err())
	return conflicts
}

func TestAppNameMigrationConflicts(t *testing.T) {
	for _, tc := range []struct {
		label, owner, other string
		claimed, attempted  []string
		conflict, failure   string
	}{
		{"top-level names", "Bundle", "BUNDLE", []string{"first"}, []string{"second"}, "app_name_collision/bundle", "App name bundle has multiple owners"},
		{"nested names", "First", "Second", []string{"Clip"}, []string{"clip"}, "app_name_collision/clip", "App name clip has multiple owners"},
		{"top-level and nested names", "Clip", "Second", []string{"first"}, []string{"clip"}, "app_name_collision/clip", "App name clip has multiple owners"},
		{"same revision", "First", "", []string{"Clip", "clip"}, nil, "repeated_app_name/clip", "App name clip is repeated"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s := newTestServer(t)
			requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 21))
			first, err := insertCatalogTestRevision(t, s.db, namedCatalogSource(t, tc.owner, tc.claimed...))
			requireNoError(t, err)
			if tc.other != "" {
				_, err = insertCatalogTestRevision(t, s.db, namedCatalogSource(t, tc.other, tc.attempted...))
				requireNoError(t, err)
			}
			if report := runAppNamePreflight(t, s.db); len(report) != 1 || report[0] != tc.conflict {
				t.Fatal(report)
			}
			if err = Migrate(t.Context(), s.db); err == nil || !strings.Contains(err.Error(), tc.failure) {
				t.Fatal(err)
			}
			if count(t, s, `SELECT count(*) FROM lpcc.migrations WHERE filename='021_app_names.sql'`) != 0 ||
				count(t, s, `SELECT count(*) FROM pg_class WHERE oid IN (to_regclass('lpcc.apps_folded_name_key'),to_regclass('lpcc.app_names'))`) != 0 {
				t.Fatal("migration left name constraints or history behind")
			}
			stored, err := loadPinnedRevision(t.Context(), s.db, first.RevisionRef)
			requireNoError(t, err)
			if stored.RevisionRef != first.RevisionRef {
				t.Fatal(stored.RevisionRef)
			}
		})
	}
}

func TestAppNameMigrationRetiredRevisionScope(t *testing.T) {
	s := newTestServer(t)
	adminA(t, s)
	requireNoError(t, rollbackMigrationsThrough(t.Context(), s.db, 21))
	old, err := insertCatalogTestRevision(t, s.db, namedCatalogSource(t, "Old", "clip"))
	requireNoError(t, err)
	current, err := insertCatalogTestRevision(t, s.db, namedCatalogSource(t, "Current", "CLIP"))
	requireNoError(t, err)
	node := enroll(t, s, ownerA, strings.Repeat("b", 64))
	requireStatus(t, putApp(t, s, node, old, 0, 1), 202)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/old/revisions/"+old.RevisionID+"/retire", "session-a", map[string]int{"expected_state_version": 1}), 200)
	checkCollision := func(ctx context.Context) {
		t.Helper()
		if report := runAppNamePreflight(t, s.db); len(report) != 1 || report[0] != "app_name_collision/clip" {
			t.Fatal(report)
		}
		if err := Migrate(ctx, s.db); err == nil || !strings.Contains(err.Error(), "App name clip has multiple owners") {
			t.Fatal(err)
		}
	}
	checkCollision(t.Context())
	// Suppressing the app creates a withdrawal and preserves the saved request.
	setPolicy := func() {
		t.Helper()
		tx, e := s.policyTx(t.Context())
		requireNoError(t, e)
		defer tx.Rollback()
		requireNoError(t, applyOwnerPolicy(t.Context(), tx, node["node_id"], old.Name, true))
		requireNoError(t, tx.Commit())
	}
	setPolicy()
	checkCollision(t.Context())
	head, err := machineapps.Head(t.Context(), s.db, node["node_id"], old.RevisionID)
	requireNoError(t, err)
	if head.Desired != "absent" || head.Requested == nil || head.Requested.Desired != "present" {
		t.Fatal(head)
	}
	// Pending cleanup alone keeps the retired revision's names reserved.
	execSQL(t, s.db, `UPDATE lpcc.machine_app_requests SET intent=intent || '{"desired":"absent"}' WHERE node_id=$1 AND revision_id=$2`, node["node_id"], old.RevisionID)
	checkCollision(t.Context())
	// A saved request also holds the names after cleanup completes.
	execSQL(t, s.db, `UPDATE lpcc.machine_app_requests SET intent=intent || '{"desired":"present"}' WHERE node_id=$1 AND revision_id=$2`, node["node_id"], old.RevisionID)
	execSQL(t, s.db, `INSERT INTO lpcc.machine_app_completions(node_id,revision_id,generation,activation_generation,phase,apps_digest) VALUES($1,$2,$3,$4,'removed',$5)`, node["node_id"], old.RevisionID, head.Generation, head.ActivationGeneration, old.Digest)
	checkCollision(t.Context())
	execSQL(t, s.db, `DELETE FROM lpcc.machine_app_requests WHERE node_id=$1 AND revision_id=$2`, node["node_id"], old.RevisionID)
	if report := runAppNamePreflight(t, s.db); len(report) != 0 {
		t.Fatal(report)
	}
	requireNoError(t, Migrate(t.Context(), s.db))
	if count(t, s, `SELECT count(*) FROM lpcc.app_names WHERE normalized_name='clip' AND app_name='Current'`) != 1 {
		t.Fatal("migration did not reserve the eligible name")
	}
	for _, r := range []CatalogRevision{old, current} {
		stored, err := loadPinnedRevision(t.Context(), s.db, r.RevisionRef)
		requireNoError(t, err)
		if stored.RevisionRef != r.RevisionRef {
			t.Fatal(stored.RevisionRef)
		}
	}
	historical := namedCatalogSource(t, "OLD", "clip")
	requireStatus(t, request(t, s, "POST", "/api/admin/apps/validate", "session-a", map[string]string{"source_toml": historical}), 200)
	requireStatus(t, request(t, s, "POST", "/api/admin/apps", "session-a", map[string]string{"source_toml": historical}), 200)
}
