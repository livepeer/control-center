package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"uuid"

	"github.com/livepeer/control-center/schema"
)

func definitionProblem(err error) error {
	if err == nil {
		return nil
	}
	var validation *schema.ValidationError
	if errors.As(err, &validation) {
		return &apiProblem{status: 400, reason: "invalid_definition", message: "Correct the definition's field errors.", fields: validation.Fields}
	}
	return err
}
func registryInput(r *http.Request, out any) error {
	return boundedInput(r, out, 2<<20)
}
func registryDefinition(source, slug string, previous *schema.DefinitionV1, reserved map[string]bool) (schema.DefinitionV1, []byte, error) {
	d, err := schema.ParseTOML([]byte(source))
	if err != nil {
		return d, nil, definitionProblem(err)
	}
	d.Name = strings.ToLower(d.Name)
	if len(d.Apps) == 0 && (previous == nil || len(previous.Apps) != 0) {
		return d, nil, definitionProblem(&schema.ValidationError{Fields: []schema.FieldError{{Path: "apps", Code: "invalid_field", Message: "Include at least one explicit public app."}}})
	}
	var fields []schema.FieldError
	exact, folded, seen := map[string]bool{}, map[string]string{}, map[string]bool{}
	if previous != nil {
		for _, app := range previous.Apps {
			exact[app.Name] = true
			key := strings.ToLower(app.Name)
			if _, exists := folded[key]; exists {
				folded[key] = "" // Ambiguous. An exact spelling is required.
			} else {
				folded[key] = app.Name
			}
		}
	}
	for i := range d.Apps {
		if len(fields) == schema.MaxValidationFields {
			break
		}
		app := &d.Apps[i]
		field := "apps[" + strconv.Itoa(i) + "].name"
		key := strings.ToLower(app.Name)
		if !exact[app.Name] {
			if _, exists := folded[key]; !exists {
				local := strings.TrimPrefix(key, slug+"/")
				if !schema.ValidName(local) {
					fields = append(fields, schema.FieldError{Path: field, Code: "invalid_field", Message: "Use a local app name or qualify it with this catalog slug."})
					continue
				}
				key = qualifyCatalogApp(slug, local)
				app.Name = key
			}
			if retained, exists := folded[key]; exists {
				if retained == "" {
					fields = append(fields, schema.FieldError{Path: field, Code: "invalid_field", Message: "Use the exact spelling of the existing public app name."})
					continue
				}
				app.Name = retained
			} else if reserved[key] {
				fields = append(fields, schema.FieldError{Path: field, Code: "invalid_field", Message: "This public app name is reserved by an existing workload."})
				continue
			}
		}
		if seen[key] {
			fields = append(fields, schema.FieldError{Path: field, Code: "invalid_field", Message: "Public app names must be unique regardless of case."})
		}
		seen[key] = true
	}
	if len(fields) > 0 {
		return d, nil, definitionProblem(&schema.ValidationError{Fields: fields})
	}
	// Validate again after qualification to enforce the canonical size and name limits.
	b, err := schema.CanonicalBytes(d)
	return d, b, definitionProblem(err)
}

func (s *Server) registryDefinition(ctx context.Context, source, slug string, previous *schema.DefinitionV1) (schema.DefinitionV1, []byte, error) {
	var data []byte
	if err := s.db.QueryRowContext(ctx, `SELECT reserved_app_names FROM lpcc.publisher_catalogs WHERE slug=$1`, slug).Scan(&data); err != nil {
		return schema.DefinitionV1{}, nil, err
	}
	var reserved map[string]bool
	if err := json.Unmarshal(data, &reserved); err != nil {
		return schema.DefinitionV1{}, nil, err
	}
	return registryDefinition(source, slug, previous, reserved)
}

type registryDraft struct {
	Source   string `json:"source_toml"`
	Catalog  string `json:"catalog,omitempty"`
	Expected string `json:"expected_head_revision_id,omitempty"`
}

func registryCatalog(r *http.Request, selected string) (slug string, admin bool, err error) {
	if slug = r.PathValue("catalog"); slug != "" {
		return slug, false, nil
	}
	if name := r.PathValue("name"); name != "" {
		if !validCatalogApp(name) {
			return "", true, problem(400, "invalid_app_name", "Use a valid catalog app path.")
		}
		return catalogSlug(name), true, nil
	}
	if selected == "" {
		selected = defaultCatalogSlug
	}
	if !catalogSlugPattern.MatchString(selected) {
		return "", true, problem(400, "invalid_catalog_slug", "Choose a valid catalog slug.")
	}
	return strings.ToLower(selected), true, nil
}

func (s *Server) validateApp(w http.ResponseWriter, r *http.Request, user UserIdentity) {
	var input registryDraft
	if err := registryInput(r, &input); err != nil {
		s.respondError(w, err)
		return
	}
	slug, admin, err := registryCatalog(r, input.Catalog)
	if err == nil && admin {
		err = requireCatalogWriter(r.Context(), s.db, slug, user.ID, true)
	}
	if err != nil {
		s.respondError(w, err)
		return
	}
	result, err := s.validateRegistryDefinition(r.Context(), input.Source, slug, r.PathValue("name"), input.Expected)
	s.respondRegistry(w, result, err)
}

func (s *Server) priorDefinition(ctx context.Context, name, revision string, requireHead bool) (*schema.DefinitionV1, error) {
	if name == "" {
		return nil, nil
	}
	var canonical []byte
	err := s.db.QueryRowContext(ctx, `SELECT r.canonical FROM lpcc.apps a LEFT JOIN lpcc.app_revisions r ON r.app_name=a.name
	 AND r.revision_id=COALESCE(NULLIF($2,'')::uuid,a.head_revision_id) AND (NOT $3 OR r.revision_id=a.head_revision_id)
	 WHERE a.name=lower($1 COLLATE "C")`, name, revision, requireHead).Scan(&canonical)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, problem(404, "app_not_found", "App not found.")
	}
	if err != nil {
		return nil, err
	}
	if canonical == nil {
		return nil, staleRegistryHead()
	}
	d, err := schema.DecodeCanonical(canonical)
	return &d, err
}

func (s *Server) validateRegistryDefinition(ctx context.Context, source, slug, name, expected string) (map[string]any, error) {
	if expected != "" {
		id, err := uuid.Parse(expected)
		if err != nil || id == uuid.Nil() || name == "" {
			return nil, problem(400, "invalid_precondition", "Provide the workload name and expected_head_revision_id.")
		}
		expected = id.String()
	}
	previous, err := s.priorDefinition(ctx, name, expected, true)
	if err != nil {
		return nil, err
	}
	d, b, err := s.registryDefinition(ctx, source, slug, previous)
	if err != nil {
		return nil, err
	}
	if name != "" && qualifyCatalogApp(slug, d.Name) != strings.ToLower(name) {
		return nil, problem(400, "app_name_mismatch", "Definition name must match the app path.")
	}
	return map[string]any{"definition": d, "canonical_format": schema.CanonicalFormat, "digest": schema.Digest(b)}, nil
}

func (s *Server) respondRegistry(w http.ResponseWriter, result any, err error) {
	if err != nil {
		s.respondError(w, err)
		return
	}
	respond(w, 200, result)
}

func (s *Server) authorizeRegistryWrite(r *http.Request, actor registryActor, selected string, retire bool) (string, bool, error) {
	if r.PathValue("catalog") != "" {
		slug, err := s.authorizePublisherAppPath(r, actor, retire)
		return slug, false, err
	}
	slug, admin, err := registryCatalog(r, selected)
	if err == nil {
		err = actor.requireCatalogAccess(r.Context(), s.db, slug, true, retire)
	}
	return slug, admin, err
}

func (s *Server) preparePublication(r *http.Request, user UserIdentity) (AdminApply, error) {
	apply, err := s.preparePublicationFor(r, registryActor{id: user.ID})
	return apply.forUser(), err
}

func (s *Server) preparePublicationFor(r *http.Request, actor registryActor) (registryApply, error) {
	var input registryDraft
	if err := registryInput(r, &input); err != nil {
		return nil, err
	}
	slug, admin, err := s.authorizeRegistryWrite(r, actor, input.Catalog, false)
	if err != nil {
		return nil, err
	}
	return s.prepareRegistryPublication(r.Context(), slug, r.PathValue("name"), input.Source, input.Expected, admin)
}

func staleRegistryHead() error {
	return problem(409, "stale_head", "Another revision has been published. Refresh before publishing.")
}

func (s *Server) prepareRegistryPublication(ctx context.Context, slug, name, source, expected string, admin bool) (registryApply, error) {
	create := name == ""
	if create && expected != "" {
		return nil, problem(400, "invalid_precondition", "Provide a workload name when updating a revision.")
	}
	if !create {
		parsed, err := uuid.Parse(expected)
		if err != nil || parsed == (uuid.UUID{}) {
			return nil, problem(400, "invalid_precondition", "Provide expected_head_revision_id as a UUID.")
		}
		expected = parsed.String()
	}
	previous, err := s.priorDefinition(ctx, name, expected, false)
	if err != nil {
		return nil, err
	}
	d, b, err := s.registryDefinition(ctx, source, slug, previous)
	if err != nil {
		return nil, err
	}
	appPath := qualifyCatalogApp(slug, d.Name)
	if !create && appPath != strings.ToLower(name) {
		return nil, problem(400, "app_name_mismatch", "Definition name must match the app path.")
	}

	return func(ctx context.Context, tx *sql.Tx, actor registryActor) (AdminChange, error) {
		if err := actor.requireCatalogAccess(ctx, tx, slug, admin, false); err != nil {
			return AdminChange{}, err
		}
		if err := actor.requirePublishingEligibility(ctx, tx, slug); err != nil {
			return AdminChange{}, err
		}
		if err := actor.requireLiveCredential(ctx, tx); err != nil {
			return AdminChange{}, err
		}
		return s.publishRevision(ctx, tx, actor, appPath, slug, d, source, expected, create, b)
	}, nil
}
func (s *Server) prepareRetireApp(r *http.Request, user UserIdentity) (AdminApply, error) {
	apply, err := s.prepareRetirementFor(r, registryActor{id: user.ID})
	return apply.forUser(), err
}

func (s *Server) prepareRetirementFor(r *http.Request, actor registryActor) (registryApply, error) {
	slug, admin, err := s.authorizeRegistryWrite(r, actor, "", true)
	if err != nil {
		return nil, err
	}

	var input struct {
		Expected int64 `json:"expected_state_version"`
	}
	if err := registryInput(r, &input); err != nil {
		return nil, err
	}
	return prepareRegistryRetirement(slug, r.PathValue("name"), r.PathValue("revision_id"), input.Expected, admin)
}

func prepareRegistryRetirement(slug, name, revisionID string, expected int64, admin bool) (registryApply, error) {
	id, err := uuid.Parse(revisionID)
	if err != nil || expected < 1 {
		return nil, problem(400, "invalid_precondition", "Provide a revision UUID and positive expected_state_version.")
	}
	return func(ctx context.Context, tx *sql.Tx, actor registryActor) (AdminChange, error) {
		if err := actor.requireCatalogAccess(ctx, tx, slug, admin, true); err != nil {
			return AdminChange{}, err
		}
		rev, err := loadRevision(ctx, tx, name, id.String())
		if err != nil {
			return AdminChange{}, err
		}
		changed := rev.Lifecycle.RetiredAt == nil
		if changed {
			if rev.Lifecycle.Version != expected {
				return AdminChange{}, problem(409, "stale_revision_state", "Revision state changed. Refresh before retiring.")
			}
			if err := actor.requireLiveCredential(ctx, tx); err != nil {
				return AdminChange{}, err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE lpcc.app_revision_state SET version=2,retired_at=now(),retired_by=$2,retired_by_kind=$3 WHERE revision_id=$1`, id.String(), actor.id, actor.kind()); err != nil {
				return AdminChange{}, err
			}
			rev, err = loadRevision(ctx, tx, name, id.String())
			if err != nil {
				return AdminChange{}, err
			}
		}
		return AdminChange{rev.target(), changed, 200, map[string]any{"revision": rev, "changed": changed}}, nil
	}, nil
}

type AppSummary struct {
	Name                string          `json:"name"`
	Head                RevisionSummary `json:"head"`
	RevisionCount       int64           `json:"revision_count"`
	ActiveRevisionCount int64           `json:"active_revision_count"`
}

const appSummaryColumns = `a.name,a.next_revision-1,(SELECT count(*) FROM lpcc.app_revisions ar JOIN lpcc.app_revision_state ast USING(revision_id) WHERE ar.app_name=a.name AND ast.retired_at IS NULL),` + revisionSummaryColumns
const appSummaryFrom = ` FROM lpcc.apps a JOIN lpcc.app_revisions r ON r.revision_id=a.head_revision_id JOIN lpcc.app_revision_state s USING(revision_id) `

func readAppSummary(row scanner) (AppSummary, error) {
	var a AppSummary
	h := &a.Head
	err := row.Scan(&a.Name, &a.RevisionCount, &a.ActiveRevisionCount, &h.RevisionID, &h.Digest, &h.Revision, &h.AppVersion, &h.SchemaVersion, &h.PublishedAt, &h.Lifecycle.Version, &h.Lifecycle.RetiredAt)
	return a, err
}

func (s *Server) appSummary(ctx context.Context, name string) (AppSummary, error) {
	a, err := readAppSummary(s.db.QueryRowContext(ctx, `SELECT `+appSummaryColumns+appSummaryFrom+`WHERE a.name=lower($1 COLLATE "C")`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return a, problem(404, "app_not_found", "App not found.")
	}
	return a, err
}

const registryPageSize = 50

func pageLimit(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return registryPageSize, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 100 {
		return 0, problem(400, "invalid_page", "limit must be between 1 and 100.")
	}
	return n, nil
}
func (s *Server) listApps(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	result, err := s.registryAppList(r.Context(), r.PathValue("catalog"), r.URL.Query().Get("after_name"), limit)
	s.respondRegistry(w, result, err)
}

func (s *Server) registryAppList(ctx context.Context, slug, after string, limit int) (map[string]any, error) {
	if after != "" && !validCatalogApp(after) {
		return nil, problem(400, "invalid_page", "Invalid app cursor.")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+appSummaryColumns+appSummaryFrom+`WHERE a.name>lower($1 COLLATE "C") AND ($3='' OR a.catalog_slug=$3) ORDER BY a.name LIMIT $2`, after, limit+1, slug)
	if err != nil {
		return nil, err
	}
	apps := []AppSummary{}
	for rows.Next() {
		var a AppSummary
		if a, err = readAppSummary(rows); err != nil {
			break
		}
		apps = append(apps, a)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return nil, err
	}
	var next *string
	if len(apps) > limit {
		apps = apps[:limit]
		next = &apps[len(apps)-1].Name
	}
	return map[string]any{"apps": apps, "next_after_name": next}, nil
}
func (s *Server) inspectApp(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	before := int64(math.MaxInt64)
	if raw := r.URL.Query().Get("before_revision"); raw != "" {
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before < 1 {
			s.respondError(w, problem(400, "invalid_page", "Invalid revision cursor."))
			return
		}
	}
	result, err := s.registryAppHistory(r.Context(), r.PathValue("name"), before, limit)
	s.respondRegistry(w, result, err)
}

func (s *Server) registryAppHistory(ctx context.Context, name string, before int64, limit int) (map[string]any, error) {
	a, err := s.appSummary(ctx, name)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+revisionSummaryColumns+revisionFrom+`WHERE r.app_name=$1 AND r.revision<$2 ORDER BY r.revision DESC LIMIT $3`, a.Name, before, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	revisions := []RevisionSummary{}
	for rows.Next() {
		var v RevisionSummary
		if err = rows.Scan(&v.RevisionID, &v.Digest, &v.Revision, &v.AppVersion, &v.SchemaVersion, &v.PublishedAt, &v.Lifecycle.Version, &v.Lifecycle.RetiredAt); err != nil {
			break
		}
		revisions = append(revisions, v)
	}
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		return nil, err
	}
	var next *int64
	if len(revisions) > limit {
		revisions = revisions[:limit]
		next = &revisions[len(revisions)-1].Revision
	}
	return map[string]any{"app": a, "revisions": revisions, "next_before_revision": next}, nil
}
func (s *Server) inspectAppRevision(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	rev, err := s.registryRevision(r.Context(), r.PathValue("name"), r.PathValue("revision_id"))
	s.respondRegistry(w, rev, err)
}

func (s *Server) registryRevision(ctx context.Context, name, revisionID string) (CatalogRevision, error) {
	id, err := uuid.Parse(revisionID)
	if err != nil {
		return CatalogRevision{}, problem(400, "invalid_revision_id", "Provide a revision UUID.")
	}
	return loadRevision(ctx, s.db, name, id.String())
}
