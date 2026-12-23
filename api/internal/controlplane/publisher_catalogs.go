package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/livepeer/control-center/schema"
)

const defaultCatalogSlug = "control-center"
const maxCatalogsPerPublisher = 3

var catalogSlugPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func validCatalogApp(name string) bool {
	slug, local, qualified := strings.Cut(name, "/")
	return qualified && catalogSlugPattern.MatchString(slug) && schema.ValidName(local)
}

func qualifyCatalogApp(slug, name string) string {
	return slug + "/" + name
}

func catalogSlug(path string) string {
	if slug, _, qualified := strings.Cut(path, "/"); qualified {
		return strings.ToLower(slug)
	}
	return ""
}

type publisherCatalog struct {
	ID   string `json:"catalog_id"`
	Slug string `json:"slug"`
}

func (s *Server) prepareCreateCatalog(r *http.Request, _ UserIdentity) (AdminApply, error) {
	var in catalogCreation
	if err := registryInput(r, &in); err != nil {
		return nil, err
	}
	return prepareCatalogCreation(in.Slug)
}

type catalogCreation struct {
	Slug string `json:"slug" jsonschema:"Available catalog slug"`
}

func prepareCatalogCreation(slug string) (AdminApply, error) {
	if !catalogSlugPattern.MatchString(slug) {
		return nil, problem(400, "invalid_catalog_slug", "Use 1 to 63 letters, digits, periods, underscores, or hyphens, starting with a letter or digit.")
	}
	return func(ctx context.Context, tx *sql.Tx, user UserIdentity) (AdminChange, error) {
		if err := requirePublisherOperator(ctx, tx, user.ID); err != nil {
			return AdminChange{}, err
		}
		catalog := publisherCatalog{Slug: strings.ToLower(slug)}
		err := tx.QueryRowContext(ctx, `INSERT INTO lpcc.publisher_catalogs(slug) VALUES($1)
		 ON CONFLICT(slug) DO NOTHING RETURNING catalog_id::text`, catalog.Slug).Scan(&catalog.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return AdminChange{}, problem(409, "catalog_slug_unavailable", "This catalog slug is unavailable.")
		}
		if err != nil {
			return AdminChange{}, err
		}
		if err := addPublisherMember(ctx, tx, catalog.ID, user.ID); err != nil {
			return AdminChange{}, err
		}
		return AdminChange{AdminTarget{"publisher_catalog", catalog.ID, "1"}, true, 201, catalog}, nil
	}, nil
}

func (s *Server) listPublisherCatalogs(w http.ResponseWriter, r *http.Request, user UserIdentity) {
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	catalogs, err := s.publisherCatalogList(r.Context(), user.ID, r.URL.Query().Get("after_slug"), limit)
	s.respondRegistry(w, catalogs, err)
}

func (s *Server) publisherCatalogList(ctx context.Context, userID, after string, limit int) (map[string]any, error) {
	if after != "" && !catalogSlugPattern.MatchString(after) {
		return nil, problem(400, "invalid_page", "Invalid catalog cursor.")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT c.catalog_id::text,c.slug`+livePublisherMembers+`
	 AND m.user_id=$1 AND c.slug>$2 ORDER BY c.slug LIMIT $3`, userID, strings.ToLower(after), limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	catalogs := []publisherCatalog{}
	for rows.Next() {
		var catalog publisherCatalog
		if err := rows.Scan(&catalog.ID, &catalog.Slug); err != nil {
			return nil, err
		}
		catalogs = append(catalogs, catalog)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var next *string
	if len(catalogs) > limit {
		catalogs = catalogs[:limit]
		next = &catalogs[len(catalogs)-1].Slug
	}
	return map[string]any{"catalogs": catalogs, "next_after_slug": next}, nil
}

func (s *Server) authorizePublisherAppPath(r *http.Request, actor registryActor, retire bool) (string, error) {
	slug, path, err := s.publisherActorPath(r.Context(), actor, r.PathValue("catalog"), r.PathValue("name"), retire)
	if err != nil {
		return "", err
	}
	r.SetPathValue("catalog", slug)
	r.SetPathValue("name", path)
	return slug, nil
}

func (s *Server) publisherPath(ctx context.Context, userID, slug, name string) (string, string, error) {
	return s.publisherActorPath(ctx, registryActor{id: userID}, slug, name, false)
}

func (s *Server) publisherActorPath(ctx context.Context, actor registryActor, slug, name string, retire bool) (string, string, error) {
	slug, name, err := normalizePublisherPath(slug, name)
	if err == nil {
		err = actor.requireCatalogAccess(ctx, s.db, slug, false, retire)
	}
	return slug, name, err
}

func normalizePublisherPath(slug, name string) (string, string, error) {
	if !catalogSlugPattern.MatchString(slug) {
		return "", "", problem(404, "catalog_not_found", "Catalog not found.")
	}
	slug = strings.ToLower(slug)
	if name != "" {
		if !schema.ValidName(name) {
			return "", "", problem(400, "invalid_app_name", "Use an unqualified workload name in the catalog path.")
		}
		name = qualifyCatalogApp(slug, strings.ToLower(name))
	}
	return slug, name, nil
}

func requireCatalogWriter(ctx context.Context, q rowQuerier, slug, userID string, admin bool) error {
	if admin {
		if err := lockPublisherAccount(ctx, q, userID); err != nil {
			return err
		}
		var teamless bool
		err := q.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1`+livePublisherMembers+` AND m.catalog_id=catalog.catalog_id)
		 FROM lpcc.publisher_catalogs catalog WHERE slug=$1`, slug).Scan(&teamless)
		if errors.Is(err, sql.ErrNoRows) {
			return problem(404, "catalog_not_found", "Catalog not found.")
		}
		if err != nil || teamless {
			return err
		}
	}
	_, err := publisherMembership(ctx, q, slug, userID)
	return err
}

const activePublisherAccount = `u.deleted_at IS NULL AND NOT u.is_anonymous AND (u.banned_until IS NULL OR u.banned_until<=now())`

const livePublisherMembers = ` FROM lpcc.publisher_memberships m
 JOIN lpcc.publisher_catalogs c USING(catalog_id)
 JOIN auth.users u ON u.id=m.user_id
 WHERE ` + activePublisherAccount

func publisherMembership(ctx context.Context, q rowQuerier, slug, userID string) (publisherCatalog, error) {
	var catalog publisherCatalog
	err := q.QueryRowContext(ctx, `SELECT c.catalog_id::text,c.slug`+livePublisherMembers+`
	 AND c.slug=$1 AND m.user_id=$2 FOR SHARE OF u`, slug, userID).Scan(&catalog.ID, &catalog.Slug)
	if errors.Is(err, sql.ErrNoRows) {
		err = problem(403, "publisher_access_required", "Publisher catalog access is required.")
	}
	return catalog, err
}

func lockPublisherAccount(ctx context.Context, q rowQuerier, userID string) error {
	var id string
	err := q.QueryRowContext(ctx, `SELECT u.id::text FROM auth.users u WHERE u.id=$1 AND `+activePublisherAccount+` FOR SHARE`, userID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "publisher_account_unavailable", "This account cannot manage a publisher catalog.")
	}
	return err
}

func requirePublisherOperator(ctx context.Context, tx *sql.Tx, userID string) error {
	if err := lockPublisherAccount(ctx, tx, userID); err != nil {
		return err
	}
	var address string
	err := tx.QueryRowContext(ctx, `SELECT o.address FROM lpcc.orchestrator_memberships m
	 JOIN lpcc.orchestrators o ON o.address=m.orchestrator_address
	 WHERE m.user_id=$1 AND o.retirement_requested_at IS NULL
	 ORDER BY o.address LIMIT 1 FOR SHARE OF m,o`, userID).Scan(&address)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "publisher_orchestrator_required", "The account must belong to an active orchestrator to publish or join a publisher catalog.")
	}
	return err
}

// Publisher writes share the policy transaction lock, including when two
// invitations for different catalogs are accepted concurrently.
func addPublisherMember(ctx context.Context, tx *sql.Tx, catalogID, userID string) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO lpcc.publisher_memberships(catalog_id,user_id) VALUES($1,$2)
	 ON CONFLICT DO NOTHING`, catalogID, userID)
	if err != nil {
		return err
	}
	if added, err := result.RowsAffected(); err != nil || added == 0 {
		return err
	}
	var memberships int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM lpcc.publisher_memberships WHERE user_id=$1`, userID).Scan(&memberships); err != nil {
		return err
	}
	if memberships > maxCatalogsPerPublisher {
		return problem(409, "publisher_catalog_limit", "The account already belongs to three publisher catalogs.")
	}
	return nil
}

func (s *Server) publisherRead(next func(http.ResponseWriter, *http.Request, UserIdentity), allowService bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var actor registryActor
		var user UserIdentity
		var err error
		token := bearer(r)
		if allowService && r.PathValue("catalog") != "" && strings.HasPrefix(token, publisherTokenPrefix) {
			actor, err = s.publisherServiceActor(r.Context(), token)
		} else {
			user, err = s.user(r.Context(), token)
			actor.id = user.ID
		}
		if err == nil && r.PathValue("catalog") != "" {
			_, err = s.authorizePublisherAppPath(r, actor, false)
		}
		if err != nil {
			s.respondError(w, err)
			return
		}
		next(w, r, user)
	}
}
