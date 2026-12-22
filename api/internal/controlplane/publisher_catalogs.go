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

var catalogSlugPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

func validCatalogApp(name string) bool {
	slug, local, qualified := strings.Cut(name, "/")
	if !qualified {
		return schema.ValidName(name)
	}
	return catalogSlugPattern.MatchString(slug) && schema.ValidName(local)
}

func qualifyCatalogApp(slug, name string) string {
	if slug == "" {
		return name
	}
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
	if !s.params.PublisherCatalogsEnabled {
		return nil, problem(503, "publisher_creation_disabled", "Publisher catalog creation is unavailable.")
	}
	var in struct {
		Slug string `json:"slug"`
	}
	if err := registryInput(r, &in); err != nil {
		return nil, err
	}
	if !catalogSlugPattern.MatchString(in.Slug) {
		return nil, problem(400, "invalid_catalog_slug", "Use 1 to 63 letters, digits, periods, underscores, or hyphens, starting with a letter or digit.")
	}
	return func(ctx context.Context, tx *sql.Tx, user UserIdentity) (AdminChange, error) {
		catalog := publisherCatalog{Slug: strings.ToLower(in.Slug)}
		err := tx.QueryRowContext(ctx, `INSERT INTO lpcc.publisher_catalogs(slug,owner_user_id) VALUES($1,$2)
		 ON CONFLICT(slug) DO NOTHING RETURNING catalog_id::text`, catalog.Slug, user.ID).Scan(&catalog.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return AdminChange{}, problem(409, "catalog_slug_unavailable", "This catalog slug is unavailable.")
		}
		if err != nil {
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
	after := r.URL.Query().Get("after_slug")
	if after != "" && !catalogSlugPattern.MatchString(after) {
		s.respondError(w, problem(400, "invalid_page", "Invalid catalog cursor."))
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT catalog_id::text,slug FROM lpcc.publisher_catalogs
	 WHERE owner_user_id=$1 AND slug>$2 ORDER BY slug LIMIT $3`, user.ID, strings.ToLower(after), limit+1)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer rows.Close()
	catalogs := []publisherCatalog{}
	for rows.Next() {
		var catalog publisherCatalog
		if err := rows.Scan(&catalog.ID, &catalog.Slug); err != nil {
			s.respondError(w, err)
			return
		}
		catalogs = append(catalogs, catalog)
	}
	if err := rows.Err(); err != nil {
		s.respondError(w, err)
		return
	}
	var next *string
	if len(catalogs) > limit {
		catalogs = catalogs[:limit]
		next = &catalogs[len(catalogs)-1].Slug
	}
	respond(w, 200, map[string]any{"catalogs": catalogs, "next_after_slug": next, "creation_enabled": s.params.PublisherCatalogsEnabled})
}

func (s *Server) authorizeCatalogPath(r *http.Request, user UserIdentity) (string, error) {
	slug := r.PathValue("catalog")
	if slug == "" {
		slug = catalogSlug(r.PathValue("name"))
	} else {
		if !catalogSlugPattern.MatchString(slug) {
			return "", problem(404, "catalog_not_found", "Catalog not found.")
		}
		slug = strings.ToLower(slug)
		r.SetPathValue("catalog", slug)
		if name := r.PathValue("name"); name != "" {
			if !schema.ValidName(name) {
				return "", problem(400, "invalid_app_name", "Use an unqualified workload name in the catalog path.")
			}
			r.SetPathValue("name", qualifyCatalogApp(slug, strings.ToLower(name)))
		}
	}
	return slug, requirePublisher(r.Context(), s.db, slug, user.ID)
}

func requirePublisher(ctx context.Context, q rowQuerier, slug, userID string) error {
	if slug == "" {
		return nil
	}
	var allowed bool
	err := q.QueryRowContext(ctx, `SELECT true FROM lpcc.publisher_catalogs WHERE slug=$1 AND owner_user_id=$2 FOR SHARE`, slug, userID).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "catalog_owner_required", "You must own this catalog to manage it.")
	}
	return err
}

func (s *Server) publisherRead(next func(http.ResponseWriter, *http.Request, UserIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, err := s.user(r.Context(), bearer(r))
		if err == nil {
			_, err = s.authorizeCatalogPath(r, user)
		}
		if err != nil {
			s.respondError(w, err)
			return
		}
		next(w, r, user)
	}
}
