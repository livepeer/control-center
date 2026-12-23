package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"uuid"
)

const (
	publisherInvitationAudience = "livepeer-publisher-invitation"
	publisherJoinScope          = "publishers:join"
)

func (s *Server) publisherMembers(ctx context.Context, userID, rawSlug string) ([]teamMember, error) {
	slug, _, err := s.publisherPath(ctx, userID, rawSlug, "")
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT u.id::text,COALESCE(u.email,'')`+livePublisherMembers+`
	 AND c.slug=$1 ORDER BY u.id`, slug)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []teamMember{}
	for rows.Next() {
		var member teamMember
		if err := rows.Scan(&member.UserID, &member.Email); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	return members, rows.Err()
}

func (s *Server) listPublisherMembers(w http.ResponseWriter, r *http.Request) {
	user, err := s.user(r.Context(), bearer(r))
	if err != nil {
		s.respondError(w, err)
		return
	}
	members, err := s.publisherMembers(r.Context(), user.ID, r.PathValue("catalog"))
	s.respondRegistry(w, map[string]any{"members": members}, err)
}

func (s *Server) preparePublisherRemoval(r *http.Request, user UserIdentity) (AdminApply, error) {
	slug, _, err := s.publisherPath(r.Context(), user.ID, r.PathValue("catalog"), "")
	if err != nil {
		return nil, err
	}
	target, err := uuid.Parse(r.PathValue("user_id"))
	if err != nil || target == uuid.Nil() {
		return nil, problem(404, "member_not_found", "Member not found.")
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		catalog, err := publisherMembership(ctx, tx, slug, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		var removed string
		err = tx.QueryRowContext(ctx, `DELETE FROM lpcc.publisher_memberships
		 WHERE catalog_id=$1 AND user_id=$2 RETURNING user_id::text`, catalog.ID, target.String()).Scan(&removed)
		if errors.Is(err, sql.ErrNoRows) {
			err = problem(404, "member_not_found", "Member not found.")
		}
		if err != nil {
			return AdminChange{}, err
		}
		// Hold a remaining live account through commit, including against deletion by Auth.
		var remaining string
		err = tx.QueryRowContext(ctx, `SELECT m.user_id::text`+livePublisherMembers+`
		 AND m.catalog_id=$1 ORDER BY m.user_id LIMIT 1 FOR SHARE OF u`, catalog.ID).Scan(&remaining)
		if errors.Is(err, sql.ErrNoRows) {
			err = problem(409, "last_member", "The last member cannot leave. Invite someone and wait for them to join first.")
		}
		if err != nil {
			return AdminChange{}, err
		}
		audit := AdminTarget{"publisher_member", catalog.ID + "/" + removed, "1"}
		return AdminChange{audit, true, http.StatusNoContent, nil}, nil
	}, nil
}

func (s *Server) preparePublisherInvitation(r *http.Request, user UserIdentity) (AdminApply, error) {
	slug, _, err := s.publisherPath(r.Context(), user.ID, r.PathValue("catalog"), "")
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		catalog, err := publisherMembership(ctx, tx, slug, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		claims := s.newInvitation(actor.ID, publisherInvitationAudience, publisherJoinScope)
		claims.CatalogID = catalog.ID
		token, err := s.params.signJWT(claims)
		if err != nil {
			return AdminChange{}, err
		}
		return AdminChange{
			Target: publisherInvitationTarget(&claims), Changed: true, Status: http.StatusOK,
			Body: map[string]any{"token": token, "expires_at": claims.ExpiresAt.Time},
		}, nil
	}, nil
}

func publisherInvitationTarget(c *invitationClaims) AdminTarget {
	return AdminTarget{"publisher_invitation", c.CatalogID + "/" + c.ID, "1"}
}

func (s *Server) readPublisherInvitation(r *http.Request) (*invitationClaims, error) {
	var in struct {
		Token string `json:"token"`
	}
	if boundedInput(r, &in, 16384) != nil {
		return nil, problem(400, "invalid_invitation", "Provide an invitation link.")
	}
	c, err := s.verifyScopedInvitation(in.Token, publisherInvitationAudience, publisherJoinScope)
	if err != nil {
		return nil, err
	}
	id, err := uuid.Parse(c.CatalogID)
	if err != nil || id == uuid.Nil() || id.String() != c.CatalogID || c.OrchestratorAddress != "" {
		return nil, problem(400, "invalid_invitation", "This invitation is invalid or has expired.")
	}
	return c, nil
}

func publisherInvitationCatalog(ctx context.Context, q rowQuerier, c *invitationClaims) (publisherCatalog, error) {
	var used bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM lpcc.publisher_invitation_acceptances WHERE invitation_id=$1)`, c.ID).Scan(&used)
	if err != nil {
		return publisherCatalog{}, err
	}
	if used {
		return publisherCatalog{}, problem(409, "invitation_used", "This invitation has already been accepted.")
	}
	var catalog publisherCatalog
	err = q.QueryRowContext(ctx, `SELECT c.catalog_id::text,c.slug`+livePublisherMembers+`
	 AND c.catalog_id=$1 AND m.user_id=$2 FOR SHARE OF u`, c.CatalogID, c.Subject).Scan(&catalog.ID, &catalog.Slug)
	if errors.Is(err, sql.ErrNoRows) {
		err = problem(403, "invitation_unavailable", "The inviter no longer has access to this publisher catalog.")
	}
	return catalog, err
}

func (s *Server) previewPublisherInvitation(w http.ResponseWriter, r *http.Request) {
	if _, err := s.user(r.Context(), bearer(r)); err != nil {
		s.respondError(w, err)
		return
	}
	claims, err := s.readPublisherInvitation(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	catalog, err := publisherInvitationCatalog(r.Context(), s.db, claims)
	s.respondRegistry(w, map[string]any{"catalog": catalog, "expires_at": claims.ExpiresAt.Time}, err)
}

func (s *Server) preparePublisherAcceptance(r *http.Request, _ UserIdentity) (AdminApply, error) {
	claims, err := s.readPublisherInvitation(r)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		catalog, err := publisherInvitationCatalog(ctx, tx, claims)
		if err != nil {
			return AdminChange{}, err
		}
		if err = lockPublisherAccount(ctx, tx, actor.ID); err != nil {
			return AdminChange{}, err
		}
		if !s.currentTime().Before(claims.ExpiresAt.Time) {
			return AdminChange{}, problem(400, "invalid_invitation", "This invitation has expired.")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO lpcc.publisher_invitation_acceptances
		 (invitation_id,catalog_id,inviter_user_id,accepted_by_user_id) VALUES($1,$2,$3,$4)`, claims.ID, catalog.ID, claims.Subject, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO lpcc.publisher_memberships(catalog_id,user_id) VALUES($1,$2)
		 ON CONFLICT DO NOTHING`, catalog.ID, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		return AdminChange{publisherInvitationTarget(claims), true, http.StatusOK, catalog}, nil
	}, nil
}

func (s *Server) preparePublisherRecovery(r *http.Request, _ UserIdentity) (AdminApply, error) {
	slug := r.PathValue("catalog")
	if !catalogSlugPattern.MatchString(slug) {
		return nil, problem(404, "catalog_not_found", "Catalog not found.")
	}
	var in struct {
		Email string `json:"email"`
	}
	if err := boundedInput(r, &in, 4096); err != nil {
		return nil, err
	}
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return nil, problem(400, "invalid_email", "Provide the existing account’s email address.")
	}
	if err := s.emailProvisioning(r.Context()); err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		if err := lockPublisherAccount(ctx, tx, actor.ID); err != nil {
			return AdminChange{}, err
		}
		var catalogID string
		err := tx.QueryRowContext(ctx, `SELECT catalog_id::text FROM lpcc.publisher_catalogs
		 WHERE slug=$1`, strings.ToLower(slug)).Scan(&catalogID)
		if errors.Is(err, sql.ErrNoRows) {
			err = problem(404, "catalog_not_found", "Catalog not found.")
		}
		if err != nil {
			return AdminChange{}, err
		}
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1`+livePublisherMembers+` AND m.catalog_id=$1)`, catalogID).Scan(&active)
		if err != nil {
			return AdminChange{}, err
		}
		if active {
			return AdminChange{}, problem(409, "publisher_has_members", "This publisher catalog already has an active member.")
		}
		userID, err := resolveAccount(ctx, tx, email)
		if err != nil {
			return AdminChange{}, err
		}
		if err := lockPublisherAccount(ctx, tx, userID); err != nil {
			return AdminChange{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO lpcc.publisher_memberships(catalog_id,user_id) VALUES($1,$2)`, catalogID, userID); err != nil {
			return AdminChange{}, err
		}
		return AdminChange{AdminTarget{"publisher_member", catalogID + "/" + userID, "1"}, true, http.StatusNoContent, nil}, nil
	}, nil
}
