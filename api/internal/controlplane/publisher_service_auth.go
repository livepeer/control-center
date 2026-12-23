package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"uuid"
)

const publisherTokenPrefix = "lpcc_pub_"
const activeServiceSponsor = `NOT u.is_anonymous AND (u.banned_until IS NULL OR u.banned_until<=clock_timestamp())`

const livePublisherCredential = ` FROM lpcc.publisher_service_credentials k
 JOIN lpcc.publisher_service_accounts a USING(account_id)
 WHERE k.credential_id=$1 AND k.revoked_at IS NULL
 AND a.disabled_at IS NULL AND k.expires_at>clock_timestamp()`

type registryActor struct {
	id           string
	credentialID string
}

func (a registryActor) kind() string {
	if a.credentialID != "" {
		return "service_account"
	}
	return "user"
}

type registryApply func(context.Context, *sql.Tx, registryActor) (AdminChange, error)

func (apply registryApply) forUser() AdminApply {
	if apply == nil {
		return nil
	}
	return func(ctx context.Context, tx *sql.Tx, user UserIdentity) (AdminChange, error) {
		return apply(ctx, tx, registryActor{id: user.ID})
	}
}

func (s *Server) publisherServiceActor(ctx context.Context, token string) (registryActor, error) {
	invalid := problem(401, "invalid_publisher_credential", "The publishing credential is invalid or expired.")
	id, encoded, found := strings.Cut(strings.TrimPrefix(token, publisherTokenPrefix), ".")
	if !found || len(encoded) != base64.RawURLEncoding.EncodedLen(32) || !validCredentialID(id) {
		return registryActor{}, invalid
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return registryActor{}, invalid
	}
	digest := sha256.Sum256(secret)
	actor := registryActor{credentialID: id}
	var stored []byte
	err = s.db.QueryRowContext(ctx, `SELECT a.account_id::text,k.verifier`+livePublisherCredential, id).Scan(&actor.id, &stored)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && subtle.ConstantTimeCompare(stored, digest[:]) != 1) {
		return registryActor{}, invalid
	}
	if err != nil {
		return registryActor{}, err
	}
	return actor, nil
}

func validCredentialID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil() && id.String() == raw
}

func (a registryActor) requireCatalogAccess(ctx context.Context, q rowQuerier, slug string, admin, retire bool) error {
	if a.credentialID == "" {
		return requireCatalogWriter(ctx, q, slug, a.id, admin)
	}
	if admin {
		return problem(403, "publisher_access_required", "Use the publisher catalog API.")
	}
	// Keep a human member live through the write, including against deletion by Auth.
	var member string
	err := q.QueryRowContext(ctx, `SELECT m.user_id::text`+livePublisherMembers+`
	 AND c.slug=$4 AND `+activeServiceSponsor+` AND m.catalog_id=(SELECT a.catalog_id`+livePublisherCredential+`
	  AND a.account_id=$2 AND (NOT $3::boolean OR a.can_retire))
	 ORDER BY m.user_id LIMIT 1 FOR SHARE OF u`, a.credentialID, a.id, retire, slug).Scan(&member)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "publisher_access_required", "This credential cannot perform that action in the catalog.")
	}
	return err
}

// Time can advance while acquiring publisher eligibility and revision locks.
func (a registryActor) requireLiveCredential(ctx context.Context, tx *sql.Tx) error {
	if a.credentialID == "" {
		return nil
	}
	var account string
	err := tx.QueryRowContext(ctx, `SELECT a.account_id::text`+livePublisherCredential+
		` AND a.account_id=$2`, a.credentialID, a.id).Scan(&account)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "publisher_access_required", "This credential cannot perform that action in the catalog.")
	}
	return err
}

func (a registryActor) requirePublishingEligibility(ctx context.Context, tx *sql.Tx, slug string) error {
	if a.credentialID == "" {
		return requirePublisherOperator(ctx, tx, a.id)
	}
	return requireServiceSponsor(ctx, tx, slug, "")
}

// Issuance and rotation require the acting member to qualify. Publication may
// rely on any qualifying member of the team.
func requireServiceSponsor(ctx context.Context, tx *sql.Tx, slug, userID string) error {
	var address string
	err := tx.QueryRowContext(ctx, `SELECT o.address FROM lpcc.publisher_catalogs c
	 JOIN lpcc.publisher_memberships m USING(catalog_id)
	 JOIN auth.users u ON u.id=m.user_id
	 JOIN lpcc.orchestrator_memberships om ON om.user_id=u.id
	 JOIN lpcc.orchestrators o ON o.address=om.orchestrator_address
	 WHERE c.slug=lower($1 COLLATE "C") AND u.deleted_at IS NULL AND o.retirement_requested_at IS NULL
	 AND `+activeServiceSponsor+` AND (NULLIF($2,'') IS NULL OR u.id=NULLIF($2,'')::uuid)
	 ORDER BY m.user_id,o.address LIMIT 1 FOR SHARE OF u,om,o`, slug, userID).Scan(&address)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(403, "publisher_orchestrator_required", "A catalog member must belong to an active orchestrator to publish.")
	}
	return err
}

func (s *Server) publisherAppRead(next func(http.ResponseWriter, *http.Request, UserIdentity)) http.HandlerFunc {
	userRead := s.publisherRead(next)
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r)
		if !strings.HasPrefix(token, publisherTokenPrefix) {
			userRead(w, r)
			return
		}
		actor, err := s.publisherServiceActor(r.Context(), token)
		if err == nil {
			_, err = s.authorizePublisherAppPath(r, actor, false)
		}
		if err != nil {
			s.respondError(w, err)
			return
		}
		// These catalog handlers derive their scope from the authorized path.
		next(w, r, UserIdentity{})
	}
}

func (s *Server) publisherAppMutation(action AdminAction, prepare func(*http.Request, registryActor) (registryApply, error)) http.HandlerFunc {
	userWrite := s.auditedMutation(action, false, func(r *http.Request, user UserIdentity) (AdminApply, error) {
		apply, err := prepare(r, registryActor{id: user.ID})
		return apply.forUser(), err
	})
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearer(r)
		if !strings.HasPrefix(token, publisherTokenPrefix) {
			userWrite(w, r)
			return
		}
		ctx := r.Context()
		actor, err := s.publisherServiceActor(ctx, token)
		if err == nil {
			var apply registryApply
			apply, err = prepare(r, actor)
			if err == nil {
				var change AdminChange
				change, err = s.applyAuditedChange(ctx, actor.kind(), actor.id, action, func(ctx context.Context, tx *sql.Tx) (AdminChange, error) {
					return apply(ctx, tx, actor)
				})
				if err == nil {
					respond(w, change.Status, change.Body)
					return
				}
			}
		}
		s.denied(action, actor.id, err)
		s.respondError(w, err)
	}
}
