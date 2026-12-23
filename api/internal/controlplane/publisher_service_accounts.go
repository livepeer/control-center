package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"uuid"
)

type publisherServiceAccount struct {
	ID         string     `json:"account_id"`
	Name       string     `json:"name"`
	CanRetire  bool       `json:"can_retire"`
	DisabledAt *time.Time `json:"disabled_at,omitempty"`
}

type publisherServiceCredential struct {
	ID        string    `json:"credential_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"token"`
}

func (s *Server) listPublisherServiceAccounts(w http.ResponseWriter, r *http.Request, _ UserIdentity) {
	limit, err := pageLimit(r)
	if err != nil {
		s.respondError(w, err)
		return
	}
	after := r.URL.Query().Get("after_id")
	if after != "" && !validCredentialID(after) {
		s.respondError(w, problem(400, "invalid_page", "Use an account UUID as the cursor."))
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT a.account_id::text,a.name,a.can_retire,a.disabled_at,
	 COALESCE((SELECT json_agg(json_build_object('credential_id',k.credential_id,'expires_at',k.expires_at) ORDER BY k.credential_id)
	  FROM lpcc.publisher_service_credentials k WHERE k.account_id=a.account_id
	  AND k.revoked_at IS NULL AND k.expires_at>clock_timestamp() AND a.disabled_at IS NULL),'[]'::json)
	 FROM lpcc.publisher_service_accounts a JOIN lpcc.publisher_catalogs c USING(catalog_id)
	 WHERE c.slug=$1 AND (NULLIF($2,'') IS NULL OR a.account_id>NULLIF($2,'')::uuid) ORDER BY a.account_id LIMIT $3`,
		r.PathValue("catalog"), after, limit+1)
	if err != nil {
		s.respondError(w, err)
		return
	}
	defer rows.Close()
	type entry struct {
		publisherServiceAccount
		Credentials json.RawMessage `json:"credentials"`
	}
	accounts := []entry{}
	for rows.Next() {
		var account entry
		if err := rows.Scan(&account.ID, &account.Name, &account.CanRetire, &account.DisabledAt, &account.Credentials); err != nil {
			s.respondError(w, err)
			return
		}
		accounts = append(accounts, account)
	}
	var next *string
	if len(accounts) > limit {
		next = &accounts[limit-1].ID
		accounts = accounts[:limit]
	}
	s.respondRegistry(w, map[string]any{"service_accounts": accounts, "next_after_id": next}, rows.Err())
}

func (s *Server) preparePublisherServiceCreation(r *http.Request, _ UserIdentity) (AdminApply, error) {
	slug, _, err := normalizePublisherPath(r.PathValue("catalog"), "")
	if err != nil {
		return nil, err
	}
	var in struct {
		Name      string `json:"name"`
		CanRetire bool   `json:"can_retire"`
	}
	if err := boundedInput(r, &in, 4096); err != nil {
		return nil, err
	}
	if !catalogSlugPattern.MatchString(in.Name) {
		return nil, problem(400, "invalid_service_account_name", "Use 1 to 63 letters, digits, periods, underscores, or hyphens, starting with a letter or digit.")
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		catalog, err := publisherMembership(ctx, tx, slug, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		if err := requirePublisherOperator(ctx, tx, actor.ID); err != nil {
			return AdminChange{}, err
		}
		account := publisherServiceAccount{Name: strings.ToLower(in.Name), CanRetire: in.CanRetire}
		err = tx.QueryRowContext(ctx, `INSERT INTO lpcc.publisher_service_accounts(catalog_id,name,can_retire)
		 VALUES($1,$2,$3) ON CONFLICT(catalog_id,name) WHERE disabled_at IS NULL DO NOTHING RETURNING account_id::text`,
			catalog.ID, account.Name, account.CanRetire).Scan(&account.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return AdminChange{}, problem(409, "service_account_name_unavailable", "A service account already uses that name.")
		}
		if err != nil {
			return AdminChange{}, err
		}
		credential, err := issuePublisherCredential(ctx, tx, account.ID)
		if err != nil {
			return AdminChange{}, err
		}
		return AdminChange{AdminTarget{"publisher_service_account", account.ID, "1"}, true, 201,
			map[string]any{"service_account": account, "credential": credential}}, nil
	}, nil
}

func issuePublisherCredential(ctx context.Context, tx *sql.Tx, account string) (publisherServiceCredential, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return publisherServiceCredential{}, err
	}
	digest := sha256.Sum256(secret[:])
	credential := publisherServiceCredential{ID: uuid.New().String()}
	credential.Token = publisherTokenPrefix + credential.ID + "." + base64.RawURLEncoding.EncodeToString(secret[:])
	err := tx.QueryRowContext(ctx, `INSERT INTO lpcc.publisher_service_credentials(credential_id,account_id,verifier,expires_at)
	 VALUES($1,$2,$3,clock_timestamp()+interval '30 days') RETURNING expires_at`, credential.ID, account, digest[:]).Scan(&credential.ExpiresAt)
	return credential, err
}

func preparePublisherServiceChange(r *http.Request, apply func(context.Context, *sql.Tx, UserIdentity, publisherServiceAccount) (AdminChange, error)) (AdminApply, error) {
	slug, _, err := normalizePublisherPath(r.PathValue("catalog"), "")
	if err != nil {
		return nil, err
	}
	id := r.PathValue("account_id")
	missing := problem(404, "publisher_service_account_not_found", "Service account not found.")
	if !validCredentialID(id) {
		return nil, missing
	}
	return func(ctx context.Context, tx *sql.Tx, actor UserIdentity) (AdminChange, error) {
		catalog, err := publisherMembership(ctx, tx, slug, actor.ID)
		if err != nil {
			return AdminChange{}, err
		}
		account := publisherServiceAccount{ID: id}
		err = tx.QueryRowContext(ctx, `SELECT disabled_at FROM lpcc.publisher_service_accounts WHERE catalog_id=$1 AND account_id=$2`,
			catalog.ID, id).Scan(&account.DisabledAt)
		if errors.Is(err, sql.ErrNoRows) {
			return AdminChange{}, missing
		}
		if err != nil {
			return AdminChange{}, err
		}
		return apply(ctx, tx, actor, account)
	}, nil
}

func (s *Server) preparePublisherServiceRotation(r *http.Request, _ UserIdentity) (AdminApply, error) {
	return preparePublisherServiceChange(r, func(ctx context.Context, tx *sql.Tx, actor UserIdentity, account publisherServiceAccount) (AdminChange, error) {
		if account.DisabledAt != nil {
			return AdminChange{}, problem(409, "publisher_service_account_disabled", "This service account is disabled.")
		}
		if err := requirePublisherOperator(ctx, tx, actor.ID); err != nil {
			return AdminChange{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE lpcc.publisher_service_credentials SET expires_at=clock_timestamp()+interval '1 hour'
		 WHERE account_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()+interval '1 hour'`, account.ID); err != nil {
			return AdminChange{}, err
		}
		credential, err := issuePublisherCredential(ctx, tx, account.ID)
		return AdminChange{AdminTarget{"publisher_credential", credential.ID, "1"}, true, 201, credential}, err
	})
}

func (s *Server) preparePublisherServiceDisable(r *http.Request, _ UserIdentity) (AdminApply, error) {
	return preparePublisherServiceChange(r, func(ctx context.Context, tx *sql.Tx, _ UserIdentity, account publisherServiceAccount) (AdminChange, error) {
		change := AdminChange{AdminTarget{"publisher_service_account", account.ID, "2"}, account.DisabledAt == nil, 204, nil}
		if !change.Changed {
			return change, nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE lpcc.publisher_service_accounts SET disabled_at=clock_timestamp() WHERE account_id=$1`, account.ID)
		return change, err
	})
}

func (s *Server) preparePublisherCredentialRevocation(r *http.Request, _ UserIdentity) (AdminApply, error) {
	id := r.PathValue("credential_id")
	if !validCredentialID(id) {
		return nil, problem(404, "publisher_credential_not_found", "Publishing credential not found.")
	}
	return preparePublisherServiceChange(r, func(ctx context.Context, tx *sql.Tx, _ UserIdentity, account publisherServiceAccount) (AdminChange, error) {
		var revoked bool
		err := tx.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM lpcc.publisher_service_credentials WHERE credential_id=$1 AND account_id=$2`,
			id, account.ID).Scan(&revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return AdminChange{}, problem(404, "publisher_credential_not_found", "Publishing credential not found.")
		}
		change := AdminChange{AdminTarget{"publisher_credential", id, "2"}, !revoked, 204, nil}
		if err != nil || revoked {
			return change, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE lpcc.publisher_service_credentials SET revoked_at=clock_timestamp() WHERE credential_id=$1`, id)
		return change, err
	})
}

func revokeRecoveredPublisherCredentials(ctx context.Context, tx *sql.Tx, catalogID, actorID string) error {
	result, err := tx.ExecContext(ctx, `UPDATE lpcc.publisher_service_credentials k SET revoked_at=clock_timestamp()
	 FROM lpcc.publisher_service_accounts a WHERE k.account_id=a.account_id AND a.catalog_id=$1 AND k.revoked_at IS NULL`, catalogID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed == 0 {
		return err
	}
	return writeAudit(ctx, tx, "user", actorID, "publisher.credential.recovery_revoke", AdminTarget{"publisher_catalog", catalogID, "1"}, "success", "changed")
}
