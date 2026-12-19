package controlplane

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/livepeer/control-center/schema"
)

func storedAppName(ctx context.Context, q rowQuerier, name string) (string, error) {
	var stored string
	err := q.QueryRowContext(ctx, `SELECT name FROM lpcc.apps WHERE lower(name)=lower($1 COLLATE "C")`, name).Scan(&stored)
	return stored, err
}

type appNameConflict struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	Owner string `json:"owner"`
}

func (c appNameConflict) problem() error {
	message := fmt.Sprintf("App name %q appears more than once in this definition.", c.Name)
	if c.Owner != "" {
		message = fmt.Sprintf("App name %q belongs to %q.", c.Name, c.Owner)
	}
	const reason = "app_name_conflict"
	return &apiProblem{status: http.StatusConflict, reason: reason, message: "Choose a unique app name.", fields: []schema.FieldError{
		{Path: c.Path, Code: reason, Message: message},
	}}
}

func validateAppNames(ctx context.Context, db *sql.DB, appName string, canonical []byte) error {
	rows, err := db.QueryContext(ctx, `SELECT names.normalized_name,names.spelling,names.field_path,COALESCE(claim.app_name,'')
 FROM lpcc.app_definition_names($1::jsonb) names
 LEFT JOIN lpcc.app_names claim ON claim.normalized_name=names.normalized_name COLLATE "C"
 ORDER BY names.ordinal`, string(canonical))
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var name string
		var claim appNameConflict
		if err = rows.Scan(&name, &claim.Name, &claim.Path, &claim.Owner); err != nil {
			return err
		}
		if claim.Owner != "" && claim.Owner != appName {
			return claim.problem()
		}
		if claim.Path == "name" {
			continue
		}
		if seen[name] {
			claim.Owner = ""
			return claim.problem()
		}
		seen[name] = true
	}
	return rows.Err()
}

func publicationNameProblem(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		return err
	}
	switch pgErr.ConstraintName {
	case "apps_folded_name_key", "apps_pkey":
		return problem(http.StatusConflict, "app_exists", "App already exists; publish a new revision.")
	case "app_names_owner", "app_names_duplicate":
		var claim appNameConflict
		if json.Unmarshal([]byte(pgErr.Detail), &claim) == nil && claim.Path != "" && claim.Name != "" {
			return claim.problem()
		}
	}
	return err
}
