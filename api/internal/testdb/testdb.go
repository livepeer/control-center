// Package testdb creates disposable databases only when TEST_DATABASE_URL is set.
package testdb

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"uuid"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func databaseURL(t *testing.T) string {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("set TEST_DATABASE_URL to a disposable PostgreSQL instance; application configuration is never used")
	}
	return raw
}

func Open(t *testing.T) *sql.DB {
	t.Helper()
	raw := databaseURL(t)
	admin, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	db := openTestDatabase(t, admin, raw, "")
	if err := createAuth(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

func openTestDatabase(t *testing.T, admin *sql.DB, raw, template string) *sql.DB {
	t.Helper()
	db, name, err := createDatabase(t.Context(), admin, raw, template)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(db.Close(), dropDatabase(admin, name)); err != nil {
			t.Error(err)
		}
	})
	return db
}

func createDatabase(ctx context.Context, admin *sql.DB, raw, template string) (*sql.DB, string, error) {
	name := "lpcc_test_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", err
	}
	// Match the production pooler-compatible mode, including JSON parameter encoding.
	q := u.Query()
	q.Set("default_query_exec_mode", "exec")
	u.RawQuery = q.Encode()
	u.Path = "/" + name
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		return nil, "", err
	}
	query := `CREATE DATABASE ` + pgx.Identifier{name}.Sanitize()
	if template != "" {
		query += ` TEMPLATE ` + pgx.Identifier{template}.Sanitize()
	}
	if _, err := admin.ExecContext(ctx, query); err != nil {
		db.Close()
		return nil, "", err
	}
	return db, name, nil
}

func dropDatabase(admin *sql.DB, name string) error {
	_, err := admin.Exec(`DROP DATABASE ` + pgx.Identifier{name}.Sanitize() + ` WITH (FORCE)`)
	return err
}

func createAuth(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE SCHEMA auth; CREATE TABLE auth.users(
 id UUID PRIMARY KEY, email TEXT, email_confirmed_at TIMESTAMPTZ,
 deleted_at TIMESTAMPTZ, is_anonymous BOOLEAN NOT NULL DEFAULT false, banned_until TIMESTAMPTZ);
 CREATE TABLE auth.sessions(
 id UUID PRIMARY KEY, user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
 oauth_client_id UUID, not_after TIMESTAMPTZ)`)
	return err
}

// Template prepares a database once per test connection URL. Each Open returns
// a private clone, so tests can commit transactions, hold locks and change DDL.
// Close drops the templates after all tests and their cleanups finish.
type Template struct {
	Prepare func(context.Context, *sql.DB) error

	mu      sync.Mutex
	sources map[string]templateSource
}

type templateSource struct {
	admin *sql.DB
	name  string
}

func (p *Template) Open(t *testing.T) *sql.DB {
	t.Helper()
	raw := databaseURL(t)
	source := p.source(t, raw)
	return openTestDatabase(t, source.admin, raw, source.name)
}

func (p *Template) source(t *testing.T, raw string) templateSource {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if source, ok := p.sources[raw]; ok {
		return source
	}
	admin, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal(err)
	}
	var keep bool
	defer func() {
		if !keep {
			admin.Close()
		}
	}()
	db, name, err := createDatabase(t.Context(), admin, raw, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if !keep {
			if err := errors.Join(db.Close(), dropDatabase(admin, name)); err != nil {
				t.Error(err)
			}
		}
	}()
	if err := createAuth(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(t.Context(), `ALTER DATABASE `+pgx.Identifier{name}.Sanitize()+` ALLOW_CONNECTIONS false`); err != nil {
		t.Fatal(err)
	}
	if p.sources == nil {
		p.sources = make(map[string]templateSource)
	}
	source := templateSource{admin: admin, name: name}
	p.sources[raw] = source
	keep = true
	return source
}

func (p *Template) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var err error
	for _, source := range p.sources {
		err = errors.Join(err, dropDatabase(source.admin, source.name), source.admin.Close())
	}
	clear(p.sources)
	return err
}
