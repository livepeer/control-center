package controlplane

import (
	"context"
	"database/sql"
	"io/fs"
	"testing"

	"github.com/livepeer/control-center/api/internal/migrations"
	"github.com/livepeer/control-center/api/internal/testdb"
)

func rollbackMigrationsThrough(ctx context.Context, db *sql.DB, version int) error {
	files, err := fs.Sub(MigrationFiles, "migrations")
	if err != nil {
		return err
	}
	var latest int
	if err = db.QueryRowContext(ctx, `SELECT COALESCE(max(version),0) FROM lpcc.migrations`).Scan(&latest); err != nil {
		return err
	}
	for ; latest >= version; latest-- {
		if err = migrations.Down(ctx, db, files); err != nil {
			return err
		}
	}
	return nil
}

func TestAdministratorDatabasePrivileges(t *testing.T) {
	db := testdb.Open(t)
	// A plain PostgreSQL cluster need not contain Supabase roles.
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	// Reapply administrator and all later migrations under hostile grants.
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 2))
	for _, role := range []string{"anon", "authenticated"} {
		var exists bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			if _, err := db.Exec(`CREATE ROLE ` + role + ` NOLOGIN`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := db.Exec(`DROP OWNED BY ` + role + `; DROP ROLE ` + role); err != nil {
					t.Error(err)
				}
			})
		}
		// Deliberately hostile existing schema/default grants.
		if _, err := db.Exec(`GRANT ALL ON SCHEMA lpcc TO ` + role + `; ALTER DEFAULT PRIVILEGES IN SCHEMA lpcc GRANT ALL ON TABLES TO ` + role + `; ALTER DEFAULT PRIVILEGES IN SCHEMA lpcc GRANT ALL ON SEQUENCES TO ` + role + `; ALTER DEFAULT PRIVILEGES IN SCHEMA lpcc GRANT EXECUTE ON FUNCTIONS TO ` + role); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	// Rolling back the credential-table removal must also override the hostile
	// default grants, including TRUNCATE, which row-level security cannot block.
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 13))
	for _, role := range []string{"anon", "authenticated"} {
		var privilege bool
		if err := db.QueryRow(`SELECT has_table_privilege($1,'lpcc.access_credentials','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')`, role).Scan(&privilege); err != nil || privilege {
			t.Fatal("rollback restored browser credential-table privileges", role, privilege, err)
		}
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	var invoker bool
	if err := db.QueryRow(`SELECT reloptions @> ARRAY['security_invoker=true'] FROM pg_class WHERE oid='lpcc.machine_app_heads'::regclass`).Scan(&invoker); err != nil || !invoker {
		t.Fatal("assignment view must respect caller RLS", invoker, err)
	}
	for _, role := range []string{"anon", "authenticated"} {
		var usage bool
		if err := db.QueryRow(`SELECT has_schema_privilege($1,'lpcc','USAGE')`, role).Scan(&usage); err != nil || usage {
			t.Fatal("schema access", role, usage, err)
		}
		var view, execute bool
		if err := db.QueryRow(`SELECT has_table_privilege($1,'lpcc.machine_app_heads','SELECT,INSERT,UPDATE,DELETE'),
		 has_function_privilege($1,'lpcc.remove_machine_apps(text,text)','EXECUTE')`, role).Scan(&view, &execute); err != nil || view || execute {
			t.Fatal("assignment view/function access", role, view, execute, err)
		}
		var truncate, sequence bool
		if err := db.QueryRow(`SELECT has_table_privilege($1,'lpcc.orchestrator_blocks','TRUNCATE'),has_sequence_privilege($1,'lpcc.orchestrator_blocks_block_id_seq','USAGE,SELECT,UPDATE')`, role).Scan(&truncate, &sequence); err != nil || truncate || sequence {
			t.Fatal("blocklist table or sequence access", role, truncate, sequence, err)
		}
		for _, table := range []string{"administrator_grants", "admin_audit_events", "apps", "app_revisions", "app_revision_state", "publisher_catalogs", "publisher_memberships", "publisher_invitation_acceptances", "publisher_service_accounts", "publisher_service_credentials", "enrollments", "credential_refreshes", "machine_reports", "machine_states", "machine_app_versions", "machine_app_deliveries", "machine_app_completions", "machine_app_diagnostics", "onchain_configs", "onchain_grants", "orchestrator_invitation_acceptances", "orchestrator_blocks"} {
			var privilege, rls bool
			var policies int
			if err := db.QueryRow(`SELECT has_table_privilege($1,$2,'SELECT,INSERT,UPDATE,DELETE')`, role, "lpcc."+table).Scan(&privilege); err != nil || privilege {
				t.Fatal("table access", role, table, err)
			}
			if err := db.QueryRow(`SELECT relrowsecurity,(SELECT count(*) FROM pg_policy WHERE polrelid=c.oid) FROM pg_class c WHERE oid=$1::regclass`, "lpcc."+table).Scan(&rls, &policies); err != nil || !rls || policies != 0 {
				t.Fatal("RLS", table, rls, policies, err)
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SET LOCAL ROLE ` + role); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SELECT * FROM lpcc.` + table); err == nil {
				t.Fatal("browser role read private table")
			}
			tx.Rollback()
			tx, err = db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SET LOCAL ROLE ` + role); err != nil {
				t.Fatal(err)
			}
			write := `INSERT INTO lpcc.administrator_grants(grant_id,email) VALUES('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','attacker@example.invalid')`
			if table == "admin_audit_events" {
				write = `INSERT INTO lpcc.admin_audit_events(actor_kind,actor_id,action,target_kind,target_id,outcome,reason) VALUES('system','attacker','administrator.grant','request','fake','success','changed')`
			}
			if table == "apps" {
				write = `INSERT INTO lpcc.apps(name) VALUES('forbidden')`
			}
			if table != "administrator_grants" && table != "admin_audit_events" && table != "apps" {
				write = `INSERT INTO lpcc.` + table + ` DEFAULT VALUES`
			}
			if _, err := tx.Exec(write); err == nil {
				t.Fatal("browser role wrote private table")
			}
			tx.Rollback()
		}
	}
	// Even accidental table/schema grants must not bypass the no-policy RLS layer.
	if _, err := db.Exec(`INSERT INTO lpcc.administrator_grants(grant_id,email) VALUES('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','admin@example.invalid'); INSERT INTO lpcc.apps(name,catalog_id) SELECT 'control-center/private',catalog_id FROM lpcc.publisher_catalogs WHERE slug='control-center'; GRANT USAGE ON SCHEMA lpcc TO authenticated; GRANT ALL ON lpcc.administrator_grants,lpcc.admin_audit_events,lpcc.apps TO authenticated`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"administrator_grants", "apps"} {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`SET LOCAL ROLE authenticated`); err != nil {
			t.Fatal(err)
		}
		var visible int
		if err := tx.QueryRow(`SELECT count(*) FROM lpcc.` + table).Scan(&visible); err != nil || visible != 0 {
			t.Fatal("RLS exposed private rows", table, visible, err)
		}
		write := `INSERT INTO lpcc.apps(name) VALUES('attacker')`
		if table == "administrator_grants" {
			write = `INSERT INTO lpcc.administrator_grants(grant_id,email) VALUES('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','attacker@example.invalid')`
		}
		if _, err := tx.Exec(write); err == nil {
			t.Fatal("RLS allowed browser mutation", table)
		}
		tx.Rollback()
	}
}
