package controlplane

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/livepeer/control-center/api/internal/testdb"
)

// TestAppSessionClaims calls the function that Auth runs for every access
// token it issues, as Auth calls it, and checks what each person's session
// gets: nothing for the console's own sessions, and filters and a Grafana role
// for a session issued to another app.
func TestAppSessionClaims(t *testing.T) {
	s := newTestServer(t)
	hook := func(user string, claims map[string]any) map[string]any {
		t.Helper()
		event, err := json.Marshal(map[string]any{"user_id": user, "claims": claims, "authentication_method": "oauth_provider/authorization_code"})
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := s.db.QueryRow(`SELECT lpcc.app_session_claims($1::jsonb)`, string(event)).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Claims map[string]any `json:"claims"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.Claims == nil {
			t.Fatal("the hook must answer with the claims", string(raw), err)
		}
		return out.Claims
	}
	session := func(user string, extra map[string]any) map[string]any {
		claims := map[string]any{"iss": "https://project.example/auth/v1", "aud": "authenticated", "role": "authenticated", "sub": user,
			"email": "person@example.test", "session_id": "s-1", "aal": "aal1", "is_anonymous": false, "exp": float64(2000000000)}
		for name, value := range extra {
			claims[name] = value
		}
		return claims
	}
	// access is the role and the two filters an app session comes back with.
	access := func(user string, extra map[string]any) [3]any {
		t.Helper()
		incoming := session(user, map[string]any{"client_id": "grafana-client"})
		for name, value := range extra {
			incoming[name] = value
		}
		got := hook(user, incoming)
		filters, _ := got["vm_access"].(map[string]any)
		first := func(name string) any {
			list, _ := filters[name].([]any)
			if len(list) != 1 {
				return list
			}
			return list[0]
		}
		// Everything Auth issued is still there.
		for name, value := range session(user, map[string]any{"client_id": "grafana-client"}) {
			if !reflect.DeepEqual(got[name], value) {
				t.Fatalf("claim %s changed from %v to %v", name, value, got[name])
			}
		}
		return [3]any{got["grafana_role"], first("metrics_extra_filters"), first("logs_extra_filters")}
	}
	expect := func(what string, got, want [3]any) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: got %v, want %v", what, got, want)
		}
	}
	nothing := [3]any{"Viewer", `{orchestrator="-"}`, `orchestrator:="-"`}
	everything := [3]any{"Admin", `{__name__!=""}`, "*"}
	ofA := [3]any{"Editor", `{orchestrator=~"` + orchA + `"}`, `orchestrator:in("` + orchA + `")`}

	// The console's own sessions come back exactly as issued, whatever they hold.
	for _, own := range []map[string]any{
		session(ownerA, nil),
		session(ownerA, map[string]any{"client_id": ""}),
		session(ownerA, map[string]any{"client_id": nil, "vm_access": map[string]any{"x": "y"}, "app_metadata": map[string]any{"provider": "email"}}),
	} {
		if got := hook(ownerA, own); !reflect.DeepEqual(got, own) {
			t.Fatalf("the console's own session changed: %v became %v", own, got)
		}
	}
	if own := session(ownerA, nil); !reflect.DeepEqual(hook("not-a-person", own), own) {
		t.Fatal("the console's own session must come back even when the event is unusable")
	}

	expect("a member of one orchestrator", access(ownerA, nil), ofA)
	expect("a member of another", access(ownerB, nil), [3]any{"Editor", `{orchestrator=~"` + orchB + `"}`, `orchestrator:in("` + orchB + `")`})
	expect("a person with no orchestrator", access(ownerC, nil), nothing)
	// Filters or a role that came in with the request are replaced.
	expect("a member who brings their own claims", access(ownerA, map[string]any{"grafana_role": "Admin",
		"vm_access": map[string]any{"metrics_extra_filters": []string{`{__name__!=""}`}, "logs_extra_filters": []string{"*"}}}), ofA)

	execSQL(t, s.db, `INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, ownerB, orchA)
	expect("a member of both, in address order", access(ownerB, nil),
		[3]any{"Editor", `{orchestrator=~"` + orchA + `|` + orchB + `"}`, `orchestrator:in("` + orchA + `","` + orchB + `")`})

	execSQL(t, s.db, `INSERT INTO lpcc.administrator_grants(grant_id,email,bound_user_id,bound_at) VALUES('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','c@example.test',$1,now())`, ownerC)
	expect("an administrator", access(ownerC, nil), everything)
	execSQL(t, s.db, `INSERT INTO lpcc.administrator_grants(grant_id,email,bound_user_id,bound_at) VALUES('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','a@example.test',$1,now())`, ownerA)
	expect("an administrator who is also a member", access(ownerA, nil), everything)
	execSQL(t, s.db, `UPDATE lpcc.administrator_grants SET revoked_at=now(),revision=revision+1 WHERE bound_user_id IN ($1,$2)`, ownerA, ownerC)
	expect("a former administrator", access(ownerC, nil), nothing)
	expect("a former administrator who is a member", access(ownerA, nil), ofA)
	// A grant nobody has claimed yet belongs to no person.
	execSQL(t, s.db, `INSERT INTO lpcc.administrator_grants(grant_id,email) VALUES('cccccccc-cccc-4ccc-8ccc-cccccccccccc','pending@example.test')`)
	expect("a person while someone else's grant is pending", access(ownerC, nil), nothing)

	execSQL(t, s.db, `UPDATE lpcc.orchestrators SET retirement_requested_at=now(),retirement_requested_by=$1,retirement_reason='test',
 retirement_mode='graceful',retirement_machine_count=0 WHERE address=$2`, ownerA, orchA)
	expect("a member of a retired orchestrator", access(ownerA, nil), nothing)
	expect("a member of a retired and a live orchestrator", access(ownerB, nil), [3]any{"Editor", `{orchestrator=~"` + orchB + `"}`, `orchestrator:in("` + orchB + `")`})
	execSQL(t, s.db, `UPDATE auth.users SET deleted_at=now() WHERE id=$1`, ownerB)
	expect("a deleted account", access(ownerB, nil), nothing)

	// An event the function cannot use gives an app session no filters and no
	// role, so the stores' gateway and Grafana both refuse it.
	broken := hook("not-a-person", session(ownerA, map[string]any{"client_id": "grafana-client", "grafana_role": "Admin", "vm_access": map[string]any{}}))
	if _, has := broken["vm_access"]; has || broken["grafana_role"] != nil || broken["sub"] != ownerA {
		t.Fatal("an unusable event must leave an app session without filters or a role", broken)
	}

	// Nobody but the database owner and Auth may call it.
	var public bool
	if err := s.db.QueryRow(`SELECT has_function_privilege('public','lpcc.app_session_claims(jsonb)','EXECUTE')`).Scan(&public); err != nil || public {
		t.Fatal("the function must not be callable by everyone", public, err)
	}
}

// TestAppSessionClaimsPrivileges applies the migration in a database that has
// Supabase's roles, with grants as loose as a project could have them, and
// checks that Auth's role can run the function and do nothing else, and that
// the browser roles cannot run it.
func TestAppSessionClaimsPrivileges(t *testing.T) {
	db := testdb.Open(t)
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 16))
	for _, role := range []string{"anon", "authenticated", "supabase_auth_admin"} {
		var exists bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			if _, err := db.Exec(`CREATE ROLE ` + role + ` NOLOGIN`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, err := db.Exec(`DROP OWNED BY ` + role + `; DROP ROLE ` + role)
				// Roles belong to the whole cluster, and other packages' tests
				// migrate databases of their own in it at the same time. While
				// Auth's role exists, their migrations grant it the function
				// too, and a role cannot be dropped while another database
				// still refers to it. It is then left for the cluster's owner.
				if err != nil && !(role == "supabase_auth_admin" && strings.Contains(err.Error(), "2BP01")) {
					t.Error(err)
				}
			})
		}
	}
	for _, role := range []string{"anon", "authenticated"} {
		if _, err := db.Exec(`GRANT ALL ON SCHEMA lpcc TO ` + role + `; ALTER DEFAULT PRIVILEGES IN SCHEMA lpcc GRANT EXECUTE ON FUNCTIONS TO ` + role); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	can := func(role string) (execute, schema bool) {
		t.Helper()
		if err := db.QueryRow(`SELECT has_function_privilege($1,'lpcc.app_session_claims(jsonb)','EXECUTE'),has_schema_privilege($1,'lpcc','USAGE')`, role).Scan(&execute, &schema); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, role := range []string{"anon", "authenticated"} {
		if execute, _ := can(role); execute {
			t.Fatal("a browser role can run the function", role)
		}
		for _, function := range []string{
			"lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean)",
			"lpcc.fence_machine_report_row(text,text,bigint,boolean,boolean,boolean)",
			"lpcc.replace_report_observation()",
			"lpcc.record_machine_contact(text)",
			"lpcc.write_machine_report(text,text,bigint,bigint,boolean,jsonb,boolean)",
			"lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean)",
			"lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean,boolean)",
			"lpcc.touch_machine_report_contact(text,text,bigint)",
		} {
			var executable bool
			if err := db.QueryRow(`SELECT has_function_privilege($1,$2,'EXECUTE')`, role, function).Scan(&executable); err != nil || executable {
				t.Fatal("machine report function access", role, function, executable, err)
			}
		}
	}
	if execute, schema := can("supabase_auth_admin"); !execute || !schema {
		t.Fatal("Auth's role cannot run the function", execute, schema)
	}

	// As Auth's role: the function answers from tables that the role itself cannot read.
	for _, insert := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO auth.users(id) VALUES($1)`, []any{ownerA}},
		{`INSERT INTO lpcc.orchestrators(address,claimed_by_user_id) VALUES($1,$2)`, []any{orchA, ownerA}},
		{`INSERT INTO lpcc.orchestrator_memberships(user_id,orchestrator_address) VALUES($1,$2)`, []any{ownerA, orchA}},
	} {
		if _, err := db.Exec(insert.statement, insert.args...); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET LOCAL ROLE supabase_auth_admin`); err != nil {
		t.Fatal(err)
	}
	var role string
	if err := tx.QueryRow(`SELECT lpcc.app_session_claims($1::jsonb)->'claims'->>'grafana_role'`,
		`{"user_id":"`+ownerA+`","claims":{"sub":"`+ownerA+`","client_id":"grafana-client"}}`).Scan(&role); err != nil || role != "Editor" {
		t.Fatal("Auth's role must get the person's claims", role, err)
	}
	if _, err := tx.Exec(`SAVEPOINT direct`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"orchestrator_memberships", "administrator_grants", "orchestrators"} {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM lpcc.` + table).Scan(&n); err == nil {
			t.Fatal("Auth's role can read a table directly", table)
		}
		if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT direct`); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	// Removing the migration takes the function and the schema access away again.
	requireNoError(t, rollbackMigrationsThrough(t.Context(), db, 16))
	var exists, schema bool
	if err := db.QueryRow(`SELECT to_regprocedure('lpcc.app_session_claims(jsonb)') IS NOT NULL,has_schema_privilege('supabase_auth_admin','lpcc','USAGE')`).Scan(&exists, &schema); err != nil || exists || schema {
		t.Fatal("the rollback left the function or Auth's schema access", exists, schema, err)
	}
	if err := Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
}
