-- UP
-- Supabase Auth calls this for every access token it issues, once it is set as
-- the project's Custom Access Token hook. The console's own sessions come back
-- exactly as issued. A session issued to another app that signs people in with
-- their console account gets what the person may read from the telemetry
-- stores (vm_access, which the stores' gateway applies) and their role in
-- Grafana.
CREATE FUNCTION lpcc.app_session_claims(event jsonb) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $$
DECLARE
 claims jsonb := event->'claims';
 person uuid;
 administrator boolean;
 orchestrators text[];
 role text;
 metrics text;
 logs text;
BEGIN
 -- The console's own sessions name no app. Return them before anything that
 -- could fail: a hook that raises stops every sign-in.
 IF COALESCE(claims->>'client_id','') = '' THEN
  RETURN jsonb_build_object('claims',claims);
 END IF;
 -- Whatever the request carried under these names is not ours.
 claims := claims - 'vm_access' - 'grafana_role';
 BEGIN
  person := (event->>'user_id')::uuid;
  SELECT EXISTS(SELECT FROM lpcc.administrator_grants g WHERE g.bound_user_id=person AND g.revoked_at IS NULL)
   INTO administrator;
  SELECT COALESCE(array_agg(o.address ORDER BY o.address),'{}') INTO orchestrators
   FROM lpcc.orchestrator_memberships m
   JOIN auth.users u ON u.id=m.user_id
   JOIN lpcc.orchestrators o ON o.address=m.orchestrator_address
   WHERE m.user_id=person AND u.deleted_at IS NULL AND o.retirement_requested_at IS NULL;
 EXCEPTION WHEN OTHERS THEN
  -- Without filters the stores' gateway refuses the token, and without a role
  -- Grafana refuses the sign-in. The person's console session is unaffected.
  RETURN jsonb_build_object('claims',claims);
 END;
 IF administrator THEN
  role := 'Admin';
  metrics := '{__name__!=""}';
  logs := '*';
 ELSIF cardinality(orchestrators) > 0 THEN
  -- Addresses are 0x and 40 hex digits, so they need no escaping in either filter.
  role := 'Editor';
  metrics := '{orchestrator=~"' || array_to_string(orchestrators,'|') || '"}';
  logs := 'orchestrator:in("' || array_to_string(orchestrators,'","') || '")';
 ELSE
  -- No orchestrator is named "-". An empty filter would show everything.
  role := 'Viewer';
  metrics := '{orchestrator="-"}';
  logs := 'orchestrator:="-"';
 END IF;
 RETURN jsonb_build_object('claims',claims || jsonb_build_object('grafana_role',role,'vm_access',
  jsonb_build_object('metrics_extra_filters',jsonb_build_array(metrics),'logs_extra_filters',jsonb_build_array(logs))));
END $$;
REVOKE ALL ON FUNCTION lpcc.app_session_claims(jsonb) FROM PUBLIC;
DO $$ DECLARE browser_role text; BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS (SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.app_session_claims(jsonb) FROM %I',browser_role);
  END IF;
 END LOOP;
 -- Auth runs the hook as this role. It gets the function and nothing else in the schema.
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='supabase_auth_admin') THEN
  GRANT USAGE ON SCHEMA lpcc TO supabase_auth_admin;
  GRANT EXECUTE ON FUNCTION lpcc.app_session_claims(jsonb) TO supabase_auth_admin;
 END IF;
END $$;

-- DOWN
-- Switch the hook off in the project's Auth settings first: while it names a
-- function that does not exist, nobody can sign in.
DROP FUNCTION lpcc.app_session_claims(jsonb);
DO $$ BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='supabase_auth_admin') THEN
  REVOKE USAGE ON SCHEMA lpcc FROM supabase_auth_admin;
 END IF;
END $$;
