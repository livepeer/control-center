-- UP
CREATE TABLE lpcc.operator_mcp_oauth (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 client_id text NOT NULL CHECK (client_id ~ '^[A-Za-z0-9-]+$'),
 resource text NOT NULL
);
REVOKE ALL ON TABLE lpcc.operator_mcp_oauth FROM PUBLIC;

-- Keep the existing hook URI and delegate telemetry tokens to the old hook.
ALTER FUNCTION lpcc.app_session_claims(jsonb) RENAME TO telemetry_app_session_claims;
CREATE FUNCTION lpcc.app_session_claims(event jsonb) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $$
DECLARE
 claims jsonb := event->'claims';
 audience text;
BEGIN
 IF COALESCE(claims->>'client_id','') <> '' THEN
  SELECT resource INTO audience FROM lpcc.operator_mcp_oauth WHERE singleton AND client_id=claims->>'client_id';
  IF FOUND THEN
   RETURN jsonb_build_object('claims',(claims - 'vm_access' - 'grafana_role') || jsonb_build_object('aud',audience));
  END IF;
 END IF;
 RETURN lpcc.telemetry_app_session_claims(event);
END $$;
REVOKE ALL ON FUNCTION lpcc.app_session_claims(jsonb) FROM PUBLIC;
DO $$ DECLARE browser_role text; BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS (SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.app_session_claims(jsonb) FROM %I',browser_role);
   EXECUTE format('REVOKE ALL ON TABLE lpcc.operator_mcp_oauth FROM %I',browser_role);
  END IF;
 END LOOP;
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='supabase_auth_admin') THEN
  GRANT EXECUTE ON FUNCTION lpcc.app_session_claims(jsonb) TO supabase_auth_admin;
  REVOKE EXECUTE ON FUNCTION lpcc.telemetry_app_session_claims(jsonb) FROM supabase_auth_admin;
  REVOKE ALL ON TABLE lpcc.operator_mcp_oauth FROM supabase_auth_admin;
 END IF;
END $$;

-- DOWN
DROP FUNCTION lpcc.app_session_claims(jsonb);
ALTER FUNCTION lpcc.telemetry_app_session_claims(jsonb) RENAME TO app_session_claims;
DO $$ BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='supabase_auth_admin') THEN
  GRANT EXECUTE ON FUNCTION lpcc.app_session_claims(jsonb) TO supabase_auth_admin;
 END IF;
END $$;
DROP TABLE lpcc.operator_mcp_oauth;
