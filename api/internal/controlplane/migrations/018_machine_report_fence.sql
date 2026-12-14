-- UP
CREATE FUNCTION lpcc.fence_machine_report(
 machine_node text, report_component text, version bigint, terminal boolean, try_component boolean, grant_attempted boolean,
 OUT busy boolean, OUT previous jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 busy := false;
 -- Match the lock taken before applied onchain preparation in RecordReport.
 IF try_component THEN
  IF NOT pg_try_advisory_xact_lock(hashtextextended(machine_node || ':' || report_component,17242)) THEN
   busy := true;
   RETURN;
  END IF;
 END IF;

 -- Take the row lock in the outer transaction so contact can upgrade it
 -- under the same transaction ID.
 IF terminal THEN
  PERFORM 1 FROM lpcc.enrollments WHERE node_id=machine_node AND credential_version=version AND retired_at IS NOT NULL FOR UPDATE;
 ELSIF grant_attempted THEN
  -- A lookup can retain a grant lock even if it returns no row. Issuance and
  -- retirement can hold the machine while waiting for that grant.
  PERFORM 1 FROM lpcc.machines WHERE node_id=machine_node AND credential_version=version FOR KEY SHARE NOWAIT;
 ELSE
  PERFORM 1 FROM lpcc.machines WHERE node_id=machine_node AND credential_version=version FOR KEY SHARE;
 END IF;
 IF NOT FOUND THEN
  RETURN;
 END IF;

 -- VOLATILE gives this read a fresh snapshot after the fence's lock wait.
 BEGIN
  SELECT COALESCE(r.report,'{}'::jsonb) INTO previous FROM lpcc.enrollments e
  LEFT JOIN lpcc.machine_reports r ON r.node_id=e.node_id AND r.credential_version=e.credential_version AND r.component=report_component
  WHERE e.node_id=machine_node AND e.credential_version=version AND (e.retired_at IS NOT NULL)=terminal;
 EXCEPTION WHEN lock_not_available THEN
  -- reportDBError distinguishes this read failure from a busy row fence.
  RAISE lock_not_available USING MESSAGE=SQLERRM,HINT='reading previous machine report';
 END;
END $$;
REVOKE ALL ON FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean) FROM PUBLIC;
DO $$ DECLARE report_owner text; browser_role text;
BEGIN
 -- The report table owner still needs access if another role runs migrations.
 SELECT pg_get_userbyid(relowner) INTO report_owner FROM pg_class WHERE oid='lpcc.machine_reports'::regclass;
 EXECUTE format('GRANT EXECUTE ON FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean) TO %I',report_owner);
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS (SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean) FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

-- DOWN
DROP FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean);
