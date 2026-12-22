-- UP
ALTER TABLE lpcc.machines ADD COLUMN last_config_check_at timestamptz;
ALTER TABLE lpcc.machine_reports ADD COLUMN last_contact_at timestamptz;

CREATE OR REPLACE FUNCTION lpcc.record_machine_contact(machine_node text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 UPDATE lpcc.machines m SET last_status_at=GREATEST(m.last_status_at,clock_timestamp())
 FROM (SELECT node_id FROM lpcc.machines WHERE node_id=machine_node FOR NO KEY UPDATE NOWAIT) contact
 WHERE m.node_id=contact.node_id;
EXCEPTION WHEN lock_not_available THEN
 RAISE lock_not_available USING MESSAGE=SQLERRM,HINT='recording machine contact';
END $$;

-- Keep the same signature for schema-020 writers. Contact and observation
-- commit together, and switching credentials never carries forward contact.
CREATE OR REPLACE FUNCTION lpcc.write_machine_report(
 machine_node text, report_component text, generation_number bigint, version bigint, terminal boolean,
 payload jsonb, freshness_only boolean
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 IF NOT EXISTS (SELECT FROM lpcc.enrollments e WHERE e.node_id=machine_node AND e.credential_version=version
                AND ((NOT terminal AND e.retired_at IS NULL) OR (terminal AND e.retired_at IS NOT NULL AND e.terminal_sha256 IS NOT NULL))) THEN
  RETURN false;
 END IF;

 IF freshness_only THEN
  UPDATE lpcc.machine_reports r SET observation=payload,received_at=now(),
   last_contact_at=CASE WHEN terminal THEN NULL ELSE GREATEST(r.last_contact_at,clock_timestamp()) END
  WHERE r.node_id=machine_node AND r.component=report_component AND r.credential_version=version
   AND r.generation=generation_number
   AND COALESCE((r.observation->>'sequence')::numeric,(r.report->>'sequence')::numeric,0)<(payload->>'sequence')::numeric;
 ELSE
  INSERT INTO lpcc.machine_reports AS r(node_id,component,generation,credential_version,report,last_contact_at)
  VALUES(machine_node,report_component,generation_number,version,payload,CASE WHEN NOT terminal THEN clock_timestamp() END)
  ON CONFLICT(node_id,component) DO UPDATE
  SET generation=EXCLUDED.generation,credential_version=EXCLUDED.credential_version,
      report=EXCLUDED.report,observation=NULL,received_at=now(),
      last_contact_at=CASE WHEN terminal OR r.credential_version<>version THEN EXCLUDED.last_contact_at
                           ELSE GREATEST(r.last_contact_at,EXCLUDED.last_contact_at) END
  WHERE r.generation<=EXCLUDED.generation AND r.credential_version<=EXCLUDED.credential_version
   AND (report_component<>'runner' OR
    (COALESCE((r.report#>>'{apps,desired_generation}')::bigint,0)<=COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
    AND (COALESCE((r.report#>>'{apps,desired_generation}')::bigint,0)<>COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
    OR COALESCE(r.report#>>'{apps,desired_digest}','')=COALESCE(EXCLUDED.report#>>'{apps,desired_digest}',''))))
   AND (r.credential_version<EXCLUDED.credential_version
    OR COALESCE((r.observation->>'sequence')::numeric,(r.report->>'sequence')::numeric,0)<(EXCLUDED.report->>'sequence')::numeric);
 END IF;
 RETURN FOUND;
END $$;

-- The caller holds the active enrollment and component fences. An exact retry
-- records contact without changing received_at or any observation evidence.
CREATE FUNCTION lpcc.touch_machine_report_contact(machine_node text, report_component text, version bigint)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 UPDATE lpcc.machine_reports
 SET last_contact_at=GREATEST(last_contact_at,clock_timestamp())
 WHERE node_id=machine_node AND component=report_component AND credential_version=version;
 RETURN FOUND;
EXCEPTION WHEN lock_not_available THEN
 RAISE lock_not_available USING MESSAGE=SQLERRM,HINT='recording report contact';
END $$;

CREATE FUNCTION lpcc.record_active_machine_report(
 machine_node text, report_component text, generation_number bigint, version bigint,
 expected jsonb, payload jsonb, freshness_only boolean, legacy_contact boolean
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
DECLARE current_report jsonb; component_busy boolean;
BEGIN
 SELECT f.busy,f.previous INTO component_busy,current_report
 FROM lpcc.fence_machine_report(machine_node,report_component,version,false,true,false) f;
 IF component_busy THEN
  RETURN 'busy';
 END IF;
 IF current_report IS NULL THEN
  RETURN 'stale';
 END IF;
 IF current_report IS DISTINCT FROM expected THEN
  RETURN 'changed';
 END IF;
 IF payload IS NOT NULL THEN
  BEGIN
   IF NOT lpcc.write_machine_report(machine_node,report_component,generation_number,version,false,payload,freshness_only) THEN
    RETURN 'rejected';
   END IF;
  EXCEPTION WHEN lock_not_available THEN
   RAISE lock_not_available USING MESSAGE=SQLERRM,HINT='writing machine report';
  END;
 END IF;
 IF legacy_contact THEN
  PERFORM lpcc.record_machine_contact(machine_node);
 ELSIF payload IS NULL AND NOT lpcc.touch_machine_report_contact(machine_node,report_component,version) THEN
  RETURN 'stale';
 END IF;
 RETURN 'accepted';
END $$;

DO $$ DECLARE report_owner text; browser_role text; signatures text := '
 lpcc.touch_machine_report_contact(text,text,bigint),
 lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean,boolean)';
BEGIN
 EXECUTE 'REVOKE ALL ON FUNCTION ' || signatures || ' FROM PUBLIC';
 SELECT pg_get_userbyid(relowner) INTO report_owner FROM pg_class WHERE oid='lpcc.machine_reports'::regclass;
 EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I',signatures,report_owner);
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS (SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',signatures,browser_role);
  END IF;
 END LOOP;
END $$;

-- DOWN
-- Drain APIs and their transactions before downgrading. Preserve the newest
-- active contact for readers that only understand the machine timestamps.
LOCK TABLE lpcc.machines IN ACCESS EXCLUSIVE MODE;
LOCK TABLE lpcc.machine_reports IN ACCESS EXCLUSIVE MODE;
UPDATE lpcc.machines m SET last_status_at=GREATEST(m.last_status_at,m.last_config_check_at,(
 SELECT max(r.last_contact_at) FROM lpcc.machine_reports r
 WHERE r.node_id=m.node_id AND r.credential_version=m.credential_version
))
WHERE m.last_config_check_at IS NOT NULL OR EXISTS (
 SELECT FROM lpcc.machine_reports r WHERE r.node_id=m.node_id AND r.credential_version=m.credential_version
 AND r.last_contact_at IS NOT NULL
);

CREATE OR REPLACE FUNCTION lpcc.record_machine_contact(machine_node text)
RETURNS void LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
 UPDATE lpcc.machines m SET last_status_at=GREATEST(m.last_status_at,clock_timestamp())
 FROM (SELECT node_id FROM lpcc.machines WHERE node_id=machine_node FOR NO KEY UPDATE NOWAIT) contact
 WHERE m.node_id=contact.node_id
$$;

CREATE OR REPLACE FUNCTION lpcc.write_machine_report(
 machine_node text, report_component text, generation_number bigint, version bigint, terminal boolean,
 payload jsonb, freshness_only boolean
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 IF NOT EXISTS (SELECT FROM lpcc.enrollments e WHERE e.node_id=machine_node AND e.credential_version=version
                AND ((NOT terminal AND e.retired_at IS NULL) OR (terminal AND e.retired_at IS NOT NULL AND e.terminal_sha256 IS NOT NULL))) THEN
  RETURN false;
 END IF;

 IF freshness_only THEN
  UPDATE lpcc.machine_reports r SET observation=payload,received_at=now()
  WHERE r.node_id=machine_node AND r.component=report_component AND r.credential_version=version
   AND r.generation=generation_number
   AND COALESCE((r.observation->>'sequence')::numeric,(r.report->>'sequence')::numeric,0)<(payload->>'sequence')::numeric;
 ELSE
  INSERT INTO lpcc.machine_reports AS r(node_id,component,generation,credential_version,report)
  VALUES(machine_node,report_component,generation_number,version,payload)
  ON CONFLICT(node_id,component) DO UPDATE
  SET generation=EXCLUDED.generation,credential_version=EXCLUDED.credential_version,
      report=EXCLUDED.report,observation=NULL,received_at=now()
  WHERE r.generation<=EXCLUDED.generation AND r.credential_version<=EXCLUDED.credential_version
   AND (report_component<>'runner' OR
    (COALESCE((r.report#>>'{apps,desired_generation}')::bigint,0)<=COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
    AND (COALESCE((r.report#>>'{apps,desired_generation}')::bigint,0)<>COALESCE((EXCLUDED.report#>>'{apps,desired_generation}')::bigint,0)
    OR COALESCE(r.report#>>'{apps,desired_digest}','')=COALESCE(EXCLUDED.report#>>'{apps,desired_digest}',''))))
   AND (r.credential_version<EXCLUDED.credential_version
    OR COALESCE((r.observation->>'sequence')::numeric,(r.report->>'sequence')::numeric,0)<(EXCLUDED.report->>'sequence')::numeric);
 END IF;
 RETURN FOUND;
END $$;

DROP FUNCTION lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean,boolean);
DROP FUNCTION lpcc.touch_machine_report_contact(text,text,bigint);
ALTER TABLE lpcc.machine_reports DROP COLUMN last_contact_at;
ALTER TABLE lpcc.machines DROP COLUMN last_config_check_at;
