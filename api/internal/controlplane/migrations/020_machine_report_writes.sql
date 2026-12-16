-- UP
ALTER TABLE lpcc.machine_reports ADD COLUMN observation jsonb;

-- An older API can still write a full report while the newer API has a
-- compact observation. Check its order against the effective sequence and
-- discard the overlay when the old API publishes a newer full report.
CREATE FUNCTION lpcc.replace_report_observation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
BEGIN
 IF NEW.credential_version=OLD.credential_version
  AND COALESCE((NEW.report->>'sequence')::numeric,0)<=(OLD.observation->>'sequence')::numeric THEN
  RETURN NULL;
 END IF;
 NEW.observation := NULL;
 RETURN NEW;
END $$;

CREATE TRIGGER replace_report_observation BEFORE UPDATE OF report ON lpcc.machine_reports
 FOR EACH ROW WHEN (OLD.observation IS NOT NULL AND NEW.observation IS NOT NULL AND OLD.report IS DISTINCT FROM NEW.report)
 EXECUTE FUNCTION lpcc.replace_report_observation();

ALTER FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean) RENAME TO fence_machine_report_row;

CREATE FUNCTION lpcc.fence_machine_report(
 machine_node text, report_component text, version bigint, terminal boolean, try_component boolean, grant_attempted boolean,
 OUT busy boolean, OUT previous jsonb
) LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
DECLARE stamp jsonb;
BEGIN
 SELECT f.busy,f.previous INTO busy,previous
 FROM lpcc.fence_machine_report_row(machine_node,report_component,version,terminal,try_component,grant_attempted) f;
 IF previous IS NOT NULL AND previous <> '{}'::jsonb THEN
  -- The enrollment and component are already locked. Read the observation
  -- after the fence, in the same transaction as the previous report.
  SELECT r.observation INTO stamp FROM lpcc.machine_reports r
  WHERE r.node_id=machine_node AND r.component=report_component AND r.credential_version=version;
  previous := previous || COALESCE(stamp,'{}'::jsonb);
 END IF;
END $$;

CREATE FUNCTION lpcc.record_machine_contact(machine_node text)
RETURNS void LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,lpcc AS $$
 UPDATE lpcc.machines m SET last_status_at=GREATEST(m.last_status_at,clock_timestamp())
 FROM (SELECT node_id FROM lpcc.machines WHERE node_id=machine_node FOR NO KEY UPDATE NOWAIT) contact
 WHERE m.node_id=contact.node_id
$$;

-- The caller holds the report fence. A freshness-only update carries only
-- sequence and observed_at, and leaves the stored report and its evidence intact.
CREATE FUNCTION lpcc.write_machine_report(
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

CREATE FUNCTION lpcc.record_active_machine_report(
 machine_node text, report_component text, generation_number bigint, version bigint,
 expected jsonb, payload jsonb, freshness_only boolean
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
 PERFORM lpcc.record_machine_contact(machine_node);
 RETURN 'accepted';
END $$;

DO $$ DECLARE report_owner text; browser_role text; signatures text := '
 lpcc.replace_report_observation(),
 lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean),
 lpcc.fence_machine_report_row(text,text,bigint,boolean,boolean,boolean),
 lpcc.record_machine_contact(text),
 lpcc.write_machine_report(text,text,bigint,bigint,boolean,jsonb,boolean),
 lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean)';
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
-- Wait for in-flight reports before taking the snapshot used to restore the
-- full payload. Keep writers out until the observation column is dropped.
LOCK TABLE lpcc.machine_reports IN ACCESS EXCLUSIVE MODE;
DROP TRIGGER replace_report_observation ON lpcc.machine_reports;
DROP FUNCTION lpcc.replace_report_observation();

DROP FUNCTION lpcc.record_active_machine_report(text,text,bigint,bigint,jsonb,jsonb,boolean);
DROP FUNCTION lpcc.write_machine_report(text,text,bigint,bigint,boolean,jsonb,boolean);
DROP FUNCTION lpcc.record_machine_contact(text);
DROP FUNCTION lpcc.fence_machine_report(text,text,bigint,boolean,boolean,boolean);
ALTER FUNCTION lpcc.fence_machine_report_row(text,text,bigint,boolean,boolean,boolean) RENAME TO fence_machine_report;

UPDATE lpcc.machine_reports SET report=report || observation WHERE observation IS NOT NULL;
ALTER TABLE lpcc.machine_reports DROP COLUMN observation;
