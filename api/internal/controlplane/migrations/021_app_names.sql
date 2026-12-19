-- UP
-- Freeze app publication and assignment policy while deciding which old names are live.
SELECT pg_advisory_xact_lock(1129073483, 2);
LOCK TABLE lpcc.apps, lpcc.app_revisions IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE lpcc.app_names (
 normalized_name TEXT COLLATE "C" PRIMARY KEY,
 app_name TEXT COLLATE "C" NOT NULL REFERENCES lpcc.apps(name)
);

CREATE FUNCTION lpcc.app_definition_names(definition jsonb)
 RETURNS TABLE(spelling text, normalized_name text, field_path text, ordinal bigint)
 LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT definition->>'name', lower((definition->>'name') COLLATE "C"), 'name', 0::bigint
 UNION ALL
 SELECT app->>'name', lower((app->>'name') COLLATE "C"), format('apps[%s].name', n-1), n
 FROM jsonb_array_elements(definition->'apps') WITH ORDINALITY AS entry(app,n)
$$;

-- Keep this backfill in sync with tools/app-name-preflight.sql.
CREATE TEMP TABLE app_name_backfill ON COMMIT DROP AS
SELECT name AS app_name, NULL::uuid AS revision_id, lower(name) AS normalized_name
FROM lpcc.apps
UNION ALL
SELECT r.app_name, r.revision_id, names.normalized_name COLLATE "C" AS normalized_name
FROM lpcc.app_revisions r JOIN lpcc.app_revision_state s USING(revision_id)
CROSS JOIN LATERAL lpcc.app_definition_names(convert_from(r.canonical, 'UTF8')::jsonb) names
WHERE names.ordinal > 0 AND (s.retired_at IS NULL
 OR EXISTS (
  SELECT FROM lpcc.machine_app_requests q JOIN lpcc.machines m USING(node_id)
  WHERE q.revision_id=r.revision_id AND q.intent->>'desired'='present'
 )
 OR EXISTS (
  SELECT FROM lpcc.machine_app_heads h JOIN lpcc.enrollments e USING(node_id)
  WHERE h.revision_id=r.revision_id AND e.removal_ack_at IS NULL
  AND (h.intent->>'desired'='present' OR NOT EXISTS (
   SELECT FROM lpcc.machine_app_completions c
   WHERE c.node_id=h.node_id AND c.revision_id=h.revision_id AND c.generation=h.generation AND c.phase='removed'
  ))
 ));

DO $$ DECLARE collision record;
BEGIN
 SELECT normalized_name, array_agg(DISTINCT app_name ORDER BY app_name) AS owners
 INTO collision FROM pg_temp.app_name_backfill
 GROUP BY normalized_name HAVING count(DISTINCT app_name) > 1 ORDER BY normalized_name LIMIT 1;
 IF FOUND THEN
  RAISE EXCEPTION 'App name % has multiple owners: %', collision.normalized_name, collision.owners;
 END IF;
 SELECT normalized_name, app_name, revision_id INTO collision FROM pg_temp.app_name_backfill
 GROUP BY normalized_name, app_name, revision_id HAVING count(*) > 1
 ORDER BY normalized_name, app_name, revision_id LIMIT 1;
 IF FOUND THEN
  RAISE EXCEPTION 'App name % is repeated in % revision %',
   collision.normalized_name, collision.app_name, collision.revision_id;
 END IF;
END $$;

CREATE UNIQUE INDEX apps_folded_name_key ON lpcc.apps (lower(name));
INSERT INTO lpcc.app_names(normalized_name,app_name)
 SELECT DISTINCT normalized_name,app_name FROM pg_temp.app_name_backfill;

CREATE FUNCTION lpcc.claim_app_names() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog,lpcc AS $$
DECLARE
 definition jsonb;
 app_name_to_claim text;
 current_name record;
 previous_name text;
 owner_name text;
BEGIN
 IF TG_TABLE_NAME = 'apps' THEN
  app_name_to_claim := NEW.name;
  definition := jsonb_build_object('name', NEW.name);
 ELSE
  app_name_to_claim := NEW.app_name;
  definition := convert_from(NEW.canonical, 'UTF8')::jsonb;
 END IF;
 FOR current_name IN
  SELECT * FROM lpcc.app_definition_names(definition)
  WHERE ordinal > 0 OR TG_TABLE_NAME = 'apps'
  ORDER BY normalized_name COLLATE "C", ordinal
 LOOP
  IF current_name.normalized_name = previous_name THEN
   RAISE EXCEPTION USING ERRCODE='23505', CONSTRAINT='app_names_duplicate',
    MESSAGE='App name is repeated within a revision',
    DETAIL=json_build_object('path',current_name.field_path,'name',current_name.spelling)::text;
  END IF;
  previous_name := current_name.normalized_name;

  INSERT INTO lpcc.app_names(normalized_name,app_name) VALUES(current_name.normalized_name,app_name_to_claim)
   ON CONFLICT(normalized_name) DO NOTHING;
  IF NOT FOUND THEN
   -- A concurrent first claimant can hold the unique key until it commits.
   SELECT app_name INTO STRICT owner_name FROM lpcc.app_names WHERE normalized_name=current_name.normalized_name;
   IF owner_name <> app_name_to_claim THEN
    RAISE EXCEPTION USING ERRCODE='23505', CONSTRAINT='app_names_owner',
     MESSAGE='App name already has an owner',
     DETAIL=json_build_object('path',current_name.field_path,'name',current_name.spelling,'owner',owner_name)::text;
   END IF;
  END IF;
 END LOOP;
 RETURN NEW;
END $$;

CREATE TRIGGER claim_app_names AFTER INSERT ON lpcc.apps
 FOR EACH ROW EXECUTE FUNCTION lpcc.claim_app_names();
CREATE TRIGGER claim_app_names AFTER INSERT ON lpcc.app_revisions
 FOR EACH ROW EXECUTE FUNCTION lpcc.claim_app_names();

ALTER TABLE lpcc.app_names ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON lpcc.app_names FROM PUBLIC;
REVOKE ALL ON FUNCTION lpcc.app_definition_names(jsonb), lpcc.claim_app_names() FROM PUBLIC;
DO $$ DECLARE r TEXT;
BEGIN
 FOREACH r IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=r) THEN
   EXECUTE format('REVOKE ALL ON lpcc.app_names FROM %I',r);
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.app_definition_names(jsonb), lpcc.claim_app_names() FROM %I',r);
  END IF;
 END LOOP;
END $$;

-- DOWN
LOCK TABLE lpcc.apps, lpcc.app_revisions IN SHARE ROW EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS(SELECT FROM lpcc.app_names) THEN
  RAISE EXCEPTION 'retain app name ownership while claims exist';
 END IF;
END $$;
DROP TRIGGER claim_app_names ON lpcc.app_revisions;
DROP TRIGGER claim_app_names ON lpcc.apps;
DROP FUNCTION lpcc.claim_app_names();
DROP FUNCTION lpcc.app_definition_names(jsonb);
DROP TABLE lpcc.app_names;
DROP INDEX lpcc.apps_folded_name_key;
