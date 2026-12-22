-- UP
SELECT pg_advisory_xact_lock(1129073483,2);

CREATE TABLE lpcc.publisher_catalogs (
 catalog_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 slug TEXT COLLATE "C" NOT NULL UNIQUE CHECK(slug ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
 reserved BOOLEAN NOT NULL DEFAULT FALSE,
 UNIQUE(catalog_id,slug)
);
ALTER TABLE lpcc.publisher_catalogs ENABLE ROW LEVEL SECURITY;

CREATE TABLE lpcc.publisher_memberships (
 catalog_id UUID NOT NULL REFERENCES lpcc.publisher_catalogs(catalog_id),
 user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
 PRIMARY KEY(catalog_id,user_id)
);
CREATE INDEX publisher_memberships_user ON lpcc.publisher_memberships(user_id,catalog_id);
ALTER TABLE lpcc.publisher_memberships ENABLE ROW LEVEL SECURITY;

CREATE TABLE lpcc.publisher_invitation_acceptances (
 invitation_id UUID PRIMARY KEY,
 catalog_id UUID NOT NULL REFERENCES lpcc.publisher_catalogs(catalog_id),
 inviter_user_id UUID NOT NULL,
 accepted_by_user_id UUID NOT NULL,
 accepted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE lpcc.publisher_invitation_acceptances ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION lpcc.legacy_app_prefixes(definition BYTEA) RETURNS SETOF TEXT
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT DISTINCT prefix FROM (
 SELECT lower(split_part(app->>'name','/',1) COLLATE "C") AS prefix
 FROM jsonb_array_elements(NULLIF(convert_from(definition,'UTF8')::jsonb->'apps','null'::jsonb)) AS a(app)
 WHERE strpos(app->>'name','/')>0
 ) prefixes WHERE prefix ~ '^[a-z0-9][a-z0-9._-]{0,62}$'
$$;

-- Protect reservations even if an older API process is still publishing.
CREATE FUNCTION lpcc.reserve_legacy_app_prefixes() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 INSERT INTO lpcc.publisher_catalogs(slug,reserved)
 SELECT prefix,true FROM lpcc.legacy_app_prefixes(NEW.canonical) AS prefix ORDER BY prefix
 ON CONFLICT(slug) DO NOTHING;
 IF EXISTS(SELECT FROM lpcc.publisher_catalogs
           WHERE slug IN (SELECT lpcc.legacy_app_prefixes(NEW.canonical)) AND NOT reserved) THEN
  RAISE unique_violation USING CONSTRAINT='legacy_app_catalog_slug', MESSAGE='Legacy app prefix belongs to a publisher catalog';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER reserve_legacy_app_prefixes BEFORE INSERT ON lpcc.app_revisions
 FOR EACH ROW WHEN (strpos(NEW.app_name,'/')=0) EXECUTE FUNCTION lpcc.reserve_legacy_app_prefixes();

REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances FROM PUBLIC;
REVOKE ALL ON FUNCTION lpcc.legacy_app_prefixes(BYTEA),lpcc.reserve_legacy_app_prefixes() FROM PUBLIC;
DO $$ DECLARE browser_role TEXT;
BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances FROM %I',browser_role);
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.legacy_app_prefixes(BYTEA),lpcc.reserve_legacy_app_prefixes() FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

INSERT INTO lpcc.publisher_catalogs(slug,reserved)
SELECT DISTINCT prefix,true FROM lpcc.app_revisions r
CROSS JOIN LATERAL lpcc.legacy_app_prefixes(r.canonical) AS prefix
ON CONFLICT(slug) DO NOTHING;

-- Keep name as the catalog path used by revision and operator policy references.
ALTER TABLE lpcc.apps
 DROP CONSTRAINT apps_name_check,
 ADD COLUMN catalog_id UUID,
 ADD COLUMN catalog_slug TEXT COLLATE "C" GENERATED ALWAYS AS (NULLIF(split_part(name,'/',1),name)) STORED,
 ADD COLUMN app_name TEXT COLLATE "C" GENERATED ALWAYS AS (CASE WHEN strpos(name,'/')=0 THEN name ELSE split_part(name,'/',2) END) STORED,
 ADD CONSTRAINT apps_path CHECK (
  app_name ~ '^[a-z0-9][a-z0-9._-]{0,127}$' AND
  ((catalog_id IS NULL AND name=app_name) OR
   (catalog_id IS NOT NULL AND catalog_slug IS NOT NULL AND name=catalog_slug || '/' || app_name))
 ),
 ADD CONSTRAINT apps_catalog FOREIGN KEY(catalog_id,catalog_slug) REFERENCES lpcc.publisher_catalogs(catalog_id,slug),
 ADD CONSTRAINT apps_catalog_name UNIQUE NULLS NOT DISTINCT(catalog_id,app_name);

-- DOWN
SELECT pg_advisory_xact_lock(1129073483,2);
DO $$ BEGIN
 IF EXISTS(SELECT FROM lpcc.publisher_catalogs WHERE NOT reserved) THEN
  RAISE EXCEPTION 'retain publisher catalog schema while publisher catalogs exist';
 END IF;
END $$;
DROP TRIGGER reserve_legacy_app_prefixes ON lpcc.app_revisions;
DROP FUNCTION lpcc.reserve_legacy_app_prefixes(),lpcc.legacy_app_prefixes(BYTEA);
ALTER TABLE lpcc.apps
 DROP CONSTRAINT apps_catalog_name,
 DROP CONSTRAINT apps_catalog,
 DROP CONSTRAINT apps_path,
 DROP COLUMN app_name,
 DROP COLUMN catalog_slug,
 DROP COLUMN catalog_id,
 ADD CONSTRAINT apps_name_check CHECK(name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$');
DROP TABLE lpcc.publisher_invitation_acceptances,lpcc.publisher_memberships,lpcc.publisher_catalogs;
