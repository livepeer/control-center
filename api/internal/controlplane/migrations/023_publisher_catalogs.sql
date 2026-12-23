-- UP
SELECT pg_advisory_xact_lock(1129073483,2);

CREATE TABLE lpcc.publisher_catalogs (
 catalog_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 slug TEXT COLLATE "C" NOT NULL UNIQUE CHECK(slug ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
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

REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances FROM PUBLIC;
DO $$ DECLARE browser_role TEXT;
BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

-- Claim historical public prefixes before self-service catalog creation starts.
INSERT INTO lpcc.publisher_catalogs(slug)
SELECT DISTINCT lower(split_part(app->>'name','/',1) COLLATE "C")
FROM lpcc.app_revisions r
CROSS JOIN LATERAL jsonb_array_elements(NULLIF(convert_from(r.canonical,'UTF8')::jsonb->'apps','null'::jsonb)) AS a(app)
WHERE strpos(app->>'name','/')>0
 AND lower(split_part(app->>'name','/',1) COLLATE "C") ~ '^[a-z0-9][a-z0-9._-]{0,62}$'
UNION SELECT 'control-center';

-- A single prefix in the current definition determines the catalog. Bare
-- and mixed names share the Control Center catalog. Public names and pinned
-- revision bytes remain in their original definitions.
CREATE TEMP TABLE app_catalog_backfill ON COMMIT DROP AS
SELECT a.name AS old_name,c.catalog_id,c.slug || '/' || lower(a.name COLLATE "C") AS catalog_path
FROM lpcc.apps a
LEFT JOIN lpcc.app_revisions r ON r.revision_id=a.head_revision_id
CROSS JOIN LATERAL (
 SELECT CASE WHEN count(*)=count(prefix) AND count(DISTINCT prefix)=1 THEN min(prefix) END AS slug
 FROM (
  SELECT CASE WHEN strpos(app->>'name','/')>0 THEN lower(split_part(app->>'name','/',1) COLLATE "C") END AS prefix
  FROM jsonb_array_elements(NULLIF(convert_from(r.canonical,'UTF8')::jsonb->'apps','null'::jsonb)) AS a(app)
 ) prefixes
) advertised
JOIN lpcc.publisher_catalogs c ON c.slug=CASE
 WHEN advertised.slug ~ '^[a-z0-9][a-z0-9._-]{0,62}$' THEN advertised.slug ELSE 'control-center' END;

ALTER TABLE lpcc.apps DROP CONSTRAINT apps_name_check,DROP CONSTRAINT app_head_same_app,ADD COLUMN catalog_id UUID;
ALTER TABLE lpcc.app_revisions DROP CONSTRAINT app_revisions_app_name_fkey,DISABLE TRIGGER immutable_revision;
UPDATE lpcc.apps a SET name=b.catalog_path,catalog_id=b.catalog_id FROM app_catalog_backfill b WHERE a.name=b.old_name;
UPDATE lpcc.app_revisions r SET app_name=b.catalog_path FROM app_catalog_backfill b WHERE r.app_name=b.old_name;
UPDATE lpcc.operator_app_policy p SET app_name=b.catalog_path FROM app_catalog_backfill b WHERE p.app_name=b.old_name;
ALTER TABLE lpcc.app_revisions ENABLE TRIGGER immutable_revision,
 ADD FOREIGN KEY(app_name) REFERENCES lpcc.apps(name);
ALTER TABLE lpcc.apps
 ALTER COLUMN catalog_id SET NOT NULL,
 ADD COLUMN catalog_slug TEXT COLLATE "C" GENERATED ALWAYS AS (split_part(name,'/',1)) STORED,
 ADD COLUMN app_name TEXT COLLATE "C" GENERATED ALWAYS AS (split_part(name,'/',2)) STORED,
 ADD CONSTRAINT apps_path CHECK(app_name ~ '^[a-z0-9][a-z0-9._-]{0,127}$' AND name=catalog_slug || '/' || app_name),
 ADD CONSTRAINT apps_catalog FOREIGN KEY(catalog_id,catalog_slug) REFERENCES lpcc.publisher_catalogs(catalog_id,slug),
 ADD CONSTRAINT apps_catalog_name UNIQUE(catalog_id,app_name),
 ADD CONSTRAINT app_head_same_app FOREIGN KEY(name,head_revision_id) REFERENCES lpcc.app_revisions(app_name,revision_id);

-- DOWN
SELECT pg_advisory_xact_lock(1129073483,2);
DO $$ BEGIN
 IF EXISTS(SELECT FROM lpcc.publisher_memberships) OR EXISTS(SELECT FROM lpcc.publisher_invitation_acceptances)
 OR EXISTS(SELECT app_name FROM lpcc.apps GROUP BY app_name HAVING count(*)>1) THEN
  RAISE EXCEPTION 'retain publisher catalog schema while teams or conflicting app names exist';
 END IF;
END $$;
CREATE TEMP TABLE app_catalog_backfill ON COMMIT DROP AS SELECT name AS catalog_path,app_name FROM lpcc.apps;
ALTER TABLE lpcc.apps DROP CONSTRAINT app_head_same_app,DROP CONSTRAINT apps_catalog_name,
 DROP CONSTRAINT apps_catalog,DROP CONSTRAINT apps_path,DROP COLUMN app_name,DROP COLUMN catalog_slug,DROP COLUMN catalog_id;
ALTER TABLE lpcc.app_revisions DROP CONSTRAINT app_revisions_app_name_fkey,DISABLE TRIGGER immutable_revision;
UPDATE lpcc.apps a SET name=b.app_name FROM app_catalog_backfill b WHERE a.name=b.catalog_path;
UPDATE lpcc.app_revisions r SET app_name=b.app_name FROM app_catalog_backfill b WHERE r.app_name=b.catalog_path;
UPDATE lpcc.operator_app_policy p SET app_name=b.app_name FROM app_catalog_backfill b WHERE p.app_name=b.catalog_path;
ALTER TABLE lpcc.app_revisions ENABLE TRIGGER immutable_revision,
 ADD FOREIGN KEY(app_name) REFERENCES lpcc.apps(name);
ALTER TABLE lpcc.apps
 ADD CONSTRAINT apps_name_check CHECK(name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
 ADD CONSTRAINT app_head_same_app FOREIGN KEY(name,head_revision_id) REFERENCES lpcc.app_revisions(app_name,revision_id);
DROP TABLE lpcc.publisher_invitation_acceptances,lpcc.publisher_memberships,lpcc.publisher_catalogs;
