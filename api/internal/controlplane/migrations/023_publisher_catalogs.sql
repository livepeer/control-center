-- UP
SELECT pg_advisory_xact_lock(1129073483,2);

CREATE TABLE lpcc.publisher_catalogs (
 catalog_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 slug TEXT COLLATE "C" NOT NULL UNIQUE CHECK(slug ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
 reserved_app_names JSONB NOT NULL DEFAULT '{}',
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

-- Existing MCP grants did not include publisher access. A newly registered
-- OAuth client keeps the expanded grant separate from the prior client.
CREATE TABLE lpcc.publisher_mcp_prior_clients (client_id TEXT PRIMARY KEY);
ALTER TABLE lpcc.publisher_mcp_prior_clients ENABLE ROW LEVEL SECURITY;
INSERT INTO lpcc.publisher_mcp_prior_clients SELECT client_id FROM lpcc.operator_mcp_oauth;
DO $$ BEGIN
 IF to_regclass('auth.oauth_clients') IS NOT NULL THEN
  INSERT INTO lpcc.publisher_mcp_prior_clients
  SELECT id::text FROM auth.oauth_clients ON CONFLICT DO NOTHING;
 END IF;
END $$;

CREATE FUNCTION lpcc.publisher_catalog_prefixes(definition BYTEA) RETURNS SETOF TEXT
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT CASE WHEN strpos(app->>'name','/')>0 AND prefix ~ '^[a-z0-9][a-z0-9._-]{0,62}$' THEN prefix END
 FROM jsonb_array_elements(NULLIF(convert_from(definition,'UTF8')::jsonb->'apps','null'::jsonb)) AS a(app)
 CROSS JOIN LATERAL (SELECT lower(split_part(app->>'name','/',1) COLLATE "C") AS prefix) normalized
$$;

CREATE FUNCTION lpcc.publisher_catalog_slug(definition BYTEA) RETURNS TEXT
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT COALESCE(CASE WHEN count(*)=count(prefix) AND count(DISTINCT prefix)=1 THEN min(prefix) END,'control-center')
 FROM lpcc.publisher_catalog_prefixes(definition) AS prefix
$$;

REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances,lpcc.publisher_mcp_prior_clients FROM PUBLIC;
REVOKE ALL ON FUNCTION lpcc.publisher_catalog_prefixes(BYTEA),lpcc.publisher_catalog_slug(BYTEA) FROM PUBLIC;
DO $$ DECLARE browser_role TEXT;
BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON lpcc.publisher_catalogs,lpcc.publisher_memberships,lpcc.publisher_invitation_acceptances,lpcc.publisher_mcp_prior_clients FROM %I',browser_role);
   EXECUTE format('REVOKE ALL ON FUNCTION lpcc.publisher_catalog_prefixes(BYTEA),lpcc.publisher_catalog_slug(BYTEA) FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

-- Claim historical public prefixes before self-service catalog creation starts.
INSERT INTO lpcc.publisher_catalogs(slug)
SELECT prefix FROM lpcc.app_revisions r
CROSS JOIN LATERAL lpcc.publisher_catalog_prefixes(r.canonical) AS prefix
WHERE prefix IS NOT NULL
UNION SELECT 'control-center';

-- A single prefix in the current definition determines the catalog. Bare
-- and mixed names share the Control Center catalog. Public names and pinned
-- revision bytes remain in their original definitions.
CREATE TEMP TABLE app_catalog_backfill ON COMMIT DROP AS
SELECT a.name AS old_name,c.catalog_id,c.slug || '/' || lower(a.name COLLATE "C") AS catalog_path
FROM lpcc.apps a
LEFT JOIN lpcc.app_revisions r ON r.revision_id=a.head_revision_id
JOIN lpcc.publisher_catalogs c ON c.slug=lpcc.publisher_catalog_slug(r.canonical);

-- A preserved public name can have a prefix outside its workload's catalog.
-- Reserve those names against new claims, including names in pinned revisions.
UPDATE lpcc.publisher_catalogs c SET reserved_app_names=aliases.names
FROM (
 SELECT prefix,jsonb_object_agg(name,true) AS names
 FROM lpcc.app_revisions r
 JOIN app_catalog_backfill b ON b.old_name=r.app_name
 CROSS JOIN LATERAL jsonb_array_elements(NULLIF(convert_from(r.canonical,'UTF8')::jsonb->'apps','null'::jsonb)) AS a(app)
 CROSS JOIN LATERAL (SELECT lower(app->>'name' COLLATE "C") AS name) normalized
 CROSS JOIN LATERAL (SELECT split_part(name,'/',1) AS prefix) qualified
 WHERE strpos(name,'/')>0 AND prefix<>split_part(b.catalog_path,'/',1)
 GROUP BY prefix
) aliases WHERE c.slug=aliases.prefix;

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
 OR EXISTS(SELECT app_name FROM lpcc.apps GROUP BY app_name HAVING count(*)>1)
 OR EXISTS(
  SELECT slug FROM lpcc.publisher_catalogs WHERE slug<>'control-center'
  EXCEPT SELECT prefix FROM lpcc.app_revisions r
  CROSS JOIN LATERAL lpcc.publisher_catalog_prefixes(r.canonical) AS prefix
  WHERE prefix IS NOT NULL
 ) THEN
  RAISE EXCEPTION 'retain publisher catalog schema while publisher catalogs, teams, or conflicting app names exist';
 END IF;
 IF EXISTS(
  SELECT FROM lpcc.apps a LEFT JOIN lpcc.app_revisions r ON r.revision_id=a.head_revision_id
  WHERE a.catalog_slug<>lpcc.publisher_catalog_slug(r.canonical)
 ) THEN
  RAISE EXCEPTION 'retain publisher catalog schema when rollback would change a workload catalog';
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
DROP FUNCTION lpcc.publisher_catalog_slug(BYTEA),lpcc.publisher_catalog_prefixes(BYTEA);
DROP TABLE lpcc.publisher_mcp_prior_clients,lpcc.publisher_invitation_acceptances,lpcc.publisher_memberships,lpcc.publisher_catalogs;
