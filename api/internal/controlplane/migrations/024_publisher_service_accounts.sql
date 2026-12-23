-- UP
SELECT pg_advisory_xact_lock(1129073483,2);

CREATE TABLE lpcc.publisher_service_accounts (
 account_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 catalog_id UUID NOT NULL REFERENCES lpcc.publisher_catalogs(catalog_id),
 name TEXT NOT NULL CHECK(name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
 can_retire BOOLEAN NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
 disabled_at TIMESTAMPTZ
);
CREATE INDEX publisher_service_accounts_catalog ON lpcc.publisher_service_accounts(catalog_id,account_id);
CREATE UNIQUE INDEX publisher_service_accounts_name ON lpcc.publisher_service_accounts(catalog_id,name)
 WHERE disabled_at IS NULL;

CREATE TABLE lpcc.publisher_service_credentials (
 credential_id UUID PRIMARY KEY,
 account_id UUID NOT NULL REFERENCES lpcc.publisher_service_accounts(account_id),
 verifier BYTEA NOT NULL CHECK(octet_length(verifier)=32),
 expires_at TIMESTAMPTZ NOT NULL,
 revoked_at TIMESTAMPTZ
);
CREATE INDEX publisher_service_credentials_account ON lpcc.publisher_service_credentials(account_id,credential_id)
 WHERE revoked_at IS NULL;

ALTER TABLE lpcc.publisher_service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE lpcc.publisher_service_credentials ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON lpcc.publisher_service_accounts,lpcc.publisher_service_credentials FROM PUBLIC;
DO $$ DECLARE browser_role TEXT;
BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS(SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON lpcc.publisher_service_accounts,lpcc.publisher_service_credentials FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

-- Restore human stewardship and invalidate old credentials atomically, even
-- when a replica still runs the previous recovery handler.
CREATE FUNCTION lpcc.revoke_teamless_publisher_credentials() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 UPDATE lpcc.publisher_service_credentials k SET revoked_at=clock_timestamp()
 FROM lpcc.publisher_service_accounts a
 WHERE a.account_id=k.account_id AND a.catalog_id=NEW.catalog_id AND k.revoked_at IS NULL
 AND NOT EXISTS(SELECT FROM lpcc.publisher_memberships m JOIN auth.users u ON u.id=m.user_id
  WHERE m.catalog_id=NEW.catalog_id AND u.deleted_at IS NULL AND NOT u.is_anonymous
   AND (u.banned_until IS NULL OR u.banned_until<=now()));
 RETURN NEW;
END $$;
CREATE TRIGGER revoke_teamless_publisher_credentials
 BEFORE INSERT ON lpcc.publisher_memberships FOR EACH ROW
 EXECUTE FUNCTION lpcc.revoke_teamless_publisher_credentials();

ALTER TABLE lpcc.admin_audit_events DROP CONSTRAINT admin_audit_events_actor_kind_check,
 ADD CONSTRAINT admin_audit_events_actor_kind_check CHECK(actor_kind IN ('user','system','service_account'));
ALTER TABLE lpcc.app_revisions ADD COLUMN published_by_kind TEXT NOT NULL DEFAULT 'user'
 CHECK(published_by_kind IN ('user','service_account'));
ALTER TABLE lpcc.app_revision_state ADD COLUMN retired_by_kind TEXT NOT NULL DEFAULT 'user'
 CHECK(retired_by_kind IN ('user','service_account') AND (retired_by_kind='user' OR retired_by IS NOT NULL));

-- DOWN
SELECT pg_advisory_xact_lock(1129073483,2);
DO $$ BEGIN
 IF EXISTS(SELECT FROM lpcc.publisher_service_accounts)
 OR EXISTS(SELECT FROM lpcc.admin_audit_events WHERE actor_kind='service_account') THEN
  RAISE EXCEPTION 'retain publisher service accounts and their attribution';
 END IF;
END $$;

ALTER TABLE lpcc.app_revision_state DROP COLUMN retired_by_kind;
ALTER TABLE lpcc.app_revisions DROP COLUMN published_by_kind;
ALTER TABLE lpcc.admin_audit_events DROP CONSTRAINT admin_audit_events_actor_kind_check,
 ADD CONSTRAINT admin_audit_events_actor_kind_check CHECK(actor_kind IN ('user','system'));
DROP TRIGGER revoke_teamless_publisher_credentials ON lpcc.publisher_memberships;
DROP FUNCTION lpcc.revoke_teamless_publisher_credentials();
DROP TABLE lpcc.publisher_service_credentials,lpcc.publisher_service_accounts;
