-- UP
CREATE TABLE lpcc.orchestrator_blocks (
 block_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 address text NOT NULL CHECK(address ~ '^0x[0-9a-f]{40}$'),
 blocked_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 blocked_by uuid NOT NULL,
 block_reason text NOT NULL CHECK(length(block_reason) BETWEEN 1 AND 500),
 unblocked_at timestamptz,
 unblocked_by uuid,
 unblock_reason text CHECK(length(unblock_reason) BETWEEN 1 AND 500),
 CHECK ((unblocked_at IS NULL AND unblocked_by IS NULL AND unblock_reason IS NULL)
     OR (unblocked_at IS NOT NULL AND unblocked_by IS NOT NULL AND unblock_reason IS NOT NULL))
);
CREATE UNIQUE INDEX orchestrator_active_block ON lpcc.orchestrator_blocks(address) WHERE unblocked_at IS NULL;
ALTER TABLE lpcc.orchestrator_blocks ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON lpcc.orchestrator_blocks FROM PUBLIC;
REVOKE ALL ON SEQUENCE lpcc.orchestrator_blocks_block_id_seq FROM PUBLIC;
DO $$ DECLARE browser_role text; BEGIN
 FOREACH browser_role IN ARRAY ARRAY['anon','authenticated'] LOOP
  IF EXISTS (SELECT FROM pg_roles WHERE rolname=browser_role) THEN
   EXECUTE format('REVOKE ALL ON lpcc.orchestrator_blocks FROM %I',browser_role);
   EXECUTE format('REVOKE ALL ON SEQUENCE lpcc.orchestrator_blocks_block_id_seq FROM %I',browser_role);
  END IF;
 END LOOP;
END $$;

-- DOWN
LOCK TABLE lpcc.orchestrator_blocks IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS (SELECT FROM lpcc.orchestrator_blocks) THEN
  RAISE EXCEPTION 'orchestrator blocklist records must be retained';
 END IF;
END $$;
DROP TABLE lpcc.orchestrator_blocks;
