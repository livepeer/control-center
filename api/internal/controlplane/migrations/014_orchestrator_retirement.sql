-- UP
ALTER TABLE lpcc.machines ADD COLUMN last_status_at timestamptz;

UPDATE lpcc.machines m SET last_status_at=latest.received_at
FROM (
 SELECT live.node_id,max(report.received_at) AS received_at
 FROM lpcc.machines live JOIN lpcc.machine_reports report
  ON report.node_id=live.node_id AND report.credential_version=live.credential_version
 GROUP BY live.node_id
) latest WHERE m.node_id=latest.node_id;

ALTER TABLE lpcc.orchestrators
 ADD COLUMN retirement_requested_at timestamptz,
 ADD COLUMN retirement_requested_by uuid,
 ADD COLUMN retirement_reason text,
 ADD COLUMN retirement_mode text,
 ADD COLUMN retirement_machine_count bigint,
 ADD COLUMN retirement_forced_at timestamptz,
 ADD COLUMN retirement_forced_by uuid,
 ADD COLUMN retirement_force_reason text,
 ADD CONSTRAINT orchestrator_retirement_request CHECK (
  (retirement_requested_at IS NULL AND retirement_requested_by IS NULL AND retirement_reason IS NULL
   AND retirement_mode IS NULL AND retirement_machine_count IS NULL)
  OR (retirement_requested_at IS NOT NULL AND retirement_requested_by IS NOT NULL AND retirement_reason IS NOT NULL
   AND retirement_mode IS NOT NULL AND retirement_mode IN ('graceful','immediate')
   AND retirement_machine_count IS NOT NULL AND retirement_machine_count >= 0)
 ),
 ADD CONSTRAINT orchestrator_retirement_force CHECK (
  (retirement_forced_at IS NULL AND retirement_forced_by IS NULL AND retirement_force_reason IS NULL)
  OR (retirement_forced_at IS NOT NULL AND retirement_forced_by IS NOT NULL AND retirement_force_reason IS NOT NULL
   AND retirement_requested_at IS NOT NULL AND retirement_mode='graceful')
 );

-- DOWN
LOCK TABLE lpcc.orchestrators IN ACCESS EXCLUSIVE MODE;
DO $$ BEGIN
 IF EXISTS (SELECT FROM lpcc.orchestrators WHERE retirement_requested_at IS NOT NULL) THEN
  RAISE EXCEPTION 'orchestrator retirement records must be retained';
 END IF;
END $$;
ALTER TABLE lpcc.orchestrators
 DROP CONSTRAINT orchestrator_retirement_force,
 DROP CONSTRAINT orchestrator_retirement_request,
 DROP COLUMN retirement_requested_at,
 DROP COLUMN retirement_requested_by,
 DROP COLUMN retirement_reason,
 DROP COLUMN retirement_mode,
 DROP COLUMN retirement_machine_count,
 DROP COLUMN retirement_forced_at,
 DROP COLUMN retirement_forced_by,
 DROP COLUMN retirement_force_reason;
ALTER TABLE lpcc.machines DROP COLUMN last_status_at;
