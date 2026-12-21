-- UP
ALTER TABLE lpcc.apps ADD CONSTRAINT apps_name_lowercase CHECK (name = lower(name));

-- DOWN
ALTER TABLE lpcc.apps DROP CONSTRAINT apps_name_lowercase;
