-- UP
CREATE UNIQUE INDEX apps_folded_name_key ON lpcc.apps (lower(name));

-- DOWN
DROP INDEX lpcc.apps_folded_name_key;
