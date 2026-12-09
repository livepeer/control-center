-- UP
ALTER TABLE lpcc.app_revisions
 DROP CONSTRAINT app_revisions_source_toml_check,
 ADD CONSTRAINT app_revisions_source_toml_check CHECK(octet_length(source_toml) BETWEEN 1 AND 262144);

-- DOWN
ALTER TABLE lpcc.app_revisions
 DROP CONSTRAINT app_revisions_source_toml_check,
 ADD CONSTRAINT app_revisions_source_toml_check CHECK(octet_length(source_toml) BETWEEN 1 AND 65536);
