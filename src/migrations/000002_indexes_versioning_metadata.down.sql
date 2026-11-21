-- Rollback Journey 2 versioning, prefix listing, and custom_metadata GIN indexes.

DROP INDEX IF EXISTS idx_files_custom_metadata_gin;
DROP INDEX IF EXISTS idx_files_client_logical_path_pattern;
DROP INDEX IF EXISTS idx_files_client_logical_path_version_desc;
