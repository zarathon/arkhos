-- Journey 2 indexes for immutable versioning, prefix listing, and JSONB custom_metadata filtering.

CREATE INDEX IF NOT EXISTS idx_files_client_logical_path_version_desc
    ON files (client_id, logical_path, version DESC);

CREATE INDEX IF NOT EXISTS idx_files_client_logical_path_pattern
    ON files (client_id, logical_path varchar_pattern_ops);

CREATE INDEX IF NOT EXISTS idx_files_custom_metadata_gin
    ON files USING GIN (custom_metadata);
