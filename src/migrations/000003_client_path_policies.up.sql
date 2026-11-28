-- Journey 4: client_path_policies table for per-prefix governance rules.

CREATE TABLE IF NOT EXISTS client_path_policies (
    id                  UUID PRIMARY KEY,
    client_id           UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    path_prefix         VARCHAR(512) NOT NULL,
    upload_mode         VARCHAR(32) NULL CHECK (upload_mode IS NULL OR upload_mode IN ('STREAM_ENVELOPE', 'PRESIGNED_CLOUD')),
    max_file_size_bytes BIGINT NULL CHECK (max_file_size_bytes IS NULL OR max_file_size_bytes > 0),
    allowed_mime_types  TEXT[] NULL,
    retention_days      INT NULL CHECK (retention_days IS NULL OR retention_days > 0),
    default_ttl_seconds INT NULL CHECK (default_ttl_seconds IS NULL OR default_ttl_seconds > 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_client_path_policies_client_prefix UNIQUE (client_id, path_prefix)
);

CREATE INDEX IF NOT EXISTS idx_client_path_policies_client_id
    ON client_path_policies (client_id);
