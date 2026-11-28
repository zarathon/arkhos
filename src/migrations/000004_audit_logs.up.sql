CREATE TABLE IF NOT EXISTS audit_logs (
    id          UUID PRIMARY KEY,
    chain_key   VARCHAR(64) NOT NULL,
    client_id   UUID NULL REFERENCES clients(id) ON DELETE SET NULL,
    seq_num     BIGINT NOT NULL CHECK (seq_num >= 1),
    actor       VARCHAR(255) NOT NULL,
    action      VARCHAR(64) NOT NULL,
    resource_id UUID NULL,
    payload     JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address  VARCHAR(64) NULL,
    prev_hash   CHAR(64) NOT NULL,
    entry_hash  CHAR(64) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_audit_logs_chain_seq UNIQUE (chain_key, seq_num)
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_chain_seq ON audit_logs (chain_key, seq_num DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_client_id ON audit_logs (client_id);
