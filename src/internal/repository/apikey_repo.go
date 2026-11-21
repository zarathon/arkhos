package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

// APIKeyRepository manages persistence of client API keys in PostgreSQL.
type APIKeyRepository struct {
	pool *pgxpool.Pool
}

// NewAPIKeyRepository constructs an APIKeyRepository backed by pool.
func NewAPIKeyRepository(pool *pgxpool.Pool) *APIKeyRepository {
	return &APIKeyRepository{pool: pool}
}

// Create inserts a new client_api_keys record and populates CreatedAt.
func (r *APIKeyRepository) Create(ctx context.Context, key *domain.APIKey) error {
	if key == nil {
		return fmt.Errorf("repository: api key is required: %w", domain.ErrInvalidInput)
	}

	const query = `
INSERT INTO client_api_keys (
    id, client_id, name, key_prefix, key_hash, scopes, allowed_path_prefixes, expires_at
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
RETURNING created_at`

	err := r.pool.QueryRow(
		ctx,
		query,
		key.ID,
		key.ClientID,
		key.Name,
		key.KeyPrefix,
		key.KeyHash,
		key.Scopes,
		key.AllowedPathPrefixes,
		key.ExpiresAt,
	).Scan(&key.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("repository: duplicate api key hash: %w", domain.ErrConflict)
		}
		return fmt.Errorf("repository: insert api key: %w", err)
	}
	return nil
}

// GetByHashWithClient fetches an APIKey and its owning Client by SHA-256 hex key_hash in a single JOIN query.
func (r *APIKeyRepository) GetByHashWithClient(ctx context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
	const query = `
SELECT
    k.id, k.client_id, k.name, k.key_prefix, k.key_hash, k.scopes, k.allowed_path_prefixes,
    k.expires_at, k.revoked_at, k.created_at,
    c.id, c.slug, c.name, c.status, c.cloud_provider, c.bucket_name, c.cloud_region,
    c.cloud_credentials_enc, c.default_upload_mode, c.kms_provider, c.kms_key_ref,
    c.encrypted_kek, c.jwt_config, c.storage_quota_bytes, c.created_at, c.updated_at
FROM client_api_keys k
JOIN clients c ON c.id = k.client_id
WHERE k.key_hash = $1`

	var k domain.APIKey
	var c domain.Client
	var status, provider, uploadMode, kmsProv string
	var jwtBytes []byte

	err := r.pool.QueryRow(ctx, query, keyHash).Scan(
		&k.ID,
		&k.ClientID,
		&k.Name,
		&k.KeyPrefix,
		&k.KeyHash,
		&k.Scopes,
		&k.AllowedPathPrefixes,
		&k.ExpiresAt,
		&k.RevokedAt,
		&k.CreatedAt,
		&c.ID,
		&c.Slug,
		&c.Name,
		&status,
		&provider,
		&c.BucketName,
		&c.CloudRegion,
		&c.CloudCredentialsEnc,
		&uploadMode,
		&kmsProv,
		&c.KMSKeyRef,
		&c.EncryptedKEK,
		&jwtBytes,
		&c.StorageQuotaBytes,
		&c.CreatedAt,
		&c.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, fmt.Errorf("repository: api key not found: %w", domain.ErrNotFound)
		}
		return nil, nil, fmt.Errorf("repository: get api key by hash: %w", err)
	}

	c.Status = domain.ClientStatus(status)
	c.CloudProvider = domain.CloudProvider(provider)
	c.DefaultUploadMode = domain.UploadMode(uploadMode)
	c.KMSProvider = domain.KMSProviderType(kmsProv)

	if len(jwtBytes) > 0 {
		var cfg domain.JWTConfig
		if err := json.Unmarshal(jwtBytes, &cfg); err != nil {
			return nil, nil, fmt.Errorf("repository: unmarshal client jwt_config: %w", err)
		}
		c.JWTConfig = &cfg
	}

	return &k, &c, nil
}
