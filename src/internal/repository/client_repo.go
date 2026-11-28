package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

// ClientRepository manages persistence of tenant Client entities in PostgreSQL.
type ClientRepository struct {
	pool *pgxpool.Pool
}

// NewClientRepository constructs a ClientRepository backed by pool.
func NewClientRepository(pool *pgxpool.Pool) *ClientRepository {
	return &ClientRepository{pool: pool}
}

// Create inserts a new client record and populates its database-assigned timestamps.
func (r *ClientRepository) Create(ctx context.Context, client *domain.Client) error {
	if client == nil {
		return fmt.Errorf("repository: client is required: %w", domain.ErrInvalidInput)
	}

	var jwtBytes []byte
	if client.JWTConfig != nil {
		b, err := json.Marshal(client.JWTConfig)
		if err != nil {
			return fmt.Errorf("repository: marshal jwt_config: %w", err)
		}
		jwtBytes = b
	}

	const query = `
INSERT INTO clients (
    id, slug, name, status, cloud_provider, bucket_name, cloud_region,
    cloud_credentials_enc, default_upload_mode, kms_provider, kms_key_ref,
    encrypted_kek, jwt_config, storage_quota_bytes
) VALUES (
    $1, $2, $3, $4, $5, $6, $7,
    $8, $9, $10, $11,
    $12, $13, $14
)
RETURNING created_at, updated_at`

	err := r.pool.QueryRow(
		ctx,
		query,
		client.ID,
		client.Slug,
		client.Name,
		string(client.Status),
		string(client.CloudProvider),
		client.BucketName,
		client.CloudRegion,
		client.CloudCredentialsEnc,
		string(client.DefaultUploadMode),
		string(client.KMSProvider),
		client.KMSKeyRef,
		client.EncryptedKEK,
		jwtBytes,
		client.StorageQuotaBytes,
	).Scan(&client.CreatedAt, &client.UpdatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("repository: client slug %q already exists: %w", client.Slug, domain.ErrConflict)
		}
		return fmt.Errorf("repository: insert client: %w", err)
	}
	return nil
}

// GetByID fetches a Client by its UUID primary key.
func (r *ClientRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.Client, error) {
	const query = `
SELECT
    id, slug, name, status, cloud_provider, bucket_name, cloud_region,
    cloud_credentials_enc, default_upload_mode, kms_provider, kms_key_ref,
    encrypted_kek, jwt_config, storage_quota_bytes, created_at, updated_at
FROM clients
WHERE id = $1`

	c, err := scanClient(r.pool.QueryRow(ctx, query, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("repository: client %s not found: %w", id, domain.ErrNotFound)
		}
		return nil, fmt.Errorf("repository: get client by id: %w", err)
	}
	return c, nil
}

// GetBySlug fetches a Client by its unique slug identifier.
func (r *ClientRepository) GetBySlug(ctx context.Context, slug string) (*domain.Client, error) {
	const query = `
SELECT
    id, slug, name, status, cloud_provider, bucket_name, cloud_region,
    cloud_credentials_enc, default_upload_mode, kms_provider, kms_key_ref,
    encrypted_kek, jwt_config, storage_quota_bytes, created_at, updated_at
FROM clients
WHERE slug = $1`

	c, err := scanClient(r.pool.QueryRow(ctx, query, slug))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("repository: client slug %q not found: %w", slug, domain.ErrNotFound)
		}
		return nil, fmt.Errorf("repository: get client by slug: %w", err)
	}
	return c, nil
}

func scanClient(row pgx.Row) (*domain.Client, error) {
	var c domain.Client
	var status, provider, uploadMode, kmsProv string
	var jwtBytes []byte

	err := row.Scan(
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
		return nil, err
	}

	c.Status = domain.ClientStatus(status)
	c.CloudProvider = domain.CloudProvider(provider)
	c.DefaultUploadMode = domain.UploadMode(uploadMode)
	c.KMSProvider = domain.KMSProviderType(kmsProv)

	if len(jwtBytes) > 0 {
		var cfg domain.JWTConfig
		if err := json.Unmarshal(jwtBytes, &cfg); err != nil {
			return nil, fmt.Errorf("repository: unmarshal jwt_config: %w", err)
		}
		c.JWTConfig = &cfg
	}

	return &c, nil
}
