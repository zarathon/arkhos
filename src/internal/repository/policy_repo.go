package repository

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

// PolicyRepository manages persistence of per-prefix client path policies in PostgreSQL.
type PolicyRepository struct {
	pool *pgxpool.Pool
}

// NewPolicyRepository constructs a PolicyRepository backed by pool.
func NewPolicyRepository(pool *pgxpool.Pool) *PolicyRepository {
	return &PolicyRepository{pool: pool}
}

// Upsert inserts or updates a PathPolicy for (client_id, path_prefix) and populates its ID and CreatedAt.
func (r *PolicyRepository) Upsert(ctx context.Context, policy *domain.PathPolicy) error {
	if policy == nil {
		return fmt.Errorf("repository: policy is required: %w", domain.ErrInvalidInput)
	}

	var modePtr *string
	if policy.UploadMode != nil && *policy.UploadMode != "" {
		s := string(*policy.UploadMode)
		modePtr = &s
	}

	var mimeTypes []string
	if len(policy.AllowedMimeTypes) > 0 {
		mimeTypes = policy.AllowedMimeTypes
	}

	const query = `
INSERT INTO client_path_policies (
    id, client_id, path_prefix, upload_mode, max_file_size_bytes,
    allowed_mime_types, retention_days, default_ttl_seconds
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
ON CONFLICT (client_id, path_prefix) DO UPDATE SET
    upload_mode         = EXCLUDED.upload_mode,
    max_file_size_bytes = EXCLUDED.max_file_size_bytes,
    allowed_mime_types  = EXCLUDED.allowed_mime_types,
    retention_days      = EXCLUDED.retention_days,
    default_ttl_seconds = EXCLUDED.default_ttl_seconds
RETURNING id, created_at`

	err := r.pool.QueryRow(
		ctx,
		query,
		policy.ID,
		policy.ClientID,
		policy.PathPrefix,
		modePtr,
		policy.MaxFileSizeBytes,
		mimeTypes,
		policy.RetentionDays,
		policy.DefaultTTLSeconds,
	).Scan(&policy.ID, &policy.CreatedAt)
	if err != nil {
		return fmt.Errorf("repository: upsert path policy: %w", err)
	}
	return nil
}

// ListByClient returns all PathPolicies configured for clientID ordered by path_prefix ascending.
func (r *PolicyRepository) ListByClient(ctx context.Context, clientID uuid.UUID) ([]*domain.PathPolicy, error) {
	const query = `
SELECT
    id, client_id, path_prefix, upload_mode, max_file_size_bytes,
    allowed_mime_types, retention_days, default_ttl_seconds, created_at
FROM client_path_policies
WHERE client_id = $1
ORDER BY path_prefix ASC`

	rows, err := r.pool.Query(ctx, query, clientID)
	if err != nil {
		return nil, fmt.Errorf("repository: list path policies: %w", err)
	}
	defer rows.Close()

	policies := make([]*domain.PathPolicy, 0)
	for rows.Next() {
		var p domain.PathPolicy
		var modePtr *string
		if err := rows.Scan(
			&p.ID,
			&p.ClientID,
			&p.PathPrefix,
			&modePtr,
			&p.MaxFileSizeBytes,
			&p.AllowedMimeTypes,
			&p.RetentionDays,
			&p.DefaultTTLSeconds,
			&p.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("repository: scan path policy: %w", err)
		}
		if modePtr != nil && *modePtr != "" {
			m := domain.UploadMode(*modePtr)
			p.UploadMode = &m
		}
		policies = append(policies, &p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate path policies: %w", err)
	}
	return policies, nil
}
