package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

// FileRepository manages persistence of file metadata in PostgreSQL.
type FileRepository struct {
	pool *pgxpool.Pool
}

// NewFileRepository constructs a FileRepository backed by pool.
func NewFileRepository(pool *pgxpool.Pool) *FileRepository {
	return &FileRepository{pool: pool}
}

// ExistsByClientAndPath checks whether a file record already exists for (clientID, logicalPath, version).
func (r *FileRepository) ExistsByClientAndPath(ctx context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	const query = `SELECT EXISTS (SELECT 1 FROM files WHERE client_id = $1 AND logical_path = $2 AND version = $3)`
	var exists bool
	if err := r.pool.QueryRow(ctx, query, clientID, logicalPath, version).Scan(&exists); err != nil {
		return false, fmt.Errorf("repository: check existing file: %w", err)
	}
	return exists, nil
}

// Create inserts a new file metadata record into the files table.
func (r *FileRepository) Create(ctx context.Context, file *domain.File) error {
	if file == nil {
		return fmt.Errorf("repository: file is required: %w", domain.ErrInvalidInput)
	}

	metaMap := file.CustomMetadata
	if metaMap == nil {
		metaMap = map[string]any{}
	}
	metaJSON, err := json.Marshal(metaMap)
	if err != nil {
		return fmt.Errorf("repository: marshal custom_metadata: %w", err)
	}

	var shaPtr *string
	if file.SHA256Plaintext != "" {
		s := file.SHA256Plaintext
		shaPtr = &s
	}

	var etagPtr *string
	if file.CloudETag != "" {
		e := file.CloudETag
		etagPtr = &e
	}

	const query = `
INSERT INTO files (
    id, client_id, logical_path, storage_object_key, version, original_filename,
    mime_type, size_plaintext_bytes, size_stored_bytes, sha256_plaintext,
    upload_mode, status, upload_expires_at, cloud_etag, encrypted_dek,
    chunk_size_bytes, nonce_prefix, custom_metadata, retain_until, expires_at,
    sealed_at, deleted_at
) VALUES (
    $1, $2, $3, $4, $5, $6,
    $7, $8, $9, $10,
    $11, $12, $13, $14, $15,
    $16, $17, $18, $19, $20,
    $21, $22
)
RETURNING created_at`

	err = r.pool.QueryRow(
		ctx,
		query,
		file.ID,
		file.ClientID,
		file.LogicalPath,
		file.StorageObjectKey,
		file.Version,
		file.OriginalFilename,
		file.MimeType,
		file.SizePlaintextBytes,
		file.SizeStoredBytes,
		shaPtr,
		string(file.UploadMode),
		string(file.Status),
		file.UploadExpiresAt,
		etagPtr,
		file.EncryptedDEK,
		file.ChunkSizeBytes,
		file.NoncePrefix,
		metaJSON,
		file.RetainUntil,
		file.ExpiresAt,
		file.SealedAt,
		file.DeletedAt,
	).Scan(&file.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("repository: file path %q version %d already exists: %w", file.LogicalPath, file.Version, domain.ErrConflict)
		}
		return fmt.Errorf("repository: insert file: %w", err)
	}
	file.CustomMetadata = metaMap
	return nil
}

// GetByID retrieves a file record by its primary key.
func (r *FileRepository) GetByID(ctx context.Context, id uuid.UUID) (*domain.File, error) {
	const query = `
SELECT
    id, client_id, logical_path, storage_object_key, version, original_filename,
    mime_type, size_plaintext_bytes, size_stored_bytes, sha256_plaintext,
    upload_mode, status, upload_expires_at, cloud_etag, encrypted_dek,
    chunk_size_bytes, nonce_prefix, custom_metadata, retain_until, expires_at,
    created_at, sealed_at, deleted_at
FROM files
WHERE id = $1`

	var f domain.File
	var shaPtr, etagPtr *string
	var uploadMode, status string
	var metaJSON []byte

	err := r.pool.QueryRow(ctx, query, id).Scan(
		&f.ID,
		&f.ClientID,
		&f.LogicalPath,
		&f.StorageObjectKey,
		&f.Version,
		&f.OriginalFilename,
		&f.MimeType,
		&f.SizePlaintextBytes,
		&f.SizeStoredBytes,
		&shaPtr,
		&uploadMode,
		&status,
		&f.UploadExpiresAt,
		&etagPtr,
		&f.EncryptedDEK,
		&f.ChunkSizeBytes,
		&f.NoncePrefix,
		&metaJSON,
		&f.RetainUntil,
		&f.ExpiresAt,
		&f.CreatedAt,
		&f.SealedAt,
		&f.DeletedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
		}
		return nil, fmt.Errorf("repository: get file by id: %w", err)
	}

	if shaPtr != nil {
		f.SHA256Plaintext = *shaPtr
	}
	if etagPtr != nil {
		f.CloudETag = *etagPtr
	}
	f.UploadMode = domain.UploadMode(uploadMode)
	f.Status = domain.FileStatus(status)

	f.CustomMetadata = map[string]any{}
	if len(metaJSON) > 0 {
		if err := json.Unmarshal(metaJSON, &f.CustomMetadata); err != nil {
			return nil, fmt.Errorf("repository: unmarshal custom_metadata: %w", err)
		}
	}

	return &f, nil
}

// UpdateStatusAndETag updates the lifecycle status, optional cloud ETag, and optional sealed_at timestamp of a file.
func (r *FileRepository) UpdateStatusAndETag(ctx context.Context, id uuid.UUID, status domain.FileStatus, cloudETag string, sealedAt *time.Time) error {
	var etagPtr *string
	if cloudETag != "" {
		e := cloudETag
		etagPtr = &e
	}

	const query = `
UPDATE files
SET status = $2,
    cloud_etag = COALESCE($3, cloud_etag),
    sealed_at = COALESCE($4, sealed_at)
WHERE id = $1`

	tag, err := r.pool.Exec(ctx, query, id, string(status), etagPtr, sealedAt)
	if err != nil {
		return fmt.Errorf("repository: update file status: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
	}
	return nil
}

// ListExpiredPendingUploads returns up to limit files in PENDING_UPLOAD status whose upload_expires_at is before now.
func (r *FileRepository) ListExpiredPendingUploads(ctx context.Context, now time.Time, limit int) ([]*domain.File, error) {
	if limit <= 0 {
		limit = 100
	}

	const query = `
SELECT
    id, client_id, logical_path, storage_object_key, version, original_filename,
    mime_type, size_plaintext_bytes, size_stored_bytes, sha256_plaintext,
    upload_mode, status, upload_expires_at, cloud_etag, encrypted_dek,
    chunk_size_bytes, nonce_prefix, custom_metadata, retain_until, expires_at,
    created_at, sealed_at, deleted_at
FROM files
WHERE status = 'PENDING_UPLOAD' AND upload_expires_at < $1
ORDER BY upload_expires_at ASC
LIMIT $2`

	rows, err := r.pool.Query(ctx, query, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("repository: list expired pending uploads: %w", err)
	}
	defer rows.Close()

	var out []*domain.File
	for rows.Next() {
		var f domain.File
		var shaPtr, etagPtr *string
		var uploadMode, status string
		var metaJSON []byte

		if err := rows.Scan(
			&f.ID,
			&f.ClientID,
			&f.LogicalPath,
			&f.StorageObjectKey,
			&f.Version,
			&f.OriginalFilename,
			&f.MimeType,
			&f.SizePlaintextBytes,
			&f.SizeStoredBytes,
			&shaPtr,
			&uploadMode,
			&status,
			&f.UploadExpiresAt,
			&etagPtr,
			&f.EncryptedDEK,
			&f.ChunkSizeBytes,
			&f.NoncePrefix,
			&metaJSON,
			&f.RetainUntil,
			&f.ExpiresAt,
			&f.CreatedAt,
			&f.SealedAt,
			&f.DeletedAt,
		); err != nil {
			return nil, fmt.Errorf("repository: scan expired pending upload: %w", err)
		}

		if shaPtr != nil {
			f.SHA256Plaintext = *shaPtr
		}
		if etagPtr != nil {
			f.CloudETag = *etagPtr
		}
		f.UploadMode = domain.UploadMode(uploadMode)
		f.Status = domain.FileStatus(status)
		f.CustomMetadata = map[string]any{}
		if len(metaJSON) > 0 {
			if err := json.Unmarshal(metaJSON, &f.CustomMetadata); err != nil {
				return nil, fmt.Errorf("repository: unmarshal custom_metadata: %w", err)
			}
		}
		out = append(out, &f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate expired pending uploads: %w", err)
	}
	return out, nil
}
