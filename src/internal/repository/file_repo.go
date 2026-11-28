package repository

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	defaultListLimit = 50
	maxListLimit     = 500
)

type fileListCursor struct {
	LogicalPath string `json:"p"`
	Version     int    `json:"v"`
}

// EncodeFileListCursor encodes a (logicalPath, version) keyset cursor in Base64URL format.
func EncodeFileListCursor(logicalPath string, version int) string {
	raw, err := json.Marshal(fileListCursor{
		LogicalPath: logicalPath,
		Version:     version,
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeFileListCursor(cursor string) (fileListCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cursor))
	if err != nil {
		return fileListCursor{}, fmt.Errorf("repository: decode cursor base64: %w", domain.ErrInvalidInput)
	}
	var parsed fileListCursor
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fileListCursor{}, fmt.Errorf("repository: unmarshal cursor payload: %w", domain.ErrInvalidInput)
	}
	if parsed.LogicalPath == "" || parsed.Version < 1 {
		return fileListCursor{}, fmt.Errorf("repository: invalid cursor fields: %w", domain.ErrInvalidInput)
	}
	return parsed, nil
}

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

// NextVersion computes the next sequential version number (COALESCE(MAX(version), 0) + 1)
// for a given (clientID, logicalPath).
func (r *FileRepository) NextVersion(ctx context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
	const query = `SELECT COALESCE(MAX(version), 0) + 1 FROM files WHERE client_id = $1 AND logical_path = $2`
	var nextVer int
	if err := r.pool.QueryRow(ctx, query, clientID, logicalPath).Scan(&nextVer); err != nil {
		return 0, fmt.Errorf("repository: compute next file version: %w", err)
	}
	return nextVer, nil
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

	f, err := scanFile(r.pool.QueryRow(ctx, query, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
		}
		return nil, fmt.Errorf("repository: get file by id: %w", err)
	}
	return f, nil
}

// ListByPrefix lists SEALED files for clientID filtered by logical_path prefix and optional custom_metadata key-value pairs.
// When includeVersions is false, only the latest SEALED version of each logical_path is returned.
// When includeVersions is true, all versions ordered by (logical_path ASC, version DESC) are returned.
func (r *FileRepository) ListByPrefix(
	ctx context.Context,
	clientID uuid.UUID,
	prefix string,
	includeVersions bool,
	metadataFilter map[string]string,
	limit int,
	cursor string,
) ([]*domain.File, string, error) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}

	var parsedCursor fileListCursor
	hasCursor := strings.TrimSpace(cursor) != ""
	if hasCursor {
		c, err := decodeFileListCursor(cursor)
		if err != nil {
			return nil, "", err
		}
		parsedCursor = c
	}

	var sb strings.Builder
	if includeVersions {
		sb.WriteString(`
SELECT
    id, client_id, logical_path, storage_object_key, version, original_filename,
    mime_type, size_plaintext_bytes, size_stored_bytes, sha256_plaintext,
    upload_mode, status, upload_expires_at, cloud_etag, encrypted_dek,
    chunk_size_bytes, nonce_prefix, custom_metadata, retain_until, expires_at,
    created_at, sealed_at, deleted_at
FROM files
WHERE client_id = $1 AND status = 'SEALED'`)
	} else {
		sb.WriteString(`
SELECT DISTINCT ON (logical_path)
    id, client_id, logical_path, storage_object_key, version, original_filename,
    mime_type, size_plaintext_bytes, size_stored_bytes, sha256_plaintext,
    upload_mode, status, upload_expires_at, cloud_etag, encrypted_dek,
    chunk_size_bytes, nonce_prefix, custom_metadata, retain_until, expires_at,
    created_at, sealed_at, deleted_at
FROM files
WHERE client_id = $1 AND status = 'SEALED'`)
	}

	args := []any{clientID}
	nextArg := func(val any) string {
		args = append(args, val)
		return fmt.Sprintf("$%d", len(args))
	}

	cleanPrefix := strings.TrimPrefix(strings.TrimSpace(prefix), "/")
	if cleanPrefix != "" {
		likePattern := escapeLikePrefix(cleanPrefix) + "%"
		pPlaceholder := nextArg(likePattern)
		sb.WriteString(fmt.Sprintf(` AND logical_path LIKE %s ESCAPE '\'`, pPlaceholder))
	}

	if len(metadataFilter) > 0 {
		keys := make([]string, 0, len(metadataFilter))
		for k := range metadataFilter {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kPlaceholder := nextArg(k)
			vPlaceholder := nextArg(metadataFilter[k])
			sb.WriteString(fmt.Sprintf(` AND custom_metadata ->> %s = %s`, kPlaceholder, vPlaceholder))
		}
	}

	if hasCursor {
		pPlaceholder := nextArg(parsedCursor.LogicalPath)
		if includeVersions {
			vPlaceholder := nextArg(parsedCursor.Version)
			sb.WriteString(fmt.Sprintf(` AND (logical_path > %s OR (logical_path = %s AND version < %s))`, pPlaceholder, pPlaceholder, vPlaceholder))
		} else {
			sb.WriteString(fmt.Sprintf(` AND logical_path > %s`, pPlaceholder))
		}
	}

	limitPlaceholder := nextArg(limit + 1)
	sb.WriteString(fmt.Sprintf(` ORDER BY logical_path ASC, version DESC LIMIT %s`, limitPlaceholder))

	rows, err := r.pool.Query(ctx, sb.String(), args...)
	if err != nil {
		return nil, "", fmt.Errorf("repository: list files by prefix: %w", err)
	}
	defer rows.Close()

	items := make([]*domain.File, 0)
	for rows.Next() {
		f, scanErr := scanFile(rows)
		if scanErr != nil {
			return nil, "", fmt.Errorf("repository: scan listed file: %w", scanErr)
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("repository: iterate listed files: %w", err)
	}

	nextCursor := ""
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		nextCursor = EncodeFileListCursor(last.LogicalPath, last.Version)
	}

	return items, nextCursor, nil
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
		f, scanErr := scanFile(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("repository: scan expired pending upload: %w", scanErr)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate expired pending uploads: %w", err)
	}
	return out, nil
}

// SoftDelete marks a file record as DELETED with deleted_at set.
func (r *FileRepository) SoftDelete(ctx context.Context, id uuid.UUID, deletedAt time.Time) error {
	const query = `UPDATE files SET status = 'DELETED', deleted_at = $2 WHERE id = $1`
	tag, err := r.pool.Exec(ctx, query, id, deletedAt.UTC())
	if err != nil {
		return fmt.Errorf("repository: soft delete file: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
	}
	return nil
}

// Shred performs cryptographic shredding in PostgreSQL by clearing encrypted_dek and nonce_prefix
// and marking the file SHREDDED.
func (r *FileRepository) Shred(ctx context.Context, id uuid.UUID, deletedAt time.Time) error {
	const query = `UPDATE files SET encrypted_dek = NULL, nonce_prefix = NULL, status = 'SHREDDED', deleted_at = $2 WHERE id = $1`
	tag, err := r.pool.Exec(ctx, query, id, deletedAt.UTC())
	if err != nil {
		return fmt.Errorf("repository: shred file: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
	}
	return nil
}

// ExpireFile clears cryptographic key material and transitions an expired file to EXPIRED status.
func (r *FileRepository) ExpireFile(ctx context.Context, id uuid.UUID, deletedAt time.Time) error {
	const query = `UPDATE files SET encrypted_dek = NULL, nonce_prefix = NULL, status = 'EXPIRED', deleted_at = $2 WHERE id = $1`
	tag, err := r.pool.Exec(ctx, query, id, deletedAt.UTC())
	if err != nil {
		return fmt.Errorf("repository: expire file: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("repository: file %s not found: %w", id, domain.ErrNotFound)
	}
	return nil
}

// ListExpiredSealedFiles returns up to limit SEALED files whose expires_at is before now
// and which are not protected by an active WORM retain_until lock.
func (r *FileRepository) ListExpiredSealedFiles(ctx context.Context, now time.Time, limit int) ([]*domain.File, error) {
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
WHERE status = 'SEALED'
  AND expires_at IS NOT NULL
  AND expires_at < $1
  AND (retain_until IS NULL OR retain_until <= $1)
ORDER BY expires_at ASC
LIMIT $2`

	rows, err := r.pool.Query(ctx, query, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("repository: list expired sealed files: %w", err)
	}
	defer rows.Close()

	var out []*domain.File
	for rows.Next() {
		f, scanErr := scanFile(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("repository: scan expired sealed file: %w", scanErr)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repository: iterate expired sealed files: %w", err)
	}
	return out, nil
}

// SumClientStoredBytes computes total stored bytes across active SEALED and PENDING_UPLOAD files for clientID.
func (r *FileRepository) SumClientStoredBytes(ctx context.Context, clientID uuid.UUID) (int64, error) {
	const query = `SELECT COALESCE(SUM(size_stored_bytes), 0) FROM files WHERE client_id = $1 AND status IN ('SEALED', 'PENDING_UPLOAD')`
	var total int64
	if err := r.pool.QueryRow(ctx, query, clientID).Scan(&total); err != nil {
		return 0, fmt.Errorf("repository: sum client stored bytes: %w", err)
	}
	return total, nil
}

func scanFile(row pgx.Row) (*domain.File, error) {
	var f domain.File
	var shaPtr, etagPtr *string
	var uploadMode, status string
	var metaJSON []byte

	err := row.Scan(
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
		return nil, err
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
			return nil, fmt.Errorf("unmarshal custom_metadata: %w", err)
		}
	}

	return &f, nil
}

func escapeLikePrefix(raw string) string {
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '\\' || ch == '%' || ch == '_' {
			sb.WriteByte('\\')
		}
		sb.WriteByte(ch)
	}
	return sb.String()
}
