package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/crypto"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/storage"
)

const (
	defaultPresignTTLSeconds = 600
	maxPresignTTLSeconds     = 604800 // 7 days
)

// PresignFileStore defines persistence operations required by PresignService.
type PresignFileStore interface {
	ExistsByClientAndPath(ctx context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error)
	NextVersion(ctx context.Context, clientID uuid.UUID, logicalPath string) (int, error)
	Create(ctx context.Context, file *domain.File) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.File, error)
	UpdateStatusAndETag(ctx context.Context, id uuid.UUID, status domain.FileStatus, cloudETag string, sealedAt *time.Time) error
}

// PresignUploadInput holds parameters for generating a direct cloud presigned upload URL.
type PresignUploadInput struct {
	Client         *domain.Client
	Principal      domain.Principal
	RawLogicalPath string
	ContentType    string
	SizeBytes      int64
	SHA256         string
	TTLSeconds     int
	CustomMetadata map[string]any
}

// PresignUploadResult holds the response contract for POST /v1/files/presign-upload.
type PresignUploadResult struct {
	FileID          uuid.UUID         `json:"file_id"`
	Version         int               `json:"version"`
	ClientBucket    string            `json:"client_bucket"`
	CloudProvider   string            `json:"cloud_provider"`
	LogicalPath     string            `json:"logical_path"`
	UploadURL       string            `json:"upload_url"`
	HTTPMethod      string            `json:"http_method"`
	RequiredHeaders map[string]string `json:"required_headers"`
	ExpiresAt       time.Time         `json:"expires_at"`
	ConfirmURL      string            `json:"confirm_url"`
}

// PresignService orchestrates PRESIGNED_CLOUD upload URL generation, confirmation, and reconciliation.
type PresignService struct {
	files          PresignFileStore
	clients        ClientStore
	policies       PolicyReader
	kmsProvider    kms.KMSProvider
	storageFactory *storage.Factory
	audit          AuditRecorder
	now            func() time.Time
}

// NewPresignService constructs a PresignService.
func NewPresignService(
	files PresignFileStore,
	clients ClientStore,
	kmsProvider kms.KMSProvider,
	storageFactory *storage.Factory,
) *PresignService {
	return &PresignService{
		files:          files,
		clients:        clients,
		kmsProvider:    kmsProvider,
		storageFactory: storageFactory,
		now:            time.Now,
	}
}

// WithPolicyStore attaches a PolicyReader to enforce longest-prefix path policies during presigned uploads.
func (s *PresignService) WithPolicyStore(policies PolicyReader) *PresignService {
	s.policies = policies
	return s
}

// WithAuditRecorder attaches an immutable hash-chained audit recorder to PresignService.
func (s *PresignService) WithAuditRecorder(recorder AuditRecorder) *PresignService {
	s.audit = recorder
	return s
}

// SetClock overrides the wall-clock time source for testing.
func (s *PresignService) SetClock(nowFn func() time.Time) {
	if nowFn != nil {
		s.now = nowFn
	}
}

// CreatePresignedUpload validates permissions and inputs, generates a native cloud presigned PUT URL,
// and records a PENDING_UPLOAD file entry in PostgreSQL.
func (s *PresignService) CreatePresignedUpload(ctx context.Context, in PresignUploadInput) (*PresignUploadResult, error) {
	if in.Client == nil || !in.Client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !in.Principal.HasScope(domain.ScopePresignUpload) && !in.Principal.HasScope(domain.ScopeFilesWrite) {
		return nil, fmt.Errorf("service: missing %s or %s scope: %w", domain.ScopePresignUpload, domain.ScopeFilesWrite, domain.ErrForbidden)
	}
	if in.Client.CloudProvider == domain.CloudProviderLocalDisk {
		return nil, fmt.Errorf("service: presigned cloud upload is not supported on LOCAL_DISK: %w", domain.ErrNotSupported)
	}

	cleanPath, dir, filename, err := domain.SanitizeLogicalPath(in.RawLogicalPath)
	if err != nil {
		return nil, err
	}
	if !in.Principal.AllowsPath(cleanPath) {
		return nil, fmt.Errorf("service: path %q is not allowed for this credential: %w", cleanPath, domain.ErrForbidden)
	}

	if in.SizeBytes < 0 {
		return nil, fmt.Errorf("service: size_bytes must be non-negative: %w", domain.ErrInvalidInput)
	}

	ttlSeconds := in.TTLSeconds
	if ttlSeconds == 0 {
		ttlSeconds = defaultPresignTTLSeconds
	}
	if ttlSeconds < 0 || ttlSeconds > maxPresignTTLSeconds {
		return nil, fmt.Errorf("service: ttl_seconds must be between 1 and %d: %w", maxPresignTTLSeconds, domain.ErrInvalidInput)
	}

	cleanSHA := strings.ToLower(strings.TrimSpace(in.SHA256))
	if cleanSHA != "" {
		decoded, decErr := hex.DecodeString(cleanSHA)
		if decErr != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("service: sha256 must be a 64-character hex digest: %w", domain.ErrInvalidInput)
		}
	}

	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	now := s.now().UTC()
	var retainUntil, fileExpiresAt *time.Time
	if s.policies != nil {
		policies, err := s.policies.ListByClient(ctx, in.Client.ID)
		if err != nil {
			return nil, err
		}
		matchedPolicy := domain.ResolveLongestPrefixPolicy(policies, cleanPath)
		rt, exp, err := domain.ValidateAgainstPolicy(
			matchedPolicy,
			domain.UploadModePresignedCloud,
			in.SizeBytes,
			contentType,
			now,
		)
		if err != nil {
			return nil, err
		}
		retainUntil = rt
		fileExpiresAt = exp
	}

	if in.Client.StorageQuotaBytes != nil {
		if usageReader, ok := s.files.(StorageUsageReader); ok {
			usedBytes, err := usageReader.SumClientStoredBytes(ctx, in.Client.ID)
			if err != nil {
				return nil, err
			}
			if usedBytes+in.SizeBytes > *in.Client.StorageQuotaBytes {
				return nil, fmt.Errorf("service: client storage quota exceeded: %w", domain.ErrForbidden)
			}
		}
	}

	version := 1
	nextVer, err := s.files.NextVersion(ctx, in.Client.ID, cleanPath)
	if err != nil {
		return nil, err
	}
	if nextVer > 1 {
		version = nextVer
	} else {
		exists, err := s.files.ExistsByClientAndPath(ctx, in.Client.ID, cleanPath, version)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, fmt.Errorf("service: file %q already exists: %w", cleanPath, domain.ErrConflict)
		}
	}

	fileID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("service: generate file UUIDv7: %w", err)
	}
	objectKey := domain.BuildStorageObjectKey(dir, fileID, filename)

	prov, err := s.resolveStorageProvider(ctx, in.Client)
	if err != nil {
		return nil, err
	}

	ttl := time.Duration(ttlSeconds) * time.Second
	presigned, err := prov.GeneratePresignedUpload(ctx, in.Client.BucketName, objectKey, contentType, in.SizeBytes, ttl)
	if err != nil {
		return nil, err
	}

	expiresAt := presigned.ExpiresAt.UTC()
	meta := in.CustomMetadata
	if meta == nil {
		meta = map[string]any{}
	}

	file := &domain.File{
		ID:                 fileID,
		ClientID:           in.Client.ID,
		LogicalPath:        cleanPath,
		StorageObjectKey:   objectKey,
		Version:            version,
		OriginalFilename:   filename,
		MimeType:           contentType,
		SizePlaintextBytes: in.SizeBytes,
		SizeStoredBytes:    in.SizeBytes,
		SHA256Plaintext:    cleanSHA,
		UploadMode:         domain.UploadModePresignedCloud,
		Status:             domain.FileStatusPendingUpload,
		UploadExpiresAt:    &expiresAt,
		CustomMetadata:     meta,
		RetainUntil:        retainUntil,
		ExpiresAt:          fileExpiresAt,
	}

	if err := s.files.Create(ctx, file); err != nil {
		return nil, err
	}

	clientIDCopy := in.Client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, in.Client.ID.String(), &clientIDCopy, in.Principal.Actor, domain.AuditActionFilePresigned, &fileIDCopy, map[string]any{
		"logical_path":   file.LogicalPath,
		"version":        file.Version,
		"size_bytes":     file.SizePlaintextBytes,
		"cloud_provider": string(in.Client.CloudProvider),
		"upload_mode":    string(file.UploadMode),
	})

	reqHeaders := presigned.RequiredHeaders
	if reqHeaders == nil {
		reqHeaders = map[string]string{
			"Content-Type": contentType,
		}
	}

	return &PresignUploadResult{
		FileID:          file.ID,
		Version:         file.Version,
		ClientBucket:    in.Client.BucketName,
		CloudProvider:   string(in.Client.CloudProvider),
		LogicalPath:     file.LogicalPath,
		UploadURL:       presigned.URL,
		HTTPMethod:      presigned.HTTPMethod,
		RequiredHeaders: reqHeaders,
		ExpiresAt:       expiresAt,
		ConfirmURL:      fmt.Sprintf("/v1/files/%s/confirm", file.ID.String()),
	}, nil
}

// ConfirmUpload verifies that a PRESIGNED_CLOUD upload exists in cloud storage, was submitted within
// the authorized deadline, and matches the exact declared size_bytes. On policy violation, it immediately
// deletes the cloud object, marks the file CORRUPTED, and returns domain.ErrUnprocessable (422).
func (s *PresignService) ConfirmUpload(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
) (*domain.File, error) {
	if client == nil || !client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !principal.HasScope(domain.ScopePresignUpload) && !principal.HasScope(domain.ScopeFilesWrite) {
		return nil, fmt.Errorf("service: missing %s or %s scope: %w", domain.ScopePresignUpload, domain.ScopeFilesWrite, domain.ErrForbidden)
	}

	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.ClientID != client.ID {
		return nil, domain.ErrNotFound
	}
	if !principal.AllowsPath(file.LogicalPath) {
		return nil, fmt.Errorf("service: path %q is not allowed for this credential: %w", file.LogicalPath, domain.ErrForbidden)
	}

	if file.Status == domain.FileStatusSealed {
		return file, nil
	}
	if file.Status != domain.FileStatusPendingUpload {
		return nil, fmt.Errorf("service: file in status %s cannot be confirmed: %w", file.Status, domain.ErrConflict)
	}

	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	stat, err := prov.Stat(ctx, client.BucketName, file.StorageObjectKey)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			if file.UploadExpiresAt != nil && now.After(*file.UploadExpiresAt) {
				_ = s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusExpired, "", nil)
			}
			return nil, fmt.Errorf("service: uploaded object not found in cloud storage: %w", domain.ErrUnprocessable)
		}
		return nil, fmt.Errorf("service: stat cloud object: %w", err)
	}

	deadlineOK := file.UploadExpiresAt == nil ||
		!now.After(*file.UploadExpiresAt) ||
		(!stat.LastModified.IsZero() && !stat.LastModified.After(*file.UploadExpiresAt))
	sizeOK := stat.SizeBytes == file.SizePlaintextBytes

	if !deadlineOK || !sizeOK {
		_ = prov.Delete(ctx, client.BucketName, file.StorageObjectKey)
		_ = s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusCorrupted, "", nil)
		clientIDCopy := client.ID
		fileIDCopy := file.ID
		RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, principal.Actor, domain.AuditActionFileCorrupted, &fileIDCopy, map[string]any{
			"logical_path":        file.LogicalPath,
			"expected_size_bytes": file.SizePlaintextBytes,
			"actual_size_bytes":   stat.SizeBytes,
			"deadline_ok":         deadlineOK,
			"size_ok":             sizeOK,
		})
		return nil, fmt.Errorf(
			"service: uploaded object violated size or deadline policy (expected %d bytes, got %d): %w",
			file.SizePlaintextBytes,
			stat.SizeBytes,
			domain.ErrUnprocessable,
		)
	}

	if s.policies != nil && stat.ContentType != "" {
		policies, polErr := s.policies.ListByClient(ctx, client.ID)
		if polErr != nil {
			return nil, polErr
		}
		matchedPolicy := domain.ResolveLongestPrefixPolicy(policies, file.LogicalPath)
		if _, _, vErr := domain.ValidateAgainstPolicy(
			matchedPolicy,
			domain.UploadModePresignedCloud,
			stat.SizeBytes,
			stat.ContentType,
			now,
		); vErr != nil {
			_ = prov.Delete(ctx, client.BucketName, file.StorageObjectKey)
			_ = s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusCorrupted, "", nil)
			return nil, fmt.Errorf("service: uploaded object violated path policy (%v): %w", vErr, domain.ErrUnprocessable)
		}
	}

	if err := s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusSealed, stat.ETag, &now); err != nil {
		return nil, err
	}
	file.Status = domain.FileStatusSealed
	file.CloudETag = stat.ETag
	file.SealedAt = &now

	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, principal.Actor, domain.AuditActionFileConfirmed, &fileIDCopy, map[string]any{
		"logical_path": file.LogicalPath,
		"version":      file.Version,
		"cloud_etag":   file.CloudETag,
		"status":       string(file.Status),
	})
	return file, nil
}

// ReconcilePendingFile reconciles an expired or pending PRESIGNED_CLOUD upload by inspecting the
// object in cloud storage. If the object exists, matches the exact declared size, and was uploaded
// before upload_expires_at, it is promoted to SEALED. Otherwise any cloud object is deleted and the
// record is marked EXPIRED.
func (s *PresignService) ReconcilePendingFile(ctx context.Context, file *domain.File) (*domain.File, error) {
	if file == nil {
		return nil, fmt.Errorf("service: file is required: %w", domain.ErrInvalidInput)
	}
	if file.Status != domain.FileStatusPendingUpload {
		return file, nil
	}

	client, err := s.clients.GetByID(ctx, file.ClientID)
	if err != nil {
		return nil, err
	}

	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	stat, err := prov.Stat(ctx, client.BucketName, file.StorageObjectKey)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("service: reconcile stat cloud object: %w", err)
		}
		if err := s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusExpired, "", nil); err != nil {
			return nil, err
		}
		file.Status = domain.FileStatusExpired
		clientIDCopy := client.ID
		fileIDCopy := file.ID
		RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "worker:reconciler", domain.AuditActionFileExpired, &fileIDCopy, map[string]any{
			"logical_path": file.LogicalPath,
			"version":      file.Version,
			"reason":       "object_not_found",
		})
		return file, nil
	}

	sizeOK := stat.SizeBytes == file.SizePlaintextBytes
	deadlineOK := file.UploadExpiresAt == nil ||
		stat.LastModified.IsZero() ||
		!stat.LastModified.After(*file.UploadExpiresAt)

	if sizeOK && deadlineOK {
		if err := s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusSealed, stat.ETag, &now); err != nil {
			return nil, err
		}
		file.Status = domain.FileStatusSealed
		file.CloudETag = stat.ETag
		file.SealedAt = &now
		clientIDCopy := client.ID
		fileIDCopy := file.ID
		RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "worker:reconciler", domain.AuditActionFileConfirmed, &fileIDCopy, map[string]any{
			"logical_path": file.LogicalPath,
			"version":      file.Version,
			"cloud_etag":   file.CloudETag,
			"status":       string(file.Status),
		})
		return file, nil
	}

	_ = prov.Delete(ctx, client.BucketName, file.StorageObjectKey)
	if err := s.files.UpdateStatusAndETag(ctx, file.ID, domain.FileStatusExpired, "", nil); err != nil {
		return nil, err
	}
	file.Status = domain.FileStatusExpired
	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "worker:reconciler", domain.AuditActionFileExpired, &fileIDCopy, map[string]any{
		"logical_path": file.LogicalPath,
		"version":      file.Version,
		"reason":       "policy_violation",
	})
	return file, nil
}

func (s *PresignService) resolveStorageProvider(ctx context.Context, client *domain.Client) (storage.Provider, error) {
	var credsJSON []byte
	if len(client.CloudCredentialsEnc) > 0 {
		decrypted, err := s.kmsProvider.UnwrapKEK(ctx, client.KMSKeyRef, client.CloudCredentialsEnc, client.ID[:])
		if err != nil {
			return nil, fmt.Errorf("service: decrypt client cloud credentials: %w", err)
		}
		credsJSON = decrypted
		defer crypto.ZeroBytes(credsJSON)
	}
	return s.storageFactory.ProviderForClient(ctx, client, credsJSON)
}
