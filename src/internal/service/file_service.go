package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/crypto"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/repository"
	"github.com/zarathon/arkhos/internal/storage"
)

const (
	defaultPresignDownloadTTLSeconds = 300
	maxPresignDownloadTTLSeconds     = 7 * 24 * 3600
	maxVersionConflictRetries        = 5
)

// FileStore defines persistence operations required by FileService for files.
type FileStore interface {
	ExistsByClientAndPath(ctx context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error)
	NextVersion(ctx context.Context, clientID uuid.UUID, logicalPath string) (int, error)
	Create(ctx context.Context, file *domain.File) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.File, error)
	ListByPrefix(ctx context.Context, clientID uuid.UUID, prefix string, includeVersions bool, metadataFilter map[string]string, limit int, cursor string) ([]*domain.File, string, error)
}

// FileLifecycleStore defines soft-delete, crypto-shredding, and expiration mutations on files.
type FileLifecycleStore interface {
	SoftDelete(ctx context.Context, id uuid.UUID, deletedAt time.Time) error
	Shred(ctx context.Context, id uuid.UUID, deletedAt time.Time) error
	ExpireFile(ctx context.Context, id uuid.UUID, deletedAt time.Time) error
}

// StorageUsageReader computes total active stored bytes for tenant quota enforcement.
type StorageUsageReader interface {
	SumClientStoredBytes(ctx context.Context, clientID uuid.UUID) (int64, error)
}

// PolicyReader lists configured path policies for a client.
type PolicyReader interface {
	ListByClient(ctx context.Context, clientID uuid.UUID) ([]*domain.PathPolicy, error)
}

// ClientReader looks up a tenant Client by ID (used when verifying stateless download tokens).
type ClientReader interface {
	GetByID(ctx context.Context, id uuid.UUID) (*domain.Client, error)
}

// DownloadTokenManager signs and verifies stateless HMAC download tokens.
type DownloadTokenManager interface {
	Sign(fileID, clientID uuid.UUID, expiresAt time.Time, disposition string) (string, error)
	Verify(token string, expectedFileID uuid.UUID, now time.Time) (clientID uuid.UUID, disposition string, err error)
}

// PendingUploadReconciler reconciles PENDING_UPLOAD files on lazy metadata lookups.
type PendingUploadReconciler interface {
	ReconcilePendingFile(ctx context.Context, file *domain.File) (*domain.File, error)
}

// UploadInput holds parameters for streaming an encrypted file upload.
type UploadInput struct {
	Client         *domain.Client
	Principal      domain.Principal
	RawLogicalPath string
	CustomMetadata map[string]any
	RetainDays     *int
	Body           io.Reader
}

// ListFilesInput holds parameters for listing files by prefix and metadata filters.
type ListFilesInput struct {
	Client          *domain.Client
	Principal       domain.Principal
	Prefix          string
	IncludeVersions bool
	MetadataFilter  map[string]string
	Limit           int
	Cursor          string
}

// ListFilesOutput holds a page of listed files and an optional pagination cursor.
type ListFilesOutput struct {
	Items      []*domain.File `json:"items"`
	NextCursor string         `json:"next_cursor"`
}

// PresignDownloadInput holds parameters for generating a temporary download link.
type PresignDownloadInput struct {
	Client      *domain.Client
	Principal   domain.Principal
	FileID      uuid.UUID
	TTLSeconds  int
	Disposition string
}

// PresignDownloadOutput holds the signed download link response.
type PresignDownloadOutput struct {
	FileID      uuid.UUID `json:"file_id"`
	DownloadURL string    `json:"download_url"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// FileService orchestrates O(1) RAM streaming envelope encryption, decryption, versioning, and listing.
type FileService struct {
	files          FileStore
	clients        ClientReader
	policies       PolicyReader
	tokenSigner    DownloadTokenManager
	reconciler     PendingUploadReconciler
	kmsProvider    kms.KMSProvider
	storageFactory *storage.Factory
	audit          AuditRecorder
	now            func() time.Time
}

// NewFileService constructs a FileService.
func NewFileService(
	files FileStore,
	kmsProvider kms.KMSProvider,
	storageFactory *storage.Factory,
) *FileService {
	return &FileService{
		files:          files,
		kmsProvider:    kmsProvider,
		storageFactory: storageFactory,
		now:            time.Now,
	}
}

// WithAuditRecorder attaches an immutable hash-chained audit recorder to FileService.
func (s *FileService) WithAuditRecorder(recorder AuditRecorder) *FileService {
	s.audit = recorder
	return s
}

// WithDownloadAuth attaches a ClientReader and DownloadTokenManager for stateless HMAC download links.
func (s *FileService) WithDownloadAuth(clients ClientReader, signer DownloadTokenManager) *FileService {
	s.clients = clients
	s.tokenSigner = signer
	return s
}

// WithPresignReconciler attaches a PendingUploadReconciler for lazy reconciliation on GET /v1/files/{id}.
func (s *FileService) WithPresignReconciler(reconciler PendingUploadReconciler) *FileService {
	s.reconciler = reconciler
	return s
}

// WithPolicyStore attaches a PolicyReader to enforce longest-prefix path policies during uploads.
func (s *FileService) WithPolicyStore(policies PolicyReader) *FileService {
	s.policies = policies
	return s
}

// SetClock overrides the wall-clock time source for testing.
func (s *FileService) SetClock(nowFn func() time.Time) {
	if nowFn != nil {
		s.now = nowFn
	}
}

// UploadStream validates permissions and path, streams chunked AES-256-GCM encryption into object storage,
// and records the SEALED file metadata with an auto-incremented immutable version in PostgreSQL.
func (s *FileService) UploadStream(ctx context.Context, in UploadInput) (*domain.File, error) {
	if in.Client == nil || !in.Client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !in.Principal.HasScope(domain.ScopeFilesWrite) {
		return nil, fmt.Errorf("service: missing %s scope: %w", domain.ScopeFilesWrite, domain.ErrForbidden)
	}
	if in.Body == nil {
		return nil, fmt.Errorf("service: upload body is required: %w", domain.ErrInvalidInput)
	}

	cleanPath, dir, filename, err := domain.SanitizeLogicalPath(in.RawLogicalPath)
	if err != nil {
		return nil, err
	}
	if !in.Principal.AllowsPath(cleanPath) {
		return nil, fmt.Errorf("service: path %q is not allowed for this credential: %w", cleanPath, domain.ErrForbidden)
	}
	if in.RetainDays != nil && *in.RetainDays <= 0 {
		return nil, fmt.Errorf("service: retain days must be positive: %w", domain.ErrInvalidInput)
	}

	var matchedPolicy *domain.PathPolicy
	if s.policies != nil {
		policies, err := s.policies.ListByClient(ctx, in.Client.ID)
		if err != nil {
			return nil, err
		}
		matchedPolicy = domain.ResolveLongestPrefixPolicy(policies, cleanPath)
		if matchedPolicy != nil && matchedPolicy.UploadMode != nil && *matchedPolicy.UploadMode != "" && *matchedPolicy.UploadMode != domain.UploadModeStreamEnvelope {
			return nil, fmt.Errorf("service: path policy requires upload_mode %s: %w", *matchedPolicy.UploadMode, domain.ErrForbidden)
		}
	}

	var usedBytes int64
	if in.Client.StorageQuotaBytes != nil {
		if usageReader, ok := s.files.(StorageUsageReader); ok {
			used, err := usageReader.SumClientStoredBytes(ctx, in.Client.ID)
			if err != nil {
				return nil, err
			}
			usedBytes = used
			if usedBytes > *in.Client.StorageQuotaBytes {
				return nil, fmt.Errorf("service: client storage quota exceeded: %w", domain.ErrForbidden)
			}
		}
	}

	version, err := s.files.NextVersion(ctx, in.Client.ID, cleanPath)
	if err != nil {
		return nil, err
	}

	fileID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("service: generate file UUIDv7: %w", err)
	}
	objectKey := domain.BuildStorageObjectKey(dir, fileID, filename)

	plaintextKEK, err := s.kmsProvider.UnwrapKEK(ctx, in.Client.KMSKeyRef, in.Client.EncryptedKEK, in.Client.ID[:])
	if err != nil {
		return nil, fmt.Errorf("service: unwrap client KEK: %w", err)
	}
	defer crypto.ZeroBytes(plaintextKEK)

	plaintextDEK, err := crypto.GenerateDEK()
	if err != nil {
		return nil, fmt.Errorf("service: generate file DEK: %w", err)
	}
	defer crypto.ZeroBytes(plaintextDEK)

	noncePrefix, err := crypto.GenerateNoncePrefix()
	if err != nil {
		return nil, fmt.Errorf("service: generate nonce prefix: %w", err)
	}

	encryptedDEK, err := crypto.WrapDEK(plaintextKEK, plaintextDEK, fileID)
	if err != nil {
		return nil, fmt.Errorf("service: wrap file DEK: %w", err)
	}

	prov, err := s.resolveStorageProvider(ctx, in.Client)
	if err != nil {
		return nil, err
	}

	uploadBody := in.Body
	if matchedPolicy != nil && matchedPolicy.MaxFileSizeBytes != nil {
		uploadBody = io.LimitReader(in.Body, *matchedPolicy.MaxFileSizeBytes+1)
	}

	chunkSize := domain.DefaultChunkSizeBytes
	pr, pw := io.Pipe()

	type encOutcome struct {
		res *crypto.EncryptResult
		err error
	}
	encCh := make(chan encOutcome, 1)

	go func() {
		res, encErr := crypto.EncryptStream(ctx, uploadBody, pw, fileID, plaintextDEK, noncePrefix, chunkSize)
		_ = pw.CloseWithError(encErr)
		encCh <- encOutcome{res: res, err: encErr}
	}()

	etag, putErr := prov.PutStream(ctx, in.Client.BucketName, objectKey, pr, -1, "application/octet-stream")
	_ = pr.Close()
	outcome := <-encCh

	if outcome.err != nil {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		return nil, fmt.Errorf("service: encrypt upload stream: %w", outcome.err)
	}
	if putErr != nil {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		if errors.Is(putErr, domain.ErrNotFound) {
			return nil, fmt.Errorf("service: target storage bucket %q not found: %v", in.Client.BucketName, putErr)
		}
		return nil, fmt.Errorf("service: store encrypted stream: %w", putErr)
	}

	now := s.now().UTC()

	retainUntil, expiresAt, policyErr := domain.ValidateAgainstPolicy(
		matchedPolicy,
		domain.UploadModeStreamEnvelope,
		outcome.res.PlaintextSize,
		outcome.res.MIMEType,
		now,
	)
	if policyErr != nil {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		return nil, policyErr
	}

	if in.Client.StorageQuotaBytes != nil && usedBytes+outcome.res.EncryptedSize > *in.Client.StorageQuotaBytes {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		return nil, fmt.Errorf("service: client storage quota exceeded: %w", domain.ErrForbidden)
	}

	if in.RetainDays != nil && *in.RetainDays > 0 {
		hdrRetain := now.AddDate(0, 0, *in.RetainDays)
		if retainUntil == nil || hdrRetain.After(*retainUntil) {
			retainUntil = &hdrRetain
		}
	}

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
		MimeType:           outcome.res.MIMEType,
		SizePlaintextBytes: outcome.res.PlaintextSize,
		SizeStoredBytes:    outcome.res.EncryptedSize,
		SHA256Plaintext:    outcome.res.SHA256Hex,
		UploadMode:         domain.UploadModeStreamEnvelope,
		Status:             domain.FileStatusSealed,
		CloudETag:          etag,
		EncryptedDEK:       encryptedDEK,
		ChunkSizeBytes:     &chunkSize,
		NoncePrefix:        noncePrefix,
		CustomMetadata:     meta,
		RetainUntil:        retainUntil,
		ExpiresAt:          expiresAt,
		SealedAt:           &now,
	}

	var createErr error
	for attempt := 0; attempt < maxVersionConflictRetries; attempt++ {
		if attempt > 0 {
			nextVer, verErr := s.files.NextVersion(ctx, in.Client.ID, cleanPath)
			if verErr != nil {
				createErr = verErr
				break
			}
			file.Version = nextVer
		}
		createErr = s.files.Create(ctx, file)
		if createErr == nil || !errors.Is(createErr, domain.ErrConflict) {
			break
		}
	}
	if createErr != nil {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		return nil, createErr
	}

	clientIDCopy := in.Client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, in.Client.ID.String(), &clientIDCopy, in.Principal.Actor, domain.AuditActionFileUploaded, &fileIDCopy, map[string]any{
		"logical_path":         file.LogicalPath,
		"version":              file.Version,
		"mime_type":            file.MimeType,
		"size_plaintext_bytes": file.SizePlaintextBytes,
		"sha256_plaintext":     file.SHA256Plaintext,
		"upload_mode":          string(file.UploadMode),
	})

	return file, nil
}

// GetFileMetadata validates permissions and ownership and returns the file metadata record.
// If the file is in PENDING_UPLOAD status and a reconciler is configured, it performs a lazy reconciliation check.
func (s *FileService) GetFileMetadata(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
) (*domain.File, error) {
	if client == nil || !client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !principal.HasScope(domain.ScopeFilesRead) {
		return nil, fmt.Errorf("service: missing %s scope: %w", domain.ScopeFilesRead, domain.ErrForbidden)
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
	if file.Status == domain.FileStatusPendingUpload && s.reconciler != nil {
		if reconciled, recErr := s.reconciler.ReconcilePendingFile(ctx, file); recErr == nil && reconciled != nil {
			file = reconciled
		}
	}
	return file, nil
}

// ListFiles lists SEALED files for the authenticated client filtered by prefix, metadata, and principal.AllowsPath.
func (s *FileService) ListFiles(ctx context.Context, in ListFilesInput) (*ListFilesOutput, error) {
	if in.Client == nil || !in.Client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !in.Principal.HasScope(domain.ScopeFilesRead) {
		return nil, fmt.Errorf("service: missing %s scope: %w", domain.ScopeFilesRead, domain.ErrForbidden)
	}

	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	allowed := make([]*domain.File, 0, limit+1)
	currCursor := in.Cursor

	for len(allowed) <= limit {
		batch, nextDBCursor, err := s.files.ListByPrefix(
			ctx,
			in.Client.ID,
			in.Prefix,
			in.IncludeVersions,
			in.MetadataFilter,
			limit,
			currCursor,
		)
		if err != nil {
			return nil, err
		}
		for _, f := range batch {
			if in.Principal.AllowsPath(f.LogicalPath) {
				allowed = append(allowed, f)
			}
		}
		if nextDBCursor == "" || len(batch) == 0 {
			break
		}
		currCursor = nextDBCursor
	}

	nextCursor := ""
	if len(allowed) > limit {
		allowed = allowed[:limit]
		last := allowed[len(allowed)-1]
		nextCursor = repository.EncodeFileListCursor(last.LogicalPath, last.Version)
	}

	return &ListFilesOutput{
		Items:      allowed,
		NextCursor: nextCursor,
	}, nil
}

// PresignDownload generates a polymorphic temporary download URL for a SEALED file:
// - For PRESIGNED_CLOUD files, it returns a native cloud presigned GET URL (S3 / GCS / Azure SAS).
// - For STREAM_ENVELOPE files, it returns a stateless HMAC-SHA256 signed Arkhos download URL.
func (s *FileService) PresignDownload(ctx context.Context, in PresignDownloadInput) (*PresignDownloadOutput, error) {
	if in.Client == nil || !in.Client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !in.Principal.HasScope(domain.ScopeFilesRead) && !in.Principal.HasScope(domain.ScopePresignDownload) {
		return nil, fmt.Errorf("service: missing %s or %s scope: %w", domain.ScopeFilesRead, domain.ScopePresignDownload, domain.ErrForbidden)
	}

	ttlSeconds := in.TTLSeconds
	if ttlSeconds == 0 {
		ttlSeconds = defaultPresignDownloadTTLSeconds
	}
	if ttlSeconds < 0 || ttlSeconds > maxPresignDownloadTTLSeconds {
		return nil, fmt.Errorf("service: ttl_seconds must be between 1 and %d: %w", maxPresignDownloadTTLSeconds, domain.ErrInvalidInput)
	}

	file, err := s.files.GetByID(ctx, in.FileID)
	if err != nil {
		return nil, err
	}
	if file.ClientID != in.Client.ID {
		return nil, domain.ErrNotFound
	}
	if !in.Principal.AllowsPath(file.LogicalPath) {
		return nil, fmt.Errorf("service: path %q is not allowed for this credential: %w", file.LogicalPath, domain.ErrForbidden)
	}
	if file.Status != domain.FileStatusSealed {
		return nil, fmt.Errorf("service: file status %s is not downloadable: %w", file.Status, domain.ErrConflict)
	}

	if file.UploadMode == domain.UploadModePresignedCloud {
		prov, err := s.resolveStorageProvider(ctx, in.Client)
		if err != nil {
			return nil, err
		}
		ttl := time.Duration(ttlSeconds) * time.Second
		presigned, err := prov.GeneratePresignedDownload(ctx, in.Client.BucketName, file.StorageObjectKey, ttl)
		if err != nil {
			return nil, err
		}
		return &PresignDownloadOutput{
			FileID:      file.ID,
			DownloadURL: presigned.URL,
			ExpiresAt:   presigned.ExpiresAt.UTC(),
		}, nil
	}

	if s.tokenSigner == nil {
		return nil, fmt.Errorf("service: download token signer is not configured: %w", domain.ErrNotSupported)
	}

	expiresAt := s.now().UTC().Truncate(time.Second).Add(time.Duration(ttlSeconds) * time.Second)
	token, err := s.tokenSigner.Sign(file.ID, in.Client.ID, expiresAt, in.Disposition)
	if err != nil {
		return nil, err
	}

	return &PresignDownloadOutput{
		FileID:      file.ID,
		DownloadURL: fmt.Sprintf("/v1/files/%s/download?token=%s", file.ID.String(), token),
		ExpiresAt:   expiresAt,
	}, nil
}

// PreparedDownload holds validated metadata and an active storage stream ready for full or range streaming.
type PreparedDownload struct {
	File          *domain.File
	Disposition   string
	IsRange       bool
	RangeStart    int64
	RangeEnd      int64
	StorageReader io.ReadCloser
	plaintextDEK  []byte
	chunkSize     int
}

// ContentLength returns the plaintext byte length that StreamTo will emit.
func (p *PreparedDownload) ContentLength() int64 {
	if p.IsRange {
		return p.RangeEnd - p.RangeStart + 1
	}
	return p.File.SizePlaintextBytes
}

// StreamTo decrypts or streams the prepared storage stream (full or range) into dst and always zeroes the DEK and closes the storage reader.
func (p *PreparedDownload) StreamTo(ctx context.Context, dst io.Writer) error {
	defer func() {
		crypto.ZeroBytes(p.plaintextDEK)
		if p.StorageReader != nil {
			_ = p.StorageReader.Close()
		}
	}()
	if p.File != nil && p.File.UploadMode == domain.UploadModePresignedCloud {
		buf := make([]byte, 64*1024)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, rErr := p.StorageReader.Read(buf)
			if n > 0 {
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					return wErr
				}
			}
			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					return nil
				}
				return rErr
			}
		}
	}
	if p.IsRange {
		return crypto.DecryptRangeStream(
			ctx,
			p.StorageReader,
			dst,
			p.File.ID,
			p.plaintextDEK,
			p.File.NoncePrefix,
			p.chunkSize,
			p.File.SizePlaintextBytes,
			p.RangeStart,
			p.RangeEnd,
		)
	}
	return crypto.DecryptStream(
		ctx,
		p.StorageReader,
		dst,
		p.File.ID,
		p.plaintextDEK,
		p.File.NoncePrefix,
		p.chunkSize,
	)
}

// Close releases resources if StreamTo is not called.
func (p *PreparedDownload) Close() error {
	crypto.ZeroBytes(p.plaintextDEK)
	if p.StorageReader != nil {
		return p.StorageReader.Close()
	}
	return nil
}

// PrepareDownload validates permissions, file ownership, SEALED state, unwraps KEK and DEK,
// and opens the full storage object stream.
func (s *FileService) PrepareDownload(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
) (*PreparedDownload, error) {
	return s.PrepareRangeDownload(ctx, client, principal, fileID, nil)
}

// ByteRangeRequest specifies a requested byte range [Start, End] (or open-ended when HasEnd is false).
type ByteRangeRequest struct {
	Start  int64
	End    int64
	HasEnd bool
}

// PrepareRangeDownload validates permissions, file ownership, SEALED state, and optional byte range,
// unwraps KEK and DEK, and opens the storage object stream at the exact encrypted chunk offset.
func (s *FileService) PrepareRangeDownload(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
	byteRange *ByteRangeRequest,
) (*PreparedDownload, error) {
	if client == nil || !client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !principal.HasScope(domain.ScopeFilesRead) {
		return nil, fmt.Errorf("service: missing %s scope: %w", domain.ScopeFilesRead, domain.ErrForbidden)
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
	if file.Status != domain.FileStatusSealed {
		return nil, fmt.Errorf("service: file status %s is not downloadable: %w", file.Status, domain.ErrConflict)
	}

	prep, err := s.openPreparedDownload(ctx, client, file, "", byteRange)
	if err != nil {
		return prep, err
	}

	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, principal.Actor, domain.AuditActionFileDownloaded, &fileIDCopy, map[string]any{
		"logical_path":  file.LogicalPath,
		"version":       file.Version,
		"range_request": prep.IsRange,
	})

	return prep, nil
}

// PrepareTokenDownload verifies a stateless HMAC download token and opens the full or range decrypted stream.
func (s *FileService) PrepareTokenDownload(
	ctx context.Context,
	fileID uuid.UUID,
	token string,
	byteRange *ByteRangeRequest,
) (*PreparedDownload, error) {
	if s.tokenSigner == nil || s.clients == nil {
		return nil, domain.ErrUnauthorized
	}

	clientID, disposition, err := s.tokenSigner.Verify(token, fileID, s.now().UTC())
	if err != nil {
		return nil, err
	}

	client, err := s.clients.GetByID(ctx, clientID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}
	if !client.IsActive() {
		return nil, domain.ErrForbidden
	}

	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.ClientID != client.ID {
		return nil, domain.ErrNotFound
	}
	if file.Status != domain.FileStatusSealed {
		return nil, fmt.Errorf("service: file status %s is not downloadable: %w", file.Status, domain.ErrConflict)
	}

	prep, err := s.openPreparedDownload(ctx, client, file, disposition, byteRange)
	if err != nil {
		return prep, err
	}

	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "token:hmac", domain.AuditActionFileDownloaded, &fileIDCopy, map[string]any{
		"logical_path":  file.LogicalPath,
		"version":       file.Version,
		"range_request": prep.IsRange,
	})

	return prep, nil
}

func (s *FileService) openPreparedDownload(
	ctx context.Context,
	client *domain.Client,
	file *domain.File,
	disposition string,
	byteRange *ByteRangeRequest,
) (*PreparedDownload, error) {
	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}

	if file.UploadMode == domain.UploadModePresignedCloud {
		var isRange bool
		var rangeStart, rangeEnd, offset, length int64
		if byteRange != nil {
			totalSize := file.SizePlaintextBytes
			if totalSize <= 0 || byteRange.Start < 0 || byteRange.Start >= totalSize {
				return &PreparedDownload{File: file}, domain.ErrRangeNotSatisfiable
			}
			end := totalSize - 1
			if byteRange.HasEnd {
				if byteRange.End < byteRange.Start || byteRange.End >= totalSize {
					return &PreparedDownload{File: file}, domain.ErrRangeNotSatisfiable
				}
				end = byteRange.End
			}
			isRange = true
			rangeStart = byteRange.Start
			rangeEnd = end
			offset = rangeStart
			length = rangeEnd - rangeStart + 1
		}

		rc, err := prov.GetStream(ctx, client.BucketName, file.StorageObjectKey, offset, length)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("service: physical storage object missing: %w", domain.ErrCorrupted)
			}
			return nil, fmt.Errorf("service: open storage stream: %w", err)
		}
		return &PreparedDownload{
			File:          file,
			Disposition:   disposition,
			IsRange:       isRange,
			RangeStart:    rangeStart,
			RangeEnd:      rangeEnd,
			StorageReader: rc,
		}, nil
	}

	chunkSize := domain.DefaultChunkSizeBytes
	if file.ChunkSizeBytes != nil && *file.ChunkSizeBytes > 0 {
		chunkSize = *file.ChunkSizeBytes
	}

	var isRange bool
	var rangeStart, rangeEnd int64
	var cipherOffset, cipherLength int64

	if byteRange != nil {
		totalSize := file.SizePlaintextBytes
		if totalSize <= 0 || byteRange.Start < 0 || byteRange.Start >= totalSize {
			return &PreparedDownload{File: file}, domain.ErrRangeNotSatisfiable
		}
		end := totalSize - 1
		if byteRange.HasEnd {
			if byteRange.End < byteRange.Start || byteRange.End >= totalSize {
				return &PreparedDownload{File: file}, domain.ErrRangeNotSatisfiable
			}
			end = byteRange.End
		}
		cr, err := crypto.CalculateChunkRange(totalSize, chunkSize, byteRange.Start, end)
		if err != nil {
			return &PreparedDownload{File: file}, domain.ErrRangeNotSatisfiable
		}
		isRange = true
		rangeStart = byteRange.Start
		rangeEnd = end
		cipherOffset = cr.CipherOffset
		cipherLength = cr.CipherLength
	}

	plaintextKEK, err := s.kmsProvider.UnwrapKEK(ctx, client.KMSKeyRef, client.EncryptedKEK, client.ID[:])
	if err != nil {
		return nil, fmt.Errorf("service: unwrap client KEK: %w", err)
	}
	defer crypto.ZeroBytes(plaintextKEK)

	plaintextDEK, err := crypto.UnwrapDEK(plaintextKEK, file.EncryptedDEK, file.ID)
	if err != nil {
		return nil, fmt.Errorf("service: unwrap file DEK: %w", err)
	}

	rc, err := prov.GetStream(ctx, client.BucketName, file.StorageObjectKey, cipherOffset, cipherLength)
	if err != nil {
		crypto.ZeroBytes(plaintextDEK)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("service: physical storage object missing: %w", domain.ErrCorrupted)
		}
		return nil, fmt.Errorf("service: open storage stream: %w", err)
	}

	return &PreparedDownload{
		File:          file,
		Disposition:   disposition,
		IsRange:       isRange,
		RangeStart:    rangeStart,
		RangeEnd:      rangeEnd,
		StorageReader: rc,
		plaintextDEK:  plaintextDEK,
		chunkSize:     chunkSize,
	}, nil
}

func (s *FileService) resolveStorageProvider(ctx context.Context, client *domain.Client) (storage.Provider, error) {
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

// DeleteFile executes soft-delete (shred=false) or cryptographic shredding (shred=true) on a file,
// enforcing WORM retention (retain_until > now -> ErrWORMLocked / 423 Locked).
func (s *FileService) DeleteFile(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
	shred bool,
) (*domain.File, error) {
	if client == nil || !client.IsActive() {
		return nil, domain.ErrForbidden
	}
	if !principal.HasScope(domain.ScopeFilesDelete) && !principal.HasScope(domain.ScopeFilesWrite) {
		return nil, fmt.Errorf("service: missing %s or %s scope: %w", domain.ScopeFilesDelete, domain.ScopeFilesWrite, domain.ErrForbidden)
	}

	lifecycle, ok := s.files.(FileLifecycleStore)
	if !ok {
		return nil, fmt.Errorf("service: file store does not support deletion: %w", domain.ErrNotSupported)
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

	now := s.now().UTC()
	if file.RetainUntil != nil && file.RetainUntil.After(now) {
		return nil, fmt.Errorf("service: file %s is retained until %s: %w", file.ID, file.RetainUntil.UTC().Format(time.RFC3339), domain.ErrWORMLocked)
	}

	if !shred {
		if file.Status == domain.FileStatusShredded {
			return nil, fmt.Errorf("service: file is already shredded: %w", domain.ErrConflict)
		}
		if err := lifecycle.SoftDelete(ctx, file.ID, now); err != nil {
			return nil, err
		}
		file.Status = domain.FileStatusDeleted
		file.DeletedAt = &now
		clientIDCopy := client.ID
		fileIDCopy := file.ID
		RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, principal.Actor, domain.AuditActionFileDeleted, &fileIDCopy, map[string]any{
			"logical_path": file.LogicalPath,
			"version":      file.Version,
			"status":       string(file.Status),
		})
		return file, nil
	}

	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}
	if delErr := prov.Delete(ctx, client.BucketName, file.StorageObjectKey); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
		return nil, fmt.Errorf("service: delete object from storage during shred: %w", delErr)
	}

	if err := lifecycle.Shred(ctx, file.ID, now); err != nil {
		return nil, err
	}
	file.Status = domain.FileStatusShredded
	file.EncryptedDEK = nil
	file.NoncePrefix = nil
	file.DeletedAt = &now
	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, principal.Actor, domain.AuditActionFileShredded, &fileIDCopy, map[string]any{
		"logical_path": file.LogicalPath,
		"version":      file.Version,
		"status":       string(file.Status),
	})
	return file, nil
}

// ExpireSealedFile removes the physical cloud object and zeroes cryptographic material for an expired SEALED file.
// Files under an active WORM retain_until lock are never expired.
func (s *FileService) ExpireSealedFile(ctx context.Context, file *domain.File) (*domain.File, error) {
	if file == nil {
		return nil, fmt.Errorf("service: file is required: %w", domain.ErrInvalidInput)
	}
	if file.Status != domain.FileStatusSealed {
		return file, nil
	}

	now := s.now().UTC()
	if file.RetainUntil != nil && file.RetainUntil.After(now) {
		return file, nil
	}

	lifecycle, ok := s.files.(FileLifecycleStore)
	if !ok {
		return nil, fmt.Errorf("service: file store does not support expiration: %w", domain.ErrNotSupported)
	}
	if s.clients == nil {
		return nil, fmt.Errorf("service: client reader is not configured: %w", domain.ErrNotSupported)
	}

	client, err := s.clients.GetByID(ctx, file.ClientID)
	if err != nil {
		return nil, err
	}

	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}
	if delErr := prov.Delete(ctx, client.BucketName, file.StorageObjectKey); delErr != nil && !errors.Is(delErr, domain.ErrNotFound) {
		return nil, fmt.Errorf("service: delete expired storage object: %w", delErr)
	}

	if err := lifecycle.ExpireFile(ctx, file.ID, now); err != nil {
		return nil, err
	}
	file.Status = domain.FileStatusExpired
	file.EncryptedDEK = nil
	file.NoncePrefix = nil
	file.DeletedAt = &now
	clientIDCopy := client.ID
	fileIDCopy := file.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "worker:reconciler", domain.AuditActionFileExpired, &fileIDCopy, map[string]any{
		"logical_path": file.LogicalPath,
		"version":      file.Version,
		"reason":       "ttl_expired",
	})
	return file, nil
}
