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
	"github.com/zarathon/arkhos/internal/storage"
)

// FileStore defines persistence operations required by FileService for files.
type FileStore interface {
	ExistsByClientAndPath(ctx context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error)
	Create(ctx context.Context, file *domain.File) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.File, error)
}

// UploadInput holds parameters for streaming an encrypted file upload.
type UploadInput struct {
	Client         *domain.Client
	Principal      domain.Principal
	RawLogicalPath string
	CustomMetadata map[string]any
	Body           io.Reader
}

// FileService orchestrates O(1) RAM streaming envelope encryption and decryption.
type FileService struct {
	files          FileStore
	kmsProvider    kms.KMSProvider
	storageFactory *storage.Factory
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
	}
}

// UploadStream validates permissions and path, streams chunked AES-256-GCM encryption into object storage,
// and records the SEALED file metadata in PostgreSQL.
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

	const version = 1
	exists, err := s.files.ExistsByClientAndPath(ctx, in.Client.ID, cleanPath, version)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, fmt.Errorf("service: file %q already exists: %w", cleanPath, domain.ErrConflict)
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

	chunkSize := domain.DefaultChunkSizeBytes
	pr, pw := io.Pipe()

	type encOutcome struct {
		res *crypto.EncryptResult
		err error
	}
	encCh := make(chan encOutcome, 1)

	go func() {
		res, encErr := crypto.EncryptStream(ctx, in.Body, pw, fileID, plaintextDEK, noncePrefix, chunkSize)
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

	now := time.Now().UTC()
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
		SealedAt:           &now,
	}

	if err := s.files.Create(ctx, file); err != nil {
		_ = prov.Delete(context.Background(), in.Client.BucketName, objectKey)
		return nil, err
	}

	return file, nil
}

// PreparedDownload holds validated metadata and an active encrypted storage stream ready for decrypted streaming.
type PreparedDownload struct {
	File          *domain.File
	StorageReader io.ReadCloser
	plaintextDEK  []byte
	chunkSize     int
}

// StreamTo decrypts or streams the prepared storage stream into dst and always zeroes the DEK and closes the storage reader.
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
// and opens the storage object stream (checking first-chunk integrity before headers are committed).
func (s *FileService) PrepareDownload(
	ctx context.Context,
	client *domain.Client,
	principal domain.Principal,
	fileID uuid.UUID,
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

	prov, err := s.resolveStorageProvider(ctx, client)
	if err != nil {
		return nil, err
	}

	if file.UploadMode == domain.UploadModePresignedCloud {
		rc, err := prov.GetStream(ctx, client.BucketName, file.StorageObjectKey, 0, 0)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, fmt.Errorf("service: physical storage object missing: %w", domain.ErrCorrupted)
			}
			return nil, fmt.Errorf("service: open storage stream: %w", err)
		}
		return &PreparedDownload{
			File:          file,
			StorageReader: rc,
		}, nil
	}

	chunkSize := domain.DefaultChunkSizeBytes
	if file.ChunkSizeBytes != nil && *file.ChunkSizeBytes > 0 {
		chunkSize = *file.ChunkSizeBytes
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

	rc, err := prov.GetStream(ctx, client.BucketName, file.StorageObjectKey, 0, 0)
	if err != nil {
		crypto.ZeroBytes(plaintextDEK)
		if errors.Is(err, domain.ErrNotFound) {
			return nil, fmt.Errorf("service: physical storage object missing: %w", domain.ErrCorrupted)
		}
		return nil, fmt.Errorf("service: open storage stream: %w", err)
	}

	return &PreparedDownload{
		File:          file,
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
