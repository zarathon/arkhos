package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/service"
	"github.com/zarathon/arkhos/internal/storage"
)

type memFileStore struct {
	mu    sync.Mutex
	files map[uuid.UUID]*domain.File
}

func newMemFileStore() *memFileStore {
	return &memFileStore{files: make(map[uuid.UUID]*domain.File)}
}

func (m *memFileStore) ExistsByClientAndPath(_ context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.files {
		if f.ClientID == clientID && f.LogicalPath == logicalPath && f.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (m *memFileStore) NextVersion(_ context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	maxV := 0
	for _, f := range m.files {
		if f.ClientID == clientID && f.LogicalPath == logicalPath && f.Version > maxV {
			maxV = f.Version
		}
	}
	return maxV + 1, nil
}

func (m *memFileStore) Create(_ context.Context, file *domain.File) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *file
	cp.CreatedAt = time.Now().UTC()
	m.files[file.ID] = &cp
	file.CreatedAt = cp.CreatedAt
	return nil
}

func (m *memFileStore) GetByID(_ context.Context, id uuid.UUID) (*domain.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *f
	return &cp, nil
}

func (m *memFileStore) UpdateStatusAndETag(_ context.Context, id uuid.UUID, status domain.FileStatus, cloudETag string, sealedAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	f.Status = status
	if cloudETag != "" {
		f.CloudETag = cloudETag
	}
	if sealedAt != nil {
		t := *sealedAt
		f.SealedAt = &t
	}
	return nil
}

type memClientStore struct {
	mu      sync.Mutex
	clients map[uuid.UUID]*domain.Client
}

func newMemClientStore() *memClientStore {
	return &memClientStore{clients: make(map[uuid.UUID]*domain.Client)}
}

func (m *memClientStore) Create(_ context.Context, client *domain.Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *client
	m.clients[client.ID] = &cp
	return nil
}

func (m *memClientStore) GetByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func TestPresignServiceCreateConfirmAndReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var (
		objMu       sync.Mutex
		objExists   bool
		objSize     int64
		objETag     string
		objLastMod  time.Time
		deleteCount int
	)

	s3Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		objMu.Lock()
		defer objMu.Unlock()

		switch r.Method {
		case http.MethodHead:
			if !objExists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", objSize))
			w.Header().Set("ETag", fmt.Sprintf("%q", objETag))
			w.Header().Set("Content-Type", "video/mp4")
			if !objLastMod.IsZero() {
				w.Header().Set("Last-Modified", objLastMod.UTC().Format(http.TimeFormat))
			}
			w.WriteHeader(http.StatusOK)

		case http.MethodDelete:
			deleteCount++
			objExists = false
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer s3Mock.Close()

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	defer kmsProv.Close()

	factory := storage.NewFactory(t.TempDir())
	fileStore := newMemFileStore()
	clientStore := newMemClientStore()

	presignSvc := service.NewPresignService(fileStore, clientStore, kmsProv, factory)

	clientID, _ := uuid.NewV7()
	credsBytes, _ := json.Marshal(map[string]any{
		"access_key_id":     "ak",
		"secret_access_key": "sk",
		"region":            "us-east-1",
		"endpoint_url":      s3Mock.URL,
		"use_path_style":    true,
	})
	credsEnc, err := kmsProv.WrapKEK(ctx, "v1", credsBytes, clientID[:])
	if err != nil {
		t.Fatalf("WrapKEK creds: %v", err)
	}

	s3Client := &domain.Client{
		ID:                  clientID,
		Slug:                "acme-s3",
		Name:                "Acme S3",
		Status:              domain.ClientStatusActive,
		CloudProvider:       domain.CloudProviderAWSS3,
		BucketName:          "acme-big-bucket",
		CloudRegion:         "us-east-1",
		CloudCredentialsEnc: credsEnc,
		DefaultUploadMode:   domain.UploadModePresignedCloud,
		KMSProvider:         domain.KMSProviderInternalMasterKey,
		KMSKeyRef:           "v1",
	}
	_ = clientStore.Create(ctx, s3Client)

	principal := domain.Principal{
		ClientID:            s3Client.ID,
		Actor:               "apikey:test",
		Scopes:              []string{domain.ScopePresignUpload, domain.ScopeFilesRead},
		AllowedPathPrefixes: []string{"media/"},
	}

	// 1. Reject LOCAL_DISK client with ErrNotSupported
	localClient := &domain.Client{
		ID:            uuid.New(),
		Status:        domain.ClientStatusActive,
		CloudProvider: domain.CloudProviderLocalDisk,
		BucketName:    "local-bkt",
	}
	if _, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         localClient,
		Principal:      principal,
		RawLogicalPath: "media/clip.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      1024,
	}); !errors.Is(err, domain.ErrNotSupported) {
		t.Fatalf("CreatePresignedUpload(LOCAL_DISK) = %v, want ErrNotSupported", err)
	}

	// 2. Reject disallowed path prefix
	if _, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         s3Client,
		Principal:      principal,
		RawLogicalPath: "other/clip.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      1024,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("CreatePresignedUpload(disallowed prefix) = %v, want ErrForbidden", err)
	}

	// 3. Happy path presign-upload -> confirm
	res, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         s3Client,
		Principal:      principal,
		RawLogicalPath: "media/2026/video.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      2048,
		TTLSeconds:     300,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload: %v", err)
	}
	if res.HTTPMethod != http.MethodPut || res.RequiredHeaders["Content-Type"] != "video/mp4" {
		t.Fatalf("unexpected presign result: %+v", res)
	}
	if res.ConfirmURL != fmt.Sprintf("/v1/files/%s/confirm", res.FileID) {
		t.Fatalf("ConfirmURL = %q", res.ConfirmURL)
	}

	// Confirm when object is missing in cloud -> 422 ErrUnprocessable
	objMu.Lock()
	objExists = false
	objMu.Unlock()
	if _, err := presignSvc.ConfirmUpload(ctx, s3Client, principal, res.FileID); !errors.Is(err, domain.ErrUnprocessable) {
		t.Fatalf("ConfirmUpload(missing object) = %v, want ErrUnprocessable", err)
	}

	// Confirm when object exists with exact size -> SEALED
	objMu.Lock()
	objExists = true
	objSize = 2048
	objETag = "etag-video-1"
	objLastMod = time.Now().UTC()
	objMu.Unlock()

	confirmed, err := presignSvc.ConfirmUpload(ctx, s3Client, principal, res.FileID)
	if err != nil {
		t.Fatalf("ConfirmUpload(valid): %v", err)
	}
	if confirmed.Status != domain.FileStatusSealed || confirmed.CloudETag != "etag-video-1" || confirmed.SealedAt == nil {
		t.Fatalf("ConfirmUpload status/etag = %+v", confirmed)
	}

	// Idempotent second confirm on already SEALED file returns 200 OK
	confirmedAgain, err := presignSvc.ConfirmUpload(ctx, s3Client, principal, res.FileID)
	if err != nil || confirmedAgain.Status != domain.FileStatusSealed {
		t.Fatalf("ConfirmUpload(idempotent): %v", err)
	}

	// 4. Size mismatch on confirm -> immediately deletes cloud object, marks CORRUPTED, returns ErrUnprocessable
	resBadSize, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         s3Client,
		Principal:      principal,
		RawLogicalPath: "media/2026/tampered-size.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      1000,
		TTLSeconds:     300,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload(tampered): %v", err)
	}

	objMu.Lock()
	objExists = true
	objSize = 9999 // attacker uploaded 9999 bytes instead of 1000
	objETag = "etag-tampered"
	beforeDeletes := deleteCount
	objMu.Unlock()

	if _, err := presignSvc.ConfirmUpload(ctx, s3Client, principal, resBadSize.FileID); !errors.Is(err, domain.ErrUnprocessable) {
		t.Fatalf("ConfirmUpload(size mismatch) = %v, want ErrUnprocessable", err)
	}

	objMu.Lock()
	afterDeletes := deleteCount
	stillExists := objExists
	objMu.Unlock()
	if afterDeletes != beforeDeletes+1 || stillExists {
		t.Fatalf("expected cloud object to be deleted immediately on size violation (deletes=%d->%d, exists=%v)", beforeDeletes, afterDeletes, stillExists)
	}

	corruptedFile, _ := fileStore.GetByID(ctx, resBadSize.FileID)
	if corruptedFile.Status != domain.FileStatusCorrupted {
		t.Fatalf("file status after size mismatch = %s, want CORRUPTED", corruptedFile.Status)
	}

	// 5. ReconcilePendingFile: uploaded in time and valid size -> promoted to SEALED
	resReconcileSeal, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         s3Client,
		Principal:      principal,
		RawLogicalPath: "media/2026/reconcile-seal.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      512,
		TTLSeconds:     60,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload(reconcile-seal): %v", err)
	}
	pendingSeal, _ := fileStore.GetByID(ctx, resReconcileSeal.FileID)

	objMu.Lock()
	objExists = true
	objSize = 512
	objETag = "etag-reconciled"
	objLastMod = time.Now().UTC()
	objMu.Unlock()

	reconciled, err := presignSvc.ReconcilePendingFile(ctx, pendingSeal)
	if err != nil {
		t.Fatalf("ReconcilePendingFile(seal): %v", err)
	}
	if reconciled.Status != domain.FileStatusSealed || reconciled.CloudETag != "etag-reconciled" {
		t.Fatalf("ReconcilePendingFile(seal) = %+v, want SEALED", reconciled)
	}

	// 6. ReconcilePendingFile: never uploaded -> marked EXPIRED
	resReconcileExpire, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         s3Client,
		Principal:      principal,
		RawLogicalPath: "media/2026/reconcile-expire.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      512,
		TTLSeconds:     60,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload(reconcile-expire): %v", err)
	}
	pendingExpire, _ := fileStore.GetByID(ctx, resReconcileExpire.FileID)

	objMu.Lock()
	objExists = false
	objMu.Unlock()

	expired, err := presignSvc.ReconcilePendingFile(ctx, pendingExpire)
	if err != nil {
		t.Fatalf("ReconcilePendingFile(expire): %v", err)
	}
	if expired.Status != domain.FileStatusExpired {
		t.Fatalf("ReconcilePendingFile(expire) = %s, want EXPIRED", expired.Status)
	}

	// 7. Confirm Azure presigned upload includes x-ms-blob-type: BlockBlob in RequiredHeaders
	azClientID, _ := uuid.NewV7()
	azCredsBytes, _ := json.Marshal(map[string]any{
		"endpoint_url": "http://127.0.0.1:10000",
	})
	azCredsEnc, _ := kmsProv.WrapKEK(ctx, "v1", azCredsBytes, azClientID[:])
	azClient := &domain.Client{
		ID:                  azClientID,
		Slug:                "acme-az",
		Name:                "Acme Azure",
		Status:              domain.ClientStatusActive,
		CloudProvider:       domain.CloudProviderAzureBlob,
		BucketName:          "acme-az-container",
		CloudCredentialsEnc: azCredsEnc,
		DefaultUploadMode:   domain.UploadModePresignedCloud,
		KMSProvider:         domain.KMSProviderInternalMasterKey,
		KMSKeyRef:           "v1",
	}
	_ = clientStore.Create(ctx, azClient)

	azPrincipal := domain.Principal{
		ClientID:            azClient.ID,
		Actor:               "apikey:az",
		Scopes:              []string{domain.ScopeFilesWrite},
		AllowedPathPrefixes: []string{"*"},
	}
	azRes, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         azClient,
		Principal:      azPrincipal,
		RawLogicalPath: "docs/report.pdf",
		ContentType:    "application/pdf",
		SizeBytes:      4096,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload(AZURE_BLOB): %v", err)
	}
	if azRes.RequiredHeaders["x-ms-blob-type"] != "BlockBlob" {
		t.Fatalf("Azure RequiredHeaders[x-ms-blob-type] = %q, want BlockBlob", azRes.RequiredHeaders["x-ms-blob-type"])
	}
	_ = io.Discard
}

type staticPolicyReader struct {
	policies []*domain.PathPolicy
}

func (s *staticPolicyReader) ListByClient(_ context.Context, _ uuid.UUID) ([]*domain.PathPolicy, error) {
	return s.policies, nil
}

func (m *memFileStore) SumClientStoredBytes(_ context.Context, clientID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var total int64
	for _, f := range m.files {
		if f.ClientID == clientID && (f.Status == domain.FileStatusSealed || f.Status == domain.FileStatusPendingUpload) {
			total += f.SizeStoredBytes
		}
	}
	return total, nil
}

func TestPresignServicePolicyAndQuotaEnforcement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 7)
	}
	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	defer kmsProv.Close()

	factory := storage.NewFactory(t.TempDir())
	fileStore := newMemFileStore()
	clientStore := newMemClientStore()

	streamOnly := domain.UploadModeStreamEnvelope
	maxBytes := int64(500)
	retainDays := 7
	ttlSec := 3600

	policies := &staticPolicyReader{
		policies: []*domain.PathPolicy{
			{
				PathPrefix: "confidencial/",
				UploadMode: &streamOnly,
			},
			{
				PathPrefix:        "media/",
				MaxFileSizeBytes:  &maxBytes,
				AllowedMimeTypes:  []string{"video/mp4"},
				RetentionDays:     &retainDays,
				DefaultTTLSeconds: &ttlSec,
			},
		},
	}

	presignSvc := service.NewPresignService(fileStore, clientStore, kmsProv, factory).
		WithPolicyStore(policies)
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	presignSvc.SetClock(func() time.Time { return now })

	clientID, _ := uuid.NewV7()
	credsBytes, _ := json.Marshal(map[string]any{
		"endpoint_url": "http://127.0.0.1:10000",
	})
	credsEnc, _ := kmsProv.WrapKEK(ctx, "v1", credsBytes, clientID[:])
	quota := int64(600)
	azClient := &domain.Client{
		ID:                  clientID,
		Slug:                "policy-az",
		Name:                "Policy Azure",
		Status:              domain.ClientStatusActive,
		CloudProvider:       domain.CloudProviderAzureBlob,
		BucketName:          "policy-az-container",
		CloudCredentialsEnc: credsEnc,
		DefaultUploadMode:   domain.UploadModePresignedCloud,
		KMSProvider:         domain.KMSProviderInternalMasterKey,
		KMSKeyRef:           "v1",
		StorageQuotaBytes:   &quota,
	}
	_ = clientStore.Create(ctx, azClient)

	principal := domain.Principal{
		ClientID:            azClient.ID,
		Actor:               "jwt:svc",
		Scopes:              []string{domain.ScopePresignUpload},
		AllowedPathPrefixes: []string{"*"},
	}

	// 1. STREAM_ENVELOPE-only prefix rejects PRESIGNED_CLOUD with ErrForbidden.
	if _, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         azClient,
		Principal:      principal,
		RawLogicalPath: "confidencial/secret.pdf",
		ContentType:    "application/pdf",
		SizeBytes:      100,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("STREAM_ENVELOPE-only prefix err = %v, want ErrForbidden", err)
	}

	// 2. Disallowed MIME type under media/ rejected with ErrInvalidInput.
	if _, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         azClient,
		Principal:      principal,
		RawLogicalPath: "media/doc.pdf",
		ContentType:    "application/pdf",
		SizeBytes:      100,
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("disallowed mime err = %v, want ErrInvalidInput", err)
	}

	// 3. Valid presign upload under media/ inherits retain_until and expires_at.
	res, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         azClient,
		Principal:      principal,
		RawLogicalPath: "media/clip1.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      400,
	})
	if err != nil {
		t.Fatalf("CreatePresignedUpload(valid): %v", err)
	}
	stored, _ := fileStore.GetByID(ctx, res.FileID)
	if stored.RetainUntil == nil || !stored.RetainUntil.Equal(now.AddDate(0, 0, 7)) {
		t.Fatalf("RetainUntil = %v, want %v", stored.RetainUntil, now.AddDate(0, 0, 7))
	}
	if stored.ExpiresAt == nil || !stored.ExpiresAt.Equal(now.Add(3600*time.Second)) {
		t.Fatalf("ExpiresAt = %v, want %v", stored.ExpiresAt, now.Add(3600*time.Second))
	}

	// 4. Second upload (400 + 300 > 600 quota) rejected with ErrForbidden.
	if _, err := presignSvc.CreatePresignedUpload(ctx, service.PresignUploadInput{
		Client:         azClient,
		Principal:      principal,
		RawLogicalPath: "media/clip2.mp4",
		ContentType:    "video/mp4",
		SizeBytes:      300,
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("quota overflow err = %v, want ErrForbidden", err)
	}
}
