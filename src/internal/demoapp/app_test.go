package demoapp_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zarathon/arkhos/internal/api"
	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/demoapp"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/service"
	"github.com/zarathon/arkhos/internal/storage"
	"github.com/zarathon/arkhos/pkg/arkhos"

	"sync"
	"time"

	"github.com/google/uuid"
)

type memArkhosStore struct {
	mu      sync.Mutex
	clients map[uuid.UUID]*domain.Client
	slugs   map[string]uuid.UUID
	keys    map[string]*domain.APIKey
	files   map[uuid.UUID]*domain.File
	audits  map[string][]*domain.AuditLog
}

func newMemArkhosStore() *memArkhosStore {
	return &memArkhosStore{
		clients: make(map[uuid.UUID]*domain.Client),
		slugs:   make(map[string]uuid.UUID),
		keys:    make(map[string]*domain.APIKey),
		files:   make(map[uuid.UUID]*domain.File),
		audits:  make(map[string][]*domain.AuditLog),
	}
}

func (m *memArkhosStore) Create(ctx context.Context, c *domain.Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.slugs[c.Slug]; exists {
		return domain.ErrConflict
	}
	cp := *c
	cp.CreatedAt = time.Now().UTC()
	cp.UpdatedAt = cp.CreatedAt
	m.clients[c.ID] = &cp
	m.slugs[c.Slug] = c.ID
	return nil
}

func (m *memArkhosStore) GetByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

type apiKeyStoreAdapter struct{ *memArkhosStore }

func (a apiKeyStoreAdapter) Create(_ context.Context, k *domain.APIKey) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := *k
	cp.CreatedAt = time.Now().UTC()
	a.keys[k.KeyHash] = &cp
	return nil
}

func (a apiKeyStoreAdapter) GetByHashWithClient(_ context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k, ok := a.keys[keyHash]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	c, ok := a.clients[k.ClientID]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	kcp := *k
	ccp := *c
	return &kcp, &ccp, nil
}

type fileStoreAdapter struct{ *memArkhosStore }

func (f fileStoreAdapter) ExistsByClientAndPath(_ context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range f.files {
		if item.ClientID == clientID && item.LogicalPath == logicalPath && item.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (f fileStoreAdapter) NextVersion(_ context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	maxV := 0
	for _, item := range f.files {
		if item.ClientID == clientID && item.LogicalPath == logicalPath && item.Version > maxV {
			maxV = item.Version
		}
	}
	return maxV + 1, nil
}

func (f fileStoreAdapter) Create(_ context.Context, file *domain.File) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *file
	cp.CreatedAt = time.Now().UTC()
	f.files[file.ID] = &cp
	file.CreatedAt = cp.CreatedAt
	return nil
}

func (f fileStoreAdapter) GetByID(_ context.Context, id uuid.UUID) (*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *item
	return &cp, nil
}

func (f fileStoreAdapter) ListByPrefix(_ context.Context, clientID uuid.UUID, prefix string, includeVersions bool, metaFilter map[string]string, _ int, _ string) ([]*domain.File, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.File
	latest := make(map[string]*domain.File)
	for _, item := range f.files {
		if item.ClientID != clientID || item.Status != domain.FileStatusSealed {
			continue
		}
		if prefix != "" && !strings.HasPrefix(item.LogicalPath, strings.TrimPrefix(prefix, "/")) {
			continue
		}
		matchMeta := true
		for k, v := range metaFilter {
			if item.CustomMetadata[k] != v {
				matchMeta = false
				break
			}
		}
		if !matchMeta {
			continue
		}
		cp := *item
		if includeVersions {
			out = append(out, &cp)
		} else {
			if cur, exists := latest[cp.LogicalPath]; !exists || cp.Version > cur.Version {
				latest[cp.LogicalPath] = &cp
			}
		}
	}
	if !includeVersions {
		for _, item := range latest {
			out = append(out, item)
		}
	}
	return out, "", nil
}

func (f fileStoreAdapter) SoftDelete(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	item.Status = domain.FileStatusDeleted
	item.DeletedAt = &deletedAt
	return nil
}

func (f fileStoreAdapter) Shred(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	item.Status = domain.FileStatusShredded
	item.EncryptedDEK = nil
	item.NoncePrefix = nil
	item.DeletedAt = &deletedAt
	return nil
}

func (f fileStoreAdapter) ExpireFile(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	return f.Shred(context.Background(), id, deletedAt)
}

func TestDemoWebAppBootstrapUploadListDownloadAndShredOnLocalDisk(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	adminToken := "test-admin-token"
	localDir := t.TempDir()

	internalKMS, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	tokenSigner, err := auth.NewDownloadTokenSigner(masterKey)
	if err != nil {
		t.Fatalf("NewDownloadTokenSigner: %v", err)
	}

	store := newMemArkhosStore()
	keyAdapter := apiKeyStoreAdapter{store}
	fileAdapter := fileStoreAdapter{store}
	storageFactory := storage.NewFactory(localDir)

	adminAuth := auth.NewAdminAuthenticator(adminToken)
	apiKeyAuth := auth.NewAPIKeyAuthenticator(keyAdapter)

	adminSvc := service.NewAdminService(store, keyAdapter, internalKMS, storageFactory)
	fileSvc := service.NewFileService(fileAdapter, internalKMS, storageFactory).
		WithDownloadAuth(store, tokenSigner)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	arkhosRouter := api.NewRouter(
		adminAuth,
		apiKeyAuth,
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger),
		logger,
	)

	arkhosServer := httptest.NewServer(arkhosRouter)
	defer arkhosServer.Close()

	// 1. Bootstrap LOCAL_DISK client and API key automatically via Admin API
	ctx := context.Background()
	clientID, apiKey, err := demoapp.BootstrapLocalClient(ctx, arkhosServer.Client(), demoapp.Config{
		ArkhosBaseURL:    arkhosServer.URL,
		ArkhosAdminToken: adminToken,
		ClientSlug:       "demo-local",
		ClientName:       "Demo Portal",
		BucketName:       "demo-local-bucket",
	})
	if err != nil {
		t.Fatalf("BootstrapLocalClient: %v", err)
	}
	if clientID == "" || !strings.HasPrefix(apiKey, "ak_live_demo-local_") {
		t.Fatalf("unexpected bootstrap result: clientID=%q apiKey=%q", clientID, apiKey)
	}

	sdkClient, err := arkhos.NewClient(arkhosServer.URL, arkhos.WithAPIKey(apiKey), arkhos.WithHTTPClient(arkhosServer.Client()))
	if err != nil {
		t.Fatalf("arkhos.NewClient: %v", err)
	}

	demoApp, err := demoapp.NewApp(sdkClient, arkhosServer.URL, "demo-local", "demo-local-bucket", logger)
	if err != nil {
		t.Fatalf("demoapp.NewApp: %v", err)
	}
	demoServer := httptest.NewServer(demoApp.Handler())
	defer demoServer.Close()

	// 2. GET /documents/new renders registration form
	resp, err := demoServer.Client().Get(demoServer.URL + "/documents/new")
	if err != nil {
		t.Fatalf("GET /documents/new: %v", err)
	}
	newPageHTML, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(newPageHTML, []byte("Register &amp; Encrypt New Document")) {
		t.Fatalf("unexpected /documents/new response (%d)", resp.StatusCode)
	}

	// 3. POST /documents uploads a PDF document into LOCAL_DISK via Arkhos
	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	_ = mw.WriteField("folder", "financeiro/2026/11")
	_ = mw.WriteField("category", "invoice")
	_ = mw.WriteField("author", "Billing Team")
	_ = mw.WriteField("description", "November Invoice #001")
	fw, err := mw.CreateFormFile("file", "nf-001.pdf")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	pdfBytes := []byte("%PDF-1.7\n% Demo Portal Local Disk Encrypted Document\n")
	_, _ = fw.Write(pdfBytes)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, demoServer.URL+"/documents", &bodyBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upResp, err := demoServer.Client().Do(upReq)
	if err != nil {
		t.Fatalf("POST /documents: %v", err)
	}
	listHTMLBytes, _ := io.ReadAll(upResp.Body)
	_ = upResp.Body.Close()
	listHTML := string(listHTMLBytes)

	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK after redirect to /, got %d", upResp.StatusCode)
	}
	if !strings.Contains(listHTML, "financeiro/2026/11/nf-001.pdf") || !strings.Contains(listHTML, "application/pdf") {
		t.Fatalf("expected uploaded document listed on index page, got:\n%s", listHTML)
	}

	// Extract the file ID from the rendered download link
	var uploadedFileID string
	for _, f := range store.files {
		uploadedFileID = f.ID.String()
	}
	if uploadedFileID == "" {
		t.Fatal("expected file stored in Arkhos")
	}

	// 4. GET /documents/{id}/download streams the decrypted PDF back
	dlResp, err := demoServer.Client().Get(demoServer.URL + "/documents/" + uploadedFileID + "/download")
	if err != nil {
		t.Fatalf("GET /documents/%s/download: %v", uploadedFileID, err)
	}
	downloadedBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(downloadedBytes, pdfBytes) {
		t.Fatalf("downloaded bytes mismatch: status=%d got=%q", dlResp.StatusCode, string(downloadedBytes))
	}

	// 5. POST /documents/{id}/share generates stateless HMAC download URL
	shareResp, err := demoServer.Client().Post(demoServer.URL+"/documents/"+uploadedFileID+"/share", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /documents/%s/share: %v", uploadedFileID, err)
	}
	shareHTML, _ := io.ReadAll(shareResp.Body)
	_ = shareResp.Body.Close()
	if !bytes.Contains(shareHTML, []byte("/v1/files/"+uploadedFileID+"/download?token=")) {
		t.Fatalf("expected HMAC download token link in page, got:\n%s", string(shareHTML))
	}

	// 6. POST /documents/{id}/delete?shred=true crypto-shreds the document
	delResp, err := demoServer.Client().Post(demoServer.URL+"/documents/"+uploadedFileID+"/delete?shred=true", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /documents/%s/delete: %v", uploadedFileID, err)
	}
	delHTML, _ := io.ReadAll(delResp.Body)
	_ = delResp.Body.Close()
	if !bytes.Contains(delHTML, []byte("Crypto-shredded")) {
		t.Fatalf("expected Crypto-shredded confirmation message, got:\n%s", string(delHTML))
	}
}
