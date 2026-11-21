package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/api"
	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/crypto"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/repository"
	"github.com/zarathon/arkhos/internal/service"
	"github.com/zarathon/arkhos/internal/storage"
)

type inMemoryStore struct {
	mu      sync.Mutex
	clients map[uuid.UUID]*domain.Client
	slugs   map[string]uuid.UUID
	apiKeys map[string]*domain.APIKey
	files   map[uuid.UUID]*domain.File
}

func newInMemoryStore() *inMemoryStore {
	return &inMemoryStore{
		clients: make(map[uuid.UUID]*domain.Client),
		slugs:   make(map[string]uuid.UUID),
		apiKeys: make(map[string]*domain.APIKey),
		files:   make(map[uuid.UUID]*domain.File),
	}
}

func (m *inMemoryStore) Create(_ context.Context, client *domain.Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.slugs[client.Slug]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	client.CreatedAt = now
	client.UpdatedAt = now
	clone := *client
	m.clients[client.ID] = &clone
	m.slugs[client.Slug] = client.ID
	return nil
}

func (m *inMemoryStore) GetByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	clone := *c
	return &clone, nil
}

func (m *inMemoryStore) createAPIKey(_ context.Context, key *domain.APIKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key.CreatedAt = time.Now().UTC()
	clone := *key
	m.apiKeys[key.KeyHash] = &clone
	return nil
}

func (m *inMemoryStore) GetByHashWithClient(_ context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.apiKeys[keyHash]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	c, ok := m.clients[k.ClientID]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	kClone := *k
	cClone := *c
	return &kClone, &cClone, nil
}

type apiKeyStoreAdapter struct {
	store *inMemoryStore
}

func (a *apiKeyStoreAdapter) Create(ctx context.Context, key *domain.APIKey) error {
	return a.store.createAPIKey(ctx, key)
}

type fileStoreAdapter struct {
	store *inMemoryStore
}

func (f *fileStoreAdapter) ExistsByClientAndPath(_ context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	for _, rec := range f.store.files {
		if rec.ClientID == clientID && rec.LogicalPath == logicalPath && rec.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (f *fileStoreAdapter) NextVersion(_ context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	maxVer := 0
	for _, rec := range f.store.files {
		if rec.ClientID == clientID && rec.LogicalPath == logicalPath && rec.Version > maxVer {
			maxVer = rec.Version
		}
	}
	return maxVer + 1, nil
}

func (f *fileStoreAdapter) Create(_ context.Context, file *domain.File) error {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	for _, rec := range f.store.files {
		if rec.ClientID == file.ClientID && rec.LogicalPath == file.LogicalPath && rec.Version == file.Version {
			return domain.ErrConflict
		}
	}
	file.CreatedAt = time.Now().UTC()
	clone := *file
	f.store.files[file.ID] = &clone
	return nil
}

func (f *fileStoreAdapter) GetByID(_ context.Context, id uuid.UUID) (*domain.File, error) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	rec, ok := f.store.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	clone := *rec
	return &clone, nil
}

func (f *fileStoreAdapter) ListByPrefix(
	_ context.Context,
	clientID uuid.UUID,
	prefix string,
	includeVersions bool,
	metadataFilter map[string]string,
	limit int,
	cursor string,
) ([]*domain.File, string, error) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()

	if limit <= 0 {
		limit = 50
	}
	cleanPrefix := strings.TrimPrefix(strings.TrimSpace(prefix), "/")

	var matches []*domain.File
	for _, rec := range f.store.files {
		if rec.ClientID != clientID || rec.Status != domain.FileStatusSealed {
			continue
		}
		if cleanPrefix != "" && !strings.HasPrefix(rec.LogicalPath, cleanPrefix) {
			continue
		}
		metaOK := true
		for k, wantVal := range metadataFilter {
			rawVal, exists := rec.CustomMetadata[k]
			if !exists || fmt.Sprintf("%v", rawVal) != wantVal {
				metaOK = false
				break
			}
		}
		if !metaOK {
			continue
		}
		clone := *rec
		matches = append(matches, &clone)
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].LogicalPath != matches[j].LogicalPath {
			return matches[i].LogicalPath < matches[j].LogicalPath
		}
		return matches[i].Version > matches[j].Version
	})

	if !includeVersions {
		dedup := make([]*domain.File, 0, len(matches))
		seen := make(map[string]bool)
		for _, item := range matches {
			if !seen[item.LogicalPath] {
				seen[item.LogicalPath] = true
				dedup = append(dedup, item)
			}
		}
		matches = dedup
	}

	if strings.TrimSpace(cursor) != "" {
		filtered := make([]*domain.File, 0, len(matches))
		passed := false
		for _, item := range matches {
			if passed {
				filtered = append(filtered, item)
				continue
			}
			if repository.EncodeFileListCursor(item.LogicalPath, item.Version) == strings.TrimSpace(cursor) {
				passed = true
			}
		}
		if !passed {
			return nil, "", domain.ErrInvalidInput
		}
		matches = filtered
	}

	nextCursor := ""
	if len(matches) > limit {
		matches = matches[:limit]
		last := matches[len(matches)-1]
		nextCursor = repository.EncodeFileListCursor(last.LogicalPath, last.Version)
	}
	return matches, nextCursor, nil
}

type testHarness struct {
	router    http.Handler
	store     *inMemoryStore
	adminTok  string
	masterKey []byte
}

func setupTestHarness(t *testing.T) *testHarness {
	t.Helper()

	masterKey := bytes.Repeat([]byte{0x5a}, 32)
	adminTok := "test-admin-secret-token"
	store := newInMemoryStore()

	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	t.Cleanup(kmsProv.Close)

	tokenSigner, err := auth.NewDownloadTokenSigner(masterKey)
	if err != nil {
		t.Fatalf("NewDownloadTokenSigner: %v", err)
	}
	t.Cleanup(tokenSigner.Close)

	storageFactory := storage.NewFactory(t.TempDir())
	adminAuth := auth.NewAdminAuthenticator(adminTok)
	apiKeyAuth := auth.NewAPIKeyAuthenticator(store)

	adminSvc := service.NewAdminService(store, &apiKeyStoreAdapter{store: store}, kmsProv, storageFactory)
	fileSvc := service.NewFileService(&fileStoreAdapter{store: store}, kmsProv, storageFactory).
		WithDownloadAuth(store, tokenSigner)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	router := api.NewRouter(
		adminAuth,
		apiKeyAuth,
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger),
		logger,
	)

	return &testHarness{
		router:    router,
		store:     store,
		adminTok:  adminTok,
		masterKey: masterKey,
	}
}

func (h *testHarness) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	return rec
}

func (h *testHarness) createClientAndKey(t *testing.T, slug string, scopes, prefixes []string) (uuid.UUID, string) {
	t.Helper()

	cBody, _ := json.Marshal(map[string]any{
		"slug":           slug,
		"name":           "Tenant " + slug,
		"cloud_provider": "LOCAL_DISK",
		"bucket_name":    "bkt-" + slug,
		"ensure_bucket":  true,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/clients", bytes.NewReader(cBody))
	req.Header.Set("Authorization", "Bearer "+h.adminTok)
	req.Header.Set("Content-Type", "application/json")
	rec := h.do(req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create client status %d: %s", rec.Code, rec.Body.String())
	}
	var createdClient domain.Client
	if err := json.Unmarshal(rec.Body.Bytes(), &createdClient); err != nil {
		t.Fatalf("decode client: %v", err)
	}

	kBody, _ := json.Marshal(map[string]any{
		"name":                  "key-" + slug,
		"scopes":                scopes,
		"allowed_path_prefixes": prefixes,
	})
	kReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/admin/clients/%s/api-keys", createdClient.ID), bytes.NewReader(kBody))
	kReq.Header.Set("Authorization", "Bearer "+h.adminTok)
	kReq.Header.Set("Content-Type", "application/json")
	kRec := h.do(kReq)
	if kRec.Code != http.StatusCreated {
		t.Fatalf("create api key status %d: %s", kRec.Code, kRec.Body.String())
	}
	var keyOut struct {
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(kRec.Body.Bytes(), &keyOut); err != nil {
		t.Fatalf("decode api key: %v", err)
	}
	return createdClient.ID, keyOut.APIKey
}

func (h *testHarness) upload(t *testing.T, apiKey, logicalPath, metaJSON string, data []byte) domain.File {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader(data))
	req.Header.Set("Authorization", "ApiKey "+apiKey)
	req.Header.Set("X-Logical-Path", logicalPath)
	if metaJSON != "" {
		req.Header.Set("X-File-Metadata", metaJSON)
	}
	rec := h.do(req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status %d: %s", rec.Code, rec.Body.String())
	}
	var f domain.File
	if err := json.Unmarshal(rec.Body.Bytes(), &f); err != nil {
		t.Fatalf("decode uploaded file: %v", err)
	}
	return f
}

func TestJourney2_ImmutableVersioning_Metadata_And_Listing(t *testing.T) {
	t.Parallel()
	h := setupTestHarness(t)
	_, apiKey := h.createClientAndKey(t, "acme-j2", []string{"files:read", "files:write"}, []string{"*"})

	// 1. Upload 3 versions to the exact same logical_path.
	v1Data := []byte("contract version 1 draft")
	v2Data := []byte("contract version 2 revised")
	v3Data := []byte("contract version 3 final executed")

	f1 := h.upload(t, apiKey, "financeiro/2026/contrato.pdf", `{"department":"finance","stage":"v1"}`, v1Data)
	f2 := h.upload(t, apiKey, "financeiro/2026/contrato.pdf", `{"department":"finance","stage":"v2"}`, v2Data)
	f3 := h.upload(t, apiKey, "financeiro/2026/contrato.pdf", `{"department":"finance","stage":"v3"}`, v3Data)
	other := h.upload(t, apiKey, "rh/2026/holerite.pdf", `{"department":"hr"}`, []byte("hr payslip"))

	if f1.Version != 1 || f2.Version != 2 || f3.Version != 3 {
		t.Fatalf("versions = (%d, %d, %d), want (1, 2, 3)", f1.Version, f2.Version, f3.Version)
	}
	if f1.ID == f2.ID || f2.ID == f3.ID || f1.StorageObjectKey == f2.StorageObjectKey {
		t.Fatalf("each version must have distinct UUIDv7 ID and storage_object_key")
	}

	// 2. GET /v1/files/{file_id} returns metadata without streaming binary.
	for _, want := range []domain.File{f1, f2, f3} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s", want.ID), nil)
		req.Header.Set("Authorization", "ApiKey "+apiKey)
		rec := h.do(req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET metadata status = %d, want 200", rec.Code)
		}
		var got domain.File
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if got.ID != want.ID || got.Version != want.Version || got.SHA256Plaintext != want.SHA256Plaintext {
			t.Fatalf("metadata mismatch: got %+v, want %+v", got, want)
		}
	}

	// 3. Every historical version remains independently downloadable by its file_id.
	for _, tc := range []struct {
		id   uuid.UUID
		data []byte
	}{
		{f1.ID, v1Data},
		{f2.ID, v2Data},
		{f3.ID, v3Data},
	} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/content", tc.id), nil)
		req.Header.Set("Authorization", "ApiKey "+apiKey)
		rec := h.do(req)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tc.data) {
			t.Fatalf("version %s download mismatch", tc.id)
		}
		if rec.Header().Get("Accept-Ranges") != "bytes" {
			t.Fatalf("expected Accept-Ranges: bytes header on 200 OK download")
		}
	}

	// 4. GET /v1/files?prefix=financeiro/2026/&include_versions=false returns only v3.
	req := httptest.NewRequest(http.MethodGet, "/v1/files?prefix=financeiro/2026/&include_versions=false", nil)
	req.Header.Set("Authorization", "ApiKey "+apiKey)
	rec := h.do(req)
	var listLatest service.ListFilesOutput
	_ = json.Unmarshal(rec.Body.Bytes(), &listLatest)
	if len(listLatest.Items) != 1 || listLatest.Items[0].ID != f3.ID || listLatest.Items[0].Version != 3 {
		t.Fatalf("expected [v3] on include_versions=false, got %+v", listLatest.Items)
	}

	// 5. GET /v1/files?prefix=financeiro/2026/&include_versions=true returns [v3, v2, v1].
	reqAll := httptest.NewRequest(http.MethodGet, "/v1/files?prefix=financeiro/2026/&include_versions=true", nil)
	reqAll.Header.Set("Authorization", "ApiKey "+apiKey)
	recAll := h.do(reqAll)
	var listAll service.ListFilesOutput
	_ = json.Unmarshal(recAll.Body.Bytes(), &listAll)
	if len(listAll.Items) != 3 || listAll.Items[0].Version != 3 || listAll.Items[1].Version != 2 || listAll.Items[2].Version != 1 {
		t.Fatalf("expected [v3, v2, v1] on include_versions=true, got %d items", len(listAll.Items))
	}

	// 6. Metadata filter (metadata.department=hr) returns only the HR file.
	reqMeta := httptest.NewRequest(http.MethodGet, "/v1/files?metadata.department=hr", nil)
	reqMeta.Header.Set("Authorization", "ApiKey "+apiKey)
	recMeta := h.do(reqMeta)
	var listMeta service.ListFilesOutput
	_ = json.Unmarshal(recMeta.Body.Bytes(), &listMeta)
	if len(listMeta.Items) != 1 || listMeta.Items[0].ID != other.ID {
		t.Fatalf("expected only HR file for metadata.department=hr, got %+v", listMeta.Items)
	}

	// 7. Pagination with limit=1 and cursor across versions.
	reqPage1 := httptest.NewRequest(http.MethodGet, "/v1/files?prefix=financeiro/2026/&include_versions=true&limit=1", nil)
	reqPage1.Header.Set("Authorization", "ApiKey "+apiKey)
	recPage1 := h.do(reqPage1)
	var page1 service.ListFilesOutput
	_ = json.Unmarshal(recPage1.Body.Bytes(), &page1)
	if len(page1.Items) != 1 || page1.Items[0].Version != 3 || page1.NextCursor == "" {
		t.Fatalf("unexpected page1: %+v", page1)
	}
	reqPage2 := httptest.NewRequest(http.MethodGet, "/v1/files?prefix=financeiro/2026/&include_versions=true&limit=1&cursor="+page1.NextCursor, nil)
	reqPage2.Header.Set("Authorization", "ApiKey "+apiKey)
	recPage2 := h.do(reqPage2)
	var page2 service.ListFilesOutput
	_ = json.Unmarshal(recPage2.Body.Bytes(), &page2)
	if len(page2.Items) != 1 || page2.Items[0].Version != 2 || page2.NextCursor == "" {
		t.Fatalf("unexpected page2: %+v", page2)
	}
}

func TestJourney2_HTTPRangeRequests_And_PresignedDownloadTokens(t *testing.T) {
	t.Parallel()
	h := setupTestHarness(t)
	clientID, apiKey := h.createClientAndKey(t, "range-hmac", []string{"files:read", "files:write"}, []string{"*"})

	// Multi-chunk 5 MB file (chunk 0 = 4 MB, chunk 1 = 1 MB).
	const totalSize = crypto.DefaultChunkSize + 1024*1024
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte((i*17 + 3) % 251)
	}

	uploaded := h.upload(t, apiKey, "media/video.mp4", `{"type":"video"}`, payload)

	rangeCases := []struct {
		name            string
		rangeHdr        string
		wantStart       int64
		wantEnd         int64
		wantContentRang string
	}{
		{
			name:            "within chunk 0",
			rangeHdr:        "bytes=100-500",
			wantStart:       100,
			wantEnd:         500,
			wantContentRang: fmt.Sprintf("bytes 100-500/%d", totalSize),
		},
		{
			name:            "crossing chunk 0 -> chunk 1 boundary",
			rangeHdr:        "bytes=4194000-4195000",
			wantStart:       4194000,
			wantEnd:         4195000,
			wantContentRang: fmt.Sprintf("bytes 4194000-4195000/%d", totalSize),
		},
		{
			name:            "open-ended range to end of final chunk",
			rangeHdr:        fmt.Sprintf("bytes=%d-", totalSize-256),
			wantStart:       totalSize - 256,
			wantEnd:         totalSize - 1,
			wantContentRang: fmt.Sprintf("bytes %d-%d/%d", totalSize-256, totalSize-1, totalSize),
		},
	}

	for _, tc := range rangeCases {
		t.Run("content "+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/content", uploaded.ID), nil)
			req.Header.Set("Authorization", "ApiKey "+apiKey)
			req.Header.Set("Range", tc.rangeHdr)
			rec := h.do(req)

			if rec.Code != http.StatusPartialContent {
				t.Fatalf("status = %d, want 206 Partial Content", rec.Code)
			}
			if rec.Header().Get("Accept-Ranges") != "bytes" {
				t.Fatalf("Accept-Ranges = %q, want bytes", rec.Header().Get("Accept-Ranges"))
			}
			if rec.Header().Get("Content-Range") != tc.wantContentRang {
				t.Fatalf("Content-Range = %q, want %q", rec.Header().Get("Content-Range"), tc.wantContentRang)
			}
			wantBytes := payload[tc.wantStart : tc.wantEnd+1]
			if !bytes.Equal(rec.Body.Bytes(), wantBytes) {
				t.Fatalf("partial payload mismatch (got %d bytes, want %d bytes)", rec.Body.Len(), len(wantBytes))
			}
		})
	}

	// Invalid / unsatisfiable ranges -> 416 with Content-Range: bytes */total
	for _, badRange := range []string{
		fmt.Sprintf("bytes=%d-%d", totalSize, totalSize+10),
		"bytes=500-100",
		"bytes=-500",
		"items=0-10",
		fmt.Sprintf("bytes=0-%d", totalSize),
	} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/content", uploaded.ID), nil)
		req.Header.Set("Authorization", "ApiKey "+apiKey)
		req.Header.Set("Range", badRange)
		rec := h.do(req)
		if rec.Code != http.StatusRequestedRangeNotSatisfiable {
			t.Fatalf("Range %q: status = %d, want 416", badRange, rec.Code)
		}
		wantCR := fmt.Sprintf("bytes */%d", totalSize)
		if rec.Header().Get("Content-Range") != wantCR {
			t.Fatalf("Range %q: Content-Range = %q, want %q", badRange, rec.Header().Get("Content-Range"), wantCR)
		}
	}

	// Range on 0-byte empty file -> 416
	emptyFile := h.upload(t, apiKey, "media/empty.bin", "", nil)
	reqEmptyRange := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/content", emptyFile.ID), nil)
	reqEmptyRange.Header.Set("Authorization", "ApiKey "+apiKey)
	reqEmptyRange.Header.Set("Range", "bytes=0-0")
	recEmptyRange := h.do(reqEmptyRange)
	if recEmptyRange.Code != http.StatusRequestedRangeNotSatisfiable || recEmptyRange.Header().Get("Content-Range") != "bytes */0" {
		t.Fatalf("0-byte range expected 416 with bytes */0, got %d (%q)", recEmptyRange.Code, recEmptyRange.Header().Get("Content-Range"))
	}

	// Presign download link (POST /v1/files/{file_id}/presign-download)
	pBody, _ := json.Marshal(map[string]any{
		"ttl_seconds": 300,
		"disposition": "attachment",
	})
	pReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/files/%s/presign-download", uploaded.ID), bytes.NewReader(pBody))
	pReq.Header.Set("Authorization", "ApiKey "+apiKey)
	pReq.Header.Set("Content-Type", "application/json")
	pRec := h.do(pReq)
	if pRec.Code != http.StatusOK {
		t.Fatalf("presign-download status %d: %s", pRec.Code, pRec.Body.String())
	}
	var presigned service.PresignDownloadOutput
	_ = json.Unmarshal(pRec.Body.Bytes(), &presigned)

	if presigned.FileID != uploaded.ID || !strings.HasPrefix(presigned.DownloadURL, fmt.Sprintf("/v1/files/%s/download?token=", uploaded.ID)) {
		t.Fatalf("unexpected presign-download output: %+v", presigned)
	}

	// Public download without Authorization header (full & Range)
	pubReq := httptest.NewRequest(http.MethodGet, presigned.DownloadURL, nil)
	pubRec := h.do(pubReq)
	if pubRec.Code != http.StatusOK || !bytes.Equal(pubRec.Body.Bytes(), payload) {
		t.Fatalf("public full download mismatch (status=%d, len=%d)", pubRec.Code, pubRec.Body.Len())
	}
	if pubRec.Header().Get("Content-Disposition") != `attachment; filename="video.mp4"` {
		t.Fatalf("Content-Disposition = %q, want attachment; filename=\"video.mp4\"", pubRec.Header().Get("Content-Disposition"))
	}

	// Public download with HTTP Range crossing chunk 0->1 boundary
	pubRangeReq := httptest.NewRequest(http.MethodGet, presigned.DownloadURL, nil)
	pubRangeReq.Header.Set("Range", "bytes=4194300-4194310")
	pubRangeRec := h.do(pubRangeReq)
	if pubRangeRec.Code != http.StatusPartialContent || !bytes.Equal(pubRangeRec.Body.Bytes(), payload[4194300:4194311]) {
		t.Fatalf("public range download mismatch (status=%d)", pubRangeRec.Code)
	}

	// Cross-file token reuse rejected with 401
	_, tokStr, _ := strings.Cut(presigned.DownloadURL, "token=")
	crossReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/download?token=%s", emptyFile.ID, tokStr), nil)
	crossRec := h.do(crossReq)
	if crossRec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-file token reuse: expected 401, got %d", crossRec.Code)
	}

	// Expired token rejected with 401
	signer, _ := auth.NewDownloadTokenSigner(h.masterKey)
	defer signer.Close()
	expiredTok, err := signer.Sign(uploaded.ID, clientID, time.Now().UTC().Add(-10*time.Second), "inline")
	if err != nil {
		t.Fatalf("sign expired token: %v", err)
	}
	expReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/download?token=%s", uploaded.ID, expiredTok), nil)
	expRec := h.do(expReq)
	if expRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token: expected 401, got %d", expRec.Code)
	}
}
