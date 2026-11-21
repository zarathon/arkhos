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
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/api"
	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/service"
	"github.com/zarathon/arkhos/internal/storage"
)

type memRouterStore struct {
	mu      sync.Mutex
	clients map[uuid.UUID]*domain.Client
	slugs   map[string]uuid.UUID
	keys    map[string]*domain.APIKey
	files   map[uuid.UUID]*domain.File
}

func newMemRouterStore() *memRouterStore {
	return &memRouterStore{
		clients: make(map[uuid.UUID]*domain.Client),
		slugs:   make(map[string]uuid.UUID),
		keys:    make(map[string]*domain.APIKey),
		files:   make(map[uuid.UUID]*domain.File),
	}
}

func (m *memRouterStore) CreateClient(_ context.Context, c *domain.Client) error {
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
	c.CreatedAt = cp.CreatedAt
	c.UpdatedAt = cp.UpdatedAt
	return nil
}

func (m *memRouterStore) GetClientByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (m *memRouterStore) CreateAPIKey(_ context.Context, k *domain.APIKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *k
	cp.CreatedAt = time.Now().UTC()
	m.keys[k.KeyHash] = &cp
	k.CreatedAt = cp.CreatedAt
	return nil
}

func (m *memRouterStore) GetByHashWithClient(_ context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyHash]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	c, ok := m.clients[k.ClientID]
	if !ok {
		return nil, nil, domain.ErrNotFound
	}
	kcp := *k
	ccp := *c
	return &kcp, &ccp, nil
}

func (m *memRouterStore) ExistsByClientAndPath(_ context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.files {
		if f.ClientID == clientID && f.LogicalPath == logicalPath && f.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (m *memRouterStore) NextVersion(_ context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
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

func (m *memRouterStore) ListByPrefix(_ context.Context, _ uuid.UUID, _ string, _ bool, _ map[string]string, _ int, _ string) ([]*domain.File, string, error) {
	return nil, "", nil
}

func (m *memRouterStore) CreateFile(_ context.Context, f *domain.File) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *f
	cp.CreatedAt = time.Now().UTC()
	m.files[f.ID] = &cp
	f.CreatedAt = cp.CreatedAt
	return nil
}

func (m *memRouterStore) GetFileByID(_ context.Context, id uuid.UUID) (*domain.File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *f
	return &cp, nil
}

func (m *memRouterStore) UpdateStatusAndETag(_ context.Context, id uuid.UUID, status domain.FileStatus, cloudETag string, sealedAt *time.Time) error {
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

type clientRepoAdapter struct{ *memRouterStore }

func (a clientRepoAdapter) Create(ctx context.Context, c *domain.Client) error {
	return a.CreateClient(ctx, c)
}
func (a clientRepoAdapter) GetByID(ctx context.Context, id uuid.UUID) (*domain.Client, error) {
	return a.GetClientByID(ctx, id)
}

type apiKeyRepoAdapter struct{ *memRouterStore }

func (a apiKeyRepoAdapter) Create(ctx context.Context, k *domain.APIKey) error {
	return a.CreateAPIKey(ctx, k)
}

type fileRepoAdapter struct{ *memRouterStore }

func (a fileRepoAdapter) Create(ctx context.Context, f *domain.File) error {
	return a.CreateFile(ctx, f)
}
func (a fileRepoAdapter) GetByID(ctx context.Context, id uuid.UUID) (*domain.File, error) {
	return a.GetFileByID(ctx, id)
}

func TestHTTPPresignUploadConfirmAndContentMultiCloud(t *testing.T) {
	t.Parallel()

	var (
		cloudMu      sync.Mutex
		cloudObjects = make(map[string][]byte)
	)

	s3Mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudMu.Lock()
		defer cloudMu.Unlock()

		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			cloudObjects[r.URL.Path] = data
			w.Header().Set("ETag", `"s3-etag-ok"`)
			w.WriteHeader(http.StatusOK)

		case http.MethodHead:
			data, ok := cloudObjects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			w.Header().Set("ETag", `"s3-etag-ok"`)
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			data, ok := cloudObjects[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			w.Header().Set("ETag", `"s3-etag-ok"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)

		case http.MethodDelete:
			delete(cloudObjects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Mock.Close()

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	defer kmsProv.Close()

	store := newMemRouterStore()
	factory := storage.NewFactory(t.TempDir())
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	adminSvc := service.NewAdminService(clientRepoAdapter{store}, apiKeyRepoAdapter{store}, kmsProv, factory)
	fileSvc := service.NewFileService(fileRepoAdapter{store}, kmsProv, factory)
	presignSvc := service.NewPresignService(fileRepoAdapter{store}, clientRepoAdapter{store}, kmsProv, factory)

	adminAuth := auth.NewAdminAuthenticator("admin-secret-token")
	apiKeyAuth := auth.NewAPIKeyAuthenticator(store)

	router := api.NewRouter(
		adminAuth,
		apiKeyAuth,
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger, presignSvc),
		logger,
	)
	ts := httptest.NewServer(router)
	defer ts.Close()

	// 1. Onboard S3, GCS, and Azure clients via POST /v1/admin/clients
	onboard := func(slug, provider, bucket string, creds map[string]any) (string, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"slug":                slug,
			"name":                slug,
			"cloud_provider":      provider,
			"bucket_name":         bucket,
			"cloud_credentials":   creds,
			"default_upload_mode": "PRESIGNED_CLOUD",
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/clients", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin-secret-token")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /v1/admin/clients(%s): %v", provider, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /v1/admin/clients(%s) status=%d body=%s", provider, resp.StatusCode, raw)
		}
		var created struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&created)

		keyBody, _ := json.Marshal(map[string]any{
			"name":                  "key-" + slug,
			"scopes":                []string{"files:read", "files:write", "presign:upload"},
			"allowed_path_prefixes": []string{"*"},
		})
		kReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/clients/"+created.ID+"/api-keys", bytes.NewReader(keyBody))
		kReq.Header.Set("Authorization", "Bearer admin-secret-token")
		kResp, err := http.DefaultClient.Do(kReq)
		if err != nil {
			t.Fatalf("POST api-keys: %v", err)
		}
		defer kResp.Body.Close()
		var issued struct {
			APIKey string `json:"api_key"`
		}
		_ = json.NewDecoder(kResp.Body).Decode(&issued)
		return created.ID, issued.APIKey
	}

	_, s3Key := onboard("tenant-s3", "AWS_S3", "s3-bkt", map[string]any{
		"access_key_id":     "ak",
		"secret_access_key": "sk",
		"region":            "us-east-1",
		"endpoint_url":      s3Mock.URL,
		"use_path_style":    true,
	})
	_, gcsKey := onboard("tenant-gcs", "GCP_GCS", "gcs-bkt", map[string]any{
		"endpoint_url": "http://127.0.0.1:4443",
		"project_id":   "demo-gcp",
	})
	_, azKey := onboard("tenant-az", "AZURE_BLOB", "az-bkt", map[string]any{
		"endpoint_url": "http://127.0.0.1:10000",
	})

	// 2. Verify presign-upload on GCS and Azure (checking x-ms-blob-type: BlockBlob on Azure)
	for _, tc := range []struct {
		name            string
		apiKey          string
		wantAzureHeader bool
	}{
		{"gcs", gcsKey, false},
		{"azure", azKey, true},
	} {
		pBody, _ := json.Marshal(map[string]any{
			"logical_path": "invoices/2026/inv.pdf",
			"content_type": "application/pdf",
			"size_bytes":   128,
			"ttl_seconds":  300,
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/files/presign-upload", bytes.NewReader(pBody))
		req.Header.Set("Authorization", "ApiKey "+tc.apiKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("presign-upload(%s): %v", tc.name, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("presign-upload(%s) status=%d body=%s", tc.name, resp.StatusCode, raw)
		}
		var out service.PresignUploadResult
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if tc.wantAzureHeader && out.RequiredHeaders["x-ms-blob-type"] != "BlockBlob" {
			t.Fatalf("azure required_headers = %+v, want x-ms-blob-type=BlockBlob", out.RequiredHeaders)
		}
	}

	// 3. Full S3 Presigned Upload -> Direct PUT to presigned URL -> POST /confirm -> GET /content
	payload := []byte("%PDF-1.7 direct presigned cloud content")
	pBody, _ := json.Marshal(map[string]any{
		"logical_path": "contracts/signed.pdf",
		"content_type": "application/pdf",
		"size_bytes":   len(payload),
		"ttl_seconds":  300,
	})
	pReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/files/presign-upload", bytes.NewReader(pBody))
	pReq.Header.Set("Authorization", "ApiKey "+s3Key)
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatalf("presign-upload(s3): %v", err)
	}
	defer pResp.Body.Close()
	if pResp.StatusCode != http.StatusCreated {
		t.Fatalf("presign-upload(s3) status = %d", pResp.StatusCode)
	}
	var presigned service.PresignUploadResult
	_ = json.NewDecoder(pResp.Body).Decode(&presigned)

	// Upload directly to the presigned cloud URL
	putReq, _ := http.NewRequest(presigned.HTTPMethod, presigned.UploadURL, bytes.NewReader(payload))
	for k, v := range presigned.RequiredHeaders {
		putReq.Header.Set(k, v)
	}
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("direct PUT to presigned URL failed: status=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	// Confirm the upload via POST /v1/files/{id}/confirm
	cReq, _ := http.NewRequest(http.MethodPost, ts.URL+presigned.ConfirmURL, nil)
	cReq.Header.Set("Authorization", "ApiKey "+s3Key)
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatalf("confirm upload: %v", err)
	}
	defer cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(cResp.Body)
		t.Fatalf("confirm status = %d, want 200 (%s)", cResp.StatusCode, raw)
	}

	// Download content of SEALED PRESIGNED_CLOUD file via GET /v1/files/{id}/content
	dlReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/files/%s/content", ts.URL, presigned.FileID), nil)
	dlReq.Header.Set("Authorization", "ApiKey "+s3Key)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatalf("download content: %v", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d, want 200", dlResp.StatusCode)
	}
	gotBytes, _ := io.ReadAll(dlResp.Body)
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded content = %q, want %q", gotBytes, payload)
	}

	// 4. Size violation on /confirm returns 422 Unprocessable Entity and deletes object
	badBody, _ := json.Marshal(map[string]any{
		"logical_path": "contracts/bad-size.pdf",
		"content_type": "application/pdf",
		"size_bytes":   10,
		"ttl_seconds":  300,
	})
	badPReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/files/presign-upload", bytes.NewReader(badBody))
	badPReq.Header.Set("Authorization", "ApiKey "+s3Key)
	badPResp, _ := http.DefaultClient.Do(badPReq)
	var badPresigned service.PresignUploadResult
	_ = json.NewDecoder(badPResp.Body).Decode(&badPresigned)
	_ = badPResp.Body.Close()

	// Upload 50 bytes instead of 10 bytes
	badPutReq, _ := http.NewRequest(badPresigned.HTTPMethod, badPresigned.UploadURL, bytes.NewReader(bytes.Repeat([]byte("X"), 50)))
	badPutResp, _ := http.DefaultClient.Do(badPutReq)
	_ = badPutResp.Body.Close()

	badCReq, _ := http.NewRequest(http.MethodPost, ts.URL+badPresigned.ConfirmURL, nil)
	badCReq.Header.Set("Authorization", "ApiKey "+s3Key)
	badCResp, err := http.DefaultClient.Do(badCReq)
	if err != nil {
		t.Fatalf("confirm bad size: %v", err)
	}
	defer badCResp.Body.Close()
	if badCResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("confirm bad size status = %d, want 422", badCResp.StatusCode)
	}
}
