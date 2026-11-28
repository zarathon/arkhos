package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

type memAuditStore struct {
	mu      sync.Mutex
	entries map[string][]*domain.AuditLog
}

func newMemAuditStore() *memAuditStore {
	return &memAuditStore{
		entries: make(map[string][]*domain.AuditLog),
	}
}

func (m *memAuditStore) Append(_ context.Context, entry *domain.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	chain := m.entries[entry.ChainKey]
	prevHash := domain.GenesisPrevHash
	var lastSeq int64
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		lastSeq = last.SeqNum
		prevHash = last.EntryHash
	}

	if entry.ID == uuid.Nil {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		entry.ID = id
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now()
	}
	entry.CreatedAt = entry.CreatedAt.UTC().Truncate(time.Microsecond)
	if entry.Payload == nil {
		entry.Payload = map[string]any{}
	}
	entry.SeqNum = lastSeq + 1
	entry.PrevHash = prevHash

	hash, err := domain.ComputeAuditEntryHash(
		entry.PrevHash,
		entry.ChainKey,
		entry.SeqNum,
		entry.CreatedAt,
		entry.Actor,
		entry.Action,
		entry.ResourceID,
		entry.Payload,
	)
	if err != nil {
		return err
	}
	entry.EntryHash = hash

	cp := *entry
	payloadCopy := make(map[string]any, len(entry.Payload))
	for k, v := range entry.Payload {
		payloadCopy[k] = v
	}
	cp.Payload = payloadCopy
	m.entries[entry.ChainKey] = append(chain, &cp)
	return nil
}

func (m *memAuditStore) ListByChain(_ context.Context, chainKey string, limit int) ([]*domain.AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	chain := m.entries[chainKey]
	if limit <= 0 {
		limit = 100
	}
	out := make([]*domain.AuditLog, 0, len(chain))
	for i := len(chain) - 1; i >= 0 && len(out) < limit; i-- {
		cp := *chain[i]
		out = append(out, &cp)
	}
	return out, nil
}

func (m *memAuditStore) VerifyChain(_ context.Context, chainKey string) (domain.AuditVerifyResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	chain := m.entries[chainKey]
	copied := make([]*domain.AuditLog, len(chain))
	for i, e := range chain {
		cp := *e
		copied[i] = &cp
	}
	return domain.VerifyAuditChain(chainKey, copied), nil
}

type stubPinger struct {
	err error
}

func (p stubPinger) Ping(_ context.Context) error {
	return p.err
}

func TestHealthAndReadinessEndpoints(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	store := newInMemoryStore()
	masterKey := bytes.Repeat([]byte{0x11}, 32)
	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	defer kmsProv.Close()

	factory := storage.NewFactory(t.TempDir())
	adminSvc := service.NewAdminService(store, &apiKeyStoreAdapter{store: store}, kmsProv, factory)
	fileSvc := service.NewFileService(&fileStoreAdapter{store: store}, kmsProv, factory)

	routerOK := api.NewRouter(
		auth.NewAdminAuthenticator("adm-token"),
		auth.NewAPIKeyAuthenticator(store),
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger),
		logger,
		api.WithHealthHandler(api.NewHealthHandler(stubPinger{err: nil}, logger)),
	)

	rec := httptest.NewRecorder()
	routerOK.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}
	var healthBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode /healthz JSON: %v", err)
	}
	if healthBody["status"] != "ok" {
		t.Fatalf("GET /healthz status field = %q, want ok", healthBody["status"])
	}

	rec = httptest.NewRecorder()
	routerOK.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz (healthy) status = %d, want 200", rec.Code)
	}
	var readyBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &readyBody); err != nil {
		t.Fatalf("decode /readyz JSON: %v", err)
	}
	if readyBody["status"] != "ready" {
		t.Fatalf("GET /readyz status field = %q, want ready", readyBody["status"])
	}

	routerDown := api.NewRouter(
		auth.NewAdminAuthenticator("adm-token"),
		auth.NewAPIKeyAuthenticator(store),
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger),
		logger,
		api.WithHealthHandler(api.NewHealthHandler(stubPinger{err: errors.New("connection refused")}, logger)),
	)
	rec = httptest.NewRecorder()
	routerDown.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz (unhealthy) status = %d, want 503", rec.Code)
	}
}

func TestAuditEndpointsAndServiceHooksEndToEnd(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	store := newInMemoryStore()
	auditStore := newMemAuditStore()

	masterKey := bytes.Repeat([]byte{0x22}, 32)
	kmsProv, err := kms.NewInternalMasterProvider(masterKey)
	if err != nil {
		t.Fatalf("NewInternalMasterProvider: %v", err)
	}
	defer kmsProv.Close()

	factory := storage.NewFactory(t.TempDir())
	adminSvc := service.NewAdminService(store, &apiKeyStoreAdapter{store: store}, kmsProv, factory).
		WithAuditRecorder(auditStore)
	fileSvc := service.NewFileService(&fileStoreAdapter{store: store}, kmsProv, factory).
		WithAuditRecorder(auditStore)

	const adminTok = "audit-admin-secret"
	router := api.NewRouter(
		auth.NewAdminAuthenticator(adminTok),
		auth.NewAPIKeyAuthenticator(store),
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger),
		logger,
		api.WithAuditHandler(api.NewAuditHandler(auditStore, logger)),
	)

	// 1. Create client -> records CLIENT_CREATED on SYSTEM and client chain.
	createClientReq := httptest.NewRequest(http.MethodPost, "/v1/admin/clients", bytes.NewBufferString(`{
		"slug": "audit-acme",
		"name": "Audit Acme Corp",
		"cloud_provider": "LOCAL_DISK",
		"bucket_name": "audit-acme-bucket",
		"ensure_bucket": true
	}`))
	createClientReq.Header.Set("Authorization", "Bearer "+adminTok)
	createClientReq.Header.Set("Content-Type", "application/json")
	createClientReq.Header.Set("X-Forwarded-For", "203.0.113.10")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, createClientReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/admin/clients status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var createdClient domain.Client
	if err := json.Unmarshal(rec.Body.Bytes(), &createdClient); err != nil {
		t.Fatalf("decode client: %v", err)
	}

	// 2. Issue API key with audit:read + files:read + files:write, and a write-only key.
	issueKey := func(name string, scopes []string) string {
		payload, _ := json.Marshal(map[string]any{
			"name":                  name,
			"scopes":                scopes,
			"allowed_path_prefixes": []string{"*"},
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/admin/clients/"+createdClient.ID.String()+"/api-keys", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusCreated {
			t.Fatalf("POST api-keys status = %d, body=%s", w.Code, w.Body.String())
		}
		var out struct {
			APIKey string `json:"api_key"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode api key: %v", err)
		}
		return out.APIKey
	}

	fullKey := issueKey("full-key", []string{domain.ScopeFilesWrite, domain.ScopeFilesRead, domain.ScopeAuditRead})
	writeOnlyKey := issueKey("write-only", []string{domain.ScopeFilesWrite})

	// 3. Upload file -> records FILE_UPLOADED.
	uploadReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewBufferString("audit test content"))
	uploadReq.Header.Set("Authorization", "ApiKey "+fullKey)
	uploadReq.Header.Set("X-Logical-Path", "compliance/2026/report.txt")
	uploadReq.Header.Set("X-Real-IP", "198.51.100.42")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, uploadReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/files/upload status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var uploadedFile domain.File
	if err := json.Unmarshal(rec.Body.Bytes(), &uploadedFile); err != nil {
		t.Fatalf("decode uploaded file: %v", err)
	}

	// 4. Download file -> records FILE_DOWNLOADED.
	dlReq := httptest.NewRequest(http.MethodGet, "/v1/files/"+uploadedFile.ID.String()+"/content", nil)
	dlReq.Header.Set("Authorization", "ApiKey "+fullKey)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, dlReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/files/{id}/content status = %d, body=%s", rec.Code, rec.Body.String())
	}

	// 5. Write-only key is forbidden from reading audit logs.
	forbiddenReq := httptest.NewRequest(http.MethodGet, "/v1/audit-logs?verify=true", nil)
	forbiddenReq.Header.Set("Authorization", "ApiKey "+writeOnlyKey)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, forbiddenReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /v1/audit-logs (write-only) status = %d, want 403", rec.Code)
	}

	// 6. Client GET /v1/audit-logs?limit=100&verify=true verifies all 5 client events:
	// CLIENT_CREATED, API_KEY_CREATED (x2), FILE_UPLOADED, FILE_DOWNLOADED.
	clientAuditReq := httptest.NewRequest(http.MethodGet, "/v1/audit-logs?limit=100&verify=true", nil)
	clientAuditReq.Header.Set("Authorization", "ApiKey "+fullKey)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, clientAuditReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit-logs status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var clientAuditResp api.AuditLogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &clientAuditResp); err != nil {
		t.Fatalf("decode client audit response: %v", err)
	}
	if clientAuditResp.ChainKey != createdClient.ID.String() {
		t.Fatalf("chain_key = %q, want %q", clientAuditResp.ChainKey, createdClient.ID.String())
	}
	if len(clientAuditResp.Items) != 5 {
		t.Fatalf("expected 5 client audit entries, got %d", len(clientAuditResp.Items))
	}
	if clientAuditResp.Verification == nil || !clientAuditResp.Verification.IntegrityValid || clientAuditResp.Verification.TotalEntries != 5 {
		t.Fatalf("unexpected verification result: %+v", clientAuditResp.Verification)
	}
	// Ensure plaintext API key secret never leaked into any audit payload.
	if bytes.Contains(rec.Body.Bytes(), []byte(fullKey)) || bytes.Contains(rec.Body.Bytes(), []byte(writeOnlyKey)) {
		t.Fatalf("audit response leaked plaintext API key secret")
	}

	// 7. Admin GET /v1/admin/audit-logs?verify=true defaults to SYSTEM chain.
	adminSysReq := httptest.NewRequest(http.MethodGet, "/v1/admin/audit-logs?verify=true", nil)
	adminSysReq.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, adminSysReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/admin/audit-logs status = %d, body=%s", rec.Code, rec.Body.String())
	}
	var sysResp api.AuditLogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &sysResp); err != nil {
		t.Fatalf("decode admin audit response: %v", err)
	}
	if sysResp.ChainKey != domain.SystemChainKey || len(sysResp.Items) != 1 || sysResp.Items[0].Action != domain.AuditActionClientCreated {
		t.Fatalf("unexpected SYSTEM audit response: %+v", sysResp)
	}
	if sysResp.Verification == nil || !sysResp.Verification.IntegrityValid {
		t.Fatalf("expected valid SYSTEM verification, got %+v", sysResp.Verification)
	}

	// 8. Tamper entry #4 in client chain and verify admin endpoint reports integrity_valid=false at seq_num=4.
	auditStore.mu.Lock()
	auditStore.entries[createdClient.ID.String()][3].Payload["logical_path"] = "compliance/2026/TAMPERED.txt"
	auditStore.mu.Unlock()

	adminTamperReq := httptest.NewRequest(http.MethodGet, "/v1/admin/audit-logs?chain_key="+createdClient.ID.String()+"&verify=true", nil)
	adminTamperReq.Header.Set("Authorization", "Bearer "+adminTok)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, adminTamperReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/admin/audit-logs (tampered) status = %d", rec.Code)
	}
	var tamperedResp api.AuditLogsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tamperedResp); err != nil {
		t.Fatalf("decode tampered response: %v", err)
	}
	if tamperedResp.Verification == nil || tamperedResp.Verification.IntegrityValid {
		t.Fatalf("expected integrity_valid=false after tampering, got %+v", tamperedResp.Verification)
	}
	if tamperedResp.Verification.BrokenAtSeqNum == nil || *tamperedResp.Verification.BrokenAtSeqNum != 4 {
		t.Fatalf("BrokenAtSeqNum = %v, want 4", tamperedResp.Verification.BrokenAtSeqNum)
	}
}
