package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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
	"github.com/zarathon/arkhos/internal/worker"
)

type j4MemoryStore struct {
	mu       sync.Mutex
	clients  map[uuid.UUID]*domain.Client
	slugs    map[string]uuid.UUID
	apiKeys  map[string]*domain.APIKey
	files    map[uuid.UUID]*domain.File
	policies map[uuid.UUID]map[string]*domain.PathPolicy
}

func newJ4MemoryStore() *j4MemoryStore {
	return &j4MemoryStore{
		clients:  make(map[uuid.UUID]*domain.Client),
		slugs:    make(map[string]uuid.UUID),
		apiKeys:  make(map[string]*domain.APIKey),
		files:    make(map[uuid.UUID]*domain.File),
		policies: make(map[uuid.UUID]map[string]*domain.PathPolicy),
	}
}

// ClientStore & auth.ClientLookup
func (m *j4MemoryStore) Create(_ context.Context, c *domain.Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.slugs[c.Slug]; exists {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	cp := *c
	m.clients[c.ID] = &cp
	m.slugs[c.Slug] = c.ID
	return nil
}

func (m *j4MemoryStore) GetByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (m *j4MemoryStore) GetBySlug(_ context.Context, slug string) (*domain.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.slugs[slug]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *m.clients[id]
	return &cp, nil
}

// APIKeyLookup
func (m *j4MemoryStore) GetByHashWithClient(_ context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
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
	kcp, ccp := *k, *c
	return &kcp, &ccp, nil
}

type j4APIKeyStore struct{ *j4MemoryStore }

func (a j4APIKeyStore) Create(_ context.Context, key *domain.APIKey) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	key.CreatedAt = time.Now().UTC()
	cp := *key
	a.apiKeys[key.KeyHash] = &cp
	return nil
}

type j4PolicyStore struct{ *j4MemoryStore }

func (p j4PolicyStore) Upsert(_ context.Context, policy *domain.PathPolicy) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.policies[policy.ClientID] == nil {
		p.policies[policy.ClientID] = make(map[string]*domain.PathPolicy)
	}
	if existing, ok := p.policies[policy.ClientID][policy.PathPrefix]; ok {
		policy.ID = existing.ID
		policy.CreatedAt = existing.CreatedAt
	} else {
		policy.CreatedAt = time.Now().UTC()
	}
	cp := *policy
	p.policies[policy.ClientID][policy.PathPrefix] = &cp
	return nil
}

func (p j4PolicyStore) ListByClient(_ context.Context, clientID uuid.UUID) ([]*domain.PathPolicy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	byPrefix := p.policies[clientID]
	out := make([]*domain.PathPolicy, 0, len(byPrefix))
	for _, pol := range byPrefix {
		cp := *pol
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].PathPrefix < out[j].PathPrefix
	})
	return out, nil
}

type j4FileStore struct{ *j4MemoryStore }

func (f j4FileStore) ExistsByClientAndPath(_ context.Context, clientID uuid.UUID, logicalPath string, version int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rec := range f.files {
		if rec.ClientID == clientID && rec.LogicalPath == logicalPath && rec.Version == version {
			return true, nil
		}
	}
	return false, nil
}

func (f j4FileStore) NextVersion(_ context.Context, clientID uuid.UUID, logicalPath string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	maxVer := 0
	for _, rec := range f.files {
		if rec.ClientID == clientID && rec.LogicalPath == logicalPath && rec.Version > maxVer {
			maxVer = rec.Version
		}
	}
	return maxVer + 1, nil
}

func (f j4FileStore) Create(_ context.Context, file *domain.File) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	file.CreatedAt = time.Now().UTC()
	cp := *file
	f.files[file.ID] = &cp
	return nil
}

func (f j4FileStore) GetByID(_ context.Context, id uuid.UUID) (*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := *rec
	return &cp, nil
}

func (f j4FileStore) ListByPrefix(_ context.Context, clientID uuid.UUID, _ string, _ bool, _ map[string]string, _ int, _ string) ([]*domain.File, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.File
	for _, rec := range f.files {
		if rec.ClientID == clientID && rec.Status == domain.FileStatusSealed {
			cp := *rec
			out = append(out, &cp)
		}
	}
	return out, "", nil
}

func (f j4FileStore) UpdateStatusAndETag(_ context.Context, id uuid.UUID, status domain.FileStatus, cloudETag string, sealedAt *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	rec.Status = status
	if cloudETag != "" {
		rec.CloudETag = cloudETag
	}
	if sealedAt != nil {
		t := *sealedAt
		rec.SealedAt = &t
	}
	return nil
}

func (f j4FileStore) SoftDelete(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := deletedAt.UTC()
	rec.Status = domain.FileStatusDeleted
	rec.DeletedAt = &t
	return nil
}

func (f j4FileStore) Shred(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := deletedAt.UTC()
	rec.EncryptedDEK = nil
	rec.NoncePrefix = nil
	rec.Status = domain.FileStatusShredded
	rec.DeletedAt = &t
	return nil
}

func (f j4FileStore) ExpireFile(_ context.Context, id uuid.UUID, deletedAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := deletedAt.UTC()
	rec.EncryptedDEK = nil
	rec.NoncePrefix = nil
	rec.Status = domain.FileStatusExpired
	rec.DeletedAt = &t
	return nil
}

func (f j4FileStore) ListExpiredPendingUploads(_ context.Context, _ time.Time, _ int) ([]*domain.File, error) {
	return nil, nil
}

func (f j4FileStore) ListExpiredSealedFiles(_ context.Context, now time.Time, limit int) ([]*domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.File
	for _, rec := range f.files {
		if rec.Status == domain.FileStatusSealed &&
			rec.ExpiresAt != nil && rec.ExpiresAt.Before(now) &&
			(rec.RetainUntil == nil || !rec.RetainUntil.After(now)) {
			cp := *rec
			out = append(out, &cp)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f j4FileStore) SumClientStoredBytes(_ context.Context, clientID uuid.UUID) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var sum int64
	for _, rec := range f.files {
		if rec.ClientID == clientID && (rec.Status == domain.FileStatusSealed || rec.Status == domain.FileStatusPendingUpload) {
			sum += rec.SizeStoredBytes
		}
	}
	return sum, nil
}

func signTestJWT(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestJourney4_Governance_PathPolicies_WORM_Shredding_JWT_And_Expiration(t *testing.T) {
	t.Parallel()

	currentTime := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}
	advanceTime := func(d time.Duration) {
		timeMu.Lock()
		defer timeMu.Unlock()
		currentTime = currentTime.Add(d)
	}

	masterKey := bytes.Repeat([]byte{0x77}, 32)
	const adminTok = "j4-admin-token"
	const jwtSecret = "j4-client-hmac-secret-256"

	localDir := t.TempDir()
	store := newJ4MemoryStore()
	fileStore := j4FileStore{store}
	policyStore := j4PolicyStore{store}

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

	factory := storage.NewFactory(localDir)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	adminSvc := service.NewAdminService(store, j4APIKeyStore{store}, kmsProv, factory).
		WithPolicyStore(policyStore)
	presignSvc := service.NewPresignService(fileStore, store, kmsProv, factory).
		WithPolicyStore(policyStore)
	presignSvc.SetClock(nowFn)
	fileSvc := service.NewFileService(fileStore, kmsProv, factory).
		WithDownloadAuth(store, tokenSigner).
		WithPolicyStore(policyStore)
	fileSvc.SetClock(nowFn)

	reconciler := worker.NewReconciler(fileStore, presignSvc, time.Minute, 100, logger).
		WithExpiration(fileStore, fileSvc)
	reconciler.SetClock(nowFn)

	adminAuth := auth.NewAdminAuthenticator(adminTok)
	apiKeyAuth := auth.NewAPIKeyAuthenticator(store)
	jwtAuth := auth.NewJWTAuthenticator(store)
	jwtAuth.SetClock(nowFn)
	dualAuth := auth.NewDualAuthenticator(apiKeyAuth, jwtAuth)

	router := api.NewRouter(
		adminAuth,
		dualAuth,
		api.NewAdminHandler(adminSvc, logger),
		api.NewFileHandler(fileSvc, logger, presignSvc),
		logger,
	)

	doReq := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Onboard client with JWTConfig and StorageQuotaBytes.
	quota := int64(2048)
	cBody, _ := json.Marshal(map[string]any{
		"slug":                "corp-gov",
		"name":                "Corp Governance",
		"cloud_provider":      "LOCAL_DISK",
		"bucket_name":         "bkt-corp-gov",
		"ensure_bucket":       true,
		"storage_quota_bytes": quota,
		"jwt_config": map[string]any{
			"issuer":         "https://idp.corp-gov.test",
			"audience":       "arkhos",
			"secret":         jwtSecret,
			"allowed_scopes": []string{"files:read", "files:write", "files:delete"},
		},
	})
	cReq := httptest.NewRequest(http.MethodPost, "/v1/admin/clients", bytes.NewReader(cBody))
	cReq.Header.Set("Authorization", "Bearer "+adminTok)
	cRec := doReq(cReq)
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create client status=%d body=%s", cRec.Code, cRec.Body.String())
	}
	var client domain.Client
	_ = json.Unmarshal(cRec.Body.Bytes(), &client)

	// 2. Configure two overlapping path policies: financeiro/ and financeiro/critico/ (Longest-Prefix Match).
	upsertPolicy := func(payload map[string]any) domain.PathPolicy {
		t.Helper()
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/v1/admin/clients/%s/path-policies", client.ID), bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+adminTok)
		rec := doReq(req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("upsert policy status=%d body=%s", rec.Code, rec.Body.String())
		}
		var pol domain.PathPolicy
		_ = json.Unmarshal(rec.Body.Bytes(), &pol)
		return pol
	}

	upsertPolicy(map[string]any{
		"path_prefix":         "financeiro/",
		"max_file_size_bytes": 1000,
		"default_ttl_seconds": 3600,
	})
	upsertPolicy(map[string]any{
		"path_prefix":         "financeiro/critico/",
		"upload_mode":         "STREAM_ENVELOPE",
		"max_file_size_bytes": 500,
		"allowed_mime_types":  []string{"application/pdf"},
		"retention_days":      30,
		"default_ttl_seconds": 60,
	})

	// List policies via GET /v1/admin/clients/{id}/path-policies.
	listPolReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/admin/clients/%s/path-policies", client.ID), nil)
	listPolReq.Header.Set("Authorization", "Bearer "+adminTok)
	listPolRec := doReq(listPolReq)
	if listPolRec.Code != http.StatusOK {
		t.Fatalf("list policies status=%d", listPolRec.Code)
	}
	var polList struct {
		Items []*domain.PathPolicy `json:"items"`
	}
	_ = json.Unmarshal(listPolRec.Body.Bytes(), &polList)
	if len(polList.Items) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(polList.Items))
	}

	// Build a valid Bearer JWT for the tenant.
	jwtTok := signTestJWT(t, jwtSecret, map[string]any{
		"client_id": client.ID.String(),
		"sub":       "cfo-alice",
		"iss":       "https://idp.corp-gov.test",
		"aud":       "arkhos",
		"exp":       nowFn().Add(2 * time.Hour).Unix(),
		"scope":     "files:read files:write files:delete",
	})

	// 3. Reject fake PDF (plain text bytes renamed to .pdf) under financeiro/critico/ via Magic Bytes detection.
	fakePDFReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader([]byte("this is plain text, not a PDF")))
	fakePDFReq.Header.Set("Authorization", "Bearer "+jwtTok)
	fakePDFReq.Header.Set("X-Logical-Path", "financeiro/critico/2026/fake.pdf")
	fakePDFRec := doReq(fakePDFReq)
	if fakePDFRec.Code != http.StatusBadRequest {
		t.Fatalf("fake PDF upload status=%d, want 400 (body=%s)", fakePDFRec.Code, fakePDFRec.Body.String())
	}

	// 4. Reject oversized PDF (> 500 bytes) under financeiro/critico/.
	bigPDF := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("A"), 600)...)
	bigPDFReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader(bigPDF))
	bigPDFReq.Header.Set("Authorization", "Bearer "+jwtTok)
	bigPDFReq.Header.Set("X-Logical-Path", "financeiro/critico/2026/too-big.pdf")
	bigPDFRec := doReq(bigPDFReq)
	if bigPDFRec.Code != http.StatusBadRequest {
		t.Fatalf("oversized PDF upload status=%d, want 400 (body=%s)", bigPDFRec.Code, bigPDFRec.Body.String())
	}

	// 5. Upload valid PDF under financeiro/critico/ -> gets WORM retain_until (+30d) and expires_at (+60s).
	validPDF := []byte("%PDF-1.7\n%signed-contract-payload")
	wormReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader(validPDF))
	wormReq.Header.Set("Authorization", "Bearer "+jwtTok)
	wormReq.Header.Set("X-Logical-Path", "financeiro/critico/2026/contrato.pdf")
	wormRec := doReq(wormReq)
	if wormRec.Code != http.StatusCreated {
		t.Fatalf("valid PDF upload status=%d body=%s", wormRec.Code, wormRec.Body.String())
	}
	var wormFile domain.File
	_ = json.Unmarshal(wormRec.Body.Bytes(), &wormFile)
	if wormFile.RetainUntil == nil || wormFile.ExpiresAt == nil {
		t.Fatalf("expected policy retain_until and expires_at to be populated: %+v", wormFile)
	}

	// 6. Attempt soft-delete and shred on WORM-locked file -> 423 Locked!
	for _, urlPath := range []string{
		fmt.Sprintf("/v1/files/%s", wormFile.ID),
		fmt.Sprintf("/v1/files/%s?shred=true", wormFile.ID),
	} {
		delReq := httptest.NewRequest(http.MethodDelete, urlPath, nil)
		delReq.Header.Set("Authorization", "Bearer "+jwtTok)
		delRec := doReq(delReq)
		if delRec.Code != http.StatusLocked {
			t.Fatalf("DELETE %s on WORM file status=%d, want 423 Locked (body=%s)", urlPath, delRec.Code, delRec.Body.String())
		}
	}

	// 7. Upload a non-WORM file under financeiro/ (TTL 3600s) and test Soft-Delete vs Crypto-Shredding.
	softReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader([]byte("draft invoice 1")))
	softReq.Header.Set("Authorization", "Bearer "+jwtTok)
	softReq.Header.Set("X-Logical-Path", "financeiro/2026/draft.txt")
	softRec := doReq(softReq)
	if softRec.Code != http.StatusCreated {
		t.Fatalf("upload draft status=%d body=%s", softRec.Code, softRec.Body.String())
	}
	var softFile domain.File
	_ = json.Unmarshal(softRec.Body.Bytes(), &softFile)

	// Soft-delete (shred=false)
	delSoftReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/files/%s", softFile.ID), nil)
	delSoftReq.Header.Set("Authorization", "Bearer "+jwtTok)
	delSoftRec := doReq(delSoftReq)
	if delSoftRec.Code != http.StatusOK {
		t.Fatalf("soft-delete status=%d body=%s", delSoftRec.Code, delSoftRec.Body.String())
	}
	var deletedFile domain.File
	_ = json.Unmarshal(delSoftRec.Body.Bytes(), &deletedFile)
	if deletedFile.Status != domain.FileStatusDeleted || deletedFile.DeletedAt == nil {
		t.Fatalf("expected DELETED status and deleted_at, got %+v", deletedFile)
	}

	// Download of DELETED file must fail (409 Conflict).
	dlDeletedReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/v1/files/%s/content", softFile.ID), nil)
	dlDeletedReq.Header.Set("Authorization", "Bearer "+jwtTok)
	if dlDeletedRec := doReq(dlDeletedReq); dlDeletedRec.Code != http.StatusConflict {
		t.Fatalf("download deleted file status=%d, want 409", dlDeletedRec.Code)
	}

	// Upload a file to crypto-shred (shred=true).
	shredUploadReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader([]byte("pii-customer-data")))
	shredUploadReq.Header.Set("Authorization", "Bearer "+jwtTok)
	shredUploadReq.Header.Set("X-Logical-Path", "rh/pii.txt")
	shredUploadRec := doReq(shredUploadReq)
	if shredUploadRec.Code != http.StatusCreated {
		t.Fatalf("upload pii status=%d body=%s", shredUploadRec.Code, shredUploadRec.Body.String())
	}
	var shredFile domain.File
	_ = json.Unmarshal(shredUploadRec.Body.Bytes(), &shredFile)

	// Verify physical file exists on local disk before shredding.
	physicalPath := filepath.Join(localDir, client.BucketName, shredFile.StorageObjectKey)
	if _, err := os.Stat(physicalPath); err != nil {
		t.Fatalf("expected physical object to exist before shred: %v", err)
	}

	delShredReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/v1/files/%s?shred=true", shredFile.ID), nil)
	delShredReq.Header.Set("Authorization", "Bearer "+jwtTok)
	delShredRec := doReq(delShredReq)
	if delShredRec.Code != http.StatusOK {
		t.Fatalf("crypto-shred status=%d body=%s", delShredRec.Code, delShredRec.Body.String())
	}
	var shredded domain.File
	_ = json.Unmarshal(delShredRec.Body.Bytes(), &shredded)
	if shredded.Status != domain.FileStatusShredded || shredded.DeletedAt == nil {
		t.Fatalf("expected SHREDDED status, got %+v", shredded)
	}

	// Verify DB record has nil encrypted_dek and nil nonce_prefix, and physical file is removed.
	storedShred, _ := fileStore.GetByID(context.Background(), shredFile.ID)
	if storedShred.EncryptedDEK != nil || storedShred.NoncePrefix != nil {
		t.Fatalf("expected nil encrypted_dek and nonce_prefix after shred")
	}
	if _, err := os.Stat(physicalPath); !os.IsNotExist(err) {
		t.Fatalf("expected physical object to be deleted after shred, stat err=%v", err)
	}

	// 8. Quota enforcement: upload a 3000-byte file exceeding client's 2048-byte storage_quota_bytes -> 403 Forbidden.
	quotaReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader(bytes.Repeat([]byte("Q"), 2500)))
	quotaReq.Header.Set("Authorization", "Bearer "+jwtTok)
	quotaReq.Header.Set("X-Logical-Path", "rh/quota-overflow.bin")
	if quotaRec := doReq(quotaReq); quotaRec.Code != http.StatusForbidden {
		t.Fatalf("quota overflow status=%d, want 403 Forbidden (body=%s)", quotaRec.Code, quotaRec.Body.String())
	}

	// 9. Worker auto-expiration: upload an expiring file under financeiro/ (TTL 3600s, no WORM).
	expUploadReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader([]byte("ephemeral-ledger")))
	expUploadReq.Header.Set("Authorization", "Bearer "+jwtTok)
	expUploadReq.Header.Set("X-Logical-Path", "financeiro/2026/ephemeral.txt")
	expUploadRec := doReq(expUploadReq)
	if expUploadRec.Code != http.StatusCreated {
		t.Fatalf("upload ephemeral status=%d body=%s", expUploadRec.Code, expUploadRec.Body.String())
	}
	var expFile domain.File
	_ = json.Unmarshal(expUploadRec.Body.Bytes(), &expFile)
	expPhysicalPath := filepath.Join(localDir, client.BucketName, expFile.StorageObjectKey)

	// Advance clock by 2 hours: past both expFile.ExpiresAt (+1h) and wormFile.ExpiresAt (+60s),
	// but still well before wormFile.RetainUntil (+30d).
	advanceTime(2 * time.Hour)

	processed, err := reconciler.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("reconciler.RunOnce: %v", err)
	}
	if processed != 1 {
		t.Fatalf("reconciler processed = %d, want 1 (only non-WORM expired file)", processed)
	}

	gotExp, _ := fileStore.GetByID(context.Background(), expFile.ID)
	if gotExp.Status != domain.FileStatusExpired || gotExp.EncryptedDEK != nil || gotExp.NoncePrefix != nil {
		t.Fatalf("expected expFile to be EXPIRED with zeroed key material, got %+v", gotExp)
	}
	if _, err := os.Stat(expPhysicalPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired physical object to be removed, stat err=%v", err)
	}

	gotWorm, _ := fileStore.GetByID(context.Background(), wormFile.ID)
	if gotWorm.Status != domain.FileStatusSealed {
		t.Fatalf("WORM-locked file must remain SEALED during auto-expiration, got %s", gotWorm.Status)
	}

	// 10. Original 2h JWT is now expired after advancing clock by 2h -> 401 Unauthorized.
	expJWTReq := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	expJWTReq.Header.Set("Authorization", "Bearer "+jwtTok)
	if expJWTRec := doReq(expJWTReq); expJWTRec.Code != http.StatusUnauthorized {
		t.Fatalf("expired JWT status=%d, want 401", expJWTRec.Code)
	}

	// 11. Fresh JWT + X-Retain-Days header extends WORM retention beyond policy retention.
	freshJWT := signTestJWT(t, jwtSecret, map[string]any{
		"client_id": client.ID.String(),
		"sub":       "cfo-alice",
		"iss":       "https://idp.corp-gov.test",
		"aud":       "arkhos",
		"exp":       nowFn().Add(2 * time.Hour).Unix(),
		"scope":     "files:read files:write files:delete",
	})
	hdrWORMReq := httptest.NewRequest(http.MethodPost, "/v1/files/upload", bytes.NewReader([]byte("%PDF-1.7\nhdr-worm")))
	hdrWORMReq.Header.Set("Authorization", "Bearer "+freshJWT)
	hdrWORMReq.Header.Set("X-Logical-Path", "financeiro/critico/2026/long-hold.pdf")
	hdrWORMReq.Header.Set("X-Retain-Days", "90")
	hdrWORMRec := doReq(hdrWORMReq)
	if hdrWORMRec.Code != http.StatusCreated {
		t.Fatalf("X-Retain-Days upload status=%d body=%s", hdrWORMRec.Code, hdrWORMRec.Body.String())
	}
	var hdrWORMFile domain.File
	_ = json.Unmarshal(hdrWORMRec.Body.Bytes(), &hdrWORMFile)
	wantMinRetain := nowFn().AddDate(0, 0, 89)
	if hdrWORMFile.RetainUntil == nil || !hdrWORMFile.RetainUntil.After(wantMinRetain) {
		t.Fatalf("expected RetainUntil ~90 days out, got %v", hdrWORMFile.RetainUntil)
	}
}
