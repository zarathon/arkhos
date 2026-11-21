//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestT4_Scenario1_MultiTenantInvoicePDFPipeline(t *testing.T) {
	env := setupSharedTarget(t)

	acmeFin := createMinIOClient(t, env, "t4-s1-acme")
	betaHealth := createLocalClient(t, env, "t4-s1-beta")

	acmeWrite := issueAPIKey(t, env, acmeFin.ID, CreateAPIKeyRequest{
		Name:                "acme-ingest",
		Scopes:              []string{"files:write"},
		AllowedPathPrefixes: []string{"financeiro/2026/"},
	})
	acmeRead := issueAPIKey(t, env, acmeFin.ID, CreateAPIKeyRequest{
		Name:                "acme-reader",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"financeiro/2026/"},
	})

	betaWrite := issueAPIKey(t, env, betaHealth.ID, CreateAPIKeyRequest{
		Name:                "beta-ingest",
		Scopes:              []string{"files:write"},
		AllowedPathPrefixes: []string{"billing/"},
	})
	betaRead := issueAPIKey(t, env, betaHealth.ID, CreateAPIKeyRequest{
		Name:                "beta-reader",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"billing/"},
	})

	type invoiceSpec struct {
		tenantName string
		isS3       bool
		bucket     string
		writeKey   string
		readKey    string
		path       string
		invNum     string
		size       int
		amount     int
	}

	specs := []invoiceSpec{
		{"acme-fin", true, acmeFin.BucketName, acmeWrite.APIKey, acmeRead.APIKey, "financeiro/2026/11/nf-001.pdf", "NF-2026-001", 64 * 1024, 149900},
		{"acme-fin", true, acmeFin.BucketName, acmeWrite.APIKey, acmeRead.APIKey, "financeiro/2026/11/nf-002.pdf", "NF-2026-002", 180 * 1024, 299500},
		{"acme-fin", true, acmeFin.BucketName, acmeWrite.APIKey, acmeRead.APIKey, "financeiro/2026/12/nf-003.pdf", "NF-2026-003", 450 * 1024, 885000},
		{"beta-health", false, betaHealth.BucketName, betaWrite.APIKey, betaRead.APIKey, "billing/2026/11/inv-001.pdf", "BH-2026-001", 55 * 1024, 42000},
		{"beta-health", false, betaHealth.BucketName, betaWrite.APIKey, betaRead.APIKey, "billing/2026/11/inv-002.pdf", "BH-2026-002", 210 * 1024, 75000},
		{"beta-health", false, betaHealth.BucketName, betaWrite.APIKey, betaRead.APIKey, "billing/2026/12/inv-003.pdf", "BH-2026-003", 390 * 1024, 129000},
	}

	type uploadedInvoice struct {
		spec    invoiceSpec
		file    FileResponse
		payload []byte
		sha256  string
	}
	var uploaded []uploadedInvoice

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, sp := range specs {
		pdf := makePDFPayload(sp.invNum, sp.size)
		metaJSON := fmt.Sprintf(`{"invoice_number":%q,"amount_cents":%d,"currency":"BRL","issuer_tax_id":"12345678000199"}`, sp.invNum, sp.amount)
		f := uploadFile(t, env, sp.writeKey, sp.path, pdf, metaJSON)

		if f.MimeType != "application/pdf" {
			t.Fatalf("%s (%s): expected application/pdf, got %q", sp.tenantName, sp.path, f.MimeType)
		}
		if f.Version != 1 || f.Status != "SEALED" {
			t.Fatalf("%s (%s): expected version=1 status=SEALED, got v=%d status=%q", sp.tenantName, sp.path, f.Version, f.Status)
		}
		if f.CustomMetadata["invoice_number"] != sp.invNum {
			t.Fatalf("expected invoice_number %q in custom_metadata, got %#v", sp.invNum, f.CustomMetadata)
		}

		// Verify JSONB persisted in PostgreSQL.
		var dbMetaRaw []byte
		if err := env.DB.QueryRowScan(ctx, []any{&dbMetaRaw}, `SELECT custom_metadata FROM files WHERE id = $1`, f.ID); err != nil {
			t.Fatalf("DB custom_metadata query failed: %v", err)
		}
		var dbMeta map[string]any
		if err := json.Unmarshal(dbMetaRaw, &dbMeta); err != nil || dbMeta["invoice_number"] != sp.invNum {
			t.Fatalf("DB custom_metadata mismatch for %s: %s", f.ID, string(dbMetaRaw))
		}

		// Inspect raw ciphertext in storage to ensure zero plaintext %PDF- signature leaks.
		var rawStored []byte
		if sp.isS3 {
			rawStored = getMinIOObjectBytes(t, env.S3, sp.bucket, f.StorageObjectKey)
		} else {
			p := assertLocalObjectSize(t, env.LocalStorageDir, sp.bucket, f.StorageObjectKey, f.SizeStoredBytes)
			var err error
			rawStored, err = os.ReadFile(p)
			if err != nil {
				t.Fatalf("failed reading local ciphertext %s: %v", p, err)
			}
		}
		if bytes.Contains(rawStored, []byte("%PDF-")) {
			t.Fatalf("ciphertext in storage for %s contains plaintext PDF magic bytes", sp.path)
		}

		uploaded = append(uploaded, uploadedInvoice{
			spec:    sp,
			file:    f,
			payload: pdf,
			sha256:  sha256Hex(pdf),
		})
	}

	for _, inv := range uploaded {
		hdr, got := downloadFile(t, env, inv.spec.readKey, inv.file.ID)
		if hdr.Get("Content-Type") != "application/pdf" {
			t.Fatalf("download %s: expected Content-Type application/pdf, got %q", inv.file.ID, hdr.Get("Content-Type"))
		}
		if sha256Hex(got) != inv.sha256 || !bytes.Equal(got, inv.payload) {
			t.Fatalf("download %s: PDF byte/hash mismatch", inv.file.ID)
		}
	}

	// Verify cross-tenant isolation: acme-fin cannot read beta-health invoices.
	for _, inv := range uploaded {
		if inv.spec.tenantName == "beta-health" {
			st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+acmeRead.APIKey, inv.file.ID)
			if err != nil || (st != http.StatusNotFound && st != http.StatusForbidden) {
				t.Fatalf("cross-tenant read succeeded or returned unexpected status %d (err=%v)", st, err)
			}
			if bytes.Contains(body, []byte("%PDF-")) {
				t.Fatalf("cross-tenant error body leaked PDF bytes")
			}
		}
	}
}

func TestT4_Scenario2_MediaBinaryAssetMimeVerification(t *testing.T) {
	env := setupSharedTarget(t)
	s3Tenant := createMinIOClient(t, env, "t4-s2-s3")
	s3Key := issueFullAccessKey(t, env, s3Tenant.ID)

	localTenant := createLocalClient(t, env, "t4-s2-loc")
	localKey := issueFullAccessKey(t, env, localTenant.ID)

	randomBlob := makeRandomBytes(t, 4096)
	// Ensure first bytes do not accidentally match text/UTF-8 or known image headers.
	randomBlob[0], randomBlob[1], randomBlob[2], randomBlob[3] = 0x00, 0x01, 0x02, 0x03

	assets := []struct {
		path     string
		payload  []byte
		wantMIME string
	}{
		{"media/logo.png", makePNGPayload(2048), "image/png"},
		{"media/photo.jpg", makeJPEGPayload(2048), "image/jpeg"},
		{"media/anim.gif", makeGIFPayload(1024), "image/gif"},
		{"media/raw.bin", randomBlob, "application/octet-stream"},
		{"media/photo.txt", makePNGPayload(1536), "image/png"}, // Disguised extension!
	}

	for _, tc := range []struct {
		name string
		key  string
	}{
		{"AWS_S3", s3Key.APIKey},
		{"LOCAL_DISK", localKey.APIKey},
	} {
		for _, asset := range assets {
			f := uploadFile(t, env, tc.key, asset.path, asset.payload, "")
			if f.MimeType != asset.wantMIME {
				t.Fatalf("[%s] %s: expected Magic Bytes MIME %q, got %q", tc.name, asset.path, asset.wantMIME, f.MimeType)
			}

			hdr, downloaded := downloadFile(t, env, tc.key, f.ID)
			if hdr.Get("Content-Type") != asset.wantMIME {
				t.Fatalf("[%s] %s: expected download Content-Type %q, got %q", tc.name, asset.path, asset.wantMIME, hdr.Get("Content-Type"))
			}
			if hdr.Get("Content-Length") != fmt.Sprintf("%d", len(asset.payload)) {
				t.Fatalf("[%s] %s: Content-Length mismatch", tc.name, asset.path)
			}
			if strings.TrimSpace(hdr.Get("ETag")) == "" {
				t.Fatalf("[%s] %s: expected non-empty ETag", tc.name, asset.path)
			}
			if sha256Hex(downloaded) != sha256Hex(asset.payload) || !bytes.Equal(downloaded, asset.payload) {
				t.Fatalf("[%s] %s: byte round-trip mismatch", tc.name, asset.path)
			}
		}
	}
}

func TestT4_Scenario3_LargeDatasetMultiChunkStreamingRoundTrip(t *testing.T) {
	env := setupSharedTarget(t)
	localTenant := createLocalClient(t, env, "t4-s3-loc")
	localKey := issueFullAccessKey(t, env, localTenant.ID)

	s3Tenant := createMinIOClient(t, env, "t4-s3-minio")
	s3Key := issueFullAccessKey(t, env, s3Tenant.ID)

	type job struct {
		name       string
		isS3       bool
		bucket     string
		apiKey     string
		path       string
		plainSize  int
		numChunks  int64
		payload    []byte
		wantSHA256 string
		fileResp   FileResponse
	}

	jobs := []*job{
		{
			name:      "local-10.5MB",
			isS3:      false,
			bucket:    localTenant.BucketName,
			apiKey:    localKey.APIKey,
			path:      "datasets/part-10_5mb.bin",
			plainSize: 11010048, // 3 chunks
			numChunks: 3,
			payload:   makeDeterministicBytes(11010048, 0xa1),
		},
		{
			name:      "local-12.1MB",
			isS3:      false,
			bucket:    localTenant.BucketName,
			apiKey:    localKey.APIKey,
			path:      "datasets/part-12_1mb.bin",
			plainSize: 12687744, // 4 chunks (3*4MB + 0.1MB)
			numChunks: 4,
			payload:   makeDeterministicBytes(12687744, 0xb2),
		},
		{
			name:      "s3-10.5MB",
			isS3:      true,
			bucket:    s3Tenant.BucketName,
			apiKey:    s3Key.APIKey,
			path:      "datasets/part-10_5mb.bin",
			plainSize: 11010048,
			numChunks: 3,
			payload:   makeDeterministicBytes(11010048, 0xc3),
		},
		{
			name:      "s3-12.1MB",
			isS3:      true,
			bucket:    s3Tenant.BucketName,
			apiKey:    s3Key.APIKey,
			path:      "datasets/part-12_1mb.bin",
			plainSize: 12687744,
			numChunks: 4,
			payload:   makeDeterministicBytes(12687744, 0xd4),
		},
	}
	for _, j := range jobs {
		j.wantSHA256 = sha256Hex(j.payload)
	}

	// Concurrent unknown-length streaming uploads via io.Pipe.
	var upWG sync.WaitGroup
	upErrs := make(chan error, len(jobs))
	for _, j := range jobs {
		upWG.Add(1)
		go func(j *job) {
			defer upWG.Done()
			pr, pw := io.Pipe()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, env.BaseURL+"/v1/files/upload", pr)
			if err != nil {
				_ = pr.Close()
				_ = pw.Close()
				upErrs <- err
				return
			}
			go func() {
				_, wErr := pw.Write(j.payload)
				_ = pw.CloseWithError(wErr)
			}()
			req.ContentLength = -1
			req.Header.Set("Authorization", "ApiKey "+j.apiKey)
			req.Header.Set("X-Logical-Path", j.path)

			resp, err := env.HTTP.Do(req)
			if err != nil {
				upErrs <- fmt.Errorf("%s upload failed: %w", j.name, err)
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusCreated {
				upErrs <- fmt.Errorf("%s upload returned %d: %s", j.name, resp.StatusCode, string(body))
				return
			}

			fr, err := decodeFileResponse(body)
			if err != nil {
				upErrs <- fmt.Errorf("%s decode failed: %w", j.name, err)
				return
			}
			wantStored := int64(j.plainSize) + j.numChunks*gcmTagSize
			if fr.SizePlaintextBytes != int64(j.plainSize) || fr.SizeStoredBytes != wantStored {
				upErrs <- fmt.Errorf("%s size mismatch: plain=%d stored=%d (want stored %d)", j.name, fr.SizePlaintextBytes, fr.SizeStoredBytes, wantStored)
				return
			}
			if fr.SHA256Plaintext != j.wantSHA256 {
				upErrs <- fmt.Errorf("%s sha256 mismatch: want %s got %s", j.name, j.wantSHA256, fr.SHA256Plaintext)
				return
			}
			j.fileResp = fr
		}(j)
	}
	upWG.Wait()
	close(upErrs)
	for err := range upErrs {
		if err != nil {
			t.Fatalf("concurrent large upload failure: %v", err)
		}
	}

	// Verify physical storage Stat sizes.
	for _, j := range jobs {
		wantStored := int64(j.plainSize) + j.numChunks*gcmTagSize
		if j.isS3 {
			head := statMinIOObject(t, env.S3, j.bucket, j.fileResp.StorageObjectKey)
			if *head.ContentLength != wantStored {
				t.Fatalf("%s MinIO stat mismatch: want %d got %d", j.name, wantStored, *head.ContentLength)
			}
		} else {
			assertLocalObjectSize(t, env.LocalStorageDir, j.bucket, j.fileResp.StorageObjectKey, wantStored)
		}
	}

	// Concurrent streaming downloads verifying SHA-256 on-the-fly.
	var dlWG sync.WaitGroup
	dlErrs := make(chan error, len(jobs))
	for _, j := range jobs {
		dlWG.Add(1)
		go func(j *job) {
			defer dlWG.Done()
			req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/files/%s/content", env.BaseURL, j.fileResp.ID), nil)
			if err != nil {
				dlErrs <- err
				return
			}
			req.Header.Set("Authorization", "ApiKey "+j.apiKey)
			resp, err := env.HTTP.Do(req)
			if err != nil {
				dlErrs <- fmt.Errorf("%s download failed: %w", j.name, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(resp.Body)
				dlErrs <- fmt.Errorf("%s download status %d: %s", j.name, resp.StatusCode, string(b))
				return
			}
			h := sha256.New()
			n, err := io.Copy(h, resp.Body)
			if err != nil {
				dlErrs <- fmt.Errorf("%s stream copy failed: %w", j.name, err)
				return
			}
			if n != int64(j.plainSize) {
				dlErrs <- fmt.Errorf("%s downloaded %d bytes, want %d", j.name, n, j.plainSize)
				return
			}
			gotHash := hex.EncodeToString(h.Sum(nil))
			if gotHash != j.wantSHA256 {
				dlErrs <- fmt.Errorf("%s sha256 mismatch: want %s got %s", j.name, j.wantSHA256, gotHash)
			}
		}(j)
	}
	dlWG.Wait()
	close(dlErrs)
	for err := range dlErrs {
		if err != nil {
			t.Fatalf("concurrent large download failure: %v", err)
		}
	}
}

func TestT4_Scenario4_SecurityAndStructuredJSONLogAudit(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)
	s3c := newMinIOClient(t, cfg)

	sentinelMasterKey := "deadbeef0123456789abcdef0123456789abcdef0123456789abcdefdeadbeef"
	sentinelAdminToken := "sentinel-admin-token-9f8e7d6c5b4a3210"
	storageDir := t.TempDir()

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       sentinelMasterKey,
		AdminToken:      sentinelAdminToken,
		LocalStorageDir: storageDir,
	})
	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sentinelAdminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		S3:              s3c,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
		Server:          sp,
	}

	// 1. Admin onboard MinIO + Local clients with credentials.
	s3Client := createMinIOClient(t, isoEnv, "t4-s4-audit")
	writeKey := issueAPIKey(t, isoEnv, s3Client.ID, CreateAPIKeyRequest{
		Name:                "audit-rw",
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"audit/"},
	})

	// 2. Valid upload & download.
	payload := makeDeterministicBytes(2048, 0x44)
	f := uploadFile(t, isoEnv, writeKey.APIKey, "audit/good.bin", payload, `{"audit":true}`)
	_, dlValid := downloadFile(t, isoEnv, writeKey.APIKey, f.ID)
	if !bytes.Equal(dlValid, payload) {
		t.Fatalf("valid download payload mismatch in security audit")
	}

	// 3. Adversarial requests (401, 403, 400, 409, 500 tamper).
	if st, body := createClientRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "wrong-admin-token", []byte(`{"slug":"bad","name":"x","cloud_provider":"LOCAL_DISK","bucket_name":"b"}`)); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong admin token, got %d (%s)", st, string(body))
	}
	if st, body := uploadFileRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "ApiKey ak_live_fake_00000000000000000000000000000000", "audit/x.bin", "", bytes.NewReader([]byte("x")), 1); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown API key, got %d (%s)", st, string(body))
	}
	if st, body := uploadFileRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "ApiKey "+writeKey.APIKey, "forbidden/x.bin", "", bytes.NewReader([]byte("x")), 1); st != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed path prefix, got %d (%s)", st, string(body))
	}
	if st, body := uploadFileRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "ApiKey "+writeKey.APIKey, "audit/../escape.bin", "", bytes.NewReader([]byte("x")), 1); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal, got %d (%s)", st, string(body))
	}
	if st, body := uploadFileRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "ApiKey "+writeKey.APIKey, "audit/good.bin", "", bytes.NewReader(payload), int64(len(payload))); st != http.StatusCreated {
		t.Fatalf("expected 201 Created (v2) for duplicate logical_path, got %d (%s)", st, string(body))
	}

	// Tamper ciphertext in MinIO and trigger 500 error log path.
	s3Data := getMinIOObjectBytes(t, s3c, s3Client.BucketName, f.StorageObjectKey)
	s3Data[len(s3Data)/2] ^= 0x01
	putMinIOObjectBytes(t, s3c, s3Client.BucketName, f.StorageObjectKey, s3Data)
	st, _, dlBody, dlErr := downloadFileRaw(t, isoEnv.HTTP, isoEnv.BaseURL, "ApiKey "+writeKey.APIKey, f.ID)
	if st == http.StatusOK && dlErr == nil {
		t.Fatalf("expected tampered MinIO ciphertext download to fail (non-200 or read error), got 200 OK (len=%d)", len(dlBody))
	}

	sp.StopGraceful(t, 5*time.Second)

	lines := sp.LogLines()
	if len(lines) == 0 {
		t.Fatalf("expected structured JSON logs, got empty output")
	}
	for i, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %d is not valid JSON (%v): %s", i+1, err, line)
		}
		if _, ok := rec["level"]; !ok {
			t.Fatalf("log line %d missing 'level': %s", i+1, line)
		}
		if _, ok := rec["msg"]; !ok {
			t.Fatalf("log line %d missing 'msg': %s", i+1, line)
		}
	}

	rawLogs := sp.Logs()
	forbiddenSecrets := []struct {
		label string
		value string
	}{
		{"ARKHOS_MASTER_KEY", sentinelMasterKey},
		{"ARKHOS_ADMIN_TOKEN", sentinelAdminToken},
		{"full_api_key", writeKey.APIKey},
		{"minio_secret_access_key", cfg.MinIOSecretKey},
	}
	for _, secret := range forbiddenSecrets {
		if secret.value != "" && strings.Contains(rawLogs, secret.value) {
			t.Fatalf("SECURITY VIOLATION: server logs leaked %s in plaintext", secret.label)
		}
	}
}

func TestT4_Scenario5_FullOperationalLifecycleAndRecovery(t *testing.T) {
	cfg := loadE2EConfig(t)
	isoDSN := createIsolatedDatabase(t, cfg.DatabaseURL)
	s3c := newMinIOClient(t, cfg)
	storageDir := t.TempDir()
	masterKey := randomMasterKeyHex(t)
	adminToken := "adm-" + randomHexBytes(t, 16)
	bin := resolveBinaryPath(t)

	// 1. Start server #1 on freshly wiped schema.
	sp1 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     isoDSN,
		MasterKey:       masterKey,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
	})
	pool := openPGPool(t, isoDSN)
	env1 := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp1.BaseURL,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		S3:              s3c,
		HTTP:            &http.Client{Timeout: 60 * time.Second},
		Server:          sp1,
	}

	// 2. Onboard 3 clients (2 LOCAL_DISK, 1 AWS_S3/MinIO) and issue 6 keys.
	c1 := createLocalClient(t, env1, "t4-s5-loc1")
	c2 := createLocalClient(t, env1, "t4-s5-loc2")
	c3 := createMinIOClient(t, env1, "t4-s5-s3")

	clients := []struct {
		client ClientResponse
		wKey   APIKeyResponse
		rKey   APIKeyResponse
	}{
		{
			client: c1,
			wKey:   issueAPIKey(t, env1, c1.ID, CreateAPIKeyRequest{Name: "c1-w", Scopes: []string{"files:write"}, AllowedPathPrefixes: []string{"*"}}),
			rKey:   issueAPIKey(t, env1, c1.ID, CreateAPIKeyRequest{Name: "c1-r", Scopes: []string{"files:read"}, AllowedPathPrefixes: []string{"*"}}),
		},
		{
			client: c2,
			wKey:   issueAPIKey(t, env1, c2.ID, CreateAPIKeyRequest{Name: "c2-w", Scopes: []string{"files:write"}, AllowedPathPrefixes: []string{"*"}}),
			rKey:   issueAPIKey(t, env1, c2.ID, CreateAPIKeyRequest{Name: "c2-r", Scopes: []string{"files:read"}, AllowedPathPrefixes: []string{"*"}}),
		},
		{
			client: c3,
			wKey:   issueAPIKey(t, env1, c3.ID, CreateAPIKeyRequest{Name: "c3-w", Scopes: []string{"files:write"}, AllowedPathPrefixes: []string{"*"}}),
			rKey:   issueAPIKey(t, env1, c3.ID, CreateAPIKeyRequest{Name: "c3-r", Scopes: []string{"files:read"}, AllowedPathPrefixes: []string{"*"}}),
		},
	}

	// 3. Concurrently upload 15 files (5 per client) of mixed sizes 0 B..9 MB and verify downloads.
	sizes := []int{0, 1024, 65536, chunkPlainSize, 9 * 1024 * 1024}
	type record struct {
		fileID  string
		rKey    string
		payload []byte
		sha     string
	}
	var mu sync.Mutex
	var records []record
	var wg sync.WaitGroup
	errs := make(chan error, 15)

	for ci, cl := range clients {
		for si, sz := range sizes {
			wg.Add(1)
			go func(ci, si, sz int, wKey, rKey string) {
				defer wg.Done()
				payload := makeDeterministicBytes(sz, byte(ci*17+si*13+1))
				wantSHA := sha256Hex(payload)
				path := fmt.Sprintf("batch/%d/item-%d.bin", ci, sz)

				st, body, upErr := doUploadRaw(env1.HTTP, env1.BaseURL, "ApiKey "+wKey, path, "", bytes.NewReader(payload), int64(len(payload)))
				if upErr != nil || st != http.StatusCreated {
					errs <- fmt.Errorf("c%d size %d upload status %d (err=%v): %s", ci, sz, st, upErr, string(body))
					return
				}
				fr, decErr := decodeFileResponse(body)
				if decErr != nil {
					errs <- decErr
					return
				}

				dlSt, _, dlBody, dlErr := doDownloadRaw(env1.HTTP, env1.BaseURL, "ApiKey "+rKey, fr.ID)
				if dlErr != nil || dlSt != http.StatusOK || sha256Hex(dlBody) != wantSHA {
					errs <- fmt.Errorf("c%d size %d pre-restart download failed (st=%d err=%v)", ci, sz, dlSt, dlErr)
					return
				}

				mu.Lock()
				records = append(records, record{
					fileID:  fr.ID,
					rKey:    rKey,
					payload: payload,
					sha:     wantSHA,
				})
				mu.Unlock()
			}(ci, si, sz, cl.wKey.APIKey, cl.rKey.APIKey)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent pre-restart workload failed: %v", err)
		}
	}
	if len(records) != 15 {
		t.Fatalf("expected 15 uploaded records, got %d", len(records))
	}

	// 4. Graceful SIGTERM shutdown within 5s.
	sp1.StopGraceful(t, 5*time.Second)

	// 5. Restart server #2 against the same DB, MinIO, and local storage dir.
	sp2 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     isoDSN,
		MasterKey:       masterKey,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
	})
	env2 := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp2.BaseURL,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		S3:              s3c,
		HTTP:            &http.Client{Timeout: 60 * time.Second},
		Server:          sp2,
	}

	// 6. Download all 15 files post-restart (cold KMS cache) + upload 1 new file.
	for i, rec := range records {
		_, got := downloadFile(t, env2, rec.rKey, rec.fileID)
		if sha256Hex(got) != rec.sha || !bytes.Equal(got, rec.payload) {
			t.Fatalf("post-restart file %d (%s) mismatch", i, rec.fileID)
		}
	}

	postPayload := makeDeterministicBytes(8192, 0xf9)
	postFile := uploadFile(t, env2, clients[2].wKey.APIKey, "batch/post-restart.bin", postPayload, "")
	_, postGot := downloadFile(t, env2, clients[2].rKey.APIKey, postFile.ID)
	if !bytes.Equal(postGot, postPayload) {
		t.Fatalf("post-restart new upload/download mismatch")
	}
}
