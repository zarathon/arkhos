//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- F1: Client Onboarding ---

func TestT1_F1_CreateLocalDiskClient(t *testing.T) {
	env := setupSharedTarget(t)
	slug := uniqueSlug("t1-local")
	bucket := uniqueBucket("t1-local")

	client := createClient(t, env, CreateClientRequest{
		Slug:          slug,
		Name:          "Local Tenant",
		CloudProvider: "LOCAL_DISK",
		BucketName:    bucket,
		EnsureBucket:  true,
	})

	if client.Slug != slug {
		t.Fatalf("expected slug %q, got %q", slug, client.Slug)
	}
	if client.Status != "ACTIVE" {
		t.Fatalf("expected status ACTIVE, got %q", client.Status)
	}
	if client.CloudProvider != "LOCAL_DISK" {
		t.Fatalf("expected cloud_provider LOCAL_DISK, got %q", client.CloudProvider)
	}
	if client.DefaultUploadMode != "STREAM_ENVELOPE" {
		t.Fatalf("expected default_upload_mode STREAM_ENVELOPE, got %q", client.DefaultUploadMode)
	}
	if client.KMSProvider != "INTERNAL_MASTER_KEY" {
		t.Fatalf("expected kms_provider INTERNAL_MASTER_KEY, got %q", client.KMSProvider)
	}

	bucketDir := filepath.Join(env.LocalStorageDir, bucket)
	info, err := os.Stat(bucketDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected local bucket directory %s to exist (err=%v)", bucketDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var encKEK []byte
	err = env.DB.QueryRowScan(ctx, []any{&encKEK}, `SELECT encrypted_kek FROM clients WHERE id = $1`, client.ID)
	if err != nil {
		t.Fatalf("failed querying clients.encrypted_kek: %v", err)
	}
	// 12-byte nonce + 32-byte KEK + 16-byte GCM tag = 60 bytes
	if len(encKEK) != 60 {
		t.Fatalf("expected 60-byte wrapped encrypted_kek, got %d bytes", len(encKEK))
	}
}

func TestT1_F1_CreateS3MinIOClientWithCredentials(t *testing.T) {
	env := setupSharedTarget(t)
	slug := uniqueSlug("t1-s3")
	bucket := uniqueBucket("t1-s3")
	registerBucketCleanup(t, env.S3, bucket)

	client := createClient(t, env, CreateClientRequest{
		Slug:             slug,
		Name:             "MinIO Tenant",
		CloudProvider:    "AWS_S3",
		BucketName:       bucket,
		CloudRegion:      env.Config.MinIORegion,
		CloudCredentials: minioCredentialsMap(env.Config),
		EnsureBucket:     true,
	})

	if client.CloudProvider != "AWS_S3" {
		t.Fatalf("expected cloud_provider AWS_S3, got %q", client.CloudProvider)
	}
	rawBytes, _ := json.Marshal(client.Raw)
	if bytes.Contains(rawBytes, []byte(env.Config.MinIOSecretKey)) {
		t.Fatalf("client creation response leaked MinIO secret_access_key")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var credsEnc []byte
	err := env.DB.QueryRowScan(ctx, []any{&credsEnc}, `SELECT cloud_credentials_enc FROM clients WHERE id = $1`, client.ID)
	if err != nil {
		t.Fatalf("failed querying cloud_credentials_enc: %v", err)
	}
	if len(credsEnc) == 0 {
		t.Fatalf("expected non-empty encrypted cloud_credentials_enc in DB")
	}
	if bytes.Contains(credsEnc, []byte(env.Config.MinIOSecretKey)) {
		t.Fatalf("cloud_credentials_enc in DB contains plaintext secret_access_key")
	}

	assertMinIOBucketExists(t, env.S3, bucket)
}

func TestT1_F1_CreateS3ClientPreExistingBucketNoEnsure(t *testing.T) {
	env := setupSharedTarget(t)
	bucket := uniqueBucket("t1-preexist")
	ensureMinIOBucket(t, env.S3, bucket)
	registerBucketCleanup(t, env.S3, bucket)

	client := createClient(t, env, CreateClientRequest{
		Slug:             uniqueSlug("t1-preexist"),
		Name:             "Pre-existing Bucket Tenant",
		CloudProvider:    "AWS_S3",
		BucketName:       bucket,
		CloudRegion:      env.Config.MinIORegion,
		CloudCredentials: minioCredentialsMap(env.Config),
		EnsureBucket:     false,
	})

	if client.BucketName != bucket {
		t.Fatalf("expected bucket_name %q, got %q", bucket, client.BucketName)
	}

	key := issueFullAccessKey(t, env, client.ID)
	payload := makeDeterministicBytes(512, 0x11)
	uploaded := uploadFile(t, env, key.APIKey, "preexist/test.bin", payload, "")
	_, downloaded := downloadFile(t, env, key.APIKey, uploaded.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("round-trip payload mismatch on pre-existing MinIO bucket")
	}
}

func TestT1_F1_CreateClientDefaultModeAndKMS(t *testing.T) {
	env := setupSharedTarget(t)
	bucket := uniqueBucket("t1-defaults")

	client := createClient(t, env, CreateClientRequest{
		Slug:          uniqueSlug("t1-defaults"),
		Name:          "Defaults Tenant",
		CloudProvider: "LOCAL_DISK",
		BucketName:    bucket,
	})

	if client.Status != "ACTIVE" {
		t.Fatalf("expected default status ACTIVE, got %q", client.Status)
	}
	if client.DefaultUploadMode != "STREAM_ENVELOPE" {
		t.Fatalf("expected default_upload_mode STREAM_ENVELOPE, got %q", client.DefaultUploadMode)
	}
	if client.KMSProvider != "INTERNAL_MASTER_KEY" {
		t.Fatalf("expected kms_provider INTERNAL_MASTER_KEY, got %q", client.KMSProvider)
	}
	if strings.TrimSpace(client.KMSKeyRef) == "" {
		t.Fatalf("expected non-empty default kms_key_ref")
	}
}

func TestT1_F1_CreateClientS3EnvFallbackCredentials(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)
	s3c := newMinIOClient(t, cfg)

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
		ExtraEnv: map[string]string{
			"AWS_ACCESS_KEY_ID":     cfg.MinIOAccessKey,
			"AWS_SECRET_ACCESS_KEY": cfg.MinIOSecretKey,
			"AWS_ENDPOINT_URL":      cfg.MinIOEndpoint,
			"AWS_REGION":            cfg.MinIORegion,
			"AWS_USE_PATH_STYLE":    "true",
		},
	})

	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sp.AdminToken,
		LocalStorageDir: sp.LocalStorageDir,
		DB:              pool,
		S3:              s3c,
		HTTP:            &http.Client{Timeout: 30 * time.Second},
		Server:          sp,
	}

	bucket := uniqueBucket("t1-envfb")
	registerBucketCleanup(t, s3c, bucket)

	client := createClient(t, isoEnv, CreateClientRequest{
		Slug:          uniqueSlug("t1-envfb"),
		Name:          "Env Fallback S3 Tenant",
		CloudProvider: "AWS_S3",
		BucketName:    bucket,
		CloudRegion:   cfg.MinIORegion,
		EnsureBucket:  true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var credsEnc []byte
	if err := pool.QueryRowScan(ctx, []any{&credsEnc}, `SELECT cloud_credentials_enc FROM clients WHERE id = $1`, client.ID); err != nil {
		t.Fatalf("failed querying cloud_credentials_enc: %v", err)
	}
	if credsEnc != nil {
		t.Fatalf("expected cloud_credentials_enc IS NULL when omitted, got %d bytes", len(credsEnc))
	}

	assertMinIOBucketExists(t, s3c, bucket)
	key := issueFullAccessKey(t, isoEnv, client.ID)
	payload := makeDeterministicBytes(1024, 0x22)
	uploaded := uploadFile(t, isoEnv, key.APIKey, "env/check.bin", payload, "")
	_, downloaded := downloadFile(t, isoEnv, key.APIKey, uploaded.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("downloaded bytes mismatch on S3 env-fallback client")
	}
}

// --- F2: API Key Issuance & Auth/AuthZ ---

func TestT1_F2_IssueAPIKeyAndVerifyFormat(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-keyfmt")

	key := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "primary-key",
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"*"},
	})

	if key.ClientID != client.ID {
		t.Fatalf("expected client_id %s, got %s", client.ID, key.ClientID)
	}
	if len(key.KeyPrefix) == 0 || len(key.KeyPrefix) > 32 {
		t.Fatalf("expected key_prefix length in 1..32, got %d (%q)", len(key.KeyPrefix), key.KeyPrefix)
	}
	expectedPrefix := "ak_live_" + client.Slug + "_"
	if !strings.HasPrefix(key.APIKey, expectedPrefix) || !apiKeyFormatRe.MatchString(key.APIKey) {
		t.Fatalf("API key %q does not match expected format %s<32hex>", key.APIKey, expectedPrefix)
	}
	if !strings.HasPrefix(key.APIKey, key.KeyPrefix) {
		t.Fatalf("expected api_key %q to start with key_prefix %q", key.APIKey, key.KeyPrefix)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var dbHash, dbPrefix string
	err := env.DB.QueryRowScan(ctx, []any{&dbHash, &dbPrefix}, `SELECT key_hash, key_prefix FROM client_api_keys WHERE id = $1`, key.ID)
	if err != nil {
		t.Fatalf("failed querying client_api_keys: %v", err)
	}
	wantHash := sha256Hex([]byte(key.APIKey))
	if dbHash != wantHash {
		t.Fatalf("expected DB key_hash %s, got %s", wantHash, dbHash)
	}
	if dbPrefix == key.APIKey {
		t.Fatalf("plaintext API key must not be stored verbatim in key_prefix")
	}
}

func TestT1_F2_AuthWithApiKeyHeaderScheme(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-scheme-ak")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeDeterministicBytes(256, 0x31)
	status, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, "schemes/ak.txt", "", bytes.NewReader(payload), int64(len(payload)))
	if status != http.StatusCreated {
		t.Fatalf("expected 201 with ApiKey scheme, got %d: %s", status, string(body))
	}
	f := parseFileResponse(t, body)

	dlStatus, _, dlBytes, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, f.ID)
	if dlErr != nil || dlStatus != http.StatusOK || !bytes.Equal(dlBytes, payload) {
		t.Fatalf("download with ApiKey scheme failed: status=%d err=%v", dlStatus, dlErr)
	}
}

func TestT1_F2_AuthWithBearerHeaderScheme(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-scheme-br")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeDeterministicBytes(256, 0x32)
	status, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "Bearer "+key.APIKey, "schemes/bearer.txt", "", bytes.NewReader(payload), int64(len(payload)))
	if status != http.StatusCreated {
		t.Fatalf("expected 201 with Bearer scheme, got %d: %s", status, string(body))
	}
	f := parseFileResponse(t, body)

	dlStatus, _, dlBytes, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "Bearer "+key.APIKey, f.ID)
	if dlErr != nil || dlStatus != http.StatusOK || !bytes.Equal(dlBytes, payload) {
		t.Fatalf("download with Bearer scheme failed: status=%d err=%v", dlStatus, dlErr)
	}
}

func TestT1_F2_APIKeyWithSpecificPathPrefixAndExpiry(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-prefix-exp")
	exp := time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second)

	key := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "scoped-expiring",
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"financeiro/2026/"},
		ExpiresAt:           &exp,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var dbExp *time.Time
	if err := env.DB.QueryRowScan(ctx, []any{&dbExp}, `SELECT expires_at FROM client_api_keys WHERE id = $1`, key.ID); err != nil {
		t.Fatalf("failed querying expires_at: %v", err)
	}
	if dbExp == nil || dbExp.Sub(exp).Abs() > 2*time.Second {
		t.Fatalf("expected DB expires_at near %v, got %v", exp, dbExp)
	}

	payload := makeDeterministicBytes(128, 0x33)
	f := uploadFile(t, env, key.APIKey, "financeiro/2026/inv.bin", payload, "")
	_, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("round-trip mismatch for prefix-scoped expiring key")
	}
}

func TestT1_F2_MultipleKeysSeparateScopes(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-splitscope")

	writeKey := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "writer",
		Scopes:              []string{"files:write"},
		AllowedPathPrefixes: []string{"*"},
	})
	readKey := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "reader",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"*"},
	})

	payload := makeDeterministicBytes(1024, 0x34)
	uploaded := uploadFile(t, env, writeKey.APIKey, "shared/split.bin", payload, "")
	_, downloaded := downloadFile(t, env, readKey.APIKey, uploaded.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("read-only key did not receive exact bytes uploaded by write-only key")
	}
}

// --- F3: Streaming Encrypted Upload ---

func TestT1_F3_UploadSmallTextLocalDisk(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-up-local")
	key := issueFullAccessKey(t, env, client.ID)

	plaintext := bytes.Repeat([]byte("Arkhos UTF-8 invoice line item.\n"), 32) // 1024 bytes
	wantHash := sha256Hex(plaintext)

	f := uploadFile(t, env, key.APIKey, "docs/hello.txt", plaintext, "")

	if f.Version != 1 {
		t.Fatalf("expected version 1, got %d", f.Version)
	}
	if f.Status != "SEALED" {
		t.Fatalf("expected status SEALED, got %q", f.Status)
	}
	if f.UploadMode != "STREAM_ENVELOPE" {
		t.Fatalf("expected upload_mode STREAM_ENVELOPE, got %q", f.UploadMode)
	}
	if f.OriginalFilename != "hello.txt" {
		t.Fatalf("expected original_filename hello.txt, got %q", f.OriginalFilename)
	}
	if f.SizePlaintextBytes != int64(len(plaintext)) {
		t.Fatalf("expected size_plaintext_bytes %d, got %d", len(plaintext), f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != expectedStoredSize(int64(len(plaintext))) {
		t.Fatalf("expected size_stored_bytes %d, got %d", expectedStoredSize(int64(len(plaintext))), f.SizeStoredBytes)
	}
	if f.SHA256Plaintext != wantHash {
		t.Fatalf("expected sha256_plaintext %s, got %s", wantHash, f.SHA256Plaintext)
	}
	if !strings.HasPrefix(f.MimeType, "text/plain") {
		t.Fatalf("expected text/plain* mime_type, got %q", f.MimeType)
	}

	diskPath := assertLocalObjectSize(t, env.LocalStorageDir, client.BucketName, f.StorageObjectKey, f.SizeStoredBytes)
	diskBytes, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("failed reading stored file %s: %v", diskPath, err)
	}
	if bytes.Contains(diskBytes, []byte("Arkhos UTF-8")) {
		t.Fatalf("stored ciphertext on disk contains plaintext bytes")
	}
}

func TestT1_F3_UploadSmallBinaryMinIO(t *testing.T) {
	env := setupSharedTarget(t)
	client := createMinIOClient(t, env, "t1-up-s3")
	key := issueFullAccessKey(t, env, client.ID)

	plaintext := makeRandomBytes(t, 64*1024)
	f := uploadFile(t, env, key.APIKey, "bin/data.bin", plaintext, "")

	if f.SizePlaintextBytes != 65536 {
		t.Fatalf("expected 65536 plaintext bytes, got %d", f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != 65552 {
		t.Fatalf("expected 65552 stored bytes, got %d", f.SizeStoredBytes)
	}

	head := statMinIOObject(t, env.S3, client.BucketName, f.StorageObjectKey)
	if head.ContentLength == nil || *head.ContentLength != 65552 {
		t.Fatalf("expected MinIO ContentLength 65552, got %v", head.ContentLength)
	}

	stored := getMinIOObjectBytes(t, env.S3, client.BucketName, f.StorageObjectKey)
	if bytes.Equal(stored[:len(plaintext)], plaintext) {
		t.Fatalf("MinIO object matches plaintext; expected AES-256-GCM ciphertext")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var encDEK, noncePrefix []byte
	if err := env.DB.QueryRowScan(ctx, []any{&encDEK, &noncePrefix}, `SELECT encrypted_dek, nonce_prefix FROM files WHERE id = $1`, f.ID); err != nil {
		t.Fatalf("failed querying files crypto columns: %v", err)
	}
	if len(encDEK) != 60 {
		t.Fatalf("expected 60-byte encrypted_dek, got %d", len(encDEK))
	}
	if len(noncePrefix) != 7 {
		t.Fatalf("expected 7-byte nonce_prefix, got %d", len(noncePrefix))
	}
}

func TestT1_F3_UploadWithCustomMetadataJSON(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-meta")
	key := issueFullAccessKey(t, env, client.ID)

	metaJSON := `{"department":"finance","year":2026,"tags":["nf","tax"]}`
	payload := makeDeterministicBytes(512, 0x41)
	f := uploadFile(t, env, key.APIKey, "finance/meta.bin", payload, metaJSON)

	if f.CustomMetadata["department"] != "finance" {
		t.Fatalf("expected custom_metadata.department == finance, got %#v", f.CustomMetadata)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var dbMetaRaw []byte
	if err := env.DB.QueryRowScan(ctx, []any{&dbMetaRaw}, `SELECT custom_metadata FROM files WHERE id = $1`, f.ID); err != nil {
		t.Fatalf("failed querying files.custom_metadata: %v", err)
	}
	var dbMeta map[string]any
	if err := json.Unmarshal(dbMetaRaw, &dbMeta); err != nil {
		t.Fatalf("invalid DB custom_metadata JSONB: %v", err)
	}
	year, ok := dbMeta["year"].(float64)
	if dbMeta["department"] != "finance" || !ok || int(year) != 2026 {
		t.Fatalf("DB custom_metadata mismatch: %#v", dbMeta)
	}
}

func TestT1_F3_UploadUnknownContentLengthChunkedStream(t *testing.T) {
	env := setupSharedTarget(t)
	client := createMinIOClient(t, env, "t1-chunked-pipe")
	key := issueFullAccessKey(t, env, client.ID)

	const totalSize = 5 * 1024 * 1024 // 5 MB (2 chunks: 4 MB + 1 MB)
	payload := makeDeterministicBytes(totalSize, 0x77)
	wantHash := sha256Hex(payload)

	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, env.BaseURL+"/v1/files/upload", pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		t.Fatalf("failed building chunked upload request: %v", err)
	}
	go func() {
		_, wErr := pw.Write(payload)
		_ = pw.CloseWithError(wErr)
	}()
	req.ContentLength = -1 // Force Transfer-Encoding: chunked (unknown content length)
	req.Header.Set("Authorization", "ApiKey "+key.APIKey)
	req.Header.Set("X-Logical-Path", "streams/chunked-5mb.bin")

	resp, err := env.HTTP.Do(req)
	if err != nil {
		t.Fatalf("chunked upload failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on unknown-length stream upload, got %d: %s", resp.StatusCode, string(body))
	}

	f := parseFileResponse(t, body)
	if f.SizePlaintextBytes != totalSize {
		t.Fatalf("expected %d plaintext bytes, got %d", totalSize, f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != expectedStoredSize(totalSize) {
		t.Fatalf("expected %d stored bytes, got %d", expectedStoredSize(totalSize), f.SizeStoredBytes)
	}
	if f.SHA256Plaintext != wantHash {
		t.Fatalf("sha256 mismatch: want %s got %s", wantHash, f.SHA256Plaintext)
	}
	head := statMinIOObject(t, env.S3, client.BucketName, f.StorageObjectKey)
	if *head.ContentLength != expectedStoredSize(totalSize) {
		t.Fatalf("MinIO ContentLength mismatch: want %d got %d", expectedStoredSize(totalSize), *head.ContentLength)
	}
}

func TestT1_F3_UploadMagicBytesMimeDetectionOverride(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-mime")
	key := issueFullAccessKey(t, env, client.ID)

	pngPayload := makePNGPayload(1024)
	f := uploadFile(t, env, key.APIKey, "uploads/fake.txt", pngPayload, "")
	if f.MimeType != "image/png" {
		t.Fatalf("expected Magic Bytes MIME image/png despite .txt extension, got %q", f.MimeType)
	}
}

// --- F4: Streaming Decrypted Download & Integrity ---

func TestT1_F4_DownloadLocalDiskRoundTrip(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-dl-local")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeDeterministicBytes(128*1024, 0x51)
	wantHash := sha256Hex(payload)
	f := uploadFile(t, env, key.APIKey, "docs/sample.txt", payload, "")

	hdr, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if hdr.Get("Content-Type") != f.MimeType {
		t.Fatalf("expected Content-Type %q, got %q", f.MimeType, hdr.Get("Content-Type"))
	}
	if hdr.Get("Content-Length") != fmt.Sprintf("%d", len(payload)) {
		t.Fatalf("expected Content-Length %d, got %q", len(payload), hdr.Get("Content-Length"))
	}
	if strings.TrimSpace(hdr.Get("ETag")) == "" {
		t.Fatalf("expected non-empty ETag response header")
	}
	if sha256Hex(downloaded) != wantHash || !bytes.Equal(downloaded, payload) {
		t.Fatalf("downloaded bytes do not match uploaded payload")
	}
}

func TestT1_F4_DownloadMinIORoundTrip(t *testing.T) {
	env := setupSharedTarget(t)
	client := createMinIOClient(t, env, "t1-dl-s3")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeRandomBytes(t, 256*1024)
	f := uploadFile(t, env, key.APIKey, "assets/blob.bin", payload, "")

	hdr, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if hdr.Get("Content-Type") != f.MimeType {
		t.Fatalf("Content-Type mismatch: want %q got %q", f.MimeType, hdr.Get("Content-Type"))
	}
	if strings.TrimSpace(hdr.Get("ETag")) == "" {
		t.Fatalf("expected non-empty ETag header")
	}
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("MinIO round-trip bytes mismatch")
	}
}

func TestT1_F4_DownloadMultiChunkRoundTrip(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-dl-9mb")
	key := issueFullAccessKey(t, env, client.ID)

	const size9MB = 9 * 1024 * 1024 // 3 chunks
	payload := makeRandomBytes(t, size9MB)
	wantHash := sha256Hex(payload)

	f := uploadFile(t, env, key.APIKey, "large/nine-meg.bin", payload, "")
	if f.SizeStoredBytes != size9MB+3*gcmTagSize {
		t.Fatalf("expected %d stored bytes, got %d", size9MB+3*gcmTagSize, f.SizeStoredBytes)
	}

	_, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if len(downloaded) != size9MB {
		t.Fatalf("expected %d downloaded bytes, got %d", size9MB, len(downloaded))
	}
	if sha256Hex(downloaded) != wantHash {
		t.Fatalf("9 MB SHA-256 mismatch")
	}
}

func TestT1_F4_DownloadRepeatedDeterminism(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-dl-repeat")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeDeterministicBytes(512*1024, 0x62)
	wantHash := sha256Hex(payload)
	f := uploadFile(t, env, key.APIKey, "repeat/file.bin", payload, "")

	const workers = 5
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, data, err := doDownloadRaw(env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, f.ID)
			if err != nil {
				errs <- err
				return
			}
			if status != http.StatusOK {
				errs <- fmt.Errorf("unexpected status %d", status)
				return
			}
			if sha256Hex(data) != wantHash || !bytes.Equal(data, payload) {
				errs <- fmt.Errorf("downloaded payload mismatch")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent repeated download failed: %v", err)
		}
	}
}

func TestT1_F4_DownloadBinaryWithMetadataAndRootPath(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-dl-rootbin")
	key := issueFullAccessKey(t, env, client.ID)

	// Binary bytes containing 0x00, 0x01... -> http.DetectContentType returns application/octet-stream.
	payload := make([]byte, 2048)
	for i := range payload {
		payload[i] = byte(i % 256)
	}
	f := uploadFile(t, env, key.APIKey, "blob.bin", payload, `{"origin":"root"}`)
	if f.MimeType != "application/octet-stream" {
		t.Fatalf("expected application/octet-stream, got %q", f.MimeType)
	}

	hdr, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if hdr.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("expected Content-Type application/octet-stream, got %q", hdr.Get("Content-Type"))
	}
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("root binary download mismatch")
	}
}

// --- F5: Path Sanitization & Storage Keying ---

func TestT1_F5_RootLevelFilenameStorageKey(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-path-root")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makePDFPayload("root-01", 2048)
	f := uploadFile(t, env, key.APIKey, "report.pdf", payload, "")

	if f.LogicalPath != "report.pdf" {
		t.Fatalf("expected logical_path report.pdf, got %q", f.LogicalPath)
	}
	if f.OriginalFilename != "report.pdf" {
		t.Fatalf("expected original_filename report.pdf, got %q", f.OriginalFilename)
	}
	wantKey := fmt.Sprintf("%s_report.pdf", f.ID)
	if f.StorageObjectKey != wantKey {
		t.Fatalf("expected storage_object_key %q, got %q", wantKey, f.StorageObjectKey)
	}
	assertLocalObjectSize(t, env.LocalStorageDir, client.BucketName, wantKey, f.SizeStoredBytes)
}

func TestT1_F5_NestedDirectoryStorageKey(t *testing.T) {
	env := setupSharedTarget(t)
	client := createMinIOClient(t, env, "t1-path-nest")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makePDFPayload("nested-01", 2048)
	f := uploadFile(t, env, key.APIKey, "financeiro/2026/11/nf-123.pdf", payload, "")

	if f.LogicalPath != "financeiro/2026/11/nf-123.pdf" {
		t.Fatalf("unexpected logical_path %q", f.LogicalPath)
	}
	if f.OriginalFilename != "nf-123.pdf" {
		t.Fatalf("expected original_filename nf-123.pdf, got %q", f.OriginalFilename)
	}
	wantKey := fmt.Sprintf("financeiro/2026/11/%s_nf-123.pdf", f.ID)
	if f.StorageObjectKey != wantKey {
		t.Fatalf("expected storage_object_key %q, got %q", wantKey, f.StorageObjectKey)
	}
	statMinIOObject(t, env.S3, client.BucketName, wantKey)
}

func TestT1_F5_LeadingSlashNormalized(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-path-lead")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makePDFPayload("lead-01", 1024)
	f := uploadFile(t, env, key.APIKey, "/legal/contracts/nda.pdf", payload, "")

	if f.LogicalPath != "legal/contracts/nda.pdf" {
		t.Fatalf("expected normalized logical_path legal/contracts/nda.pdf, got %q", f.LogicalPath)
	}
	wantKey := fmt.Sprintf("legal/contracts/%s_nda.pdf", f.ID)
	if f.StorageObjectKey != wantKey {
		t.Fatalf("expected storage_object_key %q, got %q", wantKey, f.StorageObjectKey)
	}
}

func TestT1_F5_AllowedCharactersInPath(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-path-chars")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makePDFPayload("chars-01", 1024)
	path := "team_a/v1.0-final_report.2026.pdf"
	f := uploadFile(t, env, key.APIKey, path, payload, "")

	if f.LogicalPath != path {
		t.Fatalf("expected logical_path %q, got %q", path, f.LogicalPath)
	}
	if f.OriginalFilename != "v1.0-final_report.2026.pdf" {
		t.Fatalf("unexpected original_filename %q", f.OriginalFilename)
	}
	_, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("downloaded bytes mismatch")
	}
}

func TestT1_F5_DeepNestedLogicalPath(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-path-deep")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeDeterministicBytes(1024, 0x55)
	path := "org/div/unit/2026/11/20/batch/01/invoice.bin"
	f := uploadFile(t, env, key.APIKey, path, payload, "")

	wantKey := fmt.Sprintf("org/div/unit/2026/11/20/batch/01/%s_invoice.bin", f.ID)
	if f.StorageObjectKey != wantKey {
		t.Fatalf("expected deep storage_object_key %q, got %q", wantKey, f.StorageObjectKey)
	}
	_, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if !bytes.Equal(downloaded, payload) {
		t.Fatalf("downloaded bytes mismatch on deep path")
	}
}

// --- F6: Server Lifecycle, Auto-Migration, KMS Cache & Secret-Free Logging ---

func TestT1_F6_CleanDBAutoMigrationAndBoot(t *testing.T) {
	cfg := loadE2EConfig(t)
	isoDSN := createIsolatedDatabase(t, cfg.DatabaseURL)

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     isoDSN,
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
	})

	pool := openPGPool(t, isoDSN)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, tbl := range []string{"clients", "client_api_keys", "files", "schema_migrations"} {
		var exists bool
		err := pool.QueryRowScan(ctx, []any{&exists}, `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)`, tbl)
		if err != nil || !exists {
			t.Fatalf("expected auto-migrated table %q to exist (exists=%v, err=%v)", tbl, exists, err)
		}
	}

	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sp.AdminToken,
		LocalStorageDir: sp.LocalStorageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp,
	}
	c := createLocalClient(t, isoEnv, "t1-cleanboot")
	k := issueFullAccessKey(t, isoEnv, c.ID)
	payload := makeDeterministicBytes(512, 0x61)
	f := uploadFile(t, isoEnv, k.APIKey, "boot/test.bin", payload, "")
	_, got := downloadFile(t, isoEnv, k.APIKey, f.ID)
	if !bytes.Equal(got, payload) {
		t.Fatalf("clean-DB round-trip mismatch")
	}
}

func TestT1_F6_StructuredJSONLogsAndGracefulSIGTERM(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
	})

	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sp.AdminToken,
		LocalStorageDir: sp.LocalStorageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp,
	}

	c := createLocalClient(t, isoEnv, "t1-logs")
	k := issueFullAccessKey(t, isoEnv, c.ID)
	payload := makeDeterministicBytes(256, 0x62)
	f := uploadFile(t, isoEnv, k.APIKey, "logs/hello.bin", payload, "")
	_, _ = downloadFile(t, isoEnv, k.APIKey, f.ID)

	sp.StopGraceful(t, 5*time.Second)

	lines := sp.LogLines()
	if len(lines) == 0 {
		t.Fatalf("expected structured JSON log output from arkhos server, got empty output")
	}
	for i, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %d is not valid JSON (%v): %s", i+1, err, line)
		}
		if _, ok := record["msg"]; !ok {
			t.Fatalf("log line %d missing slog 'msg' field: %s", i+1, line)
		}
		if _, ok := record["level"]; !ok {
			t.Fatalf("log line %d missing slog 'level' field: %s", i+1, line)
		}
	}
}

func TestT1_F6_KMSCacheHitWithinTTL(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t1-kmscache")
	key := issueFullAccessKey(t, env, client.ID)

	for i := 0; i < 3; i++ {
		payload := makeDeterministicBytes(4096+i*128, byte(0x70+i))
		f := uploadFile(t, env, key.APIKey, fmt.Sprintf("cache/f-%d.bin", i), payload, "")
		_, got := downloadFile(t, env, key.APIKey, f.ID)
		if !bytes.Equal(got, payload) {
			t.Fatalf("iteration %d: KMS cache corruption or plaintext mismatch (want sha %s, got %s)", i, sha256Hex(payload), sha256Hex(got))
		}
	}
}

func TestT1_F6_MasterKeyBase64FormatAccepted(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       randomMasterKeyBase64(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
	})

	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sp.AdminToken,
		LocalStorageDir: sp.LocalStorageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp,
	}

	c := createLocalClient(t, isoEnv, "t1-b64key")
	k := issueFullAccessKey(t, isoEnv, c.ID)
	payload := makeDeterministicBytes(1024, 0x81)
	f := uploadFile(t, isoEnv, k.APIKey, "b64/test.bin", payload, "")
	_, got := downloadFile(t, isoEnv, k.APIKey, f.ID)
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch with base64 ARKHOS_MASTER_KEY")
	}
}

func TestT1_F6_MasterKeyHexFormatAccepted(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)

	sp := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      resolveBinaryPath(t),
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
	})

	isoEnv := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp.BaseURL,
		AdminToken:      sp.AdminToken,
		LocalStorageDir: sp.LocalStorageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp,
	}

	c := createLocalClient(t, isoEnv, "t1-hexkey")
	k := issueFullAccessKey(t, isoEnv, c.ID)
	payload := makeDeterministicBytes(1024, 0x82)
	f := uploadFile(t, isoEnv, k.APIKey, "hex/test.bin", payload, "")
	_, got := downloadFile(t, isoEnv, k.APIKey, f.ID)
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch with hex ARKHOS_MASTER_KEY")
	}
}
