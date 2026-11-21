//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- F1: Client Onboarding Boundaries & Errors ---

func TestT2_F1_MissingOrInvalidAdminToken(t *testing.T) {
	env := setupSharedTarget(t)
	mutatedToken := env.AdminToken
	if len(mutatedToken) > 0 {
		last := mutatedToken[len(mutatedToken)-1]
		replacement := byte('a')
		if last == 'a' {
			replacement = 'b'
		}
		mutatedToken = mutatedToken[:len(mutatedToken)-1] + string(replacement)
	}

	cases := []struct {
		name       string
		authHeader string
	}{
		{"missing_header", ""},
		{"wrong_bearer", "Bearer completely-wrong-token"},
		{"basic_scheme", "Basic dXNlcjpwYXNz"},
		{"one_char_mutated", "Bearer " + mutatedToken},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			slug := uniqueSlug("t2-noauth")
			payload, _ := json.Marshal(CreateClientRequest{
				Slug:          slug,
				Name:          "Unauthorized Tenant",
				CloudProvider: "LOCAL_DISK",
				BucketName:    uniqueBucket("t2-noauth"),
			})

			headers := map[string]string{"Content-Type": "application/json"}
			if tc.authHeader != "" {
				headers["Authorization"] = tc.authHeader
			}
			status, _, body := doJSONRequest(t, env.HTTP, http.MethodPost, env.BaseURL+"/v1/admin/clients", headers, bytes.NewReader(payload))
			if status != http.StatusUnauthorized {
				t.Fatalf("%s: expected 401 Unauthorized, got %d (%s)", tc.name, status, string(body))
			}
			parseErrorEnvelope(t, body)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var count int
			if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM clients WHERE slug = $1`, slug); err != nil {
				t.Fatalf("DB query failed: %v", err)
			}
			if count != 0 {
				t.Fatalf("expected 0 rows inserted for rejected slug %q, found %d", slug, count)
			}
		})
	}
}

func TestT2_F1_DuplicateClientSlugConflict(t *testing.T) {
	env := setupSharedTarget(t)
	slug := uniqueSlug("t2-dup")

	_ = createClient(t, env, CreateClientRequest{
		Slug:          slug,
		Name:          "Original",
		CloudProvider: "LOCAL_DISK",
		BucketName:    uniqueBucket("t2-dup-a"),
		EnsureBucket:  true,
	})

	payload, _ := json.Marshal(CreateClientRequest{
		Slug:          slug,
		Name:          "Duplicate",
		CloudProvider: "LOCAL_DISK",
		BucketName:    uniqueBucket("t2-dup-b"),
		EnsureBucket:  true,
	})
	status, body := createClientRaw(t, env.HTTP, env.BaseURL, env.AdminToken, payload)
	if status != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate slug %q, got %d (%s)", slug, status, string(body))
	}
	parseErrorEnvelope(t, body)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM clients WHERE slug = $1`, slug); err != nil {
		t.Fatalf("DB query failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 row for slug %q, found %d", slug, count)
	}
}

func TestT2_F1_SlugLengthAndCharacterBoundaries(t *testing.T) {
	env := setupSharedTarget(t)

	invalidSlugs := []string{
		"",
		"Invalid Slug!",
		"../bad",
		strings.Repeat("a", 65),
	}
	for _, bad := range invalidSlugs {
		payload, _ := json.Marshal(CreateClientRequest{
			Slug:          bad,
			Name:          "Invalid Slug Tenant",
			CloudProvider: "LOCAL_DISK",
			BucketName:    uniqueBucket("t2-badslug"),
		})
		status, body := createClientRaw(t, env.HTTP, env.BaseURL, env.AdminToken, payload)
		if status != http.StatusBadRequest {
			t.Fatalf("slug %q: expected 400 Bad Request, got %d (%s)", bad, status, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	// 48-char valid slug exceeds 32-char key_prefix limit and must truncate key_prefix cleanly.
	longSlug := "slug-" + strings.Repeat("x", 30) + "-" + randomHexBytes(t, 6)
	if len(longSlug) != 48 {
		t.Fatalf("test setup error: expected 48-char slug, got %d", len(longSlug))
	}
	c := createClient(t, env, CreateClientRequest{
		Slug:          longSlug,
		Name:          "Long Slug Tenant",
		CloudProvider: "LOCAL_DISK",
		BucketName:    uniqueBucket("t2-longslug"),
		EnsureBucket:  true,
	})
	key := issueFullAccessKey(t, env, c.ID)
	if len(key.KeyPrefix) == 0 || len(key.KeyPrefix) > 32 {
		t.Fatalf("expected key_prefix <= 32 chars for 48-char slug, got len=%d (%q)", len(key.KeyPrefix), key.KeyPrefix)
	}
}

func TestT2_F1_InvalidProviderOrModeOrMalformedJSON(t *testing.T) {
	env := setupSharedTarget(t)

	invalidPayloads := []struct {
		name string
		raw  string
	}{
		{"malformed_json", `{"slug": "broken",`},
		{"missing_bucket", fmt.Sprintf(`{"slug": %q, "name": "No Bucket", "cloud_provider": "LOCAL_DISK"}`, uniqueSlug("t2-nobkt"))},
		{"invalid_provider", fmt.Sprintf(`{"slug": %q, "name": "Bad Prov", "cloud_provider": "FTP", "bucket_name": "bkt"}`, uniqueSlug("t2-ftp"))},
		{"invalid_upload_mode", fmt.Sprintf(`{"slug": %q, "name": "Bad Mode", "cloud_provider": "LOCAL_DISK", "bucket_name": "bkt", "default_upload_mode": "INVALID"}`, uniqueSlug("t2-mode"))},
		{"invalid_kms_provider", fmt.Sprintf(`{"slug": %q, "name": "Bad KMS", "cloud_provider": "LOCAL_DISK", "bucket_name": "bkt", "kms_provider": "UNKNOWN"}`, uniqueSlug("t2-kms"))},
	}

	for _, tc := range invalidPayloads {
		t.Run(tc.name, func(t *testing.T) {
			status, body := createClientRaw(t, env.HTTP, env.BaseURL, env.AdminToken, []byte(tc.raw))
			if status != http.StatusBadRequest {
				t.Fatalf("%s: expected 400 Bad Request, got %d (%s)", tc.name, status, string(body))
			}
			parseErrorEnvelope(t, body)
		})
	}
}

func TestT2_F1_S3UnreachableOrMissingBucketFails(t *testing.T) {
	env := setupSharedTarget(t)

	t.Run("unreachable_endpoint_ensure_bucket", func(t *testing.T) {
		closedPort := allocateFreePort(t)
		slug := uniqueSlug("t2-s3fail")

		payload, _ := json.Marshal(CreateClientRequest{
			Slug:          slug,
			Name:          "Unreachable S3",
			CloudProvider: "AWS_S3",
			BucketName:    uniqueBucket("t2-s3fail"),
			CloudRegion:   "us-east-1",
			CloudCredentials: map[string]any{
				"access_key_id":     "arkhosminio",
				"secret_access_key": "arkhosminiosecret",
				"endpoint_url":      fmt.Sprintf("http://127.0.0.1:%d", closedPort),
				"use_path_style":    true,
			},
			EnsureBucket: true,
		})

		status, body := createClientRaw(t, env.HTTP, env.BaseURL, env.AdminToken, payload)
		if status != http.StatusInternalServerError && status != http.StatusBadGateway {
			t.Fatalf("expected 500 or 502 on unreachable S3 EnsureBucket, got %d (%s)", status, string(body))
		}
		parseErrorEnvelope(t, body)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var count int
		if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM clients WHERE slug = $1`, slug); err != nil {
			t.Fatalf("DB query failed: %v", err)
		}
		if count != 0 {
			t.Fatalf("expected 0 orphaned client rows after EnsureBucket failure, found %d", count)
		}
	})

	t.Run("missing_bucket_upload_fails", func(t *testing.T) {
		missingBucket := uniqueBucket("t2-missing-bkt")
		client := createClient(t, env, CreateClientRequest{
			Slug:             uniqueSlug("t2-missing-bkt"),
			Name:             "Missing Bucket S3",
			CloudProvider:    "AWS_S3",
			BucketName:       missingBucket,
			CloudRegion:      env.Config.MinIORegion,
			CloudCredentials: minioCredentialsMap(env.Config),
			EnsureBucket:     false,
		})
		key := issueFullAccessKey(t, env, client.ID)

		payload := makeDeterministicBytes(512, 0x7a)
		status, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, "missing/test.bin", "", bytes.NewReader(payload), int64(len(payload)))
		if status != http.StatusInternalServerError {
			t.Fatalf("expected 500 Internal Server Error on upload to nonexistent MinIO bucket %q, got %d (%s)", missingBucket, status, string(body))
		}
		parseErrorEnvelope(t, body)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var count int
		if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM files WHERE client_id = $1`, client.ID); err != nil {
			t.Fatalf("DB query failed: %v", err)
		}
		if count != 0 {
			t.Fatalf("expected 0 orphaned files rows after missing-bucket upload failure, found %d", count)
		}
	})
}

// --- F2: API Key Issuance & Auth/AuthZ Boundaries ---

func TestT2_F2_APIKeyIssuanceInvalidOrMissingClient(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-keyerr")

	validBody, _ := json.Marshal(CreateAPIKeyRequest{
		Name:                "k1",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"*"},
	})

	// (a) Malformed client_id UUID -> 400
	status, body := issueAPIKeyRaw(t, env.HTTP, env.BaseURL, env.AdminToken, "not-a-uuid", validBody)
	if status != http.StatusBadRequest {
		t.Fatalf("malformed client_id: expected 400, got %d (%s)", status, string(body))
	}
	parseErrorEnvelope(t, body)

	// (b) Nonexistent UUID -> 404
	status, body = issueAPIKeyRaw(t, env.HTTP, env.BaseURL, env.AdminToken, "019345a8-7c20-7000-8000-000000000001", validBody)
	if status != http.StatusNotFound {
		t.Fatalf("nonexistent client_id: expected 404, got %d (%s)", status, string(body))
	}
	parseErrorEnvelope(t, body)

	// (c) Missing admin token -> 401
	status, body = issueAPIKeyRaw(t, env.HTTP, env.BaseURL, "", client.ID, validBody)
	if status != http.StatusUnauthorized {
		t.Fatalf("missing admin token: expected 401, got %d (%s)", status, string(body))
	}
	parseErrorEnvelope(t, body)

	// (d) Empty scopes -> 400
	emptyScopes, _ := json.Marshal(CreateAPIKeyRequest{
		Name:                "empty-scopes",
		Scopes:              []string{},
		AllowedPathPrefixes: []string{"*"},
	})
	status, body = issueAPIKeyRaw(t, env.HTTP, env.BaseURL, env.AdminToken, client.ID, emptyScopes)
	if status != http.StatusBadRequest {
		t.Fatalf("empty scopes: expected 400, got %d (%s)", status, string(body))
	}
	parseErrorEnvelope(t, body)
}

func TestT2_F2_MissingMalformedAndUnknownAPIKey(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-badkey")
	validKey := issueFullAccessKey(t, env, client.ID)
	f := uploadFile(t, env, validKey.APIKey, "auth/seed.bin", makeDeterministicBytes(64, 0x01), "")

	authHeaders := []string{
		"",
		"ApiKey ",
		"ApiKey ak_live_fake_00000000000000000000000000000000",
	}

	for _, hdr := range authHeaders {
		upStatus, upBody := uploadFileRaw(t, env.HTTP, env.BaseURL, hdr, "auth/reject.bin", "", bytes.NewReader([]byte("x")), 1)
		if upStatus != http.StatusUnauthorized {
			t.Fatalf("upload with auth %q: expected 401, got %d (%s)", hdr, upStatus, string(upBody))
		}
		parseErrorEnvelope(t, upBody)

		dlStatus, _, dlBody, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, hdr, f.ID)
		if dlErr != nil {
			t.Fatalf("download error: %v", dlErr)
		}
		if dlStatus != http.StatusUnauthorized {
			t.Fatalf("download with auth %q: expected 401, got %d (%s)", hdr, dlStatus, string(dlBody))
		}
		parseErrorEnvelope(t, dlBody)
	}
}

func TestT2_F2_ExpiredAndRevokedAPIKey(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-exp-rev")

	seedKey := issueFullAccessKey(t, env, client.ID)
	f := uploadFile(t, env, seedKey.APIKey, "lifecycle/item.bin", makeDeterministicBytes(128, 0x02), "")

	// (a) Expired key
	expKey := issueFullAccessKey(t, env, client.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := env.DB.Exec(ctx, `UPDATE client_api_keys SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1`, expKey.ID); err != nil {
		t.Fatalf("failed expiring key in DB: %v", err)
	}

	st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+expKey.APIKey, "lifecycle/exp.bin", "", bytes.NewReader([]byte("x")), 1)
	if st != http.StatusUnauthorized {
		t.Fatalf("expired key upload: expected 401, got %d (%s)", st, string(body))
	}
	parseErrorEnvelope(t, body)

	st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+expKey.APIKey, f.ID)
	if err != nil || st != http.StatusUnauthorized {
		t.Fatalf("expired key download: expected 401, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)

	// (b) Revoked key
	revKey := issueFullAccessKey(t, env, client.ID)
	if _, err := env.DB.Exec(ctx, `UPDATE client_api_keys SET revoked_at = NOW() WHERE id = $1`, revKey.ID); err != nil {
		t.Fatalf("failed revoking key in DB: %v", err)
	}

	st, body = uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+revKey.APIKey, "lifecycle/rev.bin", "", bytes.NewReader([]byte("x")), 1)
	if st != http.StatusUnauthorized {
		t.Fatalf("revoked key upload: expected 401, got %d (%s)", st, string(body))
	}
	parseErrorEnvelope(t, body)

	st, _, body, err = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+revKey.APIKey, f.ID)
	if err != nil || st != http.StatusUnauthorized {
		t.Fatalf("revoked key download: expected 401, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)
}

func TestT2_F2_SuspendedAndRevokedClientStatus(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-cstatus")
	key := issueFullAccessKey(t, env, client.ID)
	payload := makeDeterministicBytes(128, 0x03)
	f := uploadFile(t, env, key.APIKey, "status/file.bin", payload, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, blockedStatus := range []string{"SUSPENDED", "REVOKED"} {
		if _, err := env.DB.Exec(ctx, `UPDATE clients SET status = $1 WHERE id = $2`, blockedStatus, client.ID); err != nil {
			t.Fatalf("failed setting client status %s: %v", blockedStatus, err)
		}

		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, "status/blocked.bin", "", bytes.NewReader(payload), int64(len(payload)))
		if st != http.StatusForbidden && st != http.StatusUnauthorized {
			t.Fatalf("client status %s upload: expected 403/401, got %d (%s)", blockedStatus, st, string(body))
		}
		parseErrorEnvelope(t, body)

		st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, f.ID)
		if err != nil || (st != http.StatusForbidden && st != http.StatusUnauthorized) {
			t.Fatalf("client status %s download: expected 403/401, got %d (err=%v, body=%s)", blockedStatus, st, err, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	if _, err := env.DB.Exec(ctx, `UPDATE clients SET status = 'ACTIVE' WHERE id = $1`, client.ID); err != nil {
		t.Fatalf("failed restoring client ACTIVE: %v", err)
	}
	_, got := downloadFile(t, env, key.APIKey, f.ID)
	if !bytes.Equal(got, payload) {
		t.Fatalf("expected download to succeed again after restoring ACTIVE")
	}
}

func TestT2_F2_WrongScopeAndWrongPathPrefix(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-abac")

	fullKey := issueFullAccessKey(t, env, client.ID)
	hrFile := uploadFile(t, env, fullKey.APIKey, "rh/doc.pdf", makePDFPayload("hr-1", 512), "")

	readOnlyKey := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "ro",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"*"},
	})
	writeOnlyKey := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "wo",
		Scopes:              []string{"files:write"},
		AllowedPathPrefixes: []string{"*"},
	})
	finKey := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "fin-only",
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"financeiro/"},
	})

	// (a) files:read-only tries upload -> 403
	st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+readOnlyKey.APIKey, "any/a.txt", "", bytes.NewReader([]byte("x")), 1)
	if st != http.StatusForbidden {
		t.Fatalf("read-only upload: expected 403, got %d (%s)", st, string(body))
	}
	parseErrorEnvelope(t, body)

	// (b) files:write-only tries download -> 403
	st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+writeOnlyKey.APIKey, hrFile.ID)
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("write-only download: expected 403, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)

	// (c) prefix "financeiro/" must reject both "rh/doc.pdf" AND "financeiro_extra/doc.pdf"
	for _, disallowed := range []string{"rh/other.pdf", "financeiro_extra/doc.pdf"} {
		st, body = uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+finKey.APIKey, disallowed, "", bytes.NewReader([]byte("x")), 1)
		if st != http.StatusForbidden {
			t.Fatalf("prefix upload %q: expected 403, got %d (%s)", disallowed, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	// (d) prefix "financeiro/" cannot download file at "rh/doc.pdf" -> 403
	st, _, body, err = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+finKey.APIKey, hrFile.ID)
	if err != nil || st != http.StatusForbidden {
		t.Fatalf("prefix download cross-folder: expected 403, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)
}

// --- F3: Streaming Encrypted Upload Boundaries ---

func TestT2_F3_UploadZeroBytesEmptyFile(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-zero")
	key := issueFullAccessKey(t, env, client.ID)

	f := uploadFile(t, env, key.APIKey, "empty/zero.bin", []byte{}, "")
	if f.SizePlaintextBytes != 0 {
		t.Fatalf("expected 0 plaintext bytes, got %d", f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != 16 {
		t.Fatalf("expected 16 stored bytes (1 GCM tag chunk), got %d", f.SizeStoredBytes)
	}
	if f.SHA256Plaintext != emptySHA256 {
		t.Fatalf("expected empty sha256 %s, got %s", emptySHA256, f.SHA256Plaintext)
	}
	if f.MimeType != "application/octet-stream" {
		t.Fatalf("expected application/octet-stream for 0B file, got %q", f.MimeType)
	}

	assertLocalObjectSize(t, env.LocalStorageDir, client.BucketName, f.StorageObjectKey, 16)
	_, downloaded := downloadFile(t, env, key.APIKey, f.ID)
	if len(downloaded) != 0 {
		t.Fatalf("expected 0 downloaded bytes, got %d", len(downloaded))
	}
}

func TestT2_F3_UploadExactOneChunk4MB(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-4mb")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeRandomBytes(t, chunkPlainSize) // 4,194,304 B
	f := uploadFile(t, env, key.APIKey, "bva/exact-4mb.bin", payload, "")

	if f.SizePlaintextBytes != chunkPlainSize {
		t.Fatalf("expected %d plaintext bytes, got %d", chunkPlainSize, f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != chunkCipherSize {
		t.Fatalf("expected %d stored bytes (no extra empty chunk), got %d", chunkCipherSize, f.SizeStoredBytes)
	}
	assertLocalObjectSize(t, env.LocalStorageDir, client.BucketName, f.StorageObjectKey, chunkCipherSize)
}

func TestT2_F3_UploadChunkBoundaryPlusOneByte(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-4mb-1")
	key := issueFullAccessKey(t, env, client.ID)

	const size = chunkPlainSize + 1 // 4,194,305 B -> 2 chunks
	payload := makeRandomBytes(t, size)
	f := uploadFile(t, env, key.APIKey, "bva/4mb-plus-1.bin", payload, "")

	wantStored := int64(size + 2*gcmTagSize) // 4,194,337 B
	if f.SizePlaintextBytes != size {
		t.Fatalf("expected %d plaintext bytes, got %d", size, f.SizePlaintextBytes)
	}
	if f.SizeStoredBytes != wantStored {
		t.Fatalf("expected %d stored bytes, got %d", wantStored, f.SizeStoredBytes)
	}
	assertLocalObjectSize(t, env.LocalStorageDir, client.BucketName, f.StorageObjectKey, wantStored)
}

func TestT2_F3_UploadLargeMultiChunk10_5MB(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t2-10mb-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t2-10mb-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	const size10_5MB = 11010048 // 10.5 MB -> 3 chunks
	wantStored := int64(size10_5MB + 3*gcmTagSize)
	payload := makeRandomBytes(t, size10_5MB)
	wantHash := sha256Hex(payload)

	fl := uploadFile(t, env, localKey.APIKey, "large/10_5mb.bin", payload, "")
	if fl.SizeStoredBytes != wantStored || fl.SHA256Plaintext != wantHash {
		t.Fatalf("LOCAL_DISK 10.5MB mismatch: stored=%d (want %d) sha=%s", fl.SizeStoredBytes, wantStored, fl.SHA256Plaintext)
	}
	assertLocalObjectSize(t, env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey, wantStored)

	fs := uploadFile(t, env, s3Key.APIKey, "large/10_5mb.bin", payload, "")
	if fs.SizeStoredBytes != wantStored || fs.SHA256Plaintext != wantHash {
		t.Fatalf("MinIO 10.5MB mismatch: stored=%d (want %d) sha=%s", fs.SizeStoredBytes, wantStored, fs.SHA256Plaintext)
	}
	head := statMinIOObject(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)
	if *head.ContentLength != wantStored {
		t.Fatalf("MinIO ContentLength mismatch: want %d got %d", wantStored, *head.ContentLength)
	}
}

func TestT2_F3_UploadDuplicateLogicalPathCreatesNewVersion(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-dup-path")
	key := issueFullAccessKey(t, env, client.ID)

	firstPayload := []byte("first version content")
	first := uploadFile(t, env, key.APIKey, "a/b.txt", firstPayload, "")
	if first.Version != 1 {
		t.Fatalf("expected version 1, got %d", first.Version)
	}

	secondPayload := []byte("second version content")
	second := uploadFile(t, env, key.APIKey, "a/b.txt", secondPayload, "")
	if second.Version != 2 {
		t.Fatalf("expected version 2 on duplicate logical_path, got %d", second.Version)
	}
	if second.ID == first.ID {
		t.Fatalf("expected distinct file IDs for v1 and v2")
	}

	_, downloadedV1 := downloadFile(t, env, key.APIKey, first.ID)
	if !bytes.Equal(downloadedV1, firstPayload) {
		t.Fatalf("original v1 file was altered after v2 upload")
	}
	_, downloadedV2 := downloadFile(t, env, key.APIKey, second.ID)
	if !bytes.Equal(downloadedV2, secondPayload) {
		t.Fatalf("v2 file content mismatch")
	}
}

func TestT2_F3_UploadMalformedFileMetadataHeader(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-badmeta")
	key := issueFullAccessKey(t, env, client.ID)

	badHeaders := []string{
		`{not-json`,
		`[1,2,3]`,
		`"just-a-string"`,
	}

	for i, badMeta := range badHeaders {
		payload := []byte("metadata test")
		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, fmt.Sprintf("meta/bad-%d.txt", i), badMeta, bytes.NewReader(payload), int64(len(payload)))
		if st != http.StatusBadRequest {
			t.Fatalf("bad X-File-Metadata %q: expected 400, got %d (%s)", badMeta, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM files WHERE client_id = $1`, client.ID); err != nil {
		t.Fatalf("DB query failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 files created on malformed metadata headers, found %d", count)
	}
}

// --- F4: Streaming Decrypted Download & Integrity Boundaries ---

func TestT2_F4_DownloadZeroBytesExact4MBAnd10_5MB(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t2-dl-bva-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t2-dl-bva-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	sizes := []int{0, chunkPlainSize, chunkPlainSize + 1, 11010048}
	for _, sz := range sizes {
		payload := makeDeterministicBytes(sz, byte(sz%251+1))
		wantHash := sha256Hex(payload)
		path := fmt.Sprintf("bva/size-%d.bin", sz)

		fl := uploadFile(t, env, localKey.APIKey, path, payload, "")
		hl, dl := downloadFile(t, env, localKey.APIKey, fl.ID)
		if hl.Get("Content-Length") != fmt.Sprintf("%d", sz) {
			t.Fatalf("LOCAL_DISK size %d Content-Length=%q", sz, hl.Get("Content-Length"))
		}
		if sha256Hex(dl) != wantHash || !bytes.Equal(dl, payload) {
			t.Fatalf("LOCAL_DISK download mismatch for size %d", sz)
		}

		fs := uploadFile(t, env, s3Key.APIKey, path, payload, "")
		hs, ds := downloadFile(t, env, s3Key.APIKey, fs.ID)
		if hs.Get("Content-Length") != fmt.Sprintf("%d", sz) {
			t.Fatalf("MinIO size %d Content-Length=%q", sz, hs.Get("Content-Length"))
		}
		if sha256Hex(ds) != wantHash || !bytes.Equal(ds, payload) {
			t.Fatalf("MinIO download mismatch for size %d", sz)
		}
	}
}

func TestT2_F4_DownloadNonexistentAndInvalidFileID(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-dl-404")
	key := issueFullAccessKey(t, env, client.ID)

	st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, "not-a-uuid")
	if err != nil || st != http.StatusBadRequest {
		t.Fatalf("invalid file_id: expected 400, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)

	st, _, body, err = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, "019345a8-7c20-7000-8000-000000000000")
	if err != nil || st != http.StatusNotFound {
		t.Fatalf("missing file_id: expected 404, got %d (err=%v, body=%s)", st, err, string(body))
	}
	parseErrorEnvelope(t, body)
}

func TestT2_F4_DownloadCrossTenantIsolation(t *testing.T) {
	env := setupSharedTarget(t)
	tenantA := createLocalClient(t, env, "t2-iso-a")
	keyA := issueFullAccessKey(t, env, tenantA.ID)

	tenantB := createLocalClient(t, env, "t2-iso-b")
	keyB := issueFullAccessKey(t, env, tenantB.ID)

	secretB := []byte("confidential tenant B payload")
	fileB := uploadFile(t, env, keyB.APIKey, "secret/b.txt", secretB, "")

	st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+keyA.APIKey, fileB.ID)
	if err != nil {
		t.Fatalf("cross-tenant request transport error: %v", err)
	}
	if st != http.StatusNotFound && st != http.StatusForbidden {
		t.Fatalf("expected 404 or 403 on cross-tenant file download, got %d (%s)", st, string(body))
	}
	if bytes.Contains(body, secretB) {
		t.Fatalf("cross-tenant response leaked Tenant B plaintext")
	}
	parseErrorEnvelope(t, body)
}

func TestT2_F4_DownloadNonSealedFileRejected(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-nonsealed")
	key := issueFullAccessKey(t, env, client.ID)

	secret := []byte("should not download when unsealed")
	f := uploadFile(t, env, key.APIKey, "states/test.txt", secret, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for _, status := range []string{"PENDING_UPLOAD", "DELETED", "CORRUPTED"} {
		if _, err := env.DB.Exec(ctx, `UPDATE files SET status = $1 WHERE id = $2`, status, f.ID); err != nil {
			t.Fatalf("failed updating file status to %s: %v", status, err)
		}
		st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, f.ID)
		if err != nil {
			t.Fatalf("transport error for status %s: %v", status, err)
		}
		if st == http.StatusOK || bytes.Contains(body, secret) {
			t.Fatalf("file with status %s must not be downloadable (status=%d)", status, st)
		}
		parseErrorEnvelope(t, body)
	}
}

func TestT2_F4_DownloadExact4MBBoundaryNoTrailingChunk(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-dl-4mb")
	key := issueFullAccessKey(t, env, client.ID)

	payload := makeRandomBytes(t, chunkPlainSize)
	wantHash := sha256Hex(payload)
	f := uploadFile(t, env, key.APIKey, "exact/4mb.bin", payload, "")

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/files/%s/content", env.BaseURL, f.ID), nil)
	if err != nil {
		t.Fatalf("failed building request: %v", err)
	}
	req.Header.Set("Authorization", "ApiKey "+key.APIKey)

	resp, err := env.HTTP.Do(req)
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK, got %d (%s)", resp.StatusCode, string(b))
	}

	got, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		t.Fatalf("expected clean EOF on exact 4MB stream, got read error: %v", readErr)
	}
	if len(got) != chunkPlainSize || sha256Hex(got) != wantHash {
		t.Fatalf("exact 4MB stream length/hash mismatch: len=%d", len(got))
	}
}

// --- F5: Path Sanitization & Storage Keying Boundaries ---

func TestT2_F5_RejectEmptyWhitespaceAndRootSlash(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-path-empty")
	key := issueFullAccessKey(t, env, client.ID)

	badPaths := []string{"", "   ", "/", " / "}
	for _, p := range badPaths {
		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, p, "", bytes.NewReader([]byte("x")), 1)
		if st != http.StatusBadRequest {
			t.Fatalf("path %q: expected 400, got %d (%s)", p, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}
}

func TestT2_F5_RejectPathTraversalAndDotSegments(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-path-trav")
	key := issueFullAccessKey(t, env, client.ID)

	badPaths := []string{
		"../secret.pdf",
		"a/../b.pdf",
		"a/b/..",
		"./file.pdf",
		"a/./b.pdf",
		"..",
		".",
	}
	for _, p := range badPaths {
		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, p, "", bytes.NewReader([]byte("x")), 1)
		if st != http.StatusBadRequest {
			t.Fatalf("traversal path %q: expected 400, got %d (%s)", p, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM files WHERE client_id = $1`, client.ID); err != nil {
		t.Fatalf("DB query failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 files created on traversal paths, found %d", count)
	}
}

func TestT2_F5_RejectDuplicateAndTrailingSlashes(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-path-slash")
	key := issueFullAccessKey(t, env, client.ID)

	badPaths := []string{"a//b.pdf", "//a/b.pdf", "dir/", "a/b/c/"}
	for _, p := range badPaths {
		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, p, "", bytes.NewReader([]byte("x")), 1)
		if st != http.StatusBadRequest {
			t.Fatalf("slash path %q: expected 400, got %d (%s)", p, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}
}

func TestT2_F5_RejectBackslashesAndControlChars(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t2-path-ctrl")
	key := issueFullAccessKey(t, env, client.ID)

	// Note: standard net/textproto trims leading/trailing ASCII OWS from HTTP header values,
	// so internal spaces or backslashes can be tested via http.Client while leading/trailing
	// spaces and control characters are tested via raw TCP framing below.
	stdBadPaths := []string{
		`a\b.pdf`,
		"/ a/b.pdf",
		"a/ b.pdf",
		"a /b.pdf",
	}
	for _, p := range stdBadPaths {
		st, body := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, p, "", bytes.NewReader([]byte("x")), 1)
		if st != http.StatusBadRequest {
			t.Fatalf("bad path %q: expected 400, got %d (%s)", p, st, string(body))
		}
		parseErrorEnvelope(t, body)
	}

	// Control characters sent over raw TCP so Go's net/http client does not reject them pre-flight.
	u, err := url.Parse(env.BaseURL)
	if err != nil {
		t.Fatalf("invalid baseURL: %v", err)
	}
	ctrlPaths := []string{
		"a/b\x00c.pdf",
		"a/\nb.pdf",
		"a/\tb.pdf",
		"a/\x7fb.pdf",
	}
	for _, p := range ctrlPaths {
		rawReq := fmt.Sprintf(
			"POST /v1/files/upload HTTP/1.1\r\nHost: %s\r\nAuthorization: ApiKey %s\r\nX-Logical-Path: %s\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
			u.Host, key.APIKey, p,
		)
		st, respBody := sendRawTCPHTTPRequest(t, env.BaseURL, rawReq)
		if st != http.StatusBadRequest {
			t.Fatalf("control-char path %q: expected 400 Bad Request, got %d (%s)", p, st, respBody)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := env.DB.QueryRowScan(ctx, []any{&count}, `SELECT COUNT(*) FROM files WHERE client_id = $1`, client.ID); err != nil {
		t.Fatalf("DB query failed: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 files created on control-char/backslash paths, found %d", count)
	}
}

func TestT2_F5_StorageObjectKeyUniquePerFileAcrossClients(t *testing.T) {
	env := setupSharedTarget(t)
	clientA := createLocalClient(t, env, "t2-uniq-a")
	keyA := issueFullAccessKey(t, env, clientA.ID)

	clientB := createLocalClient(t, env, "t2-uniq-b")
	keyB := issueFullAccessKey(t, env, clientB.ID)

	dataA := []byte("payload A")
	dataB := []byte("payload B")

	fileA := uploadFile(t, env, keyA.APIKey, "shared/doc.pdf", dataA, "")
	fileB := uploadFile(t, env, keyB.APIKey, "shared/doc.pdf", dataB, "")

	if fileA.ID == fileB.ID {
		t.Fatalf("expected distinct file IDs across clients")
	}
	if fileA.StorageObjectKey == fileB.StorageObjectKey {
		t.Fatalf("expected distinct storage_object_key per file_id, both got %q", fileA.StorageObjectKey)
	}
	if fileA.StorageObjectKey != fmt.Sprintf("shared/%s_doc.pdf", fileA.ID) {
		t.Fatalf("unexpected key A: %q", fileA.StorageObjectKey)
	}
	if fileB.StorageObjectKey != fmt.Sprintf("shared/%s_doc.pdf", fileB.ID) {
		t.Fatalf("unexpected key B: %q", fileB.StorageObjectKey)
	}

	_, gotA := downloadFile(t, env, keyA.APIKey, fileA.ID)
	_, gotB := downloadFile(t, env, keyB.APIKey, fileB.ID)
	if !bytes.Equal(gotA, dataA) || !bytes.Equal(gotB, dataB) {
		t.Fatalf("payload cross-contamination or mismatch")
	}
}

// --- F6: Server Lifecycle, Config & Artifacts Boundaries ---

func TestT2_F6_StartupFailsOnMissingOrInvalidMasterKey(t *testing.T) {
	cfg := loadE2EConfig(t)
	bin := resolveBinaryPath(t)

	cases := []struct {
		name      string
		masterKey string
	}{
		{"empty", ""},
		{"too_short", "too-short"},
		{"hex_31_bytes", strings.Repeat("ab", 31)},
		{"non_hex_64_chars", strings.Repeat("z", 64)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, logs := runServerExpectFailure(t, ServerEnvOptions{
				BinaryPath:      bin,
				DatabaseURL:     cfg.DatabaseURL,
				MasterKey:       tc.masterKey,
				AdminToken:      "adm-" + randomHexBytes(t, 16),
				LocalStorageDir: t.TempDir(),
			}, 10*time.Second)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %s master key; logs:\n%s", tc.name, logs)
			}
		})
	}
}

func TestT2_F6_StartupFailsOnMissingAdminTokenOrBadDB(t *testing.T) {
	cfg := loadE2EConfig(t)
	bin := resolveBinaryPath(t)

	code, logs := runServerExpectFailure(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "",
		LocalStorageDir: t.TempDir(),
	}, 10*time.Second)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when ARKHOS_ADMIN_TOKEN is empty; logs:\n%s", logs)
	}

	closedDBPort := allocateFreePort(t)
	code, logs = runServerExpectFailure(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     fmt.Sprintf("postgres://arkhos:arkhos@127.0.0.1:%d/arkhos?sslmode=disable&connect_timeout=2", closedDBPort),
		MasterKey:       randomMasterKeyHex(t),
		AdminToken:      "adm-" + randomHexBytes(t, 16),
		LocalStorageDir: t.TempDir(),
	}, 15*time.Second)
	if code == 0 {
		t.Fatalf("expected non-zero exit code when DB is unreachable; logs:\n%s", logs)
	}
}

func TestT2_F6_IdempotentAutoMigrationOnRestart(t *testing.T) {
	cfg := loadE2EConfig(t)
	isoDSN := createIsolatedDatabase(t, cfg.DatabaseURL)
	storageDir := t.TempDir()
	masterKey := randomMasterKeyHex(t)
	adminToken := "adm-" + randomHexBytes(t, 16)
	bin := resolveBinaryPath(t)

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
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp1,
	}

	client := createLocalClient(t, env1, "t2-idem")
	key := issueFullAccessKey(t, env1, client.ID)
	payload := makeDeterministicBytes(4096, 0x91)
	f := uploadFile(t, env1, key.APIKey, "idem/persisted.bin", payload, "")
	sp1.StopGraceful(t, 5*time.Second)

	// Boot second server against the already-migrated database and existing data.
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
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp2,
	}
	_, got := downloadFile(t, env2, key.APIKey, f.ID)
	if !bytes.Equal(got, payload) {
		t.Fatalf("persisted file mismatch after idempotent restart")
	}
}

func TestT2_F6_PostmanCollectionAndComposeContractCheck(t *testing.T) {
	root := resolveRepoRoot(t)

	postmanPath := filepath.Join(root, "docs", "arkhos.postman_collection.json")
	postmanRaw, err := os.ReadFile(postmanPath)
	if err != nil {
		t.Fatalf("failed reading Postman collection %s: %v", postmanPath, err)
	}
	var postmanObj map[string]any
	if err := json.Unmarshal(postmanRaw, &postmanObj); err != nil {
		t.Fatalf("invalid Postman JSON in %s: %v", postmanPath, err)
	}
	postmanText := string(postmanRaw)
	for _, requiredFragment := range []string{
		"/v1/admin/clients",
		"/api-keys",
		"/v1/files/upload",
		"/content",
	} {
		if !strings.Contains(postmanText, requiredFragment) {
			t.Fatalf("Postman collection %s missing Journey 1 endpoint fragment %q", postmanPath, requiredFragment)
		}
	}

	composePath := filepath.Join(root, "iac", "docker-compose.yml")
	composeRaw, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("failed reading docker-compose.yml %s: %v", composePath, err)
	}
	composeText := string(composeRaw)
	for _, requiredToken := range []string{
		"postgres:16",
		"minio",
		"healthcheck",
		"ARKHOS_POSTGRES_PORT",
		"ARKHOS_MINIO_API_PORT",
	} {
		if !strings.Contains(composeText, requiredToken) {
			t.Fatalf("docker-compose.yml %s missing required token %q", composePath, requiredToken)
		}
	}
}

func TestT2_F6_WrongMasterKeyOnRestartFailsDecryptionCleanly(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)
	storageDir := t.TempDir()
	adminToken := "adm-" + randomHexBytes(t, 16)
	bin := resolveBinaryPath(t)

	keyA := randomMasterKeyHex(t)
	keyB := randomMasterKeyHex(t)

	sp1 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       keyA,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
	})
	env1 := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp1.BaseURL,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp1,
	}

	client := createLocalClient(t, env1, "t2-wrongmk")
	apiKey := issueFullAccessKey(t, env1, client.ID)
	secret := []byte("encrypted under master key A")
	f := uploadFile(t, env1, apiKey.APIKey, "mk/secret.txt", secret, "")
	sp1.StopGraceful(t, 5*time.Second)

	// Restart with a different 32-byte ARKHOS_MASTER_KEY.
	sp2 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       keyB,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
	})
	env2 := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp2.BaseURL,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		HTTP:            &http.Client{Timeout: 15 * time.Second},
		Server:          sp2,
	}

	st, _, body, err := downloadFileRaw(t, env2.HTTP, env2.BaseURL, "ApiKey "+apiKey.APIKey, f.ID)
	if err != nil {
		t.Fatalf("unexpected transport error on wrong master key download: %v", err)
	}
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error on KEK unwrap auth failure, got %d (%s)", st, string(body))
	}
	if bytes.Contains(body, secret) {
		t.Fatalf("response leaked plaintext despite wrong master key")
	}
	parseErrorEnvelope(t, body)

	// Verify server remains alive and healthy for new clients created under Master Key B.
	newClient := createLocalClient(t, env2, "t2-mkb-ok")
	newKey := issueFullAccessKey(t, env2, newClient.ID)
	msg := []byte("healthy under key B")
	nf := uploadFile(t, env2, newKey.APIKey, "mk/ok.txt", msg, "")
	_, got := downloadFile(t, env2, newKey.APIKey, nf.ID)
	if !bytes.Equal(got, msg) {
		t.Fatalf("server failed serving new client after KEK unwrap failure")
	}
}
