//go:build e2e

package e2e_test

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestT3_MultiTenantIsolation_LocalDiskVsMinIO(t *testing.T) {
	env := setupSharedTarget(t)
	tenantA := createLocalClient(t, env, "t3-iso-loc")
	keyA := issueFullAccessKey(t, env, tenantA.ID)

	tenantB := createMinIOClient(t, env, "t3-iso-s3")
	keyB := issueFullAccessKey(t, env, tenantB.ID)

	payloadA := makeDeterministicBytes(4096, 0x10)
	payloadB := makeDeterministicBytes(4096, 0x20)

	fileA := uploadFile(t, env, keyA.APIKey, "invoices/2026/inv.pdf", payloadA, "")
	fileB := uploadFile(t, env, keyB.APIKey, "invoices/2026/inv.pdf", payloadB, "")

	if fileA.SHA256Plaintext == fileB.SHA256Plaintext {
		t.Fatalf("expected distinct payload hashes")
	}

	_, gotA := downloadFile(t, env, keyA.APIKey, fileA.ID)
	_, gotB := downloadFile(t, env, keyB.APIKey, fileB.ID)
	if !bytes.Equal(gotA, payloadA) || !bytes.Equal(gotB, payloadB) {
		t.Fatalf("tenant round-trip payload mismatch")
	}

	// Cross-tenant isolation checks.
	stAB, _, bodyAB, errAB := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+keyA.APIKey, fileB.ID)
	if errAB != nil || (stAB != http.StatusNotFound && stAB != http.StatusForbidden) {
		t.Fatalf("Key A -> File B: expected 404/403, got %d (err=%v)", stAB, errAB)
	}
	if bytes.Contains(bodyAB, payloadB) {
		t.Fatalf("Key A leaked Tenant B plaintext")
	}

	stBA, _, bodyBA, errBA := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+keyB.APIKey, fileA.ID)
	if errBA != nil || (stBA != http.StatusNotFound && stBA != http.StatusForbidden) {
		t.Fatalf("Key B -> File A: expected 404/403, got %d (err=%v)", stBA, errBA)
	}
	if bytes.Contains(bodyBA, payloadA) {
		t.Fatalf("Key B leaked Tenant A plaintext")
	}

	// Storage backend isolation oracle.
	assertLocalObjectSize(t, env.LocalStorageDir, tenantA.BucketName, fileA.StorageObjectKey, fileA.SizeStoredBytes)
	statMinIOObject(t, env.S3, tenantB.BucketName, fileB.StorageObjectKey)
	if _, err := os.Stat(localDiskObjectPath(env.LocalStorageDir, tenantB.BucketName, fileB.StorageObjectKey)); !os.IsNotExist(err) {
		t.Fatalf("expected MinIO tenant B object NOT to exist on LOCAL_DISK (err=%v)", err)
	}
}

func TestT3_MultiKeyOverlappingDisjointScopesAndPrefixes(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t3-multikey")

	kFinRW := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "fin-rw",
		Scopes:              []string{"files:read", "files:write"},
		AllowedPathPrefixes: []string{"financeiro/"},
	})
	kHrW := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "hr-w",
		Scopes:              []string{"files:write"},
		AllowedPathPrefixes: []string{"rh/"},
	})
	kHrR := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "hr-r",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"rh/"},
	})
	kAllR := issueAPIKey(t, env, client.ID, CreateAPIKeyRequest{
		Name:                "all-r",
		Scopes:              []string{"files:read"},
		AllowedPathPrefixes: []string{"*"},
	})

	finPayload := []byte("financeiro data")
	hrPayload := []byte("rh data")

	finFile := uploadFile(t, env, kFinRW.APIKey, "financeiro/a.pdf", finPayload, "")
	_, gotFin := downloadFile(t, env, kFinRW.APIKey, finFile.ID)
	if !bytes.Equal(gotFin, finPayload) {
		t.Fatalf("kFinRW failed downloading financeiro/a.pdf")
	}

	if st, _ := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+kFinRW.APIKey, "rh/blocked.pdf", "", bytes.NewReader([]byte("x")), 1); st != http.StatusForbidden {
		t.Fatalf("kFinRW writing rh/blocked.pdf: expected 403, got %d", st)
	}

	hrFile := uploadFile(t, env, kHrW.APIKey, "rh/b.pdf", hrPayload, "")
	if st, _, _, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+kHrW.APIKey, hrFile.ID); err != nil || st != http.StatusForbidden {
		t.Fatalf("kHrW reading rh/b.pdf: expected 403, got %d (err=%v)", st, err)
	}

	_, gotHR := downloadFile(t, env, kHrR.APIKey, hrFile.ID)
	if !bytes.Equal(gotHR, hrPayload) {
		t.Fatalf("kHrR failed reading rh/b.pdf")
	}
	if st, _, _, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+kHrR.APIKey, finFile.ID); err != nil || st != http.StatusForbidden {
		t.Fatalf("kHrR reading financeiro/a.pdf: expected 403, got %d (err=%v)", st, err)
	}
	if st, _ := uploadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+kHrR.APIKey, "rh/c.pdf", "", bytes.NewReader([]byte("x")), 1); st != http.StatusForbidden {
		t.Fatalf("kHrR writing rh/c.pdf: expected 403, got %d", st)
	}

	_, allFin := downloadFile(t, env, kAllR.APIKey, finFile.ID)
	_, allHR := downloadFile(t, env, kAllR.APIKey, hrFile.ID)
	if !bytes.Equal(allFin, finPayload) || !bytes.Equal(allHR, hrPayload) {
		t.Fatalf("kAllR failed reading across prefixes")
	}
}

func TestT3_TamperCiphertextSingleChunk_LocalDiskAndMinIO(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-tamper1-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-tamper1-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	plaintext := makeDeterministicBytes(64*1024, 0x3A)

	// LOCAL_DISK tamper
	fl := uploadFile(t, env, localKey.APIKey, "tamper/single.bin", plaintext, "")
	localPath := localDiskObjectPath(env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey)
	diskData, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("failed reading local ciphertext: %v", err)
	}
	diskData[len(diskData)/2] ^= 0x01
	if err := os.WriteFile(localPath, diskData, 0o600); err != nil {
		t.Fatalf("failed writing tampered local ciphertext: %v", err)
	}

	st, _, body, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+localKey.APIKey, fl.ID)
	if dlErr == nil && st == http.StatusOK {
		t.Fatalf("LOCAL_DISK tampered ciphertext unexpectedly succeeded with 200 OK")
	}
	if bytes.Contains(body, plaintext[:1024]) {
		t.Fatalf("LOCAL_DISK tampered download leaked unauthenticated plaintext")
	}

	// MinIO tamper
	fs := uploadFile(t, env, s3Key.APIKey, "tamper/single.bin", plaintext, "")
	s3Data := getMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)
	s3Data[len(s3Data)/2] ^= 0x01
	putMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey, s3Data)

	st, _, body, dlErr = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+s3Key.APIKey, fs.ID)
	if dlErr == nil && st == http.StatusOK {
		t.Fatalf("MinIO tampered ciphertext unexpectedly succeeded with 200 OK")
	}
	if bytes.Contains(body, plaintext[:1024]) {
		t.Fatalf("MinIO tampered download leaked unauthenticated plaintext")
	}
}

func TestT3_TamperCiphertextMultiChunkSecondChunk(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-tamper2-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-tamper2-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	const size9MB = 9 * 1024 * 1024 // 3 chunks
	plaintext := makeRandomBytes(t, size9MB)
	// Offset 2*chunkCipherSize + 1024 targets 0-based chunk index 2 (3rd chunk, ~8.5 MB) after 2 valid chunks.
	tamperOffset := 2*chunkCipherSize + 1024

	// Keep an untampered file to verify server health after stream abort.
	healthyFile := uploadFile(t, env, localKey.APIKey, "tamper/healthy.bin", []byte("still healthy"), "")

	// LOCAL_DISK
	fl := uploadFile(t, env, localKey.APIKey, "tamper/multi.bin", plaintext, "")
	localPath := localDiskObjectPath(env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey)
	diskData, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("failed reading local 9MB ciphertext: %v", err)
	}
	diskData[tamperOffset] ^= 0x80
	if err := os.WriteFile(localPath, diskData, 0o600); err != nil {
		t.Fatalf("failed writing tampered local 9MB ciphertext: %v", err)
	}

	st, _, body, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+localKey.APIKey, fl.ID)
	if st == http.StatusOK && dlErr == nil {
		t.Fatalf("LOCAL_DISK tampered chunk index 2 (3rd chunk) unexpectedly returned 200 OK with clean EOF (len=%d)", len(body))
	}
	if dlErr != nil && len(body) > 2*chunkPlainSize {
		t.Fatalf("LOCAL_DISK tampered chunk index 2 (3rd chunk) emitted %d bytes (> 2*chunkPlainSize=%d) before failing (%v)", len(body), 2*chunkPlainSize, dlErr)
	}

	// MinIO
	fs := uploadFile(t, env, s3Key.APIKey, "tamper/multi.bin", plaintext, "")
	s3Data := getMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)
	s3Data[tamperOffset] ^= 0x80
	putMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey, s3Data)

	st, _, body, dlErr = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+s3Key.APIKey, fs.ID)
	if st == http.StatusOK && dlErr == nil {
		t.Fatalf("MinIO tampered chunk index 2 (3rd chunk) unexpectedly returned 200 OK with clean EOF (len=%d)", len(body))
	}
	if dlErr != nil && len(body) > 2*chunkPlainSize {
		t.Fatalf("MinIO tampered chunk index 2 (3rd chunk) emitted %d bytes (> 2*chunkPlainSize=%d) before failing (%v)", len(body), 2*chunkPlainSize, dlErr)
	}

	// Verify server remains healthy.
	_, healthyGot := downloadFile(t, env, localKey.APIKey, healthyFile.ID)
	if string(healthyGot) != "still healthy" {
		t.Fatalf("server unhealthy after tampered multi-chunk download")
	}
}

func TestT3_ReorderChunksInMultiChunkObject(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-reord-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-reord-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	const size9MB = 9 * 1024 * 1024
	plaintext := makeRandomBytes(t, size9MB)

	swapChunks := func(buf []byte) []byte {
		swapped := make([]byte, len(buf))
		copy(swapped, buf)
		copy(swapped[0:chunkCipherSize], buf[chunkCipherSize:2*chunkCipherSize])
		copy(swapped[chunkCipherSize:2*chunkCipherSize], buf[0:chunkCipherSize])
		return swapped
	}

	// LOCAL_DISK
	fl := uploadFile(t, env, localKey.APIKey, "reorder/multi.bin", plaintext, "")
	localPath := localDiskObjectPath(env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey)
	diskData, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("failed reading local ciphertext: %v", err)
	}
	if err := os.WriteFile(localPath, swapChunks(diskData), 0o600); err != nil {
		t.Fatalf("failed writing reordered local ciphertext: %v", err)
	}

	st, _, body, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+localKey.APIKey, fl.ID)
	if dlErr == nil && st == http.StatusOK {
		t.Fatalf("LOCAL_DISK reordered chunks unexpectedly succeeded with 200 OK")
	}
	if bytes.Contains(body, plaintext[:1024]) || bytes.Contains(body, plaintext[chunkPlainSize:chunkPlainSize+1024]) {
		t.Fatalf("LOCAL_DISK reordered download leaked plaintext")
	}

	// MinIO
	fs := uploadFile(t, env, s3Key.APIKey, "reorder/multi.bin", plaintext, "")
	s3Data := getMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)
	putMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey, swapChunks(s3Data))

	st, _, body, dlErr = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+s3Key.APIKey, fs.ID)
	if dlErr == nil && st == http.StatusOK {
		t.Fatalf("MinIO reordered chunks unexpectedly succeeded with 200 OK")
	}
	if bytes.Contains(body, plaintext[:1024]) || bytes.Contains(body, plaintext[chunkPlainSize:chunkPlainSize+1024]) {
		t.Fatalf("MinIO reordered download leaked plaintext")
	}
}

func TestT3_TruncateMultiChunkStreamMissingFinalFlag(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-trunc-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-trunc-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	const size9MB = 9 * 1024 * 1024 // 3 chunks
	plaintext := makeRandomBytes(t, size9MB)
	truncatedLen := 2 * chunkCipherSize // keep chunks 0 & 1 (final_flag=0x00), drop chunk 2

	// LOCAL_DISK
	fl := uploadFile(t, env, localKey.APIKey, "trunc/multi.bin", plaintext, "")
	localPath := localDiskObjectPath(env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey)
	if err := os.Truncate(localPath, int64(truncatedLen)); err != nil {
		t.Fatalf("failed truncating local ciphertext: %v", err)
	}

	st, _, body, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+localKey.APIKey, fl.ID)
	if st == http.StatusOK && dlErr == nil {
		t.Fatalf("LOCAL_DISK truncated stream without final_flag==0x01 returned 200 OK + clean EOF (len=%d)", len(body))
	}

	// MinIO
	fs := uploadFile(t, env, s3Key.APIKey, "trunc/multi.bin", plaintext, "")
	s3Data := getMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)
	putMinIOObjectBytes(t, env.S3, s3Client.BucketName, fs.StorageObjectKey, s3Data[:truncatedLen])

	st, _, body, dlErr = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+s3Key.APIKey, fs.ID)
	if st == http.StatusOK && dlErr == nil {
		t.Fatalf("MinIO truncated stream without final_flag==0x01 returned 200 OK + clean EOF (len=%d)", len(body))
	}
}

func TestT3_CrossFileChunkSwapRejectedByAAD(t *testing.T) {
	env := setupSharedTarget(t)
	client := createLocalClient(t, env, "t3-xswap")
	key := issueFullAccessKey(t, env, client.ID)

	payload1 := makeDeterministicBytes(1024, 0x41)
	payload2 := makeDeterministicBytes(1024, 0x42)

	file1 := uploadFile(t, env, key.APIKey, "swap/file1.bin", payload1, "")
	file2 := uploadFile(t, env, key.APIKey, "swap/file2.bin", payload2, "")

	path1 := localDiskObjectPath(env.LocalStorageDir, client.BucketName, file1.StorageObjectKey)
	path2 := localDiskObjectPath(env.LocalStorageDir, client.BucketName, file2.StorageObjectKey)
	cipher1, err := os.ReadFile(path1)
	if err != nil {
		t.Fatalf("failed reading file1 ciphertext: %v", err)
	}
	if err := os.WriteFile(path2, cipher1, 0o600); err != nil {
		t.Fatalf("failed overwriting file2 ciphertext with file1: %v", err)
	}

	st, _, body, dlErr := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+key.APIKey, file2.ID)
	if dlErr == nil && st == http.StatusOK {
		t.Fatalf("cross-file ciphertext swap unexpectedly succeeded with 200 OK")
	}
	if bytes.Contains(body, payload1) || bytes.Contains(body, payload2) {
		t.Fatalf("cross-file swap leaked plaintext")
	}
}

func TestT3_DeleteCiphertextInStorageThenDownload(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-del-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-del-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	fl := uploadFile(t, env, localKey.APIKey, "gone/local.bin", []byte("local payload"), "")
	flHealthy := uploadFile(t, env, localKey.APIKey, "gone/healthy.bin", []byte("healthy payload"), "")
	if err := os.Remove(localDiskObjectPath(env.LocalStorageDir, localClient.BucketName, fl.StorageObjectKey)); err != nil {
		t.Fatalf("failed deleting local ciphertext: %v", err)
	}

	st, _, body, err := downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+localKey.APIKey, fl.ID)
	if err != nil || st == http.StatusOK {
		t.Fatalf("LOCAL_DISK missing blob: expected error status, got %d (err=%v)", st, err)
	}
	parseErrorEnvelope(t, body)

	fs := uploadFile(t, env, s3Key.APIKey, "gone/s3.bin", []byte("s3 payload"), "")
	deleteMinIOObject(t, env.S3, s3Client.BucketName, fs.StorageObjectKey)

	st, _, body, err = downloadFileRaw(t, env.HTTP, env.BaseURL, "ApiKey "+s3Key.APIKey, fs.ID)
	if err != nil || st == http.StatusOK {
		t.Fatalf("MinIO missing blob: expected error status, got %d (err=%v)", st, err)
	}
	parseErrorEnvelope(t, body)

	// Confirm server continues serving intact files normally.
	_, got := downloadFile(t, env, localKey.APIKey, flHealthy.ID)
	if string(got) != "healthy payload" {
		t.Fatalf("healthy file failed after missing-blob error")
	}
}

func TestT3_ServerRestartColdKMSCacheRecovery(t *testing.T) {
	cfg := loadE2EConfig(t)
	pool := openPGPool(t, cfg.DatabaseURL)
	s3c := newMinIOClient(t, cfg)
	storageDir := t.TempDir()
	masterKey := randomMasterKeyHex(t)
	adminToken := "adm-" + randomHexBytes(t, 16)
	bin := resolveBinaryPath(t)

	sp1 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     cfg.DatabaseURL,
		MasterKey:       masterKey,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
	})
	env1 := &TargetEnv{
		Config:          cfg,
		BaseURL:         sp1.BaseURL,
		AdminToken:      adminToken,
		LocalStorageDir: storageDir,
		DB:              pool,
		S3:              s3c,
		HTTP:            &http.Client{Timeout: 45 * time.Second},
		Server:          sp1,
	}

	localClient := createLocalClient(t, env1, "t3-cold-loc")
	localKey := issueFullAccessKey(t, env1, localClient.ID)
	s3Client := createMinIOClient(t, env1, "t3-cold-s3")
	s3Key := issueFullAccessKey(t, env1, s3Client.ID)

	type uploadedCase struct {
		fileID  string
		apiKey  string
		payload []byte
		sha     string
	}
	var cases []uploadedCase
	for _, sz := range []int{0, chunkPlainSize, 11010048} {
		pLoc := makeDeterministicBytes(sz, byte(sz%199+1))
		fLoc := uploadFile(t, env1, localKey.APIKey, fmt.Sprintf("cold/loc-%d.bin", sz), pLoc, "")
		_, gLoc := downloadFile(t, env1, localKey.APIKey, fLoc.ID)
		if !bytes.Equal(gLoc, pLoc) {
			t.Fatalf("warm cache LOCAL_DISK mismatch for size %d", sz)
		}
		cases = append(cases, uploadedCase{fLoc.ID, localKey.APIKey, pLoc, sha256Hex(pLoc)})

		pS3 := makeDeterministicBytes(sz, byte(sz%199+2))
		fS3 := uploadFile(t, env1, s3Key.APIKey, fmt.Sprintf("cold/s3-%d.bin", sz), pS3, "")
		_, gS3 := downloadFile(t, env1, s3Key.APIKey, fS3.ID)
		if !bytes.Equal(gS3, pS3) {
			t.Fatalf("warm cache MinIO mismatch for size %d", sz)
		}
		cases = append(cases, uploadedCase{fS3.ID, s3Key.APIKey, pS3, sha256Hex(pS3)})
	}

	sp1.StopGraceful(t, 5*time.Second)

	// Boot server #2 with cold in-memory KMS cache.
	sp2 := spawnServerProcess(t, ServerEnvOptions{
		BinaryPath:      bin,
		DatabaseURL:     cfg.DatabaseURL,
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
		HTTP:            &http.Client{Timeout: 45 * time.Second},
		Server:          sp2,
	}

	for i, tc := range cases {
		_, got := downloadFile(t, env2, tc.apiKey, tc.fileID)
		if sha256Hex(got) != tc.sha || !bytes.Equal(got, tc.payload) {
			t.Fatalf("cold-cache recovery case %d (file %s) mismatch", i, tc.fileID)
		}
	}
}

func TestT3_StorageBackendParityAcrossAllBoundaries(t *testing.T) {
	env := setupSharedTarget(t)
	localClient := createLocalClient(t, env, "t3-par-loc")
	localKey := issueFullAccessKey(t, env, localClient.ID)

	s3Client := createMinIOClient(t, env, "t3-par-s3")
	s3Key := issueFullAccessKey(t, env, s3Client.ID)

	matrix := []struct {
		path    string
		payload []byte
		meta    string
	}{
		{"zero.bin", []byte{}, `{"size":"zero"}`},
		{"nested/text/sample.txt", makeDeterministicBytes(512, 0x12), `{"kind":"text"}`},
		{"exact/4mb.bin", makeDeterministicBytes(chunkPlainSize, 0x34), `{"kind":"4mb"}`},
		{"multi/10_5mb.bin", makeDeterministicBytes(11010048, 0x56), `{"kind":"10.5mb"}`},
	}

	for _, item := range matrix {
		fl := uploadFile(t, env, localKey.APIKey, item.path, item.payload, item.meta)
		fs := uploadFile(t, env, s3Key.APIKey, item.path, item.payload, item.meta)

		if fl.MimeType != fs.MimeType {
			t.Fatalf("path %s: mime_type parity mismatch (%q vs %q)", item.path, fl.MimeType, fs.MimeType)
		}
		if fl.SizePlaintextBytes != fs.SizePlaintextBytes || fl.SizeStoredBytes != fs.SizeStoredBytes {
			t.Fatalf("path %s: size parity mismatch", item.path)
		}
		if fl.SHA256Plaintext != fs.SHA256Plaintext {
			t.Fatalf("path %s: sha256 parity mismatch", item.path)
		}

		hl, dl := downloadFile(t, env, localKey.APIKey, fl.ID)
		hs, ds := downloadFile(t, env, s3Key.APIKey, fs.ID)
		if hl.Get("Content-Type") != hs.Get("Content-Type") {
			t.Fatalf("path %s: Content-Type header parity mismatch", item.path)
		}
		if !bytes.Equal(dl, item.payload) || !bytes.Equal(ds, item.payload) {
			t.Fatalf("path %s: downloaded byte stream parity mismatch", item.path)
		}
	}
}
