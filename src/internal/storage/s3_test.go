package storage_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/storage"
)

func TestNewS3ProviderValidationAndPresign(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, err := storage.NewS3Provider(ctx, storage.S3Config{
		AccessKeyID: "only-key",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewS3Provider half-creds = %v, want ErrInvalidInput", err)
	}

	p, err := storage.NewS3Provider(ctx, storage.S3Config{
		Region:          "us-east-1",
		AccessKeyID:     "test-key",
		SecretAccessKey: "test-secret",
		EndpointURL:     "http://127.0.0.1:9000",
		UsePathStyle:    true,
	})
	if err != nil {
		t.Fatalf("NewS3Provider: %v", err)
	}

	if err := p.EnsureBucket(ctx, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EnsureBucket empty = %v, want ErrInvalidInput", err)
	}
	if _, err := p.PutStream(ctx, "", "k", strings.NewReader("a"), 1, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("PutStream empty bucket = %v, want ErrInvalidInput", err)
	}
	if _, err := p.PutStream(ctx, "b", "", strings.NewReader("a"), 1, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("PutStream empty key = %v, want ErrInvalidInput", err)
	}
	if _, err := p.PutStream(ctx, "b", "k", nil, 0, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("PutStream nil reader = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GetStream(ctx, "b", "k", -1, 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GetStream negative offset = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GetStream(ctx, "b", "k", 0, -2); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GetStream length < -1 = %v, want ErrInvalidInput", err)
	}

	// Presign input validation
	if _, err := p.GeneratePresignedUpload(ctx, "", "k", "text/plain", 10, time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload empty bucket = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedUpload(ctx, "b", "", "text/plain", 10, time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload empty key = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedUpload(ctx, "b", "k", "text/plain", -1, time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload negative size = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedUpload(ctx, "b", "k", "text/plain", 10, 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload zero ttl = %v, want ErrInvalidInput", err)
	}

	up, err := p.GeneratePresignedUpload(ctx, "b", "dir/k.txt", "text/plain", 10, 5*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedUpload: %v", err)
	}
	if up.HTTPMethod != http.MethodPut {
		t.Fatalf("HTTPMethod = %q, want PUT", up.HTTPMethod)
	}
	if up.RequiredHeaders["Content-Type"] != "text/plain" {
		t.Fatalf("RequiredHeaders[Content-Type] = %q, want text/plain", up.RequiredHeaders["Content-Type"])
	}
	if !strings.Contains(up.URL, "/b/dir/k.txt") || !strings.Contains(up.URL, "X-Amz-Signature=") {
		t.Fatalf("GeneratePresignedUpload URL = %q, want path and X-Amz-Signature", up.URL)
	}
	if !up.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("ExpiresAt = %v, want in future", up.ExpiresAt)
	}

	if _, err := p.GeneratePresignedDownload(ctx, "", "k", time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedDownload empty bucket = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedDownload(ctx, "b", "", time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedDownload empty key = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedDownload(ctx, "b", "k", 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedDownload zero ttl = %v, want ErrInvalidInput", err)
	}

	dl, err := p.GeneratePresignedDownload(ctx, "b", "dir/k.txt", 5*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedDownload: %v", err)
	}
	if !strings.Contains(dl.URL, "/b/dir/k.txt") || !strings.Contains(dl.URL, "X-Amz-Signature=") {
		t.Fatalf("GeneratePresignedDownload URL = %q, want path and X-Amz-Signature", dl.URL)
	}
	if !dl.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("ExpiresAt = %v, want in future", dl.ExpiresAt)
	}
}

func TestS3ProviderEnsureBucketRegionAndErrorsMock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("us_east_1_omits_location_constraint", func(t *testing.T) {
		t.Parallel()
		var createBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodHead:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				createBody = string(b)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		p, err := storage.NewS3Provider(ctx, storage.S3Config{
			Region:          "us-east-1",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
			EndpointURL:     srv.URL,
			UsePathStyle:    true,
		})
		if err != nil {
			t.Fatalf("NewS3Provider: %v", err)
		}
		if err := p.EnsureBucket(ctx, "b1"); err != nil {
			t.Fatalf("EnsureBucket: %v", err)
		}
		if strings.Contains(createBody, "LocationConstraint") {
			t.Fatalf("us-east-1 CreateBucket unexpectedly sent LocationConstraint: %s", createBody)
		}
	})

	t.Run("sa_east_1_sends_location_constraint", func(t *testing.T) {
		t.Parallel()
		var createBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodHead:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				createBody = string(b)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer srv.Close()

		p, err := storage.NewS3Provider(ctx, storage.S3Config{
			Region:          "sa-east-1",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
			EndpointURL:     srv.URL,
			UsePathStyle:    true,
		})
		if err != nil {
			t.Fatalf("NewS3Provider: %v", err)
		}
		if err := p.EnsureBucket(ctx, "b2"); err != nil {
			t.Fatalf("EnsureBucket: %v", err)
		}
		if !strings.Contains(createBody, "<LocationConstraint>sa-east-1</LocationConstraint>") {
			t.Fatalf("CreateBucket body = %q, want LocationConstraint sa-east-1", createBody)
		}
	})

	t.Run("head_403_does_not_create_bucket", func(t *testing.T) {
		t.Parallel()
		putCalled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				putCalled = true
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		p, err := storage.NewS3Provider(ctx, storage.S3Config{
			Region:          "us-east-1",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
			EndpointURL:     srv.URL,
			UsePathStyle:    true,
		})
		if err != nil {
			t.Fatalf("NewS3Provider: %v", err)
		}
		if err := p.EnsureBucket(ctx, "b3"); err == nil {
			t.Fatal("EnsureBucket on 403 succeeded, want error")
		}
		if putCalled {
			t.Fatal("CreateBucket was called after HeadBucket 403")
		}
	})

	t.Run("bucket_already_owned_vs_exists", func(t *testing.T) {
		t.Parallel()
		var errCode string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>`+errCode+`</Code><Message>bucket conflict</Message></Error>`)
		}))
		defer srv.Close()

		p, err := storage.NewS3Provider(ctx, storage.S3Config{
			Region:          "us-east-1",
			AccessKeyID:     "k",
			SecretAccessKey: "s",
			EndpointURL:     srv.URL,
			UsePathStyle:    true,
		})
		if err != nil {
			t.Fatalf("NewS3Provider: %v", err)
		}

		errCode = "BucketAlreadyOwnedByYou"
		if err := p.EnsureBucket(ctx, "b4"); err != nil {
			t.Fatalf("BucketAlreadyOwnedByYou = %v, want nil", err)
		}

		errCode = "BucketAlreadyExists"
		if err := p.EnsureBucket(ctx, "b4"); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("BucketAlreadyExists = %v, want ErrConflict", err)
		}
	})
}

func TestS3ProviderGetStreamRangeAndErrorMappingMock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var gotRange string
	statusToReturn := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange = r.Header.Get("Range")
		if statusToReturn == http.StatusNotFound {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>`)
			return
		}
		if statusToReturn == http.StatusRequestedRangeNotSatisfiable {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			_, _ = io.WriteString(w, `<Error><Code>InvalidRange</Code><Message>bad range</Message></Error>`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	p, err := storage.NewS3Provider(ctx, storage.S3Config{
		Region:          "us-east-1",
		AccessKeyID:     "k",
		SecretAccessKey: "s",
		EndpointURL:     srv.URL,
		UsePathStyle:    true,
	})
	if err != nil {
		t.Fatalf("NewS3Provider: %v", err)
	}

	// Full stream: no Range header.
	rc, err := p.GetStream(ctx, "b", "k", 0, 0)
	if err != nil {
		t.Fatalf("GetStream(0,0): %v", err)
	}
	_ = rc.Close()
	if gotRange != "" {
		t.Fatalf("Range header for (0,0) = %q, want empty", gotRange)
	}

	// Bounded slice: bytes=10-14.
	rc, err = p.GetStream(ctx, "b", "k", 10, 5)
	if err != nil {
		t.Fatalf("GetStream(10,5): %v", err)
	}
	_ = rc.Close()
	if gotRange != "bytes=10-14" {
		t.Fatalf("Range header for (10,5) = %q, want %q", gotRange, "bytes=10-14")
	}

	// Open-ended slice: bytes=10-.
	rc, err = p.GetStream(ctx, "b", "k", 10, 0)
	if err != nil {
		t.Fatalf("GetStream(10,0): %v", err)
	}
	_ = rc.Close()
	if gotRange != "bytes=10-" {
		t.Fatalf("Range header for (10,0) = %q, want %q", gotRange, "bytes=10-")
	}

	// 404 -> ErrNotFound on GetStream and Stat.
	statusToReturn = http.StatusNotFound
	if _, err := p.GetStream(ctx, "b", "missing", 0, 0); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetStream 404 = %v, want ErrNotFound", err)
	}
	if _, err := p.Stat(ctx, "b", "missing"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat 404 = %v, want ErrNotFound", err)
	}

	// 416 -> ErrInvalidInput.
	statusToReturn = http.StatusRequestedRangeNotSatisfiable
	if _, err := p.GetStream(ctx, "b", "k", 999, 10); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GetStream 416 = %v, want ErrInvalidInput", err)
	}
}

func TestS3ProviderLiveMinIO(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("ARKHOS_TEST_S3_ENDPOINT"))
	if endpoint == "" {
		endpoint = "http://127.0.0.1:9000"
	}
	accessKey := strings.TrimSpace(os.Getenv("ARKHOS_TEST_S3_ACCESS_KEY"))
	if accessKey == "" {
		accessKey = "arkhosminio"
	}
	secretKey := strings.TrimSpace(os.Getenv("ARKHOS_TEST_S3_SECRET_KEY"))
	if secretKey == "" {
		secretKey = "arkhosminiosecret"
	}
	requireLive := os.Getenv("ARKHOS_REQUIRE_LIVE_S3") == "1"

	probeClient := &http.Client{Timeout: time.Second}
	resp, err := probeClient.Get(strings.TrimRight(endpoint, "/") + "/minio/health/live")
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		if requireLive {
			t.Fatalf("live MinIO unreachable at %s (ARKHOS_REQUIRE_LIVE_S3=1): %v", endpoint, err)
		}
		t.Skipf("skipping live MinIO test; %s unreachable: %v", endpoint, err)
	}
	_ = resp.Body.Close()

	ctx := context.Background()
	p, err := storage.NewS3Provider(ctx, storage.S3Config{
		Region:          "us-east-1",
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		EndpointURL:     endpoint,
		UsePathStyle:    true,
	})
	if err != nil {
		t.Fatalf("NewS3Provider(live MinIO): %v", err)
	}

	bucket := "arkhos-test-" + uuid.NewString()
	var uploadedKeys []string
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, k := range uploadedKeys {
			_ = p.Delete(cleanCtx, bucket, k)
		}
	})

	if err := p.EnsureBucket(ctx, bucket); err != nil {
		t.Fatalf("EnsureBucket(%s): %v", bucket, err)
	}
	if err := p.EnsureBucket(ctx, bucket); err != nil {
		t.Fatalf("EnsureBucket idempotent(%s): %v", bucket, err)
	}

	// Missing bucket upload must fail.
	if _, err := p.PutStream(ctx, "missing-"+uuid.NewString(), "k.bin", strings.NewReader("x"), 1, "application/octet-stream"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("PutStream to missing bucket = %v, want ErrNotFound", err)
	}

	// Test payloads: 0B, small, unknown-length io.Pipe <5 MiB, unknown-length io.Pipe >5 MiB (6 MiB multipart).
	pipePayloadSmall := bytes.Repeat([]byte("S"), 256*1024)
	pipePayloadLarge := bytes.Repeat([]byte("M"), 6*1024*1024)

	runCycle := func(t *testing.T, key string, data []byte, usePipe bool) {
		t.Helper()
		uploadedKeys = append(uploadedKeys, key)

		var r io.Reader
		if usePipe {
			pr, pw := io.Pipe()
			go func() {
				_, wErr := io.Copy(pw, bytes.NewReader(data))
				_ = pw.CloseWithError(wErr)
			}()
			r = pr
		} else {
			r = bytes.NewReader(data)
		}

		etag, err := p.PutStream(ctx, bucket, key, r, -1, "application/octet-stream")
		if err != nil {
			t.Fatalf("PutStream(%s): %v", key, err)
		}
		if etag == "" {
			t.Fatalf("PutStream(%s) returned empty ETag", key)
		}

		stat, err := p.Stat(ctx, bucket, key)
		if err != nil {
			t.Fatalf("Stat(%s): %v", key, err)
		}
		if stat.SizeBytes != int64(len(data)) {
			t.Fatalf("Stat(%s).SizeBytes = %d, want %d", key, stat.SizeBytes, len(data))
		}
		if stat.ETag != etag {
			t.Fatalf("Stat(%s).ETag = %q, want %q", key, stat.ETag, etag)
		}

		rc, err := p.GetStream(ctx, bucket, key, 0, 0)
		if err != nil {
			t.Fatalf("GetStream(%s): %v", key, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", key, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("GetStream(%s) mismatch: got %d bytes, want %d", key, len(got), len(data))
		}

		if len(data) > 5000 {
			sliceRC, err := p.GetStream(ctx, bucket, key, 1024, 2048)
			if err != nil {
				t.Fatalf("GetStream range(%s): %v", key, err)
			}
			sliceGot, err := io.ReadAll(sliceRC)
			_ = sliceRC.Close()
			if err != nil {
				t.Fatalf("ReadAll range(%s): %v", key, err)
			}
			if !bytes.Equal(sliceGot, data[1024:3072]) {
				t.Fatalf("GetStream range(%s) bytes mismatch", key)
			}
		}

		if err := p.Delete(ctx, bucket, key); err != nil {
			t.Fatalf("Delete(%s): %v", key, err)
		}
		if _, err := p.Stat(ctx, bucket, key); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("Stat after Delete(%s) = %v, want ErrNotFound", key, err)
		}
		if err := p.Delete(ctx, bucket, key); err != nil {
			t.Fatalf("Delete idempotent(%s): %v", key, err)
		}
	}

	t.Run("empty_0B", func(t *testing.T) {
		runCycle(t, "empty.bin", []byte{}, false)
	})
	t.Run("small_1KB", func(t *testing.T) {
		runCycle(t, "nested/small.bin", bytes.Repeat([]byte("A"), 1024), false)
	})
	t.Run("pipe_under_5MiB", func(t *testing.T) {
		runCycle(t, "pipe/small-256k.bin", pipePayloadSmall, true)
	})
	t.Run("pipe_multipart_6MiB", func(t *testing.T) {
		runCycle(t, "pipe/large-6m.bin", pipePayloadLarge, true)
	})
}
