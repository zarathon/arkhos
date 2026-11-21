package storage_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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

func generateTestServiceAccountJSON(t *testing.T, projectID, email string) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8,
	})
	payload := map[string]string{
		"type":         "service_account",
		"project_id":   projectID,
		"client_email": email,
		"private_key":  string(pemBytes),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func TestNewGCSProviderValidationAndPresign(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if _, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		ClientEmail: "only-email@project.iam.gserviceaccount.com",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewGCSProvider half-creds = %v, want ErrInvalidInput", err)
	}

	if _, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		ServiceAccountJSON: []byte(`{"client_email":"bad"}`),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewGCSProvider missing private_key = %v, want ErrInvalidInput", err)
	}

	if _, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		ServiceAccountJSON: []byte(`{"client_email":"a@b.com","private_key":"not-a-pem"}`),
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewGCSProvider invalid PEM = %v, want ErrInvalidInput", err)
	}

	if _, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		EndpointURL: "://bad-url",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewGCSProvider invalid endpoint = %v, want ErrInvalidInput", err)
	}

	saJSON := generateTestServiceAccountJSON(t, "test-proj", "signer@test-proj.iam.gserviceaccount.com")
	p, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		EndpointURL:        "http://127.0.0.1:4443",
		ServiceAccountJSON: saJSON,
	})
	if err != nil {
		t.Fatalf("NewGCSProvider: %v", err)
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

	if _, err := p.GeneratePresignedUpload(ctx, "", "k", "image/png", 100, time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload empty bucket = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedUpload(ctx, "b", "k", "image/png", -1, time.Minute); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload negative size = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GeneratePresignedUpload(ctx, "b", "k", "image/png", 10, 0); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("GeneratePresignedUpload zero ttl = %v, want ErrInvalidInput", err)
	}

	up, err := p.GeneratePresignedUpload(ctx, "gcs-bkt", "folder/pic.png", "image/png", 1024, 10*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedUpload: %v", err)
	}
	if up.HTTPMethod != http.MethodPut {
		t.Fatalf("HTTPMethod = %q, want PUT", up.HTTPMethod)
	}
	if up.RequiredHeaders["Content-Type"] != "image/png" {
		t.Fatalf("RequiredHeaders[Content-Type] = %q, want image/png", up.RequiredHeaders["Content-Type"])
	}
	if !strings.HasPrefix(up.URL, "http://127.0.0.1:4443/gcs-bkt/folder/pic.png?") ||
		!strings.Contains(up.URL, "X-Goog-Algorithm=GOOG4-RSA-SHA256") ||
		!strings.Contains(up.URL, "X-Goog-Signature=") {
		t.Fatalf("GeneratePresignedUpload URL = %q, want V4 signed URL on emulator host", up.URL)
	}

	dl, err := p.GeneratePresignedDownload(ctx, "gcs-bkt", "folder/pic.png", 10*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedDownload: %v", err)
	}
	if !strings.HasPrefix(dl.URL, "http://127.0.0.1:4443/gcs-bkt/folder/pic.png?") ||
		!strings.Contains(dl.URL, "X-Goog-Algorithm=GOOG4-RSA-SHA256") {
		t.Fatalf("GeneratePresignedDownload URL = %q, want V4 signed URL", dl.URL)
	}
}

func TestGCSProviderMockHTTPServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var bucketExists bool
	var storedData []byte
	var lastRangeHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		// Bucket Attrs: GET /storage/v1/b/{bucket}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/") && !strings.Contains(r.URL.Path, "/o"):
			if !bucketExists {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"Not Found"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind":"storage#bucket","id":"b1","name":"b1"}`)

		// Bucket Create: POST /storage/v1/b
		case r.Method == http.MethodPost && r.URL.Path == "/storage/v1/b":
			bucketExists = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind":"storage#bucket","id":"b1","name":"b1"}`)

		// Object Stat: GET /storage/v1/b/{bucket}/o/{object}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/b1/o/"):
			if storedData == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"Object not found"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"kind":"storage#object","bucket":"b1","name":"k1","size":"%d","etag":"etag-123","contentType":"text/plain","updated":"2026-11-21T10:00:00Z"}`, len(storedData))

		// Object Delete: DELETE /storage/v1/b/{bucket}/o/{object}
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/storage/v1/b/b1/o/"):
			if storedData == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"Object not found"}}`)
				return
			}
			storedData = nil
			w.WriteHeader(http.StatusNoContent)

		// XML Object Read: GET /b1/k1
		case r.Method == http.MethodGet && r.URL.Path == "/b1/k1":
			lastRangeHeader = r.Header.Get("Range")
			if storedData == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"etag-123"`)
			if lastRangeHeader == "bytes=2-5" && len(storedData) >= 6 {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 2-5/%d", len(storedData)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(storedData[2:6])
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(storedData)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		EndpointURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewGCSProvider: %v", err)
	}

	if err := p.EnsureBucket(ctx, "b1"); err != nil {
		t.Fatalf("EnsureBucket(create): %v", err)
	}
	if err := p.EnsureBucket(ctx, "b1"); err != nil {
		t.Fatalf("EnsureBucket(existing): %v", err)
	}

	// Missing object Stat -> ErrNotFound
	if _, err := p.Stat(ctx, "b1", "k1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat missing = %v, want ErrNotFound", err)
	}

	storedData = []byte("0123456789")
	stat, err := p.Stat(ctx, "b1", "k1")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.SizeBytes != 10 || stat.ETag != "etag-123" || stat.ContentType != "text/plain" {
		t.Fatalf("Stat = %+v", stat)
	}

	rc, err := p.GetStream(ctx, "b1", "k1", 0, 0)
	if err != nil {
		t.Fatalf("GetStream(0,0): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, storedData) {
		t.Fatalf("GetStream(0,0) = %q, want %q", got, storedData)
	}

	rcRange, err := p.GetStream(ctx, "b1", "k1", 2, 4)
	if err != nil {
		t.Fatalf("GetStream(2,4): %v", err)
	}
	gotRange, _ := io.ReadAll(rcRange)
	_ = rcRange.Close()
	if lastRangeHeader != "bytes=2-5" || !bytes.Equal(gotRange, []byte("2345")) {
		t.Fatalf("GetStream(2,4) header=%q body=%q", lastRangeHeader, gotRange)
	}

	if err := p.Delete(ctx, "b1", "k1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	// Idempotent delete on 404
	if err := p.Delete(ctx, "b1", "k1"); err != nil {
		t.Fatalf("Delete idempotent: %v", err)
	}
}

func TestGCSProviderLiveEmulator(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("ARKHOS_TEST_GCS_ENDPOINT"))
	if endpoint == "" {
		endpoint = "http://127.0.0.1:4443"
	}
	requireLive := os.Getenv("ARKHOS_REQUIRE_LIVE_GCS") == "1"

	probeClient := &http.Client{Timeout: time.Second}
	resp, err := probeClient.Get(strings.TrimRight(endpoint, "/") + "/storage/v1/b")
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		if requireLive {
			t.Fatalf("live fake-gcs-server unreachable at %s: %v", endpoint, err)
		}
		t.Skipf("skipping live fake-gcs-server test; %s unreachable: %v", endpoint, err)
	}
	_ = resp.Body.Close()

	ctx := context.Background()
	p, err := storage.NewGCSProvider(ctx, storage.GCSConfig{
		EndpointURL: endpoint,
	})
	if err != nil {
		t.Fatalf("NewGCSProvider: %v", err)
	}

	bucket := "arkhos-gcs-" + uuid.NewString()
	if err := p.EnsureBucket(ctx, bucket); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}
	if err := p.EnsureBucket(ctx, bucket); err != nil {
		t.Fatalf("EnsureBucket idempotent: %v", err)
	}

	key := "dir/hello.txt"
	payload := []byte("hello google cloud storage emulator")
	etag, err := p.PutStream(ctx, bucket, key, bytes.NewReader(payload), int64(len(payload)), "text/plain")
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}
	if etag == "" {
		t.Fatal("PutStream returned empty etag")
	}

	stat, err := p.Stat(ctx, bucket, key)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.SizeBytes != int64(len(payload)) {
		t.Fatalf("Stat.SizeBytes = %d, want %d", stat.SizeBytes, len(payload))
	}

	rc, err := p.GetStream(ctx, bucket, key, 0, 0)
	if err != nil {
		t.Fatalf("GetStream: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetStream mismatch: got %q, want %q", got, payload)
	}

	if err := p.Delete(ctx, bucket, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := p.Stat(ctx, bucket, key); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after Delete = %v, want ErrNotFound", err)
	}
}
