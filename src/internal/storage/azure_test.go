package storage_test

import (
	"bytes"
	"context"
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

func TestNewAzureProviderValidationAndPresignHeaders(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Missing credentials and no endpoint -> ErrInvalidInput
	if _, err := storage.NewAzureProvider(ctx, storage.AzureConfig{}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewAzureProvider empty = %v, want ErrInvalidInput", err)
	}

	// Half-specified credentials -> ErrInvalidInput
	if _, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		AccountName: "only-account",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewAzureProvider half-creds = %v, want ErrInvalidInput", err)
	}

	// Invalid base64 AccountKey -> ErrInvalidInput
	if _, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		AccountName: "devstoreaccount1",
		AccountKey:  "***not-base64***",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewAzureProvider invalid key = %v, want ErrInvalidInput", err)
	}

	// Malformed ConnectionString -> ErrInvalidInput
	if _, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		ConnectionString: "AccountName=onlyname",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("NewAzureProvider bad conn string = %v, want ErrInvalidInput", err)
	}

	// Valid ConnectionString
	connStr := fmt.Sprintf(
		"DefaultEndpointsProtocol=http;AccountName=%s;AccountKey=%s;BlobEndpoint=http://127.0.0.1:10000/%s;",
		storage.DefaultAzuriteAccountName,
		storage.DefaultAzuriteAccountKey,
		storage.DefaultAzuriteAccountName,
	)
	p, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		ConnectionString: connStr,
	})
	if err != nil {
		t.Fatalf("NewAzureProvider(ConnectionString): %v", err)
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

	// Presigned upload MUST include x-ms-blob-type: BlockBlob
	up, err := p.GeneratePresignedUpload(ctx, "az-container", "media/video.mp4", "video/mp4", 4096, 10*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedUpload: %v", err)
	}
	if up.HTTPMethod != http.MethodPut {
		t.Fatalf("HTTPMethod = %q, want PUT", up.HTTPMethod)
	}
	if up.RequiredHeaders["x-ms-blob-type"] != "BlockBlob" {
		t.Fatalf("RequiredHeaders[x-ms-blob-type] = %q, want BlockBlob", up.RequiredHeaders["x-ms-blob-type"])
	}
	if up.RequiredHeaders["Content-Type"] != "video/mp4" {
		t.Fatalf("RequiredHeaders[Content-Type] = %q, want video/mp4", up.RequiredHeaders["Content-Type"])
	}
	if !strings.Contains(up.URL, "/devstoreaccount1/az-container/") ||
		!strings.Contains(up.URL, "sig=") ||
		!strings.Contains(up.URL, "sp=cw") {
		t.Fatalf("GeneratePresignedUpload URL = %q, want SAS query parameters with sp=cw and sig=", up.URL)
	}

	dl, err := p.GeneratePresignedDownload(ctx, "az-container", "media/video.mp4", 10*time.Minute)
	if err != nil {
		t.Fatalf("GeneratePresignedDownload: %v", err)
	}
	if !strings.Contains(dl.URL, "/devstoreaccount1/az-container/") ||
		!strings.Contains(dl.URL, "sig=") ||
		!strings.Contains(dl.URL, "sp=r") {
		t.Fatalf("GeneratePresignedDownload URL = %q, want SAS query parameters with sp=r and sig=", dl.URL)
	}
}

func TestAzureProviderMockHTTPServer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var containerCreated bool
	var storedBlob []byte
	var gotRange string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-ms-request-id", "req-1")
		w.Header().Set("x-ms-version", "2021-12-02")

		// Create container: PUT /devstoreaccount1/c1?restype=container
		if r.Method == http.MethodPut && r.URL.Query().Get("restype") == "container" {
			if containerCreated {
				w.Header().Set("x-ms-error-code", "ContainerAlreadyExists")
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>ContainerAlreadyExists</Code><Message>Container already exists</Message></Error>`)
				return
			}
			containerCreated = true
			w.Header().Set("ETag", `"0x8D1"`)
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusCreated)
			return
		}

		// Stat (GetProperties): HEAD /devstoreaccount1/c1/b1
		if r.Method == http.MethodHead && r.URL.Path == "/devstoreaccount1/c1/b1" {
			if storedBlob == nil {
				w.Header().Set("x-ms-error-code", "BlobNotFound")
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(storedBlob)))
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("ETag", `"az-etag-99"`)
			w.Header().Set("Last-Modified", "Sat, 21 Nov 2026 10:00:00 GMT")
			w.Header().Set("x-ms-blob-type", "BlockBlob")
			w.WriteHeader(http.StatusOK)
			return
		}

		// DownloadStream: GET /devstoreaccount1/c1/b1
		if r.Method == http.MethodGet && r.URL.Path == "/devstoreaccount1/c1/b1" {
			gotRange = r.Header.Get("x-ms-range")
			if gotRange == "" {
				gotRange = r.Header.Get("Range")
			}
			if storedBlob == nil {
				w.Header().Set("x-ms-error-code", "BlobNotFound")
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>BlobNotFound</Code><Message>Not found</Message></Error>`)
				return
			}
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("ETag", `"az-etag-99"`)
			w.Header().Set("Last-Modified", "Sat, 21 Nov 2026 10:00:00 GMT")
			w.Header().Set("x-ms-blob-type", "BlockBlob")
			if gotRange == "bytes=1-4" && len(storedBlob) >= 5 {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 1-4/%d", len(storedBlob)))
				w.Header().Set("Content-Length", "4")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(storedBlob[1:5])
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(storedBlob)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(storedBlob)
			return
		}

		// DeleteBlob: DELETE /devstoreaccount1/c1/b1
		if r.Method == http.MethodDelete && r.URL.Path == "/devstoreaccount1/c1/b1" {
			if storedBlob == nil {
				w.Header().Set("x-ms-error-code", "BlobNotFound")
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>BlobNotFound</Code><Message>Not found</Message></Error>`)
				return
			}
			storedBlob = nil
			w.WriteHeader(http.StatusAccepted)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	p, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		EndpointURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewAzureProvider: %v", err)
	}

	if err := p.EnsureBucket(ctx, "c1"); err != nil {
		t.Fatalf("EnsureBucket(create): %v", err)
	}
	if err := p.EnsureBucket(ctx, "c1"); err != nil {
		t.Fatalf("EnsureBucket(ContainerAlreadyExists): %v", err)
	}

	if _, err := p.Stat(ctx, "c1", "b1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat missing = %v, want ErrNotFound", err)
	}

	storedBlob = []byte("ABCDEFGHIJ")
	stat, err := p.Stat(ctx, "c1", "b1")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.SizeBytes != 10 || stat.ETag != "az-etag-99" || stat.ContentType != "application/pdf" {
		t.Fatalf("Stat = %+v", stat)
	}

	rc, err := p.GetStream(ctx, "c1", "b1", 0, 0)
	if err != nil {
		t.Fatalf("GetStream(0,0): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, storedBlob) {
		t.Fatalf("GetStream(0,0) = %q, want %q", got, storedBlob)
	}

	rcSlice, err := p.GetStream(ctx, "c1", "b1", 1, 4)
	if err != nil {
		t.Fatalf("GetStream(1,4): %v", err)
	}
	gotSlice, _ := io.ReadAll(rcSlice)
	_ = rcSlice.Close()
	if !bytes.Equal(gotSlice, []byte("BCDE")) {
		t.Fatalf("GetStream(1,4) = %q, want BCDE", gotSlice)
	}

	if err := p.Delete(ctx, "c1", "b1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := p.Delete(ctx, "c1", "b1"); err != nil {
		t.Fatalf("Delete idempotent: %v", err)
	}
}

func TestAzureProviderLiveAzurite(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("ARKHOS_TEST_AZURE_ENDPOINT"))
	if endpoint == "" {
		endpoint = "http://127.0.0.1:10000"
	}
	requireLive := os.Getenv("ARKHOS_REQUIRE_LIVE_AZURE") == "1"

	ctx := context.Background()
	p, err := storage.NewAzureProvider(ctx, storage.AzureConfig{
		EndpointURL: endpoint,
	})
	if err != nil {
		t.Fatalf("NewAzureProvider: %v", err)
	}

	container := "arkhos-az-" + uuid.NewString()
	if err := p.EnsureBucket(ctx, container); err != nil {
		if requireLive {
			t.Fatalf("live Azurite unreachable at %s: %v", endpoint, err)
		}
		t.Skipf("skipping live Azurite test; %s unreachable: %v", endpoint, err)
	}
	if err := p.EnsureBucket(ctx, container); err != nil {
		t.Fatalf("EnsureBucket idempotent: %v", err)
	}

	key := "nested/test.bin"
	payload := []byte("hello azure blob storage emulator")
	etag, err := p.PutStream(ctx, container, key, bytes.NewReader(payload), int64(len(payload)), "application/octet-stream")
	if err != nil {
		t.Fatalf("PutStream: %v", err)
	}
	if etag == "" {
		t.Fatal("PutStream returned empty etag")
	}

	stat, err := p.Stat(ctx, container, key)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.SizeBytes != int64(len(payload)) {
		t.Fatalf("Stat.SizeBytes = %d, want %d", stat.SizeBytes, len(payload))
	}

	rc, err := p.GetStream(ctx, container, key, 0, 0)
	if err != nil {
		t.Fatalf("GetStream: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetStream mismatch: got %q, want %q", got, payload)
	}

	if err := p.Delete(ctx, container, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := p.Stat(ctx, container, key); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("Stat after Delete = %v, want ErrNotFound", err)
	}
}
