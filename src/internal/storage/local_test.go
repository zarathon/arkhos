package storage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/storage"
)

func TestNewLocalProviderValidation(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "   ", "\t\n"} {
		if _, err := storage.NewLocalProvider(raw); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("NewLocalProvider(%q) error = %v, want ErrInvalidInput", raw, err)
		}
	}

	// Regular file cannot be used as rootDir.
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := storage.NewLocalProvider(filePath); err == nil {
		t.Fatal("NewLocalProvider(regular file) succeeded, want error")
	}
}

func TestLocalProviderEnsureBucketIdempotentAndConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()

	p, err := storage.NewLocalProvider(root)
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}

	if err := p.EnsureBucket(ctx, "tenant-a"); err != nil {
		t.Fatalf("EnsureBucket first call: %v", err)
	}
	if err := p.EnsureBucket(ctx, "tenant-a"); err != nil {
		t.Fatalf("EnsureBucket second call (idempotent): %v", err)
	}

	// Conflict when a regular file already exists with the bucket name.
	conflictPath := filepath.Join(root, "file-collision")
	if err := os.WriteFile(conflictPath, []byte("occupied"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := p.EnsureBucket(ctx, "file-collision"); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("EnsureBucket on existing regular file = %v, want ErrConflict", err)
	}
}

func TestLocalProviderLifecyclePayloads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := storage.NewLocalProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	if err := p.EnsureBucket(ctx, "acme-bucket"); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}

	multiMB := bytes.Repeat([]byte("arkhos-local-stream-"), 300*1024) // ~6 MB

	cases := []struct {
		name    string
		key     string
		payload []byte
	}{
		{name: "empty_0B", key: "empty.bin", payload: []byte{}},
		{name: "small_nested", key: "finance/2026/11/invoice.pdf", payload: []byte("hello arkhos storage")},
		{name: "multi_mb", key: "archives/big/blob.bin", payload: multiMB},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sum := sha256.Sum256(tc.payload)
			wantETag := hex.EncodeToString(sum[:])

			// Wrap in io.Reader only (unknown length, non-Seeker).
			r := struct{ io.Reader }{Reader: bytes.NewReader(tc.payload)}
			etag, err := p.PutStream(ctx, "acme-bucket", tc.key, r, -1, "application/octet-stream")
			if err != nil {
				t.Fatalf("PutStream: %v", err)
			}
			if etag != wantETag {
				t.Fatalf("PutStream etag = %q, want %q", etag, wantETag)
			}

			stat, err := p.Stat(ctx, "acme-bucket", tc.key)
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if stat.SizeBytes != int64(len(tc.payload)) {
				t.Fatalf("Stat SizeBytes = %d, want %d", stat.SizeBytes, len(tc.payload))
			}
			if stat.ETag != etag {
				t.Fatalf("Stat ETag = %q, want %q", stat.ETag, etag)
			}
			if stat.LastModified.IsZero() {
				t.Fatal("Stat LastModified is zero")
			}

			rc, err := p.GetStream(ctx, "acme-bucket", tc.key, 0, 0)
			if err != nil {
				t.Fatalf("GetStream: %v", err)
			}
			got, err := io.ReadAll(rc)
			closeErr := rc.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if closeErr != nil {
				t.Fatalf("Close: %v", closeErr)
			}
			if !bytes.Equal(got, tc.payload) {
				t.Fatalf("downloaded payload mismatch (got %d bytes, want %d bytes)", len(got), len(tc.payload))
			}

			if err := p.Delete(ctx, "acme-bucket", tc.key); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			// Idempotent delete.
			if err := p.Delete(ctx, "acme-bucket", tc.key); err != nil {
				t.Fatalf("Delete idempotent: %v", err)
			}
			if _, err := p.Stat(ctx, "acme-bucket", tc.key); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("Stat after Delete = %v, want ErrNotFound", err)
			}
			if _, err := p.GetStream(ctx, "acme-bucket", tc.key, 0, 0); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("GetStream after Delete = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestLocalProviderPutStreamMissingBucketAndNilReader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := storage.NewLocalProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}

	if _, err := p.PutStream(ctx, "missing-bucket", "a.txt", strings.NewReader("hi"), 2, "text/plain"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("PutStream into missing bucket = %v, want ErrNotFound", err)
	}

	if err := p.EnsureBucket(ctx, "existing"); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}
	if _, err := p.PutStream(ctx, "existing", "a.txt", nil, 0, "text/plain"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("PutStream with nil reader = %v, want ErrInvalidInput", err)
	}
}

func TestLocalProviderGetStreamRangeAndCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := storage.NewLocalProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	if err := p.EnsureBucket(ctx, "range-bucket"); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}

	data := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if _, err := p.PutStream(ctx, "range-bucket", "alpha.txt", bytes.NewReader(data), int64(len(data)), "text/plain"); err != nil {
		t.Fatalf("PutStream: %v", err)
	}

	// Invalid offset / length.
	if _, err := p.GetStream(ctx, "range-bucket", "alpha.txt", -1, 5); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("negative offset = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GetStream(ctx, "range-bucket", "alpha.txt", 0, -2); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("length < -1 = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GetStream(ctx, "range-bucket", "alpha.txt", int64(len(data)), 1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("offset == fileSize = %v, want ErrInvalidInput", err)
	}
	if _, err := p.GetStream(ctx, "range-bucket", "alpha.txt", int64(len(data)+10), 1); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("offset > fileSize = %v, want ErrInvalidInput", err)
	}

	// Partial slice.
	rc, err := p.GetStream(ctx, "range-bucket", "alpha.txt", 10, 6)
	if err != nil {
		t.Fatalf("GetStream partial: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || string(got) != "ABCDEF" {
		t.Fatalf("partial read = (%q, %v), want (%q, nil)", string(got), err, "ABCDEF")
	}

	// Open-ended slice from offset to EOF (length == 0 and length == -1).
	for _, length := range []int64{0, -1} {
		rc, err := p.GetStream(ctx, "range-bucket", "alpha.txt", 30, length)
		if err != nil {
			t.Fatalf("GetStream open-ended (length=%d): %v", length, err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || string(got) != "UVWXYZ" {
			t.Fatalf("open-ended read (length=%d) = (%q, %v), want (%q, nil)", length, string(got), err, "UVWXYZ")
		}
	}

	// Context cancellation mid-stream.
	cancelCtx, cancel := context.WithCancel(ctx)
	rc, err = p.GetStream(cancelCtx, "range-bucket", "alpha.txt", 0, 0)
	if err != nil {
		t.Fatalf("GetStream before cancel: %v", err)
	}
	oneByte := make([]byte, 1)
	if _, err := rc.Read(oneByte); err != nil {
		t.Fatalf("first Read before cancel: %v", err)
	}
	cancel()
	if _, err := rc.Read(oneByte); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read after cancel = %v, want context.Canceled", err)
	}
	_ = rc.Close()
}

func TestLocalProviderTraversalAndSymlinkRejection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("WriteFile outside: %v", err)
	}

	p, err := storage.NewLocalProvider(root)
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	if err := p.EnsureBucket(ctx, "safe-bucket"); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}

	badBuckets := []string{"..", ".", "a/b", `a\b`, " lead", "trail ", "bad\x00bucket", "bad\nbucket"}
	for _, b := range badBuckets {
		if err := p.EnsureBucket(ctx, b); !errors.Is(err, domain.ErrInvalidPath) {
			t.Fatalf("EnsureBucket(%q) = %v, want ErrInvalidPath", b, err)
		}
	}
	if err := p.EnsureBucket(ctx, ""); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("EnsureBucket(\"\") = %v, want ErrInvalidInput", err)
	}

	badKeys := []string{
		"",
		"/",
		"/leading.txt",
		"trailing/",
		"a//b.txt",
		"../escape.txt",
		"a/../../escape.txt",
		"./dot.txt",
		"a/./dot.txt",
		`a\b.txt`,
		"bad\x00key.txt",
		"bad\nkey.txt",
		" leading.txt",
		"trailing.txt ",
		string([]byte{0xff, 0xfe}),
	}
	for _, k := range badKeys {
		if _, err := p.PutStream(ctx, "safe-bucket", k, strings.NewReader("x"), 1, "text/plain"); !errors.Is(err, domain.ErrInvalidPath) {
			t.Fatalf("PutStream(key=%q) = %v, want ErrInvalidPath", k, err)
		}
		if _, err := p.GetStream(ctx, "safe-bucket", k, 0, 0); !errors.Is(err, domain.ErrInvalidPath) {
			t.Fatalf("GetStream(key=%q) = %v, want ErrInvalidPath", k, err)
		}
		if _, err := p.Stat(ctx, "safe-bucket", k); !errors.Is(err, domain.ErrInvalidPath) {
			t.Fatalf("Stat(key=%q) = %v, want ErrInvalidPath", k, err)
		}
		if err := p.Delete(ctx, "safe-bucket", k); !errors.Is(err, domain.ErrInvalidPath) {
			t.Fatalf("Delete(key=%q) = %v, want ErrInvalidPath", k, err)
		}
	}

	// Symlink escape inside bucket must be rejected on all operations.
	symlinkObj := filepath.Join(root, "safe-bucket", "link.txt")
	if err := os.Symlink(outsideFile, symlinkObj); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := p.GetStream(ctx, "safe-bucket", "link.txt", 0, 0); !errors.Is(err, domain.ErrInvalidPath) {
		t.Fatalf("GetStream on symlink = %v, want ErrInvalidPath", err)
	}
	if _, err := p.Stat(ctx, "safe-bucket", "link.txt"); !errors.Is(err, domain.ErrInvalidPath) {
		t.Fatalf("Stat on symlink = %v, want ErrInvalidPath", err)
	}
	if _, err := p.PutStream(ctx, "safe-bucket", "link.txt", strings.NewReader("x"), 1, "text/plain"); !errors.Is(err, domain.ErrInvalidPath) {
		t.Fatalf("PutStream on symlink = %v, want ErrInvalidPath", err)
	}
	if err := p.Delete(ctx, "safe-bucket", "link.txt"); !errors.Is(err, domain.ErrInvalidPath) {
		t.Fatalf("Delete on symlink = %v, want ErrInvalidPath", err)
	}
}

func TestLocalProviderPresignedNotSupported(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p, err := storage.NewLocalProvider(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}

	if _, err := p.GeneratePresignedUpload(ctx, "b", "k", "application/octet-stream", 10, 60); !errors.Is(err, domain.ErrNotSupported) {
		t.Fatalf("GeneratePresignedUpload = %v, want ErrNotSupported", err)
	}
	if _, err := p.GeneratePresignedDownload(ctx, "b", "k", 60); !errors.Is(err, domain.ErrNotSupported) {
		t.Fatalf("GeneratePresignedDownload = %v, want ErrNotSupported", err)
	}
}
