package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zarathon/arkhos/internal/domain"
)

// LocalProvider implements Provider backed by a local filesystem directory.
type LocalProvider struct {
	rootDir string
}

// NewLocalProvider creates and initializes a LocalProvider rooted at rootDir.
func NewLocalProvider(rootDir string) (*LocalProvider, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return nil, fmt.Errorf("storage: local root directory is required: %w", domain.ErrInvalidInput)
	}
	absRoot, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("storage: resolve local root directory: %w", err)
	}
	if err := os.MkdirAll(absRoot, 0o750); err != nil {
		return nil, fmt.Errorf("storage: create local root directory: %w", err)
	}
	info, err := os.Stat(absRoot)
	if err != nil {
		return nil, fmt.Errorf("storage: stat local root directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("storage: local root path is not a directory: %w", domain.ErrInvalidInput)
	}
	return &LocalProvider{rootDir: absRoot}, nil
}

// EnsureBucket creates the bucket directory idempotently under rootDir.
func (p *LocalProvider) EnsureBucket(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucketDir, err := p.resolveBucketPath(bucket)
	if err != nil {
		return err
	}
	info, err := os.Lstat(bucketDir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("storage: bucket symlink is not allowed: %w", domain.ErrInvalidPath)
		}
		if !info.IsDir() {
			return fmt.Errorf("storage: bucket path exists as non-directory: %w", domain.ErrConflict)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("storage: stat bucket directory: %w", err)
	}
	if err := os.MkdirAll(bucketDir, 0o750); err != nil {
		return fmt.Errorf("storage: create bucket directory: %w", err)
	}
	return nil
}

// PutStream writes r to a temporary file inside the bucket and atomically renames it to key.
func (p *LocalProvider) PutStream(ctx context.Context, bucket, key string, r io.Reader, _ int64, _ string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r == nil {
		return "", fmt.Errorf("storage: reader is required: %w", domain.ErrInvalidInput)
	}
	bucketDir, targetPath, err := p.resolveObjectPath(bucket, key)
	if err != nil {
		return "", err
	}

	bInfo, err := os.Lstat(bucketDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("storage: bucket %q does not exist: %w", bucket, domain.ErrNotFound)
		}
		return "", fmt.Errorf("storage: stat bucket: %w", err)
	}
	if !bInfo.IsDir() || bInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("storage: invalid bucket directory: %w", domain.ErrInvalidPath)
	}

	if err := p.checkNoSymlinksBetween(bucketDir, targetPath); err != nil {
		return "", err
	}

	parentDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDir, 0o750); err != nil {
		return "", fmt.Errorf("storage: create object parent directory: %w", err)
	}
	if err := p.checkNoSymlinksBetween(bucketDir, targetPath); err != nil {
		return "", err
	}

	tmpFile, err := os.CreateTemp(parentDir, ".arkhos-tmp-*")
	if err != nil {
		return "", fmt.Errorf("storage: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hasher.Write(chunk)
			if _, wErr := tmpFile.Write(chunk); wErr != nil {
				return "", fmt.Errorf("storage: write temp file: %w", wErr)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return "", fmt.Errorf("storage: read source stream: %w", readErr)
		}
	}

	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("storage: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return "", fmt.Errorf("storage: commit object file: %w", err)
	}
	cleanupTmp = false

	etag := hex.EncodeToString(hasher.Sum(nil))
	return etag, nil
}

// GetStream opens an object for streaming, supporting optional byte offset and length.
func (p *LocalProvider) GetStream(ctx context.Context, bucket, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 || length < -1 {
		return nil, fmt.Errorf("storage: invalid offset or length: %w", domain.ErrInvalidInput)
	}

	bucketDir, targetPath, err := p.resolveObjectPath(bucket, key)
	if err != nil {
		return nil, err
	}
	if err := p.checkNoSymlinksBetween(bucketDir, targetPath); err != nil {
		return nil, err
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("storage: object not found: %w", domain.ErrNotFound)
		}
		return nil, fmt.Errorf("storage: stat object: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return nil, fmt.Errorf("storage: invalid object file mode: %w", domain.ErrInvalidPath)
	}

	fileSize := info.Size()
	if offset > 0 && offset >= fileSize {
		return nil, fmt.Errorf("storage: offset %d exceeds file size %d: %w", offset, fileSize, domain.ErrInvalidInput)
	}
	if offset == 0 && fileSize == 0 && length > 0 {
		return nil, fmt.Errorf("storage: range on empty file: %w", domain.ErrInvalidInput)
	}

	f, err := os.Open(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("storage: object not found: %w", domain.ErrNotFound)
		}
		return nil, fmt.Errorf("storage: open object: %w", err)
	}

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("storage: seek object: %w", err)
		}
	}

	var reader io.Reader = f
	if length > 0 {
		reader = io.LimitReader(f, length)
	}

	return &ctxReadCloser{
		ctx:    ctx,
		r:      reader,
		closer: f,
	}, nil
}

// Stat returns size, SHA-256 ETag, and modification time for an object on local disk.
func (p *LocalProvider) Stat(ctx context.Context, bucket, key string) (*ObjectStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucketDir, targetPath, err := p.resolveObjectPath(bucket, key)
	if err != nil {
		return nil, err
	}
	if err := p.checkNoSymlinksBetween(bucketDir, targetPath); err != nil {
		return nil, err
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("storage: object not found: %w", domain.ErrNotFound)
		}
		return nil, fmt.Errorf("storage: stat object: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return nil, fmt.Errorf("storage: invalid object type: %w", domain.ErrInvalidPath)
	}

	f, err := os.Open(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("storage: object not found: %w", domain.ErrNotFound)
		}
		return nil, fmt.Errorf("storage: open object for stat: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("storage: hash object for stat: %w", err)
	}

	return &ObjectStat{
		SizeBytes:    info.Size(),
		ETag:         hex.EncodeToString(h.Sum(nil)),
		ContentType:  "application/octet-stream",
		LastModified: info.ModTime().UTC(),
	}, nil
}

// Delete removes the object from local disk idempotently.
func (p *LocalProvider) Delete(ctx context.Context, bucket, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucketDir, targetPath, err := p.resolveObjectPath(bucket, key)
	if err != nil {
		return err
	}
	if err := p.checkNoSymlinksBetween(bucketDir, targetPath); err != nil {
		return err
	}

	info, err := os.Lstat(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("storage: stat object for delete: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		return fmt.Errorf("storage: refusing to delete symlink or directory: %w", domain.ErrInvalidPath)
	}

	if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("storage: remove object: %w", err)
	}
	return nil
}

// GeneratePresignedUpload is not supported for LOCAL_DISK.
func (p *LocalProvider) GeneratePresignedUpload(_ context.Context, _, _, _ string, _ int64, _ time.Duration) (*PresignedUpload, error) {
	return nil, fmt.Errorf("storage: presigned upload not supported on LOCAL_DISK: %w", domain.ErrNotSupported)
}

// GeneratePresignedDownload is not supported for LOCAL_DISK.
func (p *LocalProvider) GeneratePresignedDownload(_ context.Context, _, _ string, _ time.Duration) (*PresignedDownload, error) {
	return nil, fmt.Errorf("storage: presigned download not supported on LOCAL_DISK: %w", domain.ErrNotSupported)
}

func (p *LocalProvider) resolveBucketPath(bucket string) (string, error) {
	if bucket == "" {
		return "", fmt.Errorf("storage: bucket name is required: %w", domain.ErrInvalidInput)
	}
	if !utf8.ValidString(bucket) {
		return "", fmt.Errorf("storage: bucket name is not valid UTF-8: %w", domain.ErrInvalidPath)
	}
	firstRune, _ := utf8.DecodeRuneInString(bucket)
	lastRune, _ := utf8.DecodeLastRuneInString(bucket)
	if unicode.IsSpace(firstRune) || unicode.IsSpace(lastRune) {
		return "", fmt.Errorf("storage: bucket name has leading or trailing whitespace: %w", domain.ErrInvalidPath)
	}
	if bucket == "." || bucket == ".." || strings.ContainsAny(bucket, `/\`) {
		return "", fmt.Errorf("storage: invalid bucket name %q: %w", bucket, domain.ErrInvalidPath)
	}
	for _, r := range bucket {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", fmt.Errorf("storage: control character in bucket name: %w", domain.ErrInvalidPath)
		}
	}

	bucketPath := filepath.Join(p.rootDir, bucket)
	rel, err := filepath.Rel(p.rootDir, bucketPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("storage: bucket path escapes root: %w", domain.ErrInvalidPath)
	}
	return bucketPath, nil
}

func (p *LocalProvider) resolveObjectPath(bucket, key string) (string, string, error) {
	bucketDir, err := p.resolveBucketPath(bucket)
	if err != nil {
		return "", "", err
	}
	if key == "" || strings.HasPrefix(key, "/") {
		return "", "", fmt.Errorf("storage: invalid object key: %w", domain.ErrInvalidPath)
	}
	cleanKey, _, _, err := domain.SanitizeLogicalPath(key)
	if err != nil || cleanKey != key {
		return "", "", fmt.Errorf("storage: invalid object key: %w", domain.ErrInvalidPath)
	}

	targetPath := filepath.Join(bucketDir, filepath.FromSlash(cleanKey))
	rel, err := filepath.Rel(bucketDir, targetPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("storage: object key escapes bucket: %w", domain.ErrInvalidPath)
	}
	return bucketDir, targetPath, nil
}

func (p *LocalProvider) checkNoSymlinksBetween(bucketDir, targetPath string) error {
	rel, err := filepath.Rel(bucketDir, targetPath)
	if err != nil {
		return fmt.Errorf("storage: invalid relative path: %w", domain.ErrInvalidPath)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	curr := bucketDir
	for _, part := range parts {
		curr = filepath.Join(curr, part)
		info, err := os.Lstat(curr)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return fmt.Errorf("storage: lstat path component: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("storage: symlink detected in path: %w", domain.ErrInvalidPath)
		}
	}
	return nil
}

type ctxReadCloser struct {
	ctx    context.Context
	r      io.Reader
	closer io.Closer
}

func (c *ctxReadCloser) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (c *ctxReadCloser) Close() error {
	return c.closer.Close()
}
