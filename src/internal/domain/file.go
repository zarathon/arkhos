package domain

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// DefaultChunkSizeBytes is the standard plaintext chunk size (4 MB) for STREAM_ENVELOPE.
const DefaultChunkSizeBytes = 4 * 1024 * 1024

const (
	maxFilenameBytes    = 218 // 255 - len("<36-char-uuid>_"), fits POSIX NAME_MAX (255B) and SQL VARCHAR(255)
	maxLogicalPathBytes = 987 // 1024 - len("<36-char-uuid>_"), fits S3/GCS 1024B key limit and SQL VARCHAR(1024)
)

// FileStatus represents the lifecycle state of a stored file record.
type FileStatus string

const (
	FileStatusPendingUpload FileStatus = "PENDING_UPLOAD"
	FileStatusSealed        FileStatus = "SEALED"
	FileStatusExpired       FileStatus = "EXPIRED"
	FileStatusCorrupted     FileStatus = "CORRUPTED"
	FileStatusDeleted       FileStatus = "DELETED"
	FileStatusShredded      FileStatus = "SHREDDED"
)

// IsValid reports whether s is a supported FileStatus.
func (s FileStatus) IsValid() bool {
	switch s {
	case FileStatusPendingUpload,
		FileStatusSealed,
		FileStatusExpired,
		FileStatusCorrupted,
		FileStatusDeleted,
		FileStatusShredded:
		return true
	default:
		return false
	}
}

// File represents encrypted file metadata persisted in PostgreSQL.
type File struct {
	ID                 uuid.UUID      `json:"id"`
	ClientID           uuid.UUID      `json:"client_id"`
	LogicalPath        string         `json:"logical_path"`
	StorageObjectKey   string         `json:"storage_object_key,omitempty"`
	Version            int            `json:"version"`
	OriginalFilename   string         `json:"original_filename"`
	MimeType           string         `json:"mime_type"`
	SizePlaintextBytes int64          `json:"size_plaintext_bytes"`
	SizeStoredBytes    int64          `json:"size_stored_bytes"`
	SHA256Plaintext    string         `json:"sha256_plaintext,omitempty"`
	UploadMode         UploadMode     `json:"upload_mode"`
	Status             FileStatus     `json:"status"`
	UploadExpiresAt    *time.Time     `json:"upload_expires_at,omitempty"`
	CloudETag          string         `json:"cloud_etag,omitempty"`
	EncryptedDEK       []byte         `json:"-"`
	ChunkSizeBytes     *int           `json:"chunk_size_bytes,omitempty"`
	NoncePrefix        []byte         `json:"-"`
	CustomMetadata     map[string]any `json:"custom_metadata"`
	RetainUntil        *time.Time     `json:"retain_until,omitempty"`
	ExpiresAt          *time.Time     `json:"expires_at,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	SealedAt           *time.Time     `json:"sealed_at,omitempty"`
	DeletedAt          *time.Time     `json:"deleted_at,omitempty"`
}

// SanitizeLogicalPath validates and normalizes a client logical file path without
// silently collapsing traversal or duplicate slash sequences.
func SanitizeLogicalPath(raw string) (cleanPath, dir, filename string, err error) {
	if raw == "" {
		return "", "", "", fmt.Errorf("%w: empty path", ErrInvalidPath)
	}
	if !utf8.ValidString(raw) {
		return "", "", "", fmt.Errorf("%w: invalid UTF-8", ErrInvalidPath)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", "", "", fmt.Errorf("%w: control characters are not allowed", ErrInvalidPath)
		}
		if r == '\\' {
			return "", "", "", fmt.Errorf("%w: backslashes are not allowed", ErrInvalidPath)
		}
	}

	firstRune, _ := utf8.DecodeRuneInString(raw)
	lastRune, _ := utf8.DecodeLastRuneInString(raw)
	if unicode.IsSpace(firstRune) || unicode.IsSpace(lastRune) {
		return "", "", "", fmt.Errorf("%w: leading or trailing whitespace is not allowed", ErrInvalidPath)
	}

	if strings.Contains(raw, "//") {
		return "", "", "", fmt.Errorf("%w: duplicate slashes are not allowed", ErrInvalidPath)
	}
	if raw == "/" {
		return "", "", "", fmt.Errorf("%w: path cannot be root slash", ErrInvalidPath)
	}

	trimmed := strings.TrimPrefix(raw, "/")
	if trimmed == "" || strings.HasSuffix(trimmed, "/") {
		return "", "", "", fmt.Errorf("%w: invalid path boundaries", ErrInvalidPath)
	}

	firstTrimmed, _ := utf8.DecodeRuneInString(trimmed)
	lastTrimmed, _ := utf8.DecodeLastRuneInString(trimmed)
	if unicode.IsSpace(firstTrimmed) || unicode.IsSpace(lastTrimmed) {
		return "", "", "", fmt.Errorf("%w: leading or trailing whitespace is not allowed", ErrInvalidPath)
	}

	segments := strings.Split(trimmed, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", "", fmt.Errorf("%w: dot and empty path segments are not allowed", ErrInvalidPath)
		}
		firstSegRune, _ := utf8.DecodeRuneInString(seg)
		lastSegRune, _ := utf8.DecodeLastRuneInString(seg)
		if unicode.IsSpace(firstSegRune) || unicode.IsSpace(lastSegRune) {
			return "", "", "", fmt.Errorf("%w: segment leading or trailing whitespace is not allowed", ErrInvalidPath)
		}
	}

	filename = segments[len(segments)-1]
	if len(segments) > 1 {
		dir = strings.Join(segments[:len(segments)-1], "/")
	}

	if len(filename) > maxFilenameBytes {
		return "", "", "", fmt.Errorf("%w: filename exceeds %d UTF-8 bytes", ErrInvalidPath, maxFilenameBytes)
	}
	if len(trimmed) > maxLogicalPathBytes {
		return "", "", "", fmt.Errorf("%w: logical path exceeds %d UTF-8 bytes", ErrInvalidPath, maxLogicalPathBytes)
	}

	return trimmed, dir, filename, nil
}

// BuildStorageObjectKey constructs the physical object storage key in the form
// "<dir>/<fileID>_<filename>" or "<fileID>_<filename>" for root-level files.
func BuildStorageObjectKey(dir string, fileID uuid.UUID, filename string) string {
	cleanDir := strings.Trim(dir, "/")
	if cleanDir == "" {
		return fmt.Sprintf("%s_%s", fileID.String(), filename)
	}
	return fmt.Sprintf("%s/%s_%s", cleanDir, fileID.String(), filename)
}
