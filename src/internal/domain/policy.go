package domain

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const maxPolicyPrefixBytes = 512

// PathPolicy defines governance rules enforced on files stored under a logical path prefix.
type PathPolicy struct {
	ID                uuid.UUID   `json:"id"`
	ClientID          uuid.UUID   `json:"client_id"`
	PathPrefix        string      `json:"path_prefix"`
	UploadMode        *UploadMode `json:"upload_mode,omitempty"`
	MaxFileSizeBytes  *int64      `json:"max_file_size_bytes,omitempty"`
	AllowedMimeTypes  []string    `json:"allowed_mime_types,omitempty"`
	RetentionDays     *int        `json:"retention_days,omitempty"`
	DefaultTTLSeconds *int        `json:"default_ttl_seconds,omitempty"`
	CreatedAt         time.Time   `json:"created_at"`
}

// NormalizePolicyPrefix validates and canonicalizes a policy path prefix.
// Root policies ("", "/") normalize to ""; "*" stays "*".
// Non-root prefixes normalize to directory-bounded form "<dir>/" (no leading slash, trailing slash).
// Rejects path traversal ("..", "."), duplicate slashes ("//"), backslashes, control chars, and segment whitespace.
func NormalizePolicyPrefix(raw string) (string, error) {
	if raw == "" || raw == "/" {
		return "", nil
	}
	if raw == "*" {
		return "*", nil
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: invalid UTF-8 in policy prefix", ErrInvalidPath)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control characters are not allowed in policy prefix", ErrInvalidPath)
		}
		if r == '\\' {
			return "", fmt.Errorf("%w: backslashes are not allowed in policy prefix", ErrInvalidPath)
		}
	}

	firstRune, _ := utf8.DecodeRuneInString(raw)
	lastRune, _ := utf8.DecodeLastRuneInString(raw)
	if unicode.IsSpace(firstRune) || unicode.IsSpace(lastRune) {
		return "", fmt.Errorf("%w: leading or trailing whitespace is not allowed in policy prefix", ErrInvalidPath)
	}

	if strings.Contains(raw, "//") {
		return "", fmt.Errorf("%w: duplicate slashes are not allowed in policy prefix", ErrInvalidPath)
	}

	trimmed := strings.TrimPrefix(raw, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" {
		return "", nil
	}

	segments := strings.Split(trimmed, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: dot and empty segments are not allowed in policy prefix", ErrInvalidPath)
		}
		firstSeg, _ := utf8.DecodeRuneInString(seg)
		lastSeg, _ := utf8.DecodeLastRuneInString(seg)
		if unicode.IsSpace(firstSeg) || unicode.IsSpace(lastSeg) {
			return "", fmt.Errorf("%w: segment whitespace is not allowed in policy prefix", ErrInvalidPath)
		}
	}

	normalized := strings.Join(segments, "/") + "/"
	if len(normalized) > maxPolicyPrefixBytes {
		return "", fmt.Errorf("%w: policy prefix exceeds %d UTF-8 bytes", ErrInvalidPath, maxPolicyPrefixBytes)
	}
	return normalized, nil
}

// ResolveLongestPrefixPolicy returns the most specific PathPolicy matching cleanLogicalPath
// on directory boundaries, or nil if no policy matches.
func ResolveLongestPrefixPolicy(policies []*PathPolicy, cleanLogicalPath string) *PathPolicy {
	var best *PathPolicy
	bestLen := -1

	cleanPath := strings.TrimPrefix(cleanLogicalPath, "/")
	for _, p := range policies {
		if p == nil {
			continue
		}
		rawPrefix := p.PathPrefix
		if rawPrefix == "" || rawPrefix == "*" || rawPrefix == "/" {
			if 0 > bestLen {
				best = p
				bestLen = 0
			}
			continue
		}

		prefix := strings.TrimPrefix(rawPrefix, "/")
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if strings.HasPrefix(cleanPath, prefix) {
			if len(prefix) > bestLen {
				best = p
				bestLen = len(prefix)
			}
		}
	}

	return best
}

// ValidateAgainstPolicy enforces upload mode, max file size, and allowed MIME types from policy,
// returning computed WORM retainUntil and auto-expiration expiresAt timestamps.
func ValidateAgainstPolicy(
	policy *PathPolicy,
	mode UploadMode,
	sizeBytes int64,
	detectedMimeType string,
	now time.Time,
) (retainUntil *time.Time, expiresAt *time.Time, err error) {
	if policy == nil {
		return nil, nil, nil
	}

	if policy.UploadMode != nil && *policy.UploadMode != "" && *policy.UploadMode != mode {
		return nil, nil, fmt.Errorf(
			"policy: upload_mode %s is forbidden for prefix %q (requires %s): %w",
			mode,
			policy.PathPrefix,
			*policy.UploadMode,
			ErrForbidden,
		)
	}

	if policy.MaxFileSizeBytes != nil && sizeBytes > *policy.MaxFileSizeBytes {
		return nil, nil, fmt.Errorf(
			"policy: file size %d exceeds max_file_size_bytes %d for prefix %q: %w",
			sizeBytes,
			*policy.MaxFileSizeBytes,
			policy.PathPrefix,
			ErrInvalidInput,
		)
	}

	if len(policy.AllowedMimeTypes) > 0 {
		actualMime := normalizeBaseMIME(detectedMimeType)
		matched := false
		for _, allowed := range policy.AllowedMimeTypes {
			if actualMime != "" && actualMime == normalizeBaseMIME(allowed) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, nil, fmt.Errorf(
				"policy: mime type %q is not allowed for prefix %q: %w",
				actualMime,
				policy.PathPrefix,
				ErrInvalidInput,
			)
		}
	}

	utcNow := now.UTC()
	if policy.RetentionDays != nil && *policy.RetentionDays > 0 {
		rt := utcNow.AddDate(0, 0, *policy.RetentionDays)
		retainUntil = &rt
	}
	if policy.DefaultTTLSeconds != nil && *policy.DefaultTTLSeconds > 0 {
		exp := utcNow.Add(time.Duration(*policy.DefaultTTLSeconds) * time.Second)
		expiresAt = &exp
	}

	return retainUntil, expiresAt, nil
}

func normalizeBaseMIME(raw string) string {
	base, _, _ := strings.Cut(raw, ";")
	return strings.ToLower(strings.TrimSpace(base))
}
