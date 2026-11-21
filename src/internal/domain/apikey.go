package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// API key permission scopes.
const (
	ScopeFilesRead       = "files:read"
	ScopeFilesWrite      = "files:write"
	ScopeFilesDelete     = "files:delete"
	ScopePresignUpload   = "presign:upload"
	ScopePresignDownload = "presign:download"
	ScopeAuditRead       = "audit:read"
)

// APIKey represents a client credential persisted with a SHA-256 hash.
type APIKey struct {
	ID                  uuid.UUID  `json:"id"`
	ClientID            uuid.UUID  `json:"client_id"`
	Name                string     `json:"name"`
	KeyPrefix           string     `json:"key_prefix"`
	KeyHash             string     `json:"-"`
	Scopes              []string   `json:"scopes"`
	AllowedPathPrefixes []string   `json:"allowed_path_prefixes"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// IsActive reports whether the API key is neither revoked nor expired at now.
func (k *APIKey) IsActive(now time.Time) bool {
	if k == nil || k.RevokedAt != nil {
		return false
	}
	if k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
		return false
	}
	return true
}

// Principal represents an authenticated caller context attached to a request.
type Principal struct {
	ClientID            uuid.UUID
	APIKeyID            uuid.UUID
	Actor               string
	Scopes              []string
	AllowedPathPrefixes []string
}

// HasScope reports whether the principal grants the exact requested scope.
func (p Principal) HasScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// AllowsPath reports whether the principal is authorized to access logicalPath,
// enforcing path sanitization and directory-boundary prefix matching.
func (p Principal) AllowsPath(logicalPath string) bool {
	cleanPath, _, _, err := SanitizeLogicalPath(logicalPath)
	if err != nil {
		return false
	}

	for _, rawPrefix := range p.AllowedPathPrefixes {
		if rawPrefix == "*" {
			return true
		}
		prefix := strings.TrimPrefix(rawPrefix, "/")
		if prefix == "" {
			continue
		}
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(cleanPath, prefix) {
				return true
			}
			continue
		}
		if cleanPath == prefix || strings.HasPrefix(cleanPath, prefix+"/") {
			return true
		}
	}
	return false
}
