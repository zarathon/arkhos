package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	apiKeyRandomBytes = 16 // 32 hex chars
	maxKeyPrefixLen   = 32
)

type contextKey int

const (
	principalCtxKey contextKey = iota
	clientCtxKey
)

// APIKeyLookup looks up an API key and its owning client by SHA-256 hex hash.
type APIKeyLookup interface {
	GetByHashWithClient(ctx context.Context, keyHash string) (*domain.APIKey, *domain.Client, error)
}

// GenerateAPIKey generates a plaintext API key ("ak_live_<slug>_<32hex>"), its visible prefix (<= 32 chars),
// and its hex-encoded SHA-256 hash.
func GenerateAPIKey(slug string) (plaintextKey, keyPrefix, keyHash string, err error) {
	if err := domain.ValidateSlug(slug); err != nil {
		return "", "", "", err
	}

	randBuf := make([]byte, apiKeyRandomBytes)
	if _, err := io.ReadFull(rand.Reader, randBuf); err != nil {
		return "", "", "", fmt.Errorf("auth: generate random api key secret: %w", err)
	}
	randHex := hex.EncodeToString(randBuf)

	plaintextKey = fmt.Sprintf("ak_live_%s_%s", slug, randHex)
	keyHash = HashAPIKey(plaintextKey)

	candidatePrefix := fmt.Sprintf("ak_live_%s_%s", slug, randHex[:4])
	if len(candidatePrefix) > maxKeyPrefixLen {
		candidatePrefix = plaintextKey[:maxKeyPrefixLen]
	}
	keyPrefix = candidatePrefix

	return plaintextKey, keyPrefix, keyHash, nil
}

// HashAPIKey computes the lowercase hex SHA-256 digest of a raw API key.
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

// ExtractAPIKeyToken parses an "ApiKey <key>" or "Bearer <key>" Authorization header.
func ExtractAPIKeyToken(authHeader string) (string, error) {
	trimmed := strings.TrimSpace(authHeader)
	if trimmed == "" {
		return "", fmt.Errorf("auth: missing authorization header: %w", domain.ErrUnauthorized)
	}
	scheme, token, ok := strings.Cut(trimmed, " ")
	if !ok {
		return "", fmt.Errorf("auth: malformed authorization header: %w", domain.ErrUnauthorized)
	}
	if !strings.EqualFold(scheme, "ApiKey") && !strings.EqualFold(scheme, "Bearer") {
		return "", fmt.Errorf("auth: unsupported authorization scheme: %w", domain.ErrUnauthorized)
	}
	token = strings.TrimSpace(token)
	if token == "" || !strings.HasPrefix(token, "ak_live_") {
		return "", fmt.Errorf("auth: invalid api key token: %w", domain.ErrUnauthorized)
	}
	return token, nil
}

// WithPrincipalAndClient stores the authenticated Principal and Client in ctx.
func WithPrincipalAndClient(ctx context.Context, principal domain.Principal, client *domain.Client) context.Context {
	ctx = context.WithValue(ctx, principalCtxKey, principal)
	ctx = context.WithValue(ctx, clientCtxKey, client)
	return ctx
}

// PrincipalFromContext retrieves the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (domain.Principal, bool) {
	if ctx == nil {
		return domain.Principal{}, false
	}
	p, ok := ctx.Value(principalCtxKey).(domain.Principal)
	return p, ok
}

// ClientFromContext retrieves the authenticated Client from ctx.
func ClientFromContext(ctx context.Context) (*domain.Client, bool) {
	if ctx == nil {
		return nil, false
	}
	c, ok := ctx.Value(clientCtxKey).(*domain.Client)
	return c, ok && c != nil
}

// APIKeyAuthenticator authenticates client data-plane requests via API Key.
type APIKeyAuthenticator struct {
	lookup APIKeyLookup
	now    func() time.Time
}

// NewAPIKeyAuthenticator constructs an APIKeyAuthenticator backed by lookup.
func NewAPIKeyAuthenticator(lookup APIKeyLookup) *APIKeyAuthenticator {
	return &APIKeyAuthenticator{
		lookup: lookup,
		now:    time.Now,
	}
}

// AuthenticateRequest validates the request's API key and returns the Principal and Client.
func (a *APIKeyAuthenticator) AuthenticateRequest(r *http.Request) (domain.Principal, *domain.Client, error) {
	if a == nil || a.lookup == nil || r == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	rawToken, err := ExtractAPIKeyToken(r.Header.Get("Authorization"))
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	keyHash := HashAPIKey(rawToken)
	apiKey, client, err := a.lookup.GetByHashWithClient(r.Context(), keyHash)
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	if apiKey == nil || client == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	if !apiKey.IsActive(a.now()) {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	if !client.IsActive() {
		return domain.Principal{}, nil, fmt.Errorf("auth: client status is %s: %w", client.Status, domain.ErrForbidden)
	}

	principal := domain.Principal{
		ClientID:            client.ID,
		APIKeyID:            apiKey.ID,
		Actor:               "apikey:" + apiKey.ID.String(),
		Scopes:              apiKey.Scopes,
		AllowedPathPrefixes: apiKey.AllowedPathPrefixes,
	}
	return principal, client, nil
}
