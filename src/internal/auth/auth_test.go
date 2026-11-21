package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
)

type mockKeyLookup struct {
	key    *domain.APIKey
	client *domain.Client
	err    error
}

func (m *mockKeyLookup) GetByHashWithClient(_ context.Context, keyHash string) (*domain.APIKey, *domain.Client, error) {
	if m.err != nil {
		return nil, nil, m.err
	}
	if m.key == nil || m.key.KeyHash != keyHash {
		return nil, nil, domain.ErrNotFound
	}
	return m.key, m.client, nil
}

func TestAdminAuthenticator(t *testing.T) {
	t.Parallel()
	admin := auth.NewAdminAuthenticator("top-secret-admin-token")

	reqValid := httptest.NewRequest(http.MethodPost, "/v1/admin/clients", nil)
	reqValid.Header.Set("Authorization", "Bearer top-secret-admin-token")
	if !admin.Authenticate(reqValid) {
		t.Fatal("expected valid admin token to authenticate")
	}

	for _, hdr := range []string{"", "Bearer wrong", "ApiKey top-secret-admin-token", "Bearer "} {
		req := httptest.NewRequest(http.MethodPost, "/v1/admin/clients", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		if admin.Authenticate(req) {
			t.Fatalf("expected header %q to be rejected", hdr)
		}
	}
}

func TestGenerateAndAuthenticateAPIKey(t *testing.T) {
	t.Parallel()

	plain, prefix, hash, err := auth.GenerateAPIKey("acme-corp")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(plain, "ak_live_acme-corp_") {
		t.Fatalf("unexpected key format %q", plain)
	}
	if len(prefix) == 0 || len(prefix) > 32 || prefix == plain {
		t.Fatalf("invalid prefix %q", prefix)
	}
	if len(hash) != 64 {
		t.Fatalf("expected 64-char sha256 hash, got %d", len(hash))
	}

	// Long 48-char slug must truncate keyPrefix to <= 32 chars.
	longSlug := "slug-" + strings.Repeat("a", 43)
	_, longPrefix, _, err := auth.GenerateAPIKey(longSlug)
	if err != nil {
		t.Fatalf("GenerateAPIKey(longSlug): %v", err)
	}
	if len(longPrefix) > 32 {
		t.Fatalf("expected longPrefix <= 32 chars, got %d (%q)", len(longPrefix), longPrefix)
	}

	clientID, _ := uuid.NewV7()
	keyID, _ := uuid.NewV7()
	client := &domain.Client{
		ID:     clientID,
		Slug:   "acme-corp",
		Status: domain.ClientStatusActive,
	}
	key := &domain.APIKey{
		ID:                  keyID,
		ClientID:            clientID,
		KeyPrefix:           prefix,
		KeyHash:             hash,
		Scopes:              []string{domain.ScopeFilesRead, domain.ScopeFilesWrite},
		AllowedPathPrefixes: []string{"financeiro/"},
	}

	authn := auth.NewAPIKeyAuthenticator(&mockKeyLookup{key: key, client: client})

	for _, scheme := range []string{"ApiKey ", "Bearer "} {
		req := httptest.NewRequest(http.MethodGet, "/v1/files/upload", nil)
		req.Header.Set("Authorization", scheme+plain)
		p, c, err := authn.AuthenticateRequest(req)
		if err != nil {
			t.Fatalf("AuthenticateRequest(%s): %v", scheme, err)
		}
		if p.ClientID != clientID || c.ID != clientID {
			t.Fatalf("client ID mismatch")
		}
		if !p.HasScope(domain.ScopeFilesWrite) || !p.AllowsPath("financeiro/2026/inv.pdf") {
			t.Fatalf("expected scope/path permission granted")
		}
	}

	// Suspended client must return ErrForbidden.
	client.Status = domain.ClientStatusSuspended
	req := httptest.NewRequest(http.MethodGet, "/v1/files/upload", nil)
	req.Header.Set("Authorization", "ApiKey "+plain)
	if _, _, err := authn.AuthenticateRequest(req); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("suspended client err = %v, want ErrForbidden", err)
	}

	// Expired key must return ErrUnauthorized.
	client.Status = domain.ClientStatusActive
	past := time.Now().Add(-time.Minute)
	key.ExpiresAt = &past
	if _, _, err := authn.AuthenticateRequest(req); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expired key err = %v, want ErrUnauthorized", err)
	}
}
