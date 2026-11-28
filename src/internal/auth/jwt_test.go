package auth_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
)

type mockClientLookup struct {
	byID   map[uuid.UUID]*domain.Client
	bySlug map[string]*domain.Client
}

func newMockClientLookup(clients ...*domain.Client) *mockClientLookup {
	m := &mockClientLookup{
		byID:   make(map[uuid.UUID]*domain.Client),
		bySlug: make(map[string]*domain.Client),
	}
	for _, c := range clients {
		m.byID[c.ID] = c
		m.bySlug[c.Slug] = c
	}
	return m
}

func (m *mockClientLookup) GetByID(_ context.Context, id uuid.UUID) (*domain.Client, error) {
	if c, ok := m.byID[id]; ok {
		return c, nil
	}
	return nil, domain.ErrNotFound
}

func (m *mockClientLookup) GetBySlug(_ context.Context, slug string) (*domain.Client, error) {
	if c, ok := m.bySlug[slug]; ok {
		return c, nil
	}
	return nil, domain.ErrNotFound
}

func signHS256(t *testing.T, header, payload map[string]any, secret string) string {
	t.Helper()
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(payload)
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := mac.Sum(nil)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signRS256(t *testing.T, header, payload map[string]any, priv *rsa.PrivateKey) string {
	t.Helper()
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(payload)
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256(t *testing.T, header, payload map[string]any, priv *ecdsa.PrivateKey) string {
	t.Helper()
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(payload)
	signingInput := base64.RawURLEncoding.EncodeToString(hBytes) + "." + base64.RawURLEncoding.EncodeToString(pBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestJWTAuthenticator_HS256_ClaimsAndScopeIntersection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	clientID, _ := uuid.NewV7()
	const secret = "super-secret-hmac-key-256-bits-long"

	client := &domain.Client{
		ID:     clientID,
		Slug:   "acme-jwt",
		Status: domain.ClientStatusActive,
		JWTConfig: &domain.JWTConfig{
			Issuer:        "https://idp.acme.test",
			Audience:      "arkhos-api",
			Secret:        secret,
			AllowedScopes: []string{domain.ScopeFilesRead, domain.ScopeFilesWrite},
		},
	}

	jwtAuth := auth.NewJWTAuthenticator(newMockClientLookup(client))
	jwtAuth.SetClock(func() time.Time { return now })

	// 1. Valid HS256 token with scope string (intersected with AllowedScopes) and allowed_path_prefixes.
	tok := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id":             clientID.String(),
			"sub":                   "user-42",
			"iss":                   "https://idp.acme.test",
			"aud":                   []string{"other-service", "arkhos-api"},
			"exp":                   now.Add(10 * time.Minute).Unix(),
			"nbf":                   now.Add(-1 * time.Minute).Unix(),
			"scope":                 "files:read files:delete",
			"allowed_path_prefixes": []string{"financeiro/"},
		},
		secret,
	)

	req := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	p, c, err := jwtAuth.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("AuthenticateRequest(valid HS256): %v", err)
	}
	if c.ID != clientID || p.ClientID != clientID {
		t.Fatalf("client mismatch: got %s, want %s", p.ClientID, clientID)
	}
	if p.Actor != "jwt:user-42" {
		t.Fatalf("Actor = %q, want jwt:user-42", p.Actor)
	}
	if !p.HasScope(domain.ScopeFilesRead) {
		t.Fatalf("expected files:read scope after intersection, got %v", p.Scopes)
	}
	if p.HasScope(domain.ScopeFilesDelete) {
		t.Fatalf("files:delete must be stripped by AllowedScopes intersection, got %v", p.Scopes)
	}
	if !p.AllowsPath("financeiro/2026/a.pdf") || p.AllowsPath("rh/a.pdf") {
		t.Fatalf("unexpected allowed_path_prefixes behavior: %v", p.AllowedPathPrefixes)
	}

	// 2. Token without scopes claim defaults to client.JWTConfig.AllowedScopes and "*" prefix.
	tokNoScopes := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"slug": "acme-jwt",
			"sub":  "svc-backend",
			"iss":  "https://idp.acme.test",
			"aud":  "arkhos-api",
			"exp":  now.Add(10 * time.Minute).Unix(),
		},
		secret,
	)
	reqNoScopes := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqNoScopes.Header.Set("Authorization", "Bearer "+tokNoScopes)
	p2, _, err := jwtAuth.AuthenticateRequest(reqNoScopes)
	if err != nil {
		t.Fatalf("AuthenticateRequest(no scopes): %v", err)
	}
	if !p2.HasScope(domain.ScopeFilesRead) || !p2.HasScope(domain.ScopeFilesWrite) {
		t.Fatalf("expected default AllowedScopes, got %v", p2.Scopes)
	}
	if !p2.AllowsPath("anything/file.txt") {
		t.Fatalf("expected default wildcard path prefix, got %v", p2.AllowedPathPrefixes)
	}

	// 3. Expired token -> ErrUnauthorized.
	tokExpired := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "user-42",
			"iss":       "https://idp.acme.test",
			"aud":       "arkhos-api",
			"exp":       now.Add(-1 * time.Second).Unix(),
		},
		secret,
	)
	reqExp := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqExp.Header.Set("Authorization", "Bearer "+tokExpired)
	if _, _, err := jwtAuth.AuthenticateRequest(reqExp); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expired token err = %v, want ErrUnauthorized", err)
	}

	// 4. Issuer mismatch -> ErrUnauthorized.
	tokBadIss := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "user-42",
			"iss":       "https://evil.idp",
			"aud":       "arkhos-api",
			"exp":       now.Add(10 * time.Minute).Unix(),
		},
		secret,
	)
	reqBadIss := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqBadIss.Header.Set("Authorization", "Bearer "+tokBadIss)
	if _, _, err := jwtAuth.AuthenticateRequest(reqBadIss); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("issuer mismatch err = %v, want ErrUnauthorized", err)
	}

	// 5. Audience mismatch -> ErrUnauthorized.
	tokBadAud := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "user-42",
			"iss":       "https://idp.acme.test",
			"aud":       "wrong-audience",
			"exp":       now.Add(10 * time.Minute).Unix(),
		},
		secret,
	)
	reqBadAud := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqBadAud.Header.Set("Authorization", "Bearer "+tokBadAud)
	if _, _, err := jwtAuth.AuthenticateRequest(reqBadAud); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("audience mismatch err = %v, want ErrUnauthorized", err)
	}

	// 6. Wrong signature -> ErrUnauthorized.
	tokBadSig := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "user-42",
			"iss":       "https://idp.acme.test",
			"aud":       "arkhos-api",
			"exp":       now.Add(10 * time.Minute).Unix(),
		},
		"wrong-secret",
	)
	reqBadSig := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqBadSig.Header.Set("Authorization", "Bearer "+tokBadSig)
	if _, _, err := jwtAuth.AuthenticateRequest(reqBadSig); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("wrong signature err = %v, want ErrUnauthorized", err)
	}
}

func TestJWTAuthenticator_JWKS_RS256_And_ES256(t *testing.T) {
	t.Parallel()

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	eBytes := big.NewInt(int64(rsaPriv.PublicKey.E)).Bytes()
	ecX := make([]byte, 32)
	ecY := make([]byte, 32)
	ecPriv.PublicKey.X.FillBytes(ecX)
	ecPriv.PublicKey.Y.FillBytes(ecY)

	jwksFetches := 0
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		jwksFetches++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": "rsa-key-1",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaPriv.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kty": "EC",
					"kid": "ec-key-1",
					"use": "sig",
					"alg": "ES256",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(ecX),
					"y":   base64.RawURLEncoding.EncodeToString(ecY),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	clientID, _ := uuid.NewV7()
	client := &domain.Client{
		ID:     clientID,
		Slug:   "jwks-tenant",
		Status: domain.ClientStatusActive,
		JWTConfig: &domain.JWTConfig{
			Issuer:        "https://oidc.jwks.test",
			Audience:      "arkhos",
			JWKSUri:       jwksSrv.URL,
			AllowedScopes: []string{domain.ScopeFilesRead, domain.ScopeFilesWrite, domain.ScopeFilesDelete},
		},
	}

	jwtAuth := auth.NewJWTAuthenticator(newMockClientLookup(client))
	jwtAuth.SetClock(func() time.Time { return now })

	// 1. RS256 valid token
	rsaTok := signRS256(t,
		map[string]any{"alg": "RS256", "kid": "rsa-key-1", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "oidc-alice",
			"iss":       "https://oidc.jwks.test",
			"aud":       "arkhos",
			"exp":       now.Add(5 * time.Minute).Unix(),
			"scopes":    []string{domain.ScopeFilesRead, domain.ScopeFilesWrite},
		},
		rsaPriv,
	)
	reqRSA := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqRSA.Header.Set("Authorization", "Bearer "+rsaTok)
	pRSA, _, err := jwtAuth.AuthenticateRequest(reqRSA)
	if err != nil {
		t.Fatalf("AuthenticateRequest(RS256): %v", err)
	}
	if pRSA.Actor != "jwt:oidc-alice" || !pRSA.HasScope(domain.ScopeFilesWrite) {
		t.Fatalf("unexpected RS256 principal: %+v", pRSA)
	}

	// 2. ES256 valid token (should hit JWKS cache without refetching)
	ecTok := signES256(t,
		map[string]any{"alg": "ES256", "kid": "ec-key-1", "typ": "JWT"},
		map[string]any{
			"azp":    "jwks-tenant",
			"sub":    "oidc-bob",
			"iss":    "https://oidc.jwks.test",
			"aud":    "arkhos",
			"exp":    now.Add(5 * time.Minute).Unix(),
			"scopes": []string{domain.ScopeFilesDelete},
		},
		ecPriv,
	)
	reqEC := httptest.NewRequest(http.MethodDelete, "/v1/files/123", nil)
	reqEC.Header.Set("Authorization", "Bearer "+ecTok)
	pEC, _, err := jwtAuth.AuthenticateRequest(reqEC)
	if err != nil {
		t.Fatalf("AuthenticateRequest(ES256): %v", err)
	}
	if pEC.Actor != "jwt:oidc-bob" || !pEC.HasScope(domain.ScopeFilesDelete) {
		t.Fatalf("unexpected ES256 principal: %+v", pEC)
	}
	if jwksFetches != 1 {
		t.Fatalf("expected 1 JWKS fetch due to cache, got %d", jwksFetches)
	}
}

func TestDualAuthenticatorRouting(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	clientID, _ := uuid.NewV7()
	keyID, _ := uuid.NewV7()
	plain, prefix, hash, err := auth.GenerateAPIKey("dual-corp")
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}

	const secret = "dual-auth-jwt-secret"
	client := &domain.Client{
		ID:     clientID,
		Slug:   "dual-corp",
		Status: domain.ClientStatusActive,
		JWTConfig: &domain.JWTConfig{
			Issuer:        "https://dual.idp",
			Audience:      "arkhos",
			Secret:        secret,
			AllowedScopes: []string{domain.ScopeFilesRead},
		},
	}
	key := &domain.APIKey{
		ID:                  keyID,
		ClientID:            clientID,
		KeyPrefix:           prefix,
		KeyHash:             hash,
		Scopes:              []string{domain.ScopeFilesWrite},
		AllowedPathPrefixes: []string{"*"},
	}

	apiKeyAuth := auth.NewAPIKeyAuthenticator(&mockKeyLookup{key: key, client: client})
	jwtAuth := auth.NewJWTAuthenticator(newMockClientLookup(client))
	jwtAuth.SetClock(func() time.Time { return now })
	dual := auth.NewDualAuthenticator(apiKeyAuth, jwtAuth)

	// 1. ApiKey scheme routes to APIKeyAuthenticator
	reqAK := httptest.NewRequest(http.MethodPost, "/v1/files/upload", nil)
	reqAK.Header.Set("Authorization", "ApiKey "+plain)
	pAK, _, err := dual.AuthenticateRequest(reqAK)
	if err != nil || pAK.APIKeyID != keyID {
		t.Fatalf("DualAuthenticator(ApiKey) = (%+v, %v)", pAK, err)
	}

	// 2. Bearer ak_live_... routes to APIKeyAuthenticator
	reqBearerAK := httptest.NewRequest(http.MethodPost, "/v1/files/upload", nil)
	reqBearerAK.Header.Set("Authorization", "Bearer "+plain)
	pBAK, _, err := dual.AuthenticateRequest(reqBearerAK)
	if err != nil || pBAK.APIKeyID != keyID {
		t.Fatalf("DualAuthenticator(Bearer ak_live_) = (%+v, %v)", pBAK, err)
	}

	// 3. Bearer <jwt> routes to JWTAuthenticator
	jwtTok := signHS256(t,
		map[string]any{"alg": "HS256", "typ": "JWT"},
		map[string]any{
			"client_id": clientID.String(),
			"sub":       "dual-user",
			"iss":       "https://dual.idp",
			"aud":       "arkhos",
			"exp":       now.Add(5 * time.Minute).Unix(),
		},
		secret,
	)
	reqJWT := httptest.NewRequest(http.MethodGet, "/v1/files", nil)
	reqJWT.Header.Set("Authorization", "Bearer "+jwtTok)
	pJWT, _, err := dual.AuthenticateRequest(reqJWT)
	if err != nil || pJWT.Actor != "jwt:dual-user" {
		t.Fatalf("DualAuthenticator(Bearer JWT) = (%+v, %v)", pJWT, err)
	}
}
