package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	defaultJWKSCacheTTL   = 5 * time.Minute
	defaultJWKSHTTPTimeout = 5 * time.Second
	maxJWKSBodyBytes      = 1 << 20 // 1 MB
)

// ClientLookup resolves tenant Client records by UUID or slug for JWT authentication.
type ClientLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (*domain.Client, error)
	GetBySlug(ctx context.Context, slug string) (*domain.Client, error)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	// RSA fields
	N string `json:"n"`
	E string `json:"e"`
	// EC fields
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwksCacheEntry struct {
	keys      []jwkKey
	expiresAt time.Time
}

// JWTAuthenticator validates client JWTs (HS256, RS256, ES256) against each tenant's JWTConfig.
type JWTAuthenticator struct {
	clients    ClientLookup
	httpClient *http.Client
	cacheTTL   time.Duration
	now        func() time.Time

	mu        sync.RWMutex
	jwksCache map[string]*jwksCacheEntry
}

// NewJWTAuthenticator constructs a JWTAuthenticator backed by clients.
func NewJWTAuthenticator(clients ClientLookup) *JWTAuthenticator {
	return &JWTAuthenticator{
		clients: clients,
		httpClient: &http.Client{
			Timeout: defaultJWKSHTTPTimeout,
		},
		cacheTTL:  defaultJWKSCacheTTL,
		now:       time.Now,
		jwksCache: make(map[string]*jwksCacheEntry),
	}
}

// SetClock overrides the wall-clock time source for testing.
func (a *JWTAuthenticator) SetClock(nowFn func() time.Time) {
	if nowFn != nil {
		a.now = nowFn
	}
}

// AuthenticateRequest parses and verifies a Bearer JWT, returning the resolved Principal and Client.
func (a *JWTAuthenticator) AuthenticateRequest(r *http.Request) (domain.Principal, *domain.Client, error) {
	if a == nil || a.clients == nil || r == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	rawToken, err := extractBearerJWT(r.Header.Get("Authorization"))
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	client, err := a.lookupClientFromClaims(r.Context(), claims)
	if err != nil || client == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	if !client.IsActive() {
		return domain.Principal{}, nil, fmt.Errorf("auth: client status is %s: %w", client.Status, domain.ErrForbidden)
	}
	if client.JWTConfig == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	signingInput := parts[0] + "." + parts[1]
	if err := a.verifySignature(r.Context(), hdr, signingInput, sigBytes, client.JWTConfig); err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	if err := a.validateClaims(claims, client.JWTConfig); err != nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	scopes := resolveJWTScopes(claims, client.JWTConfig.AllowedScopes)
	prefixes := extractStringSlice(claims, "allowed_path_prefixes")
	if len(prefixes) == 0 {
		prefixes = []string{"*"}
	}

	sub := extractStringClaim(claims, "sub")
	if sub == "" {
		sub = client.Slug
	}

	principal := domain.Principal{
		ClientID:            client.ID,
		Actor:               "jwt:" + sub,
		Scopes:              scopes,
		AllowedPathPrefixes: prefixes,
	}
	return principal, client, nil
}

func extractBearerJWT(authHeader string) (string, error) {
	trimmed := strings.TrimSpace(authHeader)
	if trimmed == "" {
		return "", domain.ErrUnauthorized
	}
	scheme, token, ok := strings.Cut(trimmed, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", domain.ErrUnauthorized
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.HasPrefix(token, "ak_live_") || strings.Count(token, ".") != 2 {
		return "", domain.ErrUnauthorized
	}
	return token, nil
}

func (a *JWTAuthenticator) lookupClientFromClaims(ctx context.Context, claims map[string]any) (*domain.Client, error) {
	candidates := []struct {
		key      string
		uuidOnly bool
	}{
		{key: "client_id"},
		{key: "slug"},
		{key: "azp"},
		{key: "sub"},
	}

	for _, cand := range candidates {
		val := strings.TrimSpace(extractStringClaim(claims, cand.key))
		if val == "" {
			continue
		}
		if id, err := uuid.Parse(val); err == nil {
			c, err := a.clients.GetByID(ctx, id)
			if err == nil && c != nil {
				return c, nil
			}
		}
		if !cand.uuidOnly {
			c, err := a.clients.GetBySlug(ctx, val)
			if err == nil && c != nil {
				return c, nil
			}
		}
	}
	return nil, domain.ErrNotFound
}

func (a *JWTAuthenticator) verifySignature(
	ctx context.Context,
	hdr jwtHeader,
	signingInput string,
	sig []byte,
	cfg *domain.JWTConfig,
) error {
	switch hdr.Alg {
	case "HS256":
		if cfg.Secret == "" {
			return domain.ErrUnauthorized
		}
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		mac.Write([]byte(signingInput))
		expected := mac.Sum(nil)
		if !hmac.Equal(sig, expected) {
			return domain.ErrUnauthorized
		}
		return nil

	case "RS256":
		if strings.TrimSpace(cfg.JWKSUri) == "" {
			return domain.ErrUnauthorized
		}
		return a.verifyWithJWKS(ctx, cfg.JWKSUri, hdr.Kid, "RSA", func(k jwkKey) error {
			pub, err := parseRSAPublicKey(k)
			if err != nil {
				return err
			}
			digest := sha256.Sum256([]byte(signingInput))
			return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
		})

	case "ES256":
		if strings.TrimSpace(cfg.JWKSUri) == "" {
			return domain.ErrUnauthorized
		}
		return a.verifyWithJWKS(ctx, cfg.JWKSUri, hdr.Kid, "EC", func(k jwkKey) error {
			pub, err := parseECDSAP256PublicKey(k)
			if err != nil {
				return err
			}
			if len(sig) != 64 {
				return domain.ErrUnauthorized
			}
			rInt := new(big.Int).SetBytes(sig[:32])
			sInt := new(big.Int).SetBytes(sig[32:])
			digest := sha256.Sum256([]byte(signingInput))
			if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
				return domain.ErrUnauthorized
			}
			return nil
		})

	default:
		return domain.ErrUnauthorized
	}
}

func (a *JWTAuthenticator) verifyWithJWKS(
	ctx context.Context,
	jwksURI, kid, wantKty string,
	verifyFn func(jwkKey) error,
) error {
	keys, fromCache, err := a.getJWKSKeys(ctx, jwksURI, false)
	if err != nil {
		return err
	}
	if matchAndVerifyJWKS(keys, kid, wantKty, verifyFn) == nil {
		return nil
	}
	if fromCache {
		// Key rotation fallback: refresh cache once and retry.
		freshKeys, _, err := a.getJWKSKeys(ctx, jwksURI, true)
		if err != nil {
			return err
		}
		return matchAndVerifyJWKS(freshKeys, kid, wantKty, verifyFn)
	}
	return domain.ErrUnauthorized
}

func matchAndVerifyJWKS(keys []jwkKey, kid, wantKty string, verifyFn func(jwkKey) error) error {
	for _, k := range keys {
		if k.Kty != wantKty {
			continue
		}
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if kid != "" && k.Kid != kid {
			continue
		}
		if err := verifyFn(k); err == nil {
			return nil
		}
	}
	return domain.ErrUnauthorized
}

func (a *JWTAuthenticator) getJWKSKeys(ctx context.Context, jwksURI string, forceRefresh bool) ([]jwkKey, bool, error) {
	now := a.now()
	if !forceRefresh {
		a.mu.RLock()
		entry, ok := a.jwksCache[jwksURI]
		a.mu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			return entry.keys, true, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("auth: jwks fetch returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes))
	if err != nil {
		return nil, false, err
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false, err
	}

	a.mu.Lock()
	a.jwksCache[jwksURI] = &jwksCacheEntry{
		keys:      doc.Keys,
		expiresAt: now.Add(a.cacheTTL),
	}
	a.mu.Unlock()
	return doc.Keys, false, nil
}

func parseRSAPublicKey(k jwkKey) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nBytes) == 0 {
		return nil, domain.ErrUnauthorized
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, domain.ErrUnauthorized
	}
	var eInt int
	for _, b := range eBytes {
		eInt = (eInt << 8) | int(b)
	}
	if eInt < 2 {
		return nil, domain.ErrUnauthorized
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: eInt,
	}, nil
}

func parseECDSAP256PublicKey(k jwkKey) (*ecdsa.PublicKey, error) {
	if k.Crv != "P-256" {
		return nil, domain.ErrUnauthorized
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xBytes) == 0 {
		return nil, domain.ErrUnauthorized
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yBytes) == 0 {
		return nil, domain.ErrUnauthorized
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, domain.ErrUnauthorized
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}, nil
}

func (a *JWTAuthenticator) validateClaims(claims map[string]any, cfg *domain.JWTConfig) error {
	nowUnix := a.now().UTC().Unix()

	// exp is mandatory and must be in the future.
	exp, ok := extractUnixClaim(claims, "exp")
	if !ok || nowUnix >= exp {
		return domain.ErrUnauthorized
	}

	// nbf is optional; if present, must be <= now.
	if _, exists := claims["nbf"]; exists {
		nbf, ok := extractUnixClaim(claims, "nbf")
		if !ok || nowUnix < nbf {
			return domain.ErrUnauthorized
		}
	}

	// iss check if configured.
	if cfg.Issuer != "" {
		if extractStringClaim(claims, "iss") != cfg.Issuer {
			return domain.ErrUnauthorized
		}
	}

	// aud check if configured (supports string or []string).
	if cfg.Audience != "" {
		if !audienceMatches(claims["aud"], cfg.Audience) {
			return domain.ErrUnauthorized
		}
	}

	return nil
}

func audienceMatches(rawAud any, expected string) bool {
	switch v := rawAud.(type) {
	case string:
		return v == expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == expected {
				return true
			}
		}
	}
	return false
}

func resolveJWTScopes(claims map[string]any, allowedScopes []string) []string {
	var tokenScopes []string
	hasScopesClaim := false

	if _, exists := claims["scopes"]; exists {
		hasScopesClaim = true
		tokenScopes = append(tokenScopes, extractStringSlice(claims, "scopes")...)
	}
	if _, exists := claims["scope"]; exists {
		hasScopesClaim = true
		if rawScope := extractStringClaim(claims, "scope"); rawScope != "" {
			tokenScopes = append(tokenScopes, strings.Fields(rawScope)...)
		}
	}

	if !hasScopesClaim {
		out := make([]string, len(allowedScopes))
		copy(out, allowedScopes)
		return out
	}

	if len(allowedScopes) == 0 {
		return dedupStrings(tokenScopes)
	}

	allowedSet := make(map[string]struct{}, len(allowedScopes))
	for _, s := range allowedScopes {
		allowedSet[s] = struct{}{}
	}
	intersected := make([]string, 0, len(tokenScopes))
	for _, s := range tokenScopes {
		if _, ok := allowedSet[s]; ok {
			intersected = append(intersected, s)
		}
	}
	return dedupStrings(intersected)
}

func extractStringClaim(claims map[string]any, key string) string {
	v, ok := claims[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func extractUnixClaim(claims map[string]any, key string) (int64, bool) {
	v, ok := claims[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func extractStringSlice(claims map[string]any, key string) []string {
	raw, ok := claims[key]
	if !ok || raw == nil {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
