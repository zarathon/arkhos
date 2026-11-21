package auth

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// AdminAuthenticator verifies static bootstrap admin tokens in constant time.
type AdminAuthenticator struct {
	token []byte
}

// NewAdminAuthenticator constructs an AdminAuthenticator for adminToken.
func NewAdminAuthenticator(adminToken string) *AdminAuthenticator {
	return &AdminAuthenticator{
		token: []byte(strings.TrimSpace(adminToken)),
	}
}

// Authenticate checks the Authorization header for "Bearer <ARKHOS_ADMIN_TOKEN>" in constant time.
func (a *AdminAuthenticator) Authenticate(r *http.Request) bool {
	if a == nil || len(a.token) == 0 || r == nil {
		return false
	}
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return false
	}
	scheme, credential, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	credential = strings.TrimSpace(credential)
	if credential == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(credential), a.token) == 1
}

// RequireAdmin wraps next and calls onUnauthorized if the request lacks a valid admin token.
func (a *AdminAuthenticator) RequireAdmin(onUnauthorized func(http.ResponseWriter, *http.Request)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !a.Authenticate(r) {
				onUnauthorized(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
