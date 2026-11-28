package auth

import (
	"net/http"
	"strings"

	"github.com/zarathon/arkhos/internal/domain"
)

// RequestAuthenticator authenticates an inbound client data-plane HTTP request.
type RequestAuthenticator interface {
	AuthenticateRequest(r *http.Request) (domain.Principal, *domain.Client, error)
}

// DualAuthenticator dispatches client authentication between API Key and JWT authenticators.
// - "ApiKey <token>" or "Bearer ak_live_..." -> APIKeyAuthenticator
// - "Bearer <header.payload.sig>" (3 dot-separated segments, non-ak_live_) -> JWTAuthenticator
type DualAuthenticator struct {
	apiKeyAuth RequestAuthenticator
	jwtAuth    RequestAuthenticator
}

// NewDualAuthenticator constructs a DualAuthenticator combining API Key and JWT authentication.
func NewDualAuthenticator(apiKeyAuth, jwtAuth RequestAuthenticator) *DualAuthenticator {
	return &DualAuthenticator{
		apiKeyAuth: apiKeyAuth,
		jwtAuth:    jwtAuth,
	}
}

// AuthenticateRequest inspects the Authorization header and delegates to the matching authenticator.
func (d *DualAuthenticator) AuthenticateRequest(r *http.Request) (domain.Principal, *domain.Client, error) {
	if d == nil || r == nil {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	trimmed := strings.TrimSpace(r.Header.Get("Authorization"))
	if trimmed == "" {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	scheme, token, ok := strings.Cut(trimmed, " ")
	if !ok {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return domain.Principal{}, nil, domain.ErrUnauthorized
	}

	if strings.EqualFold(scheme, "ApiKey") {
		if d.apiKeyAuth == nil {
			return domain.Principal{}, nil, domain.ErrUnauthorized
		}
		return d.apiKeyAuth.AuthenticateRequest(r)
	}

	if strings.EqualFold(scheme, "Bearer") {
		if strings.HasPrefix(token, "ak_live_") {
			if d.apiKeyAuth == nil {
				return domain.Principal{}, nil, domain.ErrUnauthorized
			}
			return d.apiKeyAuth.AuthenticateRequest(r)
		}
		if strings.Count(token, ".") == 2 {
			if d.jwtAuth == nil {
				return domain.Principal{}, nil, domain.ErrUnauthorized
			}
			return d.jwtAuth.AuthenticateRequest(r)
		}
	}

	return domain.Principal{}, nil, domain.ErrUnauthorized
}
