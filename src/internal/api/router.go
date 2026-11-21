package api

import (
	"log/slog"
	"net/http"

	"github.com/zarathon/arkhos/internal/auth"
)

// NewRouter wires all Journey 1 HTTP endpoints and authentication middlewares.
func NewRouter(
	adminAuth *auth.AdminAuthenticator,
	apiKeyAuth *auth.APIKeyAuthenticator,
	adminHandler *AdminHandler,
	fileHandler *FileHandler,
	logger *slog.Logger,
) http.Handler {
	mux := http.NewServeMux()

	requireAdmin := adminAuth.RequireAdmin(func(w http.ResponseWriter, r *http.Request) {
		logger.WarnContext(r.Context(), "unauthorized admin request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
		)
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid admin token required")
	})

	requireClientAuth := func(next http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, client, err := apiKeyAuth.AuthenticateRequest(r)
			if err != nil {
				logger.WarnContext(r.Context(), "client authentication failed",
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
				)
				writeDomainError(w, err)
				return
			}
			ctx := auth.WithPrincipalAndClient(r.Context(), principal, client)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}

	mux.Handle("POST /v1/admin/clients", requireAdmin(http.HandlerFunc(adminHandler.CreateClient)))
	mux.Handle("POST /v1/admin/clients/{client_id}/api-keys", requireAdmin(http.HandlerFunc(adminHandler.CreateAPIKey)))

	mux.Handle("POST /v1/files/upload", requireClientAuth(fileHandler.Upload))
	mux.Handle("POST /v1/files/presign-upload", requireClientAuth(fileHandler.PresignUpload))
	mux.Handle("POST /v1/files/{file_id}/confirm", requireClientAuth(fileHandler.ConfirmUpload))
	mux.Handle("GET /v1/files/{file_id}/content", requireClientAuth(fileHandler.DownloadContent))

	return mux
}
