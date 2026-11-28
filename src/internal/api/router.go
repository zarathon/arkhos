package api

import (
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/service"
)

type routerConfig struct {
	auditHandler  *AuditHandler
	healthHandler *HealthHandler
}

// RouterOption customizes optional handlers registered on the HTTP router.
type RouterOption func(*routerConfig)

// WithAuditHandler registers GET /v1/audit-logs and GET /v1/admin/audit-logs.
func WithAuditHandler(h *AuditHandler) RouterOption {
	return func(cfg *routerConfig) {
		cfg.auditHandler = h
	}
}

// WithHealthHandler registers GET /healthz and GET /readyz using a custom HealthHandler.
func WithHealthHandler(h *HealthHandler) RouterOption {
	return func(cfg *routerConfig) {
		cfg.healthHandler = h
	}
}

// NewRouter wires all HTTP endpoints, health probes, and authentication middlewares.
func NewRouter(
	adminAuth *auth.AdminAuthenticator,
	clientAuth auth.RequestAuthenticator,
	adminHandler *AdminHandler,
	fileHandler *FileHandler,
	logger *slog.Logger,
	opts ...RouterOption,
) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	cfg := &routerConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	if cfg.healthHandler == nil {
		cfg.healthHandler = NewHealthHandler(nil, logger)
	}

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
			principal, client, err := clientAuth.AuthenticateRequest(r)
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

	mux.HandleFunc("GET /healthz", cfg.healthHandler.Healthz)
	mux.HandleFunc("GET /readyz", cfg.healthHandler.Readyz)

	mux.Handle("POST /v1/admin/clients", requireAdmin(http.HandlerFunc(adminHandler.CreateClient)))
	mux.Handle("POST /v1/admin/clients/{client_id}/api-keys", requireAdmin(http.HandlerFunc(adminHandler.CreateAPIKey)))
	mux.Handle("POST /v1/admin/clients/{client_id}/path-policies", requireAdmin(http.HandlerFunc(adminHandler.UpsertPathPolicy)))
	mux.Handle("GET /v1/admin/clients/{client_id}/path-policies", requireAdmin(http.HandlerFunc(adminHandler.ListPathPolicies)))

	mux.Handle("POST /v1/files/upload", requireClientAuth(fileHandler.Upload))
	mux.Handle("POST /v1/files/presign-upload", requireClientAuth(fileHandler.PresignUpload))
	mux.Handle("POST /v1/files/{file_id}/confirm", requireClientAuth(fileHandler.ConfirmUpload))
	mux.Handle("GET /v1/files", requireClientAuth(fileHandler.ListFiles))
	mux.Handle("GET /v1/files/{file_id}", requireClientAuth(fileHandler.GetMetadata))
	mux.Handle("DELETE /v1/files/{file_id}", requireClientAuth(fileHandler.DeleteFile))
	mux.Handle("GET /v1/files/{file_id}/content", requireClientAuth(fileHandler.DownloadContent))
	mux.Handle("POST /v1/files/{file_id}/presign-download", requireClientAuth(fileHandler.PresignDownload))
	mux.HandleFunc("GET /v1/files/{file_id}/download", fileHandler.DownloadWithToken)

	if cfg.auditHandler != nil {
		mux.Handle("GET /v1/audit-logs", requireClientAuth(cfg.auditHandler.ListClientAuditLogs))
		mux.Handle("GET /v1/admin/audit-logs", requireAdmin(http.HandlerFunc(cfg.auditHandler.ListAdminAuditLogs)))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := service.WithClientIP(r.Context(), extractClientIP(r))
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip := strings.TrimSpace(first); ip != "" {
			return ip
		}
	}
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		return realIP
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
