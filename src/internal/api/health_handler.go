package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// ReadinessPinger verifies connectivity to backing infrastructure (e.g., PostgreSQL).
type ReadinessPinger interface {
	Ping(ctx context.Context) error
}

// HealthHandler serves public liveness (/healthz) and readiness (/readyz) probes.
type HealthHandler struct {
	pinger ReadinessPinger
	logger *slog.Logger
}

// NewHealthHandler constructs a HealthHandler with an optional ReadinessPinger.
func NewHealthHandler(pinger ReadinessPinger, logger *slog.Logger) *HealthHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &HealthHandler{
		pinger: pinger,
		logger: logger,
	}
}

// Healthz handles GET /healthz.
func (h *HealthHandler) Healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

// Readyz handles GET /readyz, pinging the database when configured.
func (h *HealthHandler) Readyz(w http.ResponseWriter, r *http.Request) {
	if h != nil && h.pinger != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := h.pinger.Ping(ctx); err != nil {
			h.logger.WarnContext(r.Context(), "readiness probe failed", slog.String("error", err.Error()))
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"status": "not_ready",
				"error":  "database unreachable",
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ready",
	})
}
