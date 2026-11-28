package api

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
)

// AuditReader defines read and cryptographic verification operations required by AuditHandler.
type AuditReader interface {
	ListByChain(ctx context.Context, chainKey string, limit int) ([]*domain.AuditLog, error)
	VerifyChain(ctx context.Context, chainKey string) (domain.AuditVerifyResult, error)
}

// AuditLogsResponse is the JSON payload returned by GET /v1/audit-logs and GET /v1/admin/audit-logs.
type AuditLogsResponse struct {
	ChainKey     string                    `json:"chain_key"`
	Items        []*domain.AuditLog        `json:"items"`
	Verification *domain.AuditVerifyResult `json:"verification,omitempty"`
}

// AuditHandler handles client and administrative audit log listing and verification endpoints.
type AuditHandler struct {
	reader AuditReader
	logger *slog.Logger
}

// NewAuditHandler constructs an AuditHandler.
func NewAuditHandler(reader AuditReader, logger *slog.Logger) *AuditHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditHandler{
		reader: reader,
		logger: logger,
	}
}

// ListClientAuditLogs handles GET /v1/audit-logs?limit=100&verify=true.
func (h *AuditHandler) ListClientAuditLogs(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.reader == nil {
		writeDomainError(w, domain.ErrNotSupported)
		return
	}

	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}
	if !principal.HasScope(domain.ScopeAuditRead) && !principal.HasScope(domain.ScopeFilesRead) {
		writeDomainError(w, domain.ErrForbidden)
		return
	}

	limit, verify, err := parseAuditQueryParams(r)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	h.serveAuditChain(w, r, client.ID.String(), limit, verify)
}

// ListAdminAuditLogs handles GET /v1/admin/audit-logs?chain_key=SYSTEM&limit=100&verify=true.
func (h *AuditHandler) ListAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.reader == nil {
		writeDomainError(w, domain.ErrNotSupported)
		return
	}

	chainKey := strings.TrimSpace(r.URL.Query().Get("chain_key"))
	if chainKey == "" {
		chainKey = domain.SystemChainKey
	}

	limit, verify, err := parseAuditQueryParams(r)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	h.serveAuditChain(w, r, chainKey, limit, verify)
}

func (h *AuditHandler) serveAuditChain(w http.ResponseWriter, r *http.Request, chainKey string, limit int, verify bool) {
	items, err := h.reader.ListByChain(r.Context(), chainKey, limit)
	if err != nil {
		h.logger.WarnContext(r.Context(), "list audit logs failed",
			slog.String("chain_key", chainKey),
		)
		writeDomainError(w, err)
		return
	}
	if items == nil {
		items = []*domain.AuditLog{}
	}

	resp := AuditLogsResponse{
		ChainKey: chainKey,
		Items:    items,
	}
	if verify {
		res, err := h.reader.VerifyChain(r.Context(), chainKey)
		if err != nil {
			h.logger.WarnContext(r.Context(), "verify audit chain failed",
				slog.String("chain_key", chainKey),
			)
			writeDomainError(w, err)
			return
		}
		resp.Verification = &res
	}

	writeJSON(w, http.StatusOK, resp)
}

func parseAuditQueryParams(r *http.Request) (limit int, verify bool, err error) {
	q := r.URL.Query()
	limit = 100
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, parseErr := strconv.Atoi(rawLimit)
		if parseErr != nil || parsed <= 0 {
			return 0, false, domain.ErrInvalidInput
		}
		limit = parsed
	}

	if rawVerify := strings.TrimSpace(q.Get("verify")); rawVerify != "" {
		parsed, parseErr := strconv.ParseBool(rawVerify)
		if parseErr != nil {
			return 0, false, domain.ErrInvalidInput
		}
		verify = parsed
	}

	return limit, verify, nil
}
