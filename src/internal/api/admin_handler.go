package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/service"
)

// AdminHandler handles administrative endpoints under /v1/admin/*.
type AdminHandler struct {
	svc    *service.AdminService
	logger *slog.Logger
}

// NewAdminHandler constructs an AdminHandler.
func NewAdminHandler(svc *service.AdminService, logger *slog.Logger) *AdminHandler {
	return &AdminHandler{
		svc:    svc,
		logger: logger,
	}
}

type createClientRequest struct {
	Slug              string             `json:"slug"`
	Name              string             `json:"name"`
	CloudProvider     string             `json:"cloud_provider"`
	BucketName        string             `json:"bucket_name"`
	CloudRegion       string             `json:"cloud_region"`
	CloudCredentials  map[string]any     `json:"cloud_credentials"`
	EnsureBucket      bool               `json:"ensure_bucket"`
	DefaultUploadMode string             `json:"default_upload_mode"`
	KMSProvider       string             `json:"kms_provider"`
	KMSKeyRef         string             `json:"kms_key_ref"`
	JWTConfig         *domain.JWTConfig  `json:"jwt_config"`
	StorageQuotaBytes *int64             `json:"storage_quota_bytes"`
}

// CreateClient handles POST /v1/admin/clients.
func (h *AdminHandler) CreateClient(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req createClientRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	client, err := h.svc.CreateClient(r.Context(), service.CreateClientInput{
		Slug:              req.Slug,
		Name:              req.Name,
		CloudProvider:     domain.CloudProvider(req.CloudProvider),
		BucketName:        req.BucketName,
		CloudRegion:       req.CloudRegion,
		CloudCredentials:  req.CloudCredentials,
		EnsureBucket:      req.EnsureBucket,
		DefaultUploadMode: domain.UploadMode(req.DefaultUploadMode),
		KMSProvider:       domain.KMSProviderType(req.KMSProvider),
		KMSKeyRef:         req.KMSKeyRef,
		JWTConfig:         req.JWTConfig,
		StorageQuotaBytes: req.StorageQuotaBytes,
	})
	if err != nil {
		h.logger.WarnContext(r.Context(), "admin create client failed",
			slog.String("slug", req.Slug),
			slog.String("cloud_provider", req.CloudProvider),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "client onboarded",
		slog.String("client_id", client.ID.String()),
		slog.String("slug", client.Slug),
		slog.String("cloud_provider", string(client.CloudProvider)),
		slog.String("bucket_name", client.BucketName),
	)

	writeJSON(w, http.StatusCreated, client)
}

type createAPIKeyRequest struct {
	Name                string     `json:"name"`
	Scopes              []string   `json:"scopes"`
	AllowedPathPrefixes []string   `json:"allowed_path_prefixes"`
	ExpiresAt           *time.Time `json:"expires_at"`
}

type createAPIKeyResponse struct {
	ID                  uuid.UUID  `json:"id"`
	ClientID            uuid.UUID  `json:"client_id"`
	Name                string     `json:"name"`
	KeyPrefix           string     `json:"key_prefix"`
	APIKey              string     `json:"api_key"`
	Scopes              []string   `json:"scopes"`
	AllowedPathPrefixes []string   `json:"allowed_path_prefixes"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

// CreateAPIKey handles POST /v1/admin/clients/{client_id}/api-keys.
func (h *AdminHandler) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	rawClientID := r.PathValue("client_id")
	clientID, err := uuid.Parse(rawClientID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_CLIENT_ID", "client_id must be a valid UUID")
		return
	}

	var req createAPIKeyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	issued, err := h.svc.CreateAPIKey(r.Context(), service.CreateAPIKeyInput{
		ClientID:            clientID,
		Name:                req.Name,
		Scopes:              req.Scopes,
		AllowedPathPrefixes: req.AllowedPathPrefixes,
		ExpiresAt:           req.ExpiresAt,
	})
	if err != nil {
		h.logger.WarnContext(r.Context(), "admin create api key failed",
			slog.String("client_id", clientID.String()),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "client api key issued",
		slog.String("client_id", issued.ClientID.String()),
		slog.String("key_id", issued.ID.String()),
		slog.String("key_prefix", issued.KeyPrefix),
	)

	writeJSON(w, http.StatusCreated, createAPIKeyResponse{
		ID:                  issued.ID,
		ClientID:            issued.ClientID,
		Name:                issued.Name,
		KeyPrefix:           issued.KeyPrefix,
		APIKey:              issued.PlaintextKey,
		Scopes:              issued.Scopes,
		AllowedPathPrefixes: issued.AllowedPathPrefixes,
		ExpiresAt:           issued.ExpiresAt,
		CreatedAt:           issued.CreatedAt,
	})
}

type upsertPathPolicyRequest struct {
	PathPrefix        string   `json:"path_prefix"`
	UploadMode        *string  `json:"upload_mode"`
	MaxFileSizeBytes  *int64   `json:"max_file_size_bytes"`
	AllowedMimeTypes  []string `json:"allowed_mime_types"`
	RetentionDays     *int     `json:"retention_days"`
	DefaultTTLSeconds *int     `json:"default_ttl_seconds"`
}

type listPathPoliciesResponse struct {
	Items []*domain.PathPolicy `json:"items"`
}

// UpsertPathPolicy handles POST /v1/admin/clients/{client_id}/path-policies.
func (h *AdminHandler) UpsertPathPolicy(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	clientID, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_CLIENT_ID", "client_id must be a valid UUID")
		return
	}

	var req upsertPathPolicyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	var modePtr *domain.UploadMode
	if req.UploadMode != nil && *req.UploadMode != "" {
		m := domain.UploadMode(*req.UploadMode)
		modePtr = &m
	}

	policy, err := h.svc.UpsertPathPolicy(r.Context(), service.UpsertPathPolicyInput{
		ClientID:          clientID,
		PathPrefix:        req.PathPrefix,
		UploadMode:        modePtr,
		MaxFileSizeBytes:  req.MaxFileSizeBytes,
		AllowedMimeTypes:  req.AllowedMimeTypes,
		RetentionDays:     req.RetentionDays,
		DefaultTTLSeconds: req.DefaultTTLSeconds,
	})
	if err != nil {
		h.logger.WarnContext(r.Context(), "admin upsert path policy failed",
			slog.String("client_id", clientID.String()),
			slog.String("path_prefix", req.PathPrefix),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "client path policy upserted",
		slog.String("client_id", policy.ClientID.String()),
		slog.String("policy_id", policy.ID.String()),
		slog.String("path_prefix", policy.PathPrefix),
	)

	writeJSON(w, http.StatusCreated, policy)
}

// ListPathPolicies handles GET /v1/admin/clients/{client_id}/path-policies.
func (h *AdminHandler) ListPathPolicies(w http.ResponseWriter, r *http.Request) {
	clientID, err := uuid.Parse(r.PathValue("client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_CLIENT_ID", "client_id must be a valid UUID")
		return
	}

	policies, err := h.svc.ListPathPolicies(r.Context(), clientID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	if policies == nil {
		policies = []*domain.PathPolicy{}
	}

	writeJSON(w, http.StatusOK, listPathPoliciesResponse{Items: policies})
}
