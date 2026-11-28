package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/crypto"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/kms"
	"github.com/zarathon/arkhos/internal/storage"
)

// ClientStore defines persistence operations required by AdminService for clients.
type ClientStore interface {
	Create(ctx context.Context, client *domain.Client) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.Client, error)
}

// APIKeyStore defines persistence operations required by AdminService for API keys.
type APIKeyStore interface {
	Create(ctx context.Context, key *domain.APIKey) error
}

// PolicyStore defines persistence operations required by AdminService for path policies.
type PolicyStore interface {
	Upsert(ctx context.Context, policy *domain.PathPolicy) error
	ListByClient(ctx context.Context, clientID uuid.UUID) ([]*domain.PathPolicy, error)
}

// UpsertPathPolicyInput holds request parameters for creating or updating a client path policy.
type UpsertPathPolicyInput struct {
	ClientID          uuid.UUID
	PathPrefix        string
	UploadMode        *domain.UploadMode
	MaxFileSizeBytes  *int64
	AllowedMimeTypes  []string
	RetentionDays     *int
	DefaultTTLSeconds *int
}

// CreateClientInput holds request parameters for onboarding a new tenant client.
type CreateClientInput struct {
	Slug              string
	Name              string
	CloudProvider     domain.CloudProvider
	BucketName        string
	CloudRegion       string
	CloudCredentials  map[string]any
	EnsureBucket      bool
	DefaultUploadMode domain.UploadMode
	KMSProvider       domain.KMSProviderType
	KMSKeyRef         string
	JWTConfig         *domain.JWTConfig
	StorageQuotaBytes *int64
}

// CreateAPIKeyInput holds request parameters for issuing a client API key.
type CreateAPIKeyInput struct {
	ClientID            uuid.UUID
	Name                string
	Scopes              []string
	AllowedPathPrefixes []string
	ExpiresAt           *time.Time
}

// IssuedAPIKey wraps the persisted APIKey entity with its one-time plaintext secret.
type IssuedAPIKey struct {
	*domain.APIKey
	PlaintextKey string `json:"api_key"`
}

// AdminService orchestrates client onboarding, credentials, and path policy management.
type AdminService struct {
	clients        ClientStore
	apiKeys        APIKeyStore
	policies       PolicyStore
	kmsProvider    kms.KMSProvider
	storageFactory *storage.Factory
	audit          AuditRecorder
}

// NewAdminService constructs an AdminService.
func NewAdminService(
	clients ClientStore,
	apiKeys APIKeyStore,
	kmsProvider kms.KMSProvider,
	storageFactory *storage.Factory,
) *AdminService {
	return &AdminService{
		clients:        clients,
		apiKeys:        apiKeys,
		kmsProvider:    kmsProvider,
		storageFactory: storageFactory,
	}
}

// WithPolicyStore attaches a PolicyStore to enable client path policy management.
func (s *AdminService) WithPolicyStore(policies PolicyStore) *AdminService {
	s.policies = policies
	return s
}

// WithAuditRecorder attaches an immutable hash-chained audit recorder to AdminService.
func (s *AdminService) WithAuditRecorder(recorder AuditRecorder) *AdminService {
	s.audit = recorder
	return s
}

// CreateClient validates input, generates and wraps a 32-byte KEK, optionally ensures the bucket, and persists the client.
func (s *AdminService) CreateClient(ctx context.Context, in CreateClientInput) (*domain.Client, error) {
	slug := strings.TrimSpace(in.Slug)
	if err := domain.ValidateSlug(slug); err != nil {
		return nil, err
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 255 {
		return nil, fmt.Errorf("service: client name is required and must be <= 255 chars: %w", domain.ErrInvalidInput)
	}

	if !in.CloudProvider.IsValid() {
		return nil, fmt.Errorf("service: invalid cloud_provider %q: %w", in.CloudProvider, domain.ErrInvalidInput)
	}

	bucketName := strings.TrimSpace(in.BucketName)
	if bucketName == "" || len(bucketName) > 255 {
		return nil, fmt.Errorf("service: bucket_name is required: %w", domain.ErrInvalidInput)
	}

	uploadMode := in.DefaultUploadMode
	if uploadMode == "" {
		uploadMode = domain.UploadModeStreamEnvelope
	}
	if !uploadMode.IsValid() {
		return nil, fmt.Errorf("service: invalid default_upload_mode %q: %w", uploadMode, domain.ErrInvalidInput)
	}

	kmsProv := in.KMSProvider
	if kmsProv == "" {
		kmsProv = domain.KMSProviderInternalMasterKey
	}
	if !kmsProv.IsValid() || kmsProv != domain.KMSProviderInternalMasterKey {
		return nil, fmt.Errorf("service: invalid kms_provider %q: %w", kmsProv, domain.ErrInvalidInput)
	}

	keyRef := strings.TrimSpace(in.KMSKeyRef)
	if keyRef == "" {
		keyRef = "v1"
	}

	if in.StorageQuotaBytes != nil && *in.StorageQuotaBytes < 0 {
		return nil, fmt.Errorf("service: storage_quota_bytes must be non-negative: %w", domain.ErrInvalidInput)
	}

	clientID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("service: generate client UUIDv7: %w", err)
	}

	plaintextKEK, err := crypto.GenerateDEK()
	if err != nil {
		return nil, fmt.Errorf("service: generate client KEK: %w", err)
	}
	defer crypto.ZeroBytes(plaintextKEK)

	encryptedKEK, err := s.kmsProvider.WrapKEK(ctx, keyRef, plaintextKEK, clientID[:])
	if err != nil {
		return nil, fmt.Errorf("service: wrap client KEK: %w", err)
	}

	var credsJSON []byte
	var credsEnc []byte
	if len(in.CloudCredentials) > 0 {
		rawCreds, err := json.Marshal(in.CloudCredentials)
		if err != nil {
			return nil, fmt.Errorf("service: invalid cloud_credentials: %w", domain.ErrInvalidInput)
		}
		credsJSON = rawCreds
		defer crypto.ZeroBytes(credsJSON)

		wrappedCreds, err := s.kmsProvider.WrapKEK(ctx, keyRef, credsJSON, clientID[:])
		if err != nil {
			return nil, fmt.Errorf("service: encrypt cloud_credentials: %w", err)
		}
		credsEnc = wrappedCreds
	}

	client := &domain.Client{
		ID:                  clientID,
		Slug:                slug,
		Name:                name,
		Status:              domain.ClientStatusActive,
		CloudProvider:       in.CloudProvider,
		BucketName:          bucketName,
		CloudRegion:         strings.TrimSpace(in.CloudRegion),
		CloudCredentialsEnc: credsEnc,
		DefaultUploadMode:   uploadMode,
		KMSProvider:         kmsProv,
		KMSKeyRef:           keyRef,
		EncryptedKEK:        encryptedKEK,
		JWTConfig:           in.JWTConfig,
		StorageQuotaBytes:   in.StorageQuotaBytes,
	}

	// Validate storage provider config and optionally ensure bucket before DB insert.
	prov, err := s.storageFactory.ProviderForClient(ctx, client, credsJSON)
	if err != nil {
		return nil, err
	}
	if in.EnsureBucket {
		if err := prov.EnsureBucket(ctx, client.BucketName); err != nil {
			return nil, fmt.Errorf("service: ensure bucket %q: %w", client.BucketName, err)
		}
	}

	if err := s.clients.Create(ctx, client); err != nil {
		return nil, err
	}

	clientCreatedPayload := map[string]any{
		"slug":                client.Slug,
		"cloud_provider":      string(client.CloudProvider),
		"bucket_name":         client.BucketName,
		"default_upload_mode": string(client.DefaultUploadMode),
	}
	clientIDCopy := client.ID
	RecordAuditEvent(ctx, s.audit, domain.SystemChainKey, &clientIDCopy, "admin", domain.AuditActionClientCreated, &clientIDCopy, clientCreatedPayload)
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "admin", domain.AuditActionClientCreated, &clientIDCopy, clientCreatedPayload)

	return client, nil
}

// CreateAPIKey issues a new API key for an existing client.
func (s *AdminService) CreateAPIKey(ctx context.Context, in CreateAPIKeyInput) (*IssuedAPIKey, error) {
	if in.ClientID == uuid.Nil {
		return nil, fmt.Errorf("service: client_id is required: %w", domain.ErrInvalidInput)
	}

	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 {
		return nil, fmt.Errorf("service: api key name is required and must be <= 100 chars: %w", domain.ErrInvalidInput)
	}

	if len(in.Scopes) == 0 {
		return nil, fmt.Errorf("service: at least one scope is required: %w", domain.ErrInvalidInput)
	}
	validScopes := map[string]bool{
		domain.ScopeFilesRead:       true,
		domain.ScopeFilesWrite:      true,
		domain.ScopeFilesDelete:     true,
		domain.ScopePresignUpload:   true,
		domain.ScopePresignDownload: true,
		domain.ScopeAuditRead:       true,
	}
	scopes := make([]string, 0, len(in.Scopes))
	for _, sc := range in.Scopes {
		trimmed := strings.TrimSpace(sc)
		if !validScopes[trimmed] {
			return nil, fmt.Errorf("service: invalid scope %q: %w", sc, domain.ErrInvalidInput)
		}
		scopes = append(scopes, trimmed)
	}

	prefixes := in.AllowedPathPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{"*"}
	}
	cleanPrefixes := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		tp := strings.TrimSpace(p)
		if tp == "" {
			return nil, fmt.Errorf("service: empty allowed_path_prefix: %w", domain.ErrInvalidInput)
		}
		cleanPrefixes = append(cleanPrefixes, tp)
	}

	client, err := s.clients.GetByID(ctx, in.ClientID)
	if err != nil {
		return nil, err
	}

	plaintextKey, keyPrefix, keyHash, err := auth.GenerateAPIKey(client.Slug)
	if err != nil {
		return nil, err
	}

	keyID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("service: generate api key UUIDv7: %w", err)
	}

	apiKey := &domain.APIKey{
		ID:                  keyID,
		ClientID:            client.ID,
		Name:                name,
		KeyPrefix:           keyPrefix,
		KeyHash:             keyHash,
		Scopes:              scopes,
		AllowedPathPrefixes: cleanPrefixes,
		ExpiresAt:           in.ExpiresAt,
	}

	if err := s.apiKeys.Create(ctx, apiKey); err != nil {
		return nil, err
	}

	clientIDCopy := client.ID
	keyIDCopy := apiKey.ID
	RecordAuditEvent(ctx, s.audit, client.ID.String(), &clientIDCopy, "admin", domain.AuditActionAPIKeyCreated, &keyIDCopy, map[string]any{
		"name":                  apiKey.Name,
		"key_prefix":            apiKey.KeyPrefix,
		"scopes":                apiKey.Scopes,
		"allowed_path_prefixes": apiKey.AllowedPathPrefixes,
	})

	return &IssuedAPIKey{
		APIKey:       apiKey,
		PlaintextKey: plaintextKey,
	}, nil
}

// UpsertPathPolicy validates and persists a per-prefix path policy for an existing client.
func (s *AdminService) UpsertPathPolicy(ctx context.Context, in UpsertPathPolicyInput) (*domain.PathPolicy, error) {
	if s.policies == nil {
		return nil, fmt.Errorf("service: policy store is not configured: %w", domain.ErrNotSupported)
	}
	if in.ClientID == uuid.Nil {
		return nil, fmt.Errorf("service: client_id is required: %w", domain.ErrInvalidInput)
	}

	normalizedPrefix, err := domain.NormalizePolicyPrefix(in.PathPrefix)
	if err != nil {
		return nil, err
	}

	var modePtr *domain.UploadMode
	if in.UploadMode != nil && *in.UploadMode != "" {
		if !in.UploadMode.IsValid() {
			return nil, fmt.Errorf("service: invalid upload_mode %q: %w", *in.UploadMode, domain.ErrInvalidInput)
		}
		m := *in.UploadMode
		modePtr = &m
	}

	if in.MaxFileSizeBytes != nil && *in.MaxFileSizeBytes <= 0 {
		return nil, fmt.Errorf("service: max_file_size_bytes must be positive: %w", domain.ErrInvalidInput)
	}
	if in.RetentionDays != nil && *in.RetentionDays <= 0 {
		return nil, fmt.Errorf("service: retention_days must be positive: %w", domain.ErrInvalidInput)
	}
	if in.DefaultTTLSeconds != nil && *in.DefaultTTLSeconds <= 0 {
		return nil, fmt.Errorf("service: default_ttl_seconds must be positive: %w", domain.ErrInvalidInput)
	}

	var cleanMimes []string
	if len(in.AllowedMimeTypes) > 0 {
		cleanMimes = make([]string, 0, len(in.AllowedMimeTypes))
		for _, m := range in.AllowedMimeTypes {
			trimmed := strings.ToLower(strings.TrimSpace(m))
			if trimmed == "" {
				return nil, fmt.Errorf("service: empty mime type in allowed_mime_types: %w", domain.ErrInvalidInput)
			}
			cleanMimes = append(cleanMimes, trimmed)
		}
	}

	if _, err := s.clients.GetByID(ctx, in.ClientID); err != nil {
		return nil, err
	}

	policyID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("service: generate policy UUIDv7: %w", err)
	}

	policy := &domain.PathPolicy{
		ID:                policyID,
		ClientID:          in.ClientID,
		PathPrefix:        normalizedPrefix,
		UploadMode:        modePtr,
		MaxFileSizeBytes:  in.MaxFileSizeBytes,
		AllowedMimeTypes:  cleanMimes,
		RetentionDays:     in.RetentionDays,
		DefaultTTLSeconds: in.DefaultTTLSeconds,
	}

	if err := s.policies.Upsert(ctx, policy); err != nil {
		return nil, err
	}

	clientIDCopy := in.ClientID
	policyIDCopy := policy.ID
	RecordAuditEvent(ctx, s.audit, in.ClientID.String(), &clientIDCopy, "admin", domain.AuditActionPathPolicyUpserted, &policyIDCopy, map[string]any{
		"path_prefix":          policy.PathPrefix,
		"max_file_size_bytes":  policy.MaxFileSizeBytes,
		"allowed_mime_types":   policy.AllowedMimeTypes,
		"retention_days":       policy.RetentionDays,
		"default_ttl_seconds":  policy.DefaultTTLSeconds,
	})

	return policy, nil
}

// ListPathPolicies returns all path policies configured for an existing client.
func (s *AdminService) ListPathPolicies(ctx context.Context, clientID uuid.UUID) ([]*domain.PathPolicy, error) {
	if s.policies == nil {
		return nil, fmt.Errorf("service: policy store is not configured: %w", domain.ErrNotSupported)
	}
	if clientID == uuid.Nil {
		return nil, fmt.Errorf("service: client_id is required: %w", domain.ErrInvalidInput)
	}
	if _, err := s.clients.GetByID(ctx, clientID); err != nil {
		return nil, err
	}
	return s.policies.ListByClient(ctx, clientID)
}
