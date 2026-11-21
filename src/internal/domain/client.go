package domain

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// ClientStatus represents the lifecycle state of a tenant client.
type ClientStatus string

const (
	ClientStatusActive    ClientStatus = "ACTIVE"
	ClientStatusSuspended ClientStatus = "SUSPENDED"
	ClientStatusRevoked   ClientStatus = "REVOKED"
)

// IsValid reports whether s is a supported ClientStatus.
func (s ClientStatus) IsValid() bool {
	switch s {
	case ClientStatusActive, ClientStatusSuspended, ClientStatusRevoked:
		return true
	default:
		return false
	}
}

// CloudProvider identifies the object storage backend configured for a client.
type CloudProvider string

const (
	CloudProviderAWSS3     CloudProvider = "AWS_S3"
	CloudProviderGCPGCS    CloudProvider = "GCP_GCS"
	CloudProviderAzureBlob CloudProvider = "AZURE_BLOB"
	CloudProviderLocalDisk CloudProvider = "LOCAL_DISK"
)

// IsValid reports whether p is a supported CloudProvider.
func (p CloudProvider) IsValid() bool {
	switch p {
	case CloudProviderAWSS3, CloudProviderGCPGCS, CloudProviderAzureBlob, CloudProviderLocalDisk:
		return true
	default:
		return false
	}
}

// UploadMode determines how file bytes flow between client and object storage.
type UploadMode string

const (
	UploadModeStreamEnvelope UploadMode = "STREAM_ENVELOPE"
	UploadModePresignedCloud UploadMode = "PRESIGNED_CLOUD"
)

// IsValid reports whether m is a supported UploadMode.
func (m UploadMode) IsValid() bool {
	switch m {
	case UploadModeStreamEnvelope, UploadModePresignedCloud:
		return true
	default:
		return false
	}
}

// KMSProviderType identifies how client Key Encryption Keys (KEKs) are wrapped.
type KMSProviderType string

const (
	KMSProviderInternalMasterKey KMSProviderType = "INTERNAL_MASTER_KEY"
	KMSProviderAWSKMS            KMSProviderType = "AWS_KMS"
	KMSProviderGCPKMS            KMSProviderType = "GCP_KMS"
	KMSProviderAzureKeyVault     KMSProviderType = "AZURE_KEYVAULT"
)

// IsValid reports whether k is a supported KMSProviderType.
func (k KMSProviderType) IsValid() bool {
	switch k {
	case KMSProviderInternalMasterKey, KMSProviderAWSKMS, KMSProviderGCPKMS, KMSProviderAzureKeyVault:
		return true
	default:
		return false
	}
}

// CloudConfig holds decrypted cloud provider credentials and endpoint settings.
type CloudConfig struct {
	// AWS S3 / S3-compatible (MinIO, Cloudflare R2)
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	EndpointURL     string `json:"endpoint_url,omitempty"`
	UsePathStyle    bool   `json:"use_path_style,omitempty"`

	// GCP Cloud Storage
	ServiceAccountJSON json.RawMessage `json:"service_account_json,omitempty"`

	// Azure Blob Storage
	AccountName      string `json:"account_name,omitempty"`
	AccountKey       string `json:"account_key,omitempty"`
	ConnectionString string `json:"connection_string,omitempty"`
}

// JWTConfig holds optional client JWT verification parameters.
type JWTConfig struct {
	Issuer        string   `json:"issuer,omitempty"`
	Audience      string   `json:"audience,omitempty"`
	JWKSUri       string   `json:"jwks_uri,omitempty"`
	Secret        string   `json:"secret,omitempty"`
	AllowedScopes []string `json:"allowed_scopes,omitempty"`
}

// Client represents an isolated tenant configured in Arkhos.
type Client struct {
	ID                  uuid.UUID       `json:"id"`
	Slug                string          `json:"slug"`
	Name                string          `json:"name"`
	Status              ClientStatus    `json:"status"`
	CloudProvider       CloudProvider   `json:"cloud_provider"`
	BucketName          string          `json:"bucket_name"`
	CloudRegion         string          `json:"cloud_region,omitempty"`
	CloudCredentialsEnc []byte          `json:"-"`
	DefaultUploadMode   UploadMode      `json:"default_upload_mode"`
	KMSProvider         KMSProviderType `json:"kms_provider"`
	KMSKeyRef           string          `json:"kms_key_ref"`
	EncryptedKEK        []byte          `json:"-"`
	JWTConfig           *JWTConfig      `json:"jwt_config,omitempty"`
	StorageQuotaBytes   *int64          `json:"storage_quota_bytes,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// IsActive reports whether the client is non-nil and in ACTIVE status.
func (c *Client) IsActive() bool {
	return c != nil && c.Status == ClientStatusActive
}

// ValidateSlug checks that slug is 1..64 characters of lowercase ASCII [a-z0-9-]
// starting and ending with an alphanumeric character.
func ValidateSlug(slug string) error {
	if len(slug) < 1 || len(slug) > 64 {
		return fmt.Errorf("%w: invalid client slug", ErrInvalidInput)
	}
	for i := 0; i < len(slug); i++ {
		ch := slug[i]
		isLowerAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if isLowerAlphaNum {
			continue
		}
		if ch == '-' && i > 0 && i < len(slug)-1 {
			continue
		}
		return fmt.Errorf("%w: invalid client slug", ErrInvalidInput)
	}
	return nil
}
