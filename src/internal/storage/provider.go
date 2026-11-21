package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zarathon/arkhos/internal/domain"
)

// ObjectStat holds metadata about an object stored in a Provider.
type ObjectStat struct {
	SizeBytes    int64
	ETag         string
	ContentType  string
	LastModified time.Time
}

// PresignedUpload holds details for a direct cloud presigned upload.
type PresignedUpload struct {
	URL             string
	HTTPMethod      string
	RequiredHeaders map[string]string
	ExpiresAt       time.Time
}

// PresignedDownload holds details for a direct cloud presigned download.
type PresignedDownload struct {
	URL       string
	ExpiresAt time.Time
}

// Provider abstracts object storage operations across LOCAL_DISK and cloud providers.
type Provider interface {
	EnsureBucket(ctx context.Context, bucket string) error
	PutStream(ctx context.Context, bucket, key string, r io.Reader, size int64, contentType string) (etag string, err error)
	GetStream(ctx context.Context, bucket, key string, offset, length int64) (io.ReadCloser, error)
	Stat(ctx context.Context, bucket, key string) (*ObjectStat, error)
	Delete(ctx context.Context, bucket, key string) error
	GeneratePresignedUpload(ctx context.Context, bucket, key, contentType string, sizeBytes int64, ttl time.Duration) (*PresignedUpload, error)
	GeneratePresignedDownload(ctx context.Context, bucket, key string, ttl time.Duration) (*PresignedDownload, error)
}

// Factory resolves a storage Provider for a tenant Client.
type Factory struct {
	localRootDir string
}

// NewFactory creates a storage provider Factory rooted at localRootDir for LOCAL_DISK clients.
func NewFactory(localRootDir string) *Factory {
	return &Factory{
		localRootDir: strings.TrimSpace(localRootDir),
	}
}

type s3CredentialsJSON struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
	Region          string `json:"region"`
	EndpointURL     string `json:"endpoint_url"`
	UsePathStyle    *bool  `json:"use_path_style"`
}

// ProviderForClient instantiates a Provider for the given client and optional decrypted credentials JSON.
func (f *Factory) ProviderForClient(ctx context.Context, client *domain.Client, decryptedCredsJSON []byte) (Provider, error) {
	if client == nil || !client.CloudProvider.IsValid() {
		return nil, fmt.Errorf("storage: valid client and cloud provider are required: %w", domain.ErrInvalidInput)
	}

	switch client.CloudProvider {
	case domain.CloudProviderLocalDisk:
		return NewLocalProvider(f.localRootDir)

	case domain.CloudProviderAWSS3:
		cfg := S3Config{
			Region: strings.TrimSpace(client.CloudRegion),
		}

		if len(decryptedCredsJSON) > 0 {
			var parsed s3CredentialsJSON
			if err := json.Unmarshal(decryptedCredsJSON, &parsed); err != nil {
				return nil, fmt.Errorf("storage: invalid cloud credentials JSON format: %w", domain.ErrInvalidInput)
			}
			cfg.AccessKeyID = strings.TrimSpace(parsed.AccessKeyID)
			cfg.SecretAccessKey = strings.TrimSpace(parsed.SecretAccessKey)
			cfg.SessionToken = strings.TrimSpace(parsed.SessionToken)
			if r := strings.TrimSpace(parsed.Region); r != "" {
				cfg.Region = r
			}
			cfg.EndpointURL = strings.TrimSpace(parsed.EndpointURL)
			if parsed.UsePathStyle != nil {
				cfg.UsePathStyle = *parsed.UsePathStyle
			}
		} else {
			if rawStyle := strings.TrimSpace(os.Getenv("AWS_USE_PATH_STYLE")); rawStyle != "" {
				useStyle, err := strconv.ParseBool(rawStyle)
				if err != nil {
					return nil, fmt.Errorf("storage: invalid AWS_USE_PATH_STYLE boolean: %w", domain.ErrInvalidInput)
				}
				cfg.UsePathStyle = useStyle
			}
			if envEndpoint := strings.TrimSpace(os.Getenv("AWS_ENDPOINT_URL")); envEndpoint != "" {
				cfg.EndpointURL = envEndpoint
			}
			if cfg.Region == "" {
				cfg.Region = strings.TrimSpace(os.Getenv("AWS_REGION"))
			}
		}

		return NewS3Provider(ctx, cfg)

	case domain.CloudProviderGCPGCS, domain.CloudProviderAzureBlob:
		return nil, fmt.Errorf("storage: cloud provider %s is not supported in Journey 1: %w", client.CloudProvider, domain.ErrNotSupported)

	default:
		return nil, fmt.Errorf("storage: unknown cloud provider %q: %w", client.CloudProvider, domain.ErrInvalidInput)
	}
}
