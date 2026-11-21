package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	gstorage "cloud.google.com/go/storage"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	defaultGCSProjectID   = "arkhos-default-project"
	fallbackGCSEmail      = "arkhos-emulator@arkhos.local.iam.gserviceaccount.com"
	gcsStreamChunkSize    = 4 * 1024 * 1024 // 4 MiB bounded upload buffer
)

var (
	fallbackGCSKeyOnce sync.Once
	fallbackGCSKeyPEM  []byte
	fallbackGCSKeyErr  error
)

func getFallbackGCSKeyPEM() ([]byte, error) {
	fallbackGCSKeyOnce.Do(func() {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fallbackGCSKeyErr = err
			return
		}
		pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			fallbackGCSKeyErr = err
			return
		}
		fallbackGCSKeyPEM = pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: pkcs8Bytes,
		})
	})
	return fallbackGCSKeyPEM, fallbackGCSKeyErr
}

// GCSConfig holds configuration for connecting to Google Cloud Storage or fake-gcs-server.
type GCSConfig struct {
	ProjectID          string
	EndpointURL        string
	ServiceAccountJSON []byte
	ClientEmail        string
	PrivateKey         []byte
	UseAnonymous       bool
}

type gcsServiceAccountFile struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

// GCSProvider implements Provider backed by Google Cloud Storage.
type GCSProvider struct {
	client        *gstorage.Client
	projectID     string
	clientEmail   string
	privateKeyPEM []byte
	signedURLHost string
	insecure      bool
}

// NewGCSProvider validates cfg and constructs a GCSProvider.
func NewGCSProvider(ctx context.Context, cfg GCSConfig) (*GCSProvider, error) {
	if ctx == nil {
		return nil, fmt.Errorf("storage: context is required: %w", domain.ErrInvalidInput)
	}

	projectID := strings.TrimSpace(cfg.ProjectID)
	clientEmail := strings.TrimSpace(cfg.ClientEmail)
	var privateKeyPEM []byte
	if len(cfg.PrivateKey) > 0 {
		privateKeyPEM = append([]byte(nil), cfg.PrivateKey...)
	}

	if (clientEmail != "") != (len(privateKeyPEM) > 0) {
		return nil, fmt.Errorf("storage: both client_email and private_key must be provided together: %w", domain.ErrInvalidInput)
	}

	if len(cfg.ServiceAccountJSON) > 0 {
		var sa gcsServiceAccountFile
		if err := json.Unmarshal(cfg.ServiceAccountJSON, &sa); err != nil {
			return nil, fmt.Errorf("storage: invalid GCS service_account_json: %w", domain.ErrInvalidInput)
		}
		if strings.TrimSpace(sa.ClientEmail) == "" || strings.TrimSpace(sa.PrivateKey) == "" {
			return nil, fmt.Errorf("storage: GCS service_account_json must include client_email and private_key: %w", domain.ErrInvalidInput)
		}
		clientEmail = strings.TrimSpace(sa.ClientEmail)
		privateKeyPEM = []byte(sa.PrivateKey)
		if projectID == "" && strings.TrimSpace(sa.ProjectID) != "" {
			projectID = strings.TrimSpace(sa.ProjectID)
		}
	}

	if len(privateKeyPEM) > 0 {
		if err := validateRSAPrivateKeyPEM(privateKeyPEM); err != nil {
			return nil, fmt.Errorf("storage: invalid GCS private_key PEM: %w", domain.ErrInvalidInput)
		}
	}

	if projectID == "" {
		if envProj := strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_PROJECT")); envProj != "" {
			projectID = envProj
		} else {
			projectID = defaultGCSProjectID
		}
	}

	endpoint := strings.TrimSpace(cfg.EndpointURL)
	if endpoint == "" {
		if envHost := strings.TrimSpace(os.Getenv("STORAGE_EMULATOR_HOST")); envHost != "" {
			if strings.Contains(envHost, "://") {
				endpoint = envHost
			} else {
				endpoint = "http://" + envHost
			}
		}
	}

	var signedURLHost string
	var insecure bool
	opts := []option.ClientOption{
		gstorage.WithDisabledClientMetrics(),
	}

	if endpoint != "" {
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("storage: invalid GCS endpoint_url: %w", domain.ErrInvalidInput)
		}
		signedURLHost = u.Host
		insecure = u.Scheme == "http"

		apiEndpoint := endpoint
		if !strings.Contains(u.Path, "/storage/v1") {
			apiEndpoint = strings.TrimRight(endpoint, "/") + "/storage/v1/"
		}
		opts = append(opts, option.WithoutAuthentication(), option.WithEndpoint(apiEndpoint))

		if clientEmail == "" || len(privateKeyPEM) == 0 {
			fbKey, err := getFallbackGCSKeyPEM()
			if err != nil {
				return nil, fmt.Errorf("storage: generate emulator fallback signing key: %w", err)
			}
			clientEmail = fallbackGCSEmail
			privateKeyPEM = fbKey
		}
	} else if cfg.UseAnonymous {
		opts = append(opts, option.WithoutAuthentication())
		if clientEmail == "" || len(privateKeyPEM) == 0 {
			fbKey, err := getFallbackGCSKeyPEM()
			if err != nil {
				return nil, fmt.Errorf("storage: generate fallback signing key: %w", err)
			}
			clientEmail = fallbackGCSEmail
			privateKeyPEM = fbKey
		}
	} else if len(cfg.ServiceAccountJSON) > 0 {
		opts = append(opts, option.WithAuthCredentialsJSON(option.ServiceAccount, cfg.ServiceAccountJSON))
	}

	client, err := gstorage.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("storage: create GCS client: %w", err)
	}

	return &GCSProvider{
		client:        client,
		projectID:     projectID,
		clientEmail:   clientEmail,
		privateKeyPEM: privateKeyPEM,
		signedURLHost: signedURLHost,
		insecure:      insecure,
	}, nil
}

// EnsureBucket verifies whether bucket exists and creates it if missing.
func (p *GCSProvider) EnsureBucket(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return fmt.Errorf("storage: bucket name is required: %w", domain.ErrInvalidInput)
	}

	bkt := p.client.Bucket(bucket)
	_, err := bkt.Attrs(ctx)
	if err == nil {
		return nil
	}
	if !isGCSNotFound(err) {
		return fmt.Errorf("storage: gcs get bucket %q: %w", bucket, mapGCSError(err))
	}

	if createErr := bkt.Create(ctx, p.projectID, nil); createErr != nil {
		if isGCSConflict(createErr) {
			return nil
		}
		return fmt.Errorf("storage: gcs create bucket %q: %w", bucket, mapGCSError(createErr))
	}
	return nil
}

// PutStream uploads r to Google Cloud Storage with a bounded 4 MiB chunk buffer.
func (p *GCSProvider) PutStream(ctx context.Context, bucket, key string, r io.Reader, _ int64, contentType string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || r == nil {
		return "", fmt.Errorf("storage: bucket, key, and reader are required: %w", domain.ErrInvalidInput)
	}
	contentType = strings.TrimSpace(contentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	w := p.client.Bucket(bucket).Object(key).NewWriter(ctx)
	w.ContentType = contentType
	w.ChunkSize = gcsStreamChunkSize

	if _, err := io.Copy(w, r); err != nil {
		_ = w.CloseWithError(err)
		return "", fmt.Errorf("storage: gcs write stream %s/%s: %w", bucket, key, mapGCSError(err))
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("storage: gcs close writer %s/%s: %w", bucket, key, mapGCSError(err))
	}

	var etag string
	if attrs := w.Attrs(); attrs != nil {
		etag = strings.Trim(attrs.Etag, `"`)
		if etag == "" && attrs.CRC32C != 0 {
			etag = fmt.Sprintf("%08x", attrs.CRC32C)
		}
	}
	if etag == "" {
		if stat, statErr := p.Stat(ctx, bucket, key); statErr == nil && stat.ETag != "" {
			etag = stat.ETag
		}
	}
	if etag == "" {
		etag = "gcs-etag"
	}
	return etag, nil
}

// GetStream retrieves an object stream from Google Cloud Storage with optional offset and length.
func (p *GCSProvider) GetStream(ctx context.Context, bucket, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || offset < 0 || length < -1 {
		return nil, fmt.Errorf("storage: invalid GetStream arguments: %w", domain.ErrInvalidInput)
	}

	gcsLength := length
	if gcsLength == 0 {
		gcsLength = -1
	}

	rc, err := p.client.Bucket(bucket).Object(key).NewRangeReader(ctx, offset, gcsLength)
	if err != nil {
		return nil, fmt.Errorf("storage: gcs get object %s/%s: %w", bucket, key, mapGCSError(err))
	}
	return rc, nil
}

// Stat fetches object attributes from Google Cloud Storage.
func (p *GCSProvider) Stat(ctx context.Context, bucket, key string) (*ObjectStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return nil, fmt.Errorf("storage: bucket and key are required: %w", domain.ErrInvalidInput)
	}

	attrs, err := p.client.Bucket(bucket).Object(key).Attrs(ctx)
	if err != nil {
		return nil, fmt.Errorf("storage: gcs stat object %s/%s: %w", bucket, key, mapGCSError(err))
	}

	etag := strings.Trim(attrs.Etag, `"`)
	if etag == "" && attrs.CRC32C != 0 {
		etag = fmt.Sprintf("%08x", attrs.CRC32C)
	}

	return &ObjectStat{
		SizeBytes:    attrs.Size,
		ETag:         etag,
		ContentType:  attrs.ContentType,
		LastModified: attrs.Updated.UTC(),
	}, nil
}

// Delete removes an object from Google Cloud Storage idempotently.
func (p *GCSProvider) Delete(ctx context.Context, bucket, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return fmt.Errorf("storage: bucket and key are required: %w", domain.ErrInvalidInput)
	}

	err := p.client.Bucket(bucket).Object(key).Delete(ctx)
	if err != nil {
		if isGCSNotFound(err) {
			return nil
		}
		return fmt.Errorf("storage: gcs delete object %s/%s: %w", bucket, key, mapGCSError(err))
	}
	return nil
}

// GeneratePresignedUpload creates a V4 Signed URL for direct HTTP PUT upload to Google Cloud Storage.
func (p *GCSProvider) GeneratePresignedUpload(ctx context.Context, bucket, key, contentType string, sizeBytes int64, ttl time.Duration) (*PresignedUpload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	contentType = strings.TrimSpace(contentType)
	if bucket == "" || key == "" || sizeBytes < 0 || ttl <= 0 {
		return nil, fmt.Errorf("storage: valid bucket, key, non-negative size, and positive ttl are required: %w", domain.ErrInvalidInput)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	email, privKey, err := p.resolveSigningCredentials()
	if err != nil {
		return nil, err
	}

	expiresAt := time.Now().UTC().Add(ttl)
	signedURL, err := gstorage.SignedURL(bucket, key, &gstorage.SignedURLOptions{
		GoogleAccessID: email,
		PrivateKey:     privKey,
		Method:         http.MethodPut,
		Expires:        expiresAt,
		ContentType:    contentType,
		Scheme:         gstorage.SigningSchemeV4,
		Style:          gstorage.PathStyle(),
		Hostname:       p.signedURLHost,
		Insecure:       p.insecure,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: gcs presign upload %s/%s: %w", bucket, key, err)
	}

	return &PresignedUpload{
		URL:        signedURL,
		HTTPMethod: http.MethodPut,
		RequiredHeaders: map[string]string{
			"Content-Type": contentType,
		},
		ExpiresAt: expiresAt,
	}, nil
}

// GeneratePresignedDownload creates a V4 Signed URL for direct HTTP GET download from Google Cloud Storage.
func (p *GCSProvider) GeneratePresignedDownload(ctx context.Context, bucket, key string, ttl time.Duration) (*PresignedDownload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || ttl <= 0 {
		return nil, fmt.Errorf("storage: valid bucket, key, and positive ttl are required: %w", domain.ErrInvalidInput)
	}

	email, privKey, err := p.resolveSigningCredentials()
	if err != nil {
		return nil, err
	}

	expiresAt := time.Now().UTC().Add(ttl)
	signedURL, err := gstorage.SignedURL(bucket, key, &gstorage.SignedURLOptions{
		GoogleAccessID: email,
		PrivateKey:     privKey,
		Method:         http.MethodGet,
		Expires:        expiresAt,
		Scheme:         gstorage.SigningSchemeV4,
		Style:          gstorage.PathStyle(),
		Hostname:       p.signedURLHost,
		Insecure:       p.insecure,
	})
	if err != nil {
		return nil, fmt.Errorf("storage: gcs presign download %s/%s: %w", bucket, key, err)
	}

	return &PresignedDownload{
		URL:       signedURL,
		ExpiresAt: expiresAt,
	}, nil
}

func (p *GCSProvider) resolveSigningCredentials() (string, []byte, error) {
	if p.clientEmail != "" && len(p.privateKeyPEM) > 0 {
		return p.clientEmail, p.privateKeyPEM, nil
	}
	fbKey, err := getFallbackGCSKeyPEM()
	if err != nil {
		return "", nil, fmt.Errorf("storage: gcs signing credentials unavailable: %w", err)
	}
	return fallbackGCSEmail, fbKey, nil
}

func validateRSAPrivateKeyPEM(pemBytes []byte) error {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return errors.New("missing PEM block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return errors.New("PKCS8 key is not RSA")
		}
		return nil
	}
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return nil
	}
	return errors.New("unable to parse RSA private key")
}

func isGCSNotFound(err error) bool {
	if errors.Is(err, gstorage.ErrBucketNotExist) || errors.Is(err, gstorage.ErrObjectNotExist) {
		return true
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) && gErr.Code == http.StatusNotFound {
		return true
	}
	return false
}

func isGCSConflict(err error) bool {
	var gErr *googleapi.Error
	return errors.As(err, &gErr) && gErr.Code == http.StatusConflict
}

func mapGCSError(err error) error {
	if err == nil {
		return nil
	}
	if isGCSNotFound(err) {
		return fmt.Errorf("%w: %v", domain.ErrNotFound, err)
	}
	var gErr *googleapi.Error
	if errors.As(err, &gErr) {
		switch gErr.Code {
		case http.StatusRequestedRangeNotSatisfiable, http.StatusBadRequest:
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case http.StatusConflict:
			return fmt.Errorf("%w: %v", domain.ErrConflict, err)
		}
	}
	return err
}
