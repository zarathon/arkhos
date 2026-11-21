package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/bloberror"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"

	"github.com/zarathon/arkhos/internal/domain"
)

const (
	// DefaultAzuriteAccountName is the well-known Azurite emulator storage account name.
	DefaultAzuriteAccountName = "devstoreaccount1"
	// DefaultAzuriteAccountKey is the well-known Azurite emulator storage account shared key.
	DefaultAzuriteAccountKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

	azureUploadBlockSize = 4 * 1024 * 1024 // 4 MiB block size for O(1) RAM streaming
)

// AzureConfig holds configuration for connecting to Azure Blob Storage or Azurite.
type AzureConfig struct {
	AccountName      string
	AccountKey       string
	ConnectionString string
	EndpointURL      string
}

// AzureProvider implements Provider backed by Azure Blob Storage.
type AzureProvider struct {
	client      *azblob.Client
	sharedKey   *azblob.SharedKeyCredential
	accountName string
	serviceURL  string
}

// NewAzureProvider validates cfg and constructs an AzureProvider.
func NewAzureProvider(ctx context.Context, cfg AzureConfig) (*AzureProvider, error) {
	if ctx == nil {
		return nil, fmt.Errorf("storage: context is required: %w", domain.ErrInvalidInput)
	}

	accountName := strings.TrimSpace(cfg.AccountName)
	accountKey := strings.TrimSpace(cfg.AccountKey)
	endpointURL := strings.TrimSpace(cfg.EndpointURL)
	connStr := strings.TrimSpace(cfg.ConnectionString)

	if connStr != "" {
		parsedName, parsedKey, parsedEndpoint, err := parseAzureConnectionString(connStr)
		if err != nil {
			return nil, err
		}
		if accountName == "" {
			accountName = parsedName
		}
		if accountKey == "" {
			accountKey = parsedKey
		}
		if endpointURL == "" {
			endpointURL = parsedEndpoint
		}
	} else {
		hasName := accountName != ""
		hasKey := accountKey != ""
		if hasName != hasKey {
			return nil, fmt.Errorf("storage: both account_name and account_key must be provided together: %w", domain.ErrInvalidInput)
		}
		if !hasName && !hasKey {
			if endpointURL != "" {
				accountName = DefaultAzuriteAccountName
				accountKey = DefaultAzuriteAccountKey
			} else {
				return nil, fmt.Errorf("storage: azure account_name and account_key or connection_string are required: %w", domain.ErrInvalidInput)
			}
		}
	}

	sharedKey, err := azblob.NewSharedKeyCredential(accountName, accountKey)
	if err != nil {
		return nil, fmt.Errorf("storage: invalid azure shared key credential: %w", domain.ErrInvalidInput)
	}

	var serviceURL string
	if endpointURL != "" {
		u, err := url.Parse(endpointURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("storage: invalid azure endpoint_url: %w", domain.ErrInvalidInput)
		}
		trimmedPath := strings.Trim(u.Path, "/")
		if trimmedPath == "" && isIPOrLocalhost(u.Hostname()) {
			u.Path = "/" + accountName
		}
		serviceURL = strings.TrimRight(u.String(), "/")
	} else {
		serviceURL = fmt.Sprintf("https://%s.blob.core.windows.net", accountName)
	}

	client, err := azblob.NewClientWithSharedKeyCredential(serviceURL, sharedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("storage: create azure blob client: %w", err)
	}

	return &AzureProvider{
		client:      client,
		sharedKey:   sharedKey,
		accountName: accountName,
		serviceURL:  serviceURL,
	}, nil
}

// EnsureBucket creates the Azure Blob container idempotently (ignoring ContainerAlreadyExists).
func (p *AzureProvider) EnsureBucket(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return fmt.Errorf("storage: container name is required: %w", domain.ErrInvalidInput)
	}

	_, err := p.client.CreateContainer(ctx, bucket, nil)
	if err == nil {
		return nil
	}
	if bloberror.HasCode(err, bloberror.ContainerAlreadyExists, bloberror.ResourceAlreadyExists) {
		return nil
	}
	return fmt.Errorf("storage: azure create container %q: %w", bucket, mapAzureError(err))
}

// PutStream uploads r to Azure Blob Storage as a BlockBlob in O(1) RAM streaming mode.
func (p *AzureProvider) PutStream(ctx context.Context, bucket, key string, r io.Reader, _ int64, contentType string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || r == nil {
		return "", fmt.Errorf("storage: container, key, and reader are required: %w", domain.ErrInvalidInput)
	}
	contentType = strings.TrimSpace(contentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	resp, err := p.client.UploadStream(ctx, bucket, key, r, &azblob.UploadStreamOptions{
		BlockSize:   azureUploadBlockSize,
		Concurrency: 1,
		HTTPHeaders: &blob.HTTPHeaders{
			BlobContentType: &contentType,
		},
	})
	if err != nil {
		return "", fmt.Errorf("storage: azure upload stream %s/%s: %w", bucket, key, mapAzureError(err))
	}

	var etag string
	if resp.ETag != nil {
		etag = strings.Trim(string(*resp.ETag), `"`)
	}
	if etag == "" {
		if stat, statErr := p.Stat(ctx, bucket, key); statErr == nil && stat.ETag != "" {
			etag = stat.ETag
		}
	}
	return etag, nil
}

// GetStream downloads a blob stream from Azure Blob Storage with optional byte range.
func (p *AzureProvider) GetStream(ctx context.Context, bucket, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || offset < 0 || length < -1 {
		return nil, fmt.Errorf("storage: invalid GetStream arguments: %w", domain.ErrInvalidInput)
	}

	opts := &azblob.DownloadStreamOptions{}
	if offset > 0 || length > 0 {
		count := length
		if count < 0 {
			count = 0
		}
		opts.Range = azblob.HTTPRange{
			Offset: offset,
			Count:  count,
		}
	}

	resp, err := p.client.DownloadStream(ctx, bucket, key, opts)
	if err != nil {
		return nil, fmt.Errorf("storage: azure download stream %s/%s: %w", bucket, key, mapAzureError(err))
	}
	return resp.Body, nil
}

// Stat executes GetProperties on an Azure Blob and returns normalized ObjectStat metadata.
func (p *AzureProvider) Stat(ctx context.Context, bucket, key string) (*ObjectStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return nil, fmt.Errorf("storage: container and key are required: %w", domain.ErrInvalidInput)
	}

	blobClient := p.client.ServiceClient().NewContainerClient(bucket).NewBlobClient(key)
	props, err := blobClient.GetProperties(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("storage: azure stat blob %s/%s: %w", bucket, key, mapAzureError(err))
	}

	var sizeBytes int64
	if props.ContentLength != nil {
		sizeBytes = *props.ContentLength
	}
	var etag string
	if props.ETag != nil {
		etag = strings.Trim(string(*props.ETag), `"`)
	}
	var contentType string
	if props.ContentType != nil {
		contentType = *props.ContentType
	}
	var lastMod time.Time
	if props.LastModified != nil {
		lastMod = props.LastModified.UTC()
	}

	return &ObjectStat{
		SizeBytes:    sizeBytes,
		ETag:         etag,
		ContentType:  contentType,
		LastModified: lastMod,
	}, nil
}

// Delete removes a blob from Azure Blob Storage idempotently.
func (p *AzureProvider) Delete(ctx context.Context, bucket, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return fmt.Errorf("storage: container and key are required: %w", domain.ErrInvalidInput)
	}

	_, err := p.client.DeleteBlob(ctx, bucket, key, nil)
	if err != nil {
		if isAzureNotFound(err) {
			return nil
		}
		return fmt.Errorf("storage: azure delete blob %s/%s: %w", bucket, key, mapAzureError(err))
	}
	return nil
}

// GeneratePresignedUpload creates a Blob SAS URL with Create+Write permissions and
// injects the mandatory "x-ms-blob-type": "BlockBlob" header into RequiredHeaders.
func (p *AzureProvider) GeneratePresignedUpload(ctx context.Context, bucket, key, contentType string, sizeBytes int64, ttl time.Duration) (*PresignedUpload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	contentType = strings.TrimSpace(contentType)
	if bucket == "" || key == "" || sizeBytes < 0 || ttl <= 0 {
		return nil, fmt.Errorf("storage: valid container, key, non-negative size, and positive ttl are required: %w", domain.ErrInvalidInput)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	expiresAt := time.Now().UTC().Add(ttl)
	perms := sas.BlobPermissions{
		Create: true,
		Write:  true,
	}
	qps, err := (sas.BlobSignatureValues{
		Protocol:      sas.ProtocolHTTPSandHTTP,
		ExpiryTime:    expiresAt,
		Permissions:   perms.String(),
		ContainerName: bucket,
		BlobName:      key,
	}).SignWithSharedKey(p.sharedKey)
	if err != nil {
		return nil, fmt.Errorf("storage: azure sign upload SAS %s/%s: %w", bucket, key, err)
	}

	blobURL := p.client.ServiceClient().NewContainerClient(bucket).NewBlockBlobClient(key).URL()
	signedURL := blobURL + "?" + qps.Encode()

	return &PresignedUpload{
		URL:        signedURL,
		HTTPMethod: http.MethodPut,
		RequiredHeaders: map[string]string{
			"Content-Type":   contentType,
			"x-ms-blob-type": "BlockBlob",
		},
		ExpiresAt: expiresAt,
	}, nil
}

// GeneratePresignedDownload creates a Blob SAS URL with Read permission.
func (p *AzureProvider) GeneratePresignedDownload(ctx context.Context, bucket, key string, ttl time.Duration) (*PresignedDownload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || ttl <= 0 {
		return nil, fmt.Errorf("storage: valid container, key, and positive ttl are required: %w", domain.ErrInvalidInput)
	}

	expiresAt := time.Now().UTC().Add(ttl)
	perms := sas.BlobPermissions{
		Read: true,
	}
	qps, err := (sas.BlobSignatureValues{
		Protocol:      sas.ProtocolHTTPSandHTTP,
		ExpiryTime:    expiresAt,
		Permissions:   perms.String(),
		ContainerName: bucket,
		BlobName:      key,
	}).SignWithSharedKey(p.sharedKey)
	if err != nil {
		return nil, fmt.Errorf("storage: azure sign download SAS %s/%s: %w", bucket, key, err)
	}

	blobURL := p.client.ServiceClient().NewContainerClient(bucket).NewBlobClient(key).URL()
	signedURL := blobURL + "?" + qps.Encode()

	return &PresignedDownload{
		URL:       signedURL,
		ExpiresAt: expiresAt,
	}, nil
}

func parseAzureConnectionString(connStr string) (accountName, accountKey, blobEndpoint string, err error) {
	parts := strings.Split(connStr, ";")
	kv := make(map[string]string, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", "", "", fmt.Errorf("storage: malformed azure connection_string: %w", domain.ErrInvalidInput)
		}
		kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	accountName = kv["accountname"]
	accountKey = kv["accountkey"]
	blobEndpoint = kv["blobendpoint"]
	if accountName == "" || accountKey == "" {
		return "", "", "", fmt.Errorf("storage: azure connection_string must include AccountName and AccountKey: %w", domain.ErrInvalidInput)
	}
	return accountName, accountKey, blobEndpoint, nil
}

func isIPOrLocalhost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	return net.ParseIP(host) != nil
}

func isAzureNotFound(err error) bool {
	if bloberror.HasCode(err, bloberror.BlobNotFound, bloberror.ContainerNotFound, bloberror.ResourceNotFound) {
		return true
	}
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

func mapAzureError(err error) error {
	if err == nil {
		return nil
	}
	if isAzureNotFound(err) {
		return fmt.Errorf("%w: %v", domain.ErrNotFound, err)
	}
	if bloberror.HasCode(err, bloberror.InvalidRange) {
		return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	if bloberror.HasCode(err, bloberror.ContainerAlreadyExists, bloberror.BlobAlreadyExists, bloberror.ResourceAlreadyExists) {
		return fmt.Errorf("%w: %v", domain.ErrConflict, err)
	}
	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.StatusCode {
		case http.StatusRequestedRangeNotSatisfiable, http.StatusBadRequest:
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case http.StatusConflict:
			return fmt.Errorf("%w: %v", domain.ErrConflict, err)
		}
	}
	return err
}
