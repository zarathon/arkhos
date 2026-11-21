package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"

	"github.com/zarathon/arkhos/internal/domain"
)

const defaultS3Region = "us-east-1"

// S3Config holds configuration for connecting to AWS S3 or S3-compatible object storage.
type S3Config struct {
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	EndpointURL     string
	UsePathStyle    bool
}

// S3Provider implements Provider using aws-sdk-go-v2 S3 client and upload manager.
type S3Provider struct {
	client *s3.Client
	region string
}

// NewS3Provider validates cfg and constructs an S3Provider.
func NewS3Provider(ctx context.Context, cfg S3Config) (*S3Provider, error) {
	if ctx == nil {
		return nil, fmt.Errorf("storage: context is required: %w", domain.ErrInvalidInput)
	}

	hasKey := strings.TrimSpace(cfg.AccessKeyID) != ""
	hasSecret := strings.TrimSpace(cfg.SecretAccessKey) != ""
	if hasKey != hasSecret {
		return nil, fmt.Errorf("storage: both access_key_id and secret_access_key must be provided together: %w", domain.ErrInvalidInput)
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultS3Region
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
		awsconfig.WithLogger(logging.Nop{}),
	}
	if hasKey && hasSecret {
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(
				strings.TrimSpace(cfg.AccessKeyID),
				strings.TrimSpace(cfg.SecretAccessKey),
				strings.TrimSpace(cfg.SessionToken),
			),
		))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("storage: load AWS S3 config: %w", err)
	}

	endpoint := strings.TrimSpace(cfg.EndpointURL)
	usePathStyle := cfg.UsePathStyle

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.Region = region
		o.UsePathStyle = usePathStyle
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})

	return &S3Provider{
		client: client,
		region: region,
	}, nil
}

// EnsureBucket checks if bucket exists via HeadBucket and creates it if missing (404).
func (p *S3Provider) EnsureBucket(ctx context.Context, bucket string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	if bucket == "" {
		return fmt.Errorf("storage: bucket name is required: %w", domain.ErrInvalidInput)
	}

	_, err := p.client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(bucket),
	})
	if err == nil {
		return nil
	}

	if !isS3NotFound(err) {
		return fmt.Errorf("storage: head bucket %q: %w", bucket, mapS3Error(err))
	}

	createInput := &s3.CreateBucketInput{
		Bucket: aws.String(bucket),
	}
	if p.region != "" && p.region != defaultS3Region {
		createInput.CreateBucketConfiguration = &s3types.CreateBucketConfiguration{
			LocationConstraint: s3types.BucketLocationConstraint(p.region),
		}
	}

	_, createErr := p.client.CreateBucket(ctx, createInput)
	if createErr == nil {
		return nil
	}

	var apiErr smithy.APIError
	if errors.As(createErr, &apiErr) {
		switch apiErr.ErrorCode() {
		case "BucketAlreadyOwnedByYou":
			return nil
		case "BucketAlreadyExists":
			return fmt.Errorf("storage: bucket %q already exists: %w", bucket, domain.ErrConflict)
		}
	}

	return fmt.Errorf("storage: create bucket %q: %w", bucket, mapS3Error(createErr))
}

// PutStream uploads r to S3 in streaming mode using s3/manager.Uploader (handles unknown length & multipart automatically).
func (p *S3Provider) PutStream(ctx context.Context, bucket, key string, r io.Reader, _ int64, contentType string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || r == nil {
		return "", fmt.Errorf("storage: bucket, key, and reader are required: %w", domain.ErrInvalidInput)
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	uploader := manager.NewUploader(p.client, func(u *manager.Uploader) {
		u.PartSize = 5 * 1024 * 1024 // 5 MiB minimum S3 part size
		u.Concurrency = 1            // Sequential O(1) RAM streaming
	})

	out, err := uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        r,
		ContentType: aws.String(contentType),
	})
	if err != nil {
		return "", fmt.Errorf("storage: s3 upload %s/%s: %w", bucket, key, mapS3Error(err))
	}

	etag := strings.Trim(aws.ToString(out.ETag), `"`)
	if etag == "" {
		if stat, statErr := p.Stat(ctx, bucket, key); statErr == nil && stat.ETag != "" {
			etag = stat.ETag
		}
	}
	return etag, nil
}

// GetStream retrieves an object stream from S3 with optional Range header support.
func (p *S3Provider) GetStream(ctx context.Context, bucket, key string, offset, length int64) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || offset < 0 || length < -1 {
		return nil, fmt.Errorf("storage: invalid GetStream arguments: %w", domain.ErrInvalidInput)
	}

	input := &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}
	if offset > 0 || length > 0 || length == -1 {
		if length > 0 {
			input.Range = aws.String(fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
		} else if offset > 0 {
			input.Range = aws.String(fmt.Sprintf("bytes=%d-", offset))
		}
	}

	out, err := p.client.GetObject(ctx, input)
	if err != nil {
		return nil, fmt.Errorf("storage: s3 get object %s/%s: %w", bucket, key, mapS3Error(err))
	}
	return out.Body, nil
}

// Stat executes HeadObject on S3 and returns normalized ObjectStat metadata.
func (p *S3Provider) Stat(ctx context.Context, bucket, key string) (*ObjectStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return nil, fmt.Errorf("storage: bucket and key are required: %w", domain.ErrInvalidInput)
	}

	out, err := p.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, fmt.Errorf("storage: s3 head object %s/%s: %w", bucket, key, mapS3Error(err))
	}

	var lastMod time.Time
	if out.LastModified != nil {
		lastMod = out.LastModified.UTC()
	}

	return &ObjectStat{
		SizeBytes:    aws.ToInt64(out.ContentLength),
		ETag:         strings.Trim(aws.ToString(out.ETag), `"`),
		ContentType:  aws.ToString(out.ContentType),
		LastModified: lastMod,
	}, nil
}

// Delete removes an object from S3 idempotently.
func (p *S3Provider) Delete(ctx context.Context, bucket, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" {
		return fmt.Errorf("storage: bucket and key are required: %w", domain.ErrInvalidInput)
	}

	_, err := p.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		if isS3NotFound(err) {
			return nil
		}
		return fmt.Errorf("storage: s3 delete object %s/%s: %w", bucket, key, mapS3Error(err))
	}
	return nil
}

// GeneratePresignedUpload creates a SigV4 presigned PUT URL for direct upload to S3.
func (p *S3Provider) GeneratePresignedUpload(ctx context.Context, bucket, key, contentType string, sizeBytes int64, ttl time.Duration) (*PresignedUpload, error) {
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

	expiresAt := time.Now().UTC().Add(ttl)
	presignClient := s3.NewPresignClient(p.client)
	req, err := presignClient.PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		ContentType: aws.String(contentType),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return nil, fmt.Errorf("storage: s3 presign upload %s/%s: %w", bucket, key, mapS3Error(err))
	}

	return &PresignedUpload{
		URL:        req.URL,
		HTTPMethod: http.MethodPut,
		RequiredHeaders: map[string]string{
			"Content-Type": contentType,
		},
		ExpiresAt: expiresAt,
	}, nil
}

// GeneratePresignedDownload creates a SigV4 presigned GET URL for direct download from S3.
func (p *S3Provider) GeneratePresignedDownload(ctx context.Context, bucket, key string, ttl time.Duration) (*PresignedDownload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bucket = strings.TrimSpace(bucket)
	key = strings.TrimSpace(key)
	if bucket == "" || key == "" || ttl <= 0 {
		return nil, fmt.Errorf("storage: valid bucket, key, and positive ttl are required: %w", domain.ErrInvalidInput)
	}

	expiresAt := time.Now().UTC().Add(ttl)
	presignClient := s3.NewPresignClient(p.client)
	req, err := presignClient.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return nil, fmt.Errorf("storage: s3 presign download %s/%s: %w", bucket, key, mapS3Error(err))
	}

	return &PresignedDownload{
		URL:       req.URL,
		ExpiresAt: expiresAt,
	}, nil
}

func isS3NotFound(err error) bool {
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NotFound", "NoSuchBucket", "NoSuchKey", "404":
			return true
		}
	}
	return false
}

func mapS3Error(err error) error {
	if err == nil {
		return nil
	}
	if isS3NotFound(err) {
		return fmt.Errorf("%w: %v", domain.ErrNotFound, err)
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.HTTPStatusCode() {
		case http.StatusRequestedRangeNotSatisfiable, http.StatusBadRequest:
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case http.StatusConflict:
			return fmt.Errorf("%w: %v", domain.ErrConflict, err)
		}
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "InvalidRange":
			return fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		case "BucketAlreadyExists":
			return fmt.Errorf("%w: %v", domain.ErrConflict, err)
		}
	}
	return err
}
