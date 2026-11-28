package arkhos

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// APIError represents a structured error response returned by an Arkhos server.
type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("arkhos: HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
}

type errorEnvelope struct {
	Error APIError `json:"error"`
}

// FileMetadata represents a stored file record returned by Arkhos.
type FileMetadata struct {
	ID                 string         `json:"id"`
	ClientID           string         `json:"client_id"`
	LogicalPath        string         `json:"logical_path"`
	StorageObjectKey   string         `json:"storage_object_key,omitempty"`
	Version            int            `json:"version"`
	OriginalFilename   string         `json:"original_filename"`
	MimeType           string         `json:"mime_type"`
	SizePlaintextBytes int64          `json:"size_plaintext_bytes"`
	SizeStoredBytes    int64          `json:"size_stored_bytes"`
	SHA256Plaintext    string         `json:"sha256_plaintext,omitempty"`
	UploadMode         string         `json:"upload_mode"`
	Status             string         `json:"status"`
	UploadExpiresAt    *time.Time     `json:"upload_expires_at,omitempty"`
	CloudETag          string         `json:"cloud_etag,omitempty"`
	ChunkSizeBytes     *int           `json:"chunk_size_bytes,omitempty"`
	CustomMetadata     map[string]any `json:"custom_metadata"`
	RetainUntil        *time.Time     `json:"retain_until,omitempty"`
	ExpiresAt          *time.Time     `json:"expires_at,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	SealedAt           *time.Time     `json:"sealed_at,omitempty"`
	DeletedAt          *time.Time     `json:"deleted_at,omitempty"`
}

// UploadOptions configures a streaming file upload request.
type UploadOptions struct {
	LogicalPath    string
	CustomMetadata map[string]any
	RetainDays     int
}

// ListFilesOptions configures a file listing query.
type ListFilesOptions struct {
	Prefix          string
	IncludeVersions bool
	MetadataFilter  map[string]string
	Limit           int
	Cursor          string
}

// ListFilesResponse holds a page of listed files.
type ListFilesResponse struct {
	Items      []FileMetadata `json:"items"`
	NextCursor string         `json:"next_cursor"`
}

// PresignUploadRequest configures a direct cloud presigned upload request.
type PresignUploadRequest struct {
	LogicalPath string         `json:"logical_path"`
	ContentType string         `json:"content_type"`
	SizeBytes   int64          `json:"size_bytes"`
	SHA256      string         `json:"sha256,omitempty"`
	TTLSeconds  int            `json:"ttl_seconds,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// PresignUploadResponse holds the response from POST /v1/files/presign-upload.
type PresignUploadResponse struct {
	FileID          string            `json:"file_id"`
	Version         int               `json:"version"`
	ClientBucket    string            `json:"client_bucket"`
	CloudProvider   string            `json:"cloud_provider"`
	LogicalPath     string            `json:"logical_path"`
	UploadURL       string            `json:"upload_url"`
	HTTPMethod      string            `json:"http_method"`
	RequiredHeaders map[string]string `json:"required_headers"`
	ExpiresAt       time.Time         `json:"expires_at"`
	ConfirmURL      string            `json:"confirm_url"`
}

// PresignDownloadRequest configures a temporary download URL request.
type PresignDownloadRequest struct {
	TTLSeconds  int    `json:"ttl_seconds,omitempty"`
	Disposition string `json:"disposition,omitempty"`
}

// PresignDownloadResponse holds the response from POST /v1/files/{id}/presign-download.
type PresignDownloadResponse struct {
	FileID      string    `json:"file_id"`
	DownloadURL string    `json:"download_url"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// AuditEntry represents a hash-chained audit event returned by Arkhos.
type AuditEntry struct {
	ID         string         `json:"id"`
	ChainKey   string         `json:"chain_key"`
	ClientID   *string        `json:"client_id,omitempty"`
	SeqNum     int64          `json:"seq_num"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	ResourceID *string        `json:"resource_id,omitempty"`
	Payload    map[string]any `json:"payload"`
	IPAddress  string         `json:"ip_address,omitempty"`
	PrevHash   string         `json:"prev_hash"`
	EntryHash  string         `json:"entry_hash"`
	CreatedAt  time.Time      `json:"created_at"`
}

// AuditVerification summarizes the cryptographic integrity check of an audit chain.
type AuditVerification struct {
	ChainKey       string `json:"chain_key"`
	TotalEntries   int    `json:"total_entries"`
	IntegrityValid bool   `json:"integrity_valid"`
	BrokenAtSeqNum *int64 `json:"broken_at_seq_num,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

// AuditLogsResponse holds the response from GET /v1/audit-logs.
type AuditLogsResponse struct {
	Items        []AuditEntry       `json:"items"`
	Verification *AuditVerification `json:"verification,omitempty"`
}

// Client is an idiomatic Go SDK client for interacting with an Arkhos server.
type Client struct {
	baseURL    string
	authHeader string
	httpClient *http.Client
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient overrides the default *http.Client used by the SDK.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithAPIKey configures the SDK client to authenticate with an Arkhos API Key ("ApiKey <key>").
func WithAPIKey(apiKey string) Option {
	return func(c *Client) {
		trimmed := strings.TrimSpace(apiKey)
		if trimmed != "" {
			c.authHeader = "ApiKey " + trimmed
		}
	}
}

// WithBearerToken configures the SDK client to authenticate with a Bearer JWT or token ("Bearer <token>").
func WithBearerToken(token string) Option {
	return func(c *Client) {
		trimmed := strings.TrimSpace(token)
		if trimmed != "" {
			c.authHeader = "Bearer " + trimmed
		}
	}
}

// NewClient constructs a new Arkhos SDK Client targeting baseURL.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, errors.New("arkhos: baseURL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("arkhos: invalid baseURL %q", baseURL)
	}

	c := &Client{
		baseURL:    trimmed,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// UploadStream streams body to POST /v1/files/upload in O(1) RAM without buffering the payload.
func (c *Client) UploadStream(ctx context.Context, opts UploadOptions, body io.Reader) (*FileMetadata, error) {
	if strings.TrimSpace(opts.LogicalPath) == "" {
		return nil, errors.New("arkhos: LogicalPath is required")
	}
	if body == nil {
		return nil, errors.New("arkhos: upload body reader is required")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/files/upload", body)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Logical-Path", opts.LogicalPath)

	if len(opts.CustomMetadata) > 0 {
		metaBytes, err := json.Marshal(opts.CustomMetadata)
		if err != nil {
			return nil, fmt.Errorf("arkhos: marshal custom metadata: %w", err)
		}
		req.Header.Set("X-File-Metadata", string(metaBytes))
	}
	if opts.RetainDays > 0 {
		req.Header.Set("X-Retain-Days", strconv.Itoa(opts.RetainDays))
	}

	var out FileMetadata
	if err := c.doJSON(req, http.StatusCreated, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetFileMetadata fetches file metadata via GET /v1/files/{fileID}.
func (c *Client) GetFileMetadata(ctx context.Context, fileID string) (*FileMetadata, error) {
	if strings.TrimSpace(fileID) == "" {
		return nil, errors.New("arkhos: fileID is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/files/"+url.PathEscape(fileID), nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	var out FileMetadata
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListFiles queries GET /v1/files with optional prefix, version history, metadata filter, and pagination.
func (c *Client) ListFiles(ctx context.Context, opts ListFilesOptions) (*ListFilesResponse, error) {
	q := url.Values{}
	if opts.Prefix != "" {
		q.Set("prefix", opts.Prefix)
	}
	if opts.IncludeVersions {
		q.Set("include_versions", "true")
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	for k, v := range opts.MetadataFilter {
		q.Set("metadata."+k, v)
	}

	endpoint := c.baseURL + "/v1/files"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	var out ListFilesResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DownloadStream opens a decrypted file stream from GET /v1/files/{fileID}/content.
// Callers must close the returned io.ReadCloser.
func (c *Client) DownloadStream(ctx context.Context, fileID string) (io.ReadCloser, http.Header, error) {
	return c. downloadStreamWithRange(ctx, fileID, "")
}

// DownloadRangeStream opens a partial decrypted byte stream from GET /v1/files/{fileID}/content
// using "Range: bytes=start-end" (HTTP 206 Partial Content). Callers must close the returned io.ReadCloser.
func (c *Client) DownloadRangeStream(ctx context.Context, fileID string, start, end int64) (io.ReadCloser, http.Header, error) {
	if start < 0 || end < start {
		return nil, nil, errors.New("arkhos: invalid byte range")
	}
	return c.downloadStreamWithRange(ctx, fileID, fmt.Sprintf("bytes=%d-%d", start, end))
}

func (c *Client) downloadStreamWithRange(ctx context.Context, fileID, rangeHeader string) (io.ReadCloser, http.Header, error) {
	if strings.TrimSpace(fileID) == "" {
		return nil, nil, errors.New("arkhos: fileID is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/files/"+url.PathEscape(fileID)+"/content", nil)
	if err != nil {
		return nil, nil, err
	}
	c.applyAuth(req)
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		defer resp.Body.Close()
		return nil, nil, decodeAPIError(resp)
	}
	return resp.Body, resp.Header, nil
}

// PresignUpload requests a direct cloud presigned upload URL via POST /v1/files/presign-upload.
func (c *Client) PresignUpload(ctx context.Context, in PresignUploadRequest) (*PresignUploadResponse, error) {
	bodyBytes, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/files/presign-upload", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	req.Header.Set("Content-Type", "application/json")

	var out PresignUploadResponse
	if err := c.doJSON(req, http.StatusCreated, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmUpload confirms a direct cloud presigned upload via POST /v1/files/{fileID}/confirm.
func (c *Client) ConfirmUpload(ctx context.Context, fileID string) (*FileMetadata, error) {
	if strings.TrimSpace(fileID) == "" {
		return nil, errors.New("arkhos: fileID is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/files/"+url.PathEscape(fileID)+"/confirm", nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	var out FileMetadata
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PresignDownload generates a temporary download link via POST /v1/files/{fileID}/presign-download.
func (c *Client) PresignDownload(ctx context.Context, fileID string, in PresignDownloadRequest) (*PresignDownloadResponse, error) {
	if strings.TrimSpace(fileID) == "" {
		return nil, errors.New("arkhos: fileID is required")
	}
	bodyBytes, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+"/v1/files/"+url.PathEscape(fileID)+"/presign-download",
		bytes.NewReader(bodyBytes),
	)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	req.Header.Set("Content-Type", "application/json")

	var out PresignDownloadResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteFile soft-deletes (shred=false) or crypto-shreds (shred=true) a file via DELETE /v1/files/{fileID}.
func (c *Client) DeleteFile(ctx context.Context, fileID string, shred bool) (*FileMetadata, error) {
	if strings.TrimSpace(fileID) == "" {
		return nil, errors.New("arkhos: fileID is required")
	}
	endpoint := c.baseURL + "/v1/files/" + url.PathEscape(fileID)
	if shred {
		endpoint += "?shred=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	var out FileMetadata
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetAuditLogs queries GET /v1/audit-logs and optionally verifies cryptographic hash-chain integrity.
func (c *Client) GetAuditLogs(ctx context.Context, limit int, verify bool) (*AuditLogsResponse, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if verify {
		q.Set("verify", "true")
	}
	endpoint := c.baseURL + "/v1/audit-logs"
	if encoded := q.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)

	var out AuditLogsResponse
	if err := c.doJSON(req, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) applyAuth(req *http.Request) {
	if c.authHeader != "" {
		req.Header.Set("Authorization", c.authHeader)
	}
}

func (c *Client) doJSON(req *http.Request, expectedStatus int, dst any) error {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != expectedStatus {
		return decodeAPIError(resp)
	}
	if dst == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func decodeAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var env errorEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Error.Code != "" {
		env.Error.StatusCode = resp.StatusCode
		return &env.Error
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Code:       http.StatusText(resp.StatusCode),
		Message:    strings.TrimSpace(string(raw)),
	}
}
