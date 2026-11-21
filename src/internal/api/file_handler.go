package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/zarathon/arkhos/internal/auth"
	"github.com/zarathon/arkhos/internal/domain"
	"github.com/zarathon/arkhos/internal/service"
)

// FileHandler handles data-plane file upload, download, and presign endpoints.
type FileHandler struct {
	svc        *service.FileService
	presignSvc *service.PresignService
	logger     *slog.Logger
}

// NewFileHandler constructs a FileHandler.
func NewFileHandler(svc *service.FileService, logger *slog.Logger, presignSvc ...*service.PresignService) *FileHandler {
	var ps *service.PresignService
	if len(presignSvc) > 0 {
		ps = presignSvc[0]
	}
	return &FileHandler{
		svc:        svc,
		presignSvc: ps,
		logger:     logger,
	}
}

type presignUploadRequest struct {
	LogicalPath string         `json:"logical_path"`
	ContentType string         `json:"content_type"`
	SizeBytes   int64          `json:"size_bytes"`
	SHA256      string         `json:"sha256"`
	TTLSeconds  int            `json:"ttl_seconds"`
	Metadata    map[string]any `json:"metadata"`
}

// PresignUpload handles POST /v1/files/presign-upload.
func (h *FileHandler) PresignUpload(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}
	if h.presignSvc == nil {
		writeDomainError(w, domain.ErrNotSupported)
		return
	}

	var req presignUploadRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "malformed JSON request body")
		return
	}

	res, err := h.presignSvc.CreatePresignedUpload(r.Context(), service.PresignUploadInput{
		Client:         client,
		Principal:      principal,
		RawLogicalPath: req.LogicalPath,
		ContentType:    req.ContentType,
		SizeBytes:      req.SizeBytes,
		SHA256:         req.SHA256,
		TTLSeconds:     req.TTLSeconds,
		CustomMetadata: req.Metadata,
	})
	if err != nil {
		h.logger.WarnContext(r.Context(), "presign upload failed",
			slog.String("client_id", client.ID.String()),
			slog.String("actor", principal.Actor),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "file presigned upload created",
		slog.String("file_id", res.FileID.String()),
		slog.String("client_id", client.ID.String()),
		slog.String("logical_path", res.LogicalPath),
		slog.String("cloud_provider", res.CloudProvider),
	)

	writeJSON(w, http.StatusCreated, res)
}

// ConfirmUpload handles POST /v1/files/{file_id}/confirm.
func (h *FileHandler) ConfirmUpload(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}
	if h.presignSvc == nil {
		writeDomainError(w, domain.ErrNotSupported)
		return
	}

	rawFileID := r.PathValue("file_id")
	fileID, err := uuid.Parse(rawFileID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	file, err := h.presignSvc.ConfirmUpload(r.Context(), client, principal, fileID)
	if err != nil {
		h.logger.WarnContext(r.Context(), "confirm presigned upload failed",
			slog.String("client_id", client.ID.String()),
			slog.String("file_id", fileID.String()),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "presigned upload confirmed",
		slog.String("file_id", file.ID.String()),
		slog.String("client_id", client.ID.String()),
		slog.String("status", string(file.Status)),
	)

	writeJSON(w, http.StatusOK, file)
}

// Upload handles POST /v1/files/upload in O(1) RAM streaming mode.
func (h *FileHandler) Upload(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	rawLogicalPath := r.Header.Get("X-Logical-Path")
	if rawLogicalPath == "" {
		writeError(w, http.StatusBadRequest, "INVALID_PATH", "X-Logical-Path header is required")
		return
	}

	customMeta := map[string]any{}
	if rawMeta := strings.TrimSpace(r.Header.Get("X-File-Metadata")); rawMeta != "" {
		var parsed any
		if err := json.Unmarshal([]byte(rawMeta), &parsed); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_METADATA", "X-File-Metadata must be a valid JSON object")
			return
		}
		obj, ok := parsed.(map[string]any)
		if !ok || obj == nil {
			writeError(w, http.StatusBadRequest, "INVALID_METADATA", "X-File-Metadata must be a JSON object")
			return
		}
		customMeta = obj
	}

	file, err := h.svc.UploadStream(r.Context(), service.UploadInput{
		Client:         client,
		Principal:      principal,
		RawLogicalPath: rawLogicalPath,
		CustomMetadata: customMeta,
		Body:           r.Body,
	})
	if err != nil {
		h.logger.WarnContext(r.Context(), "file upload failed",
			slog.String("client_id", client.ID.String()),
			slog.String("actor", principal.Actor),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "file uploaded",
		slog.String("file_id", file.ID.String()),
		slog.String("client_id", client.ID.String()),
		slog.String("logical_path", file.LogicalPath),
		slog.Int64("size_plaintext_bytes", file.SizePlaintextBytes),
		slog.Int64("size_stored_bytes", file.SizeStoredBytes),
	)

	writeJSON(w, http.StatusCreated, file)
}

// DownloadContent handles GET /v1/files/{file_id}/content in O(1) RAM streaming mode.
// To ensure single-chunk tamper or truncation errors return a clean 500 JSON error before
// committing HTTP 200 headers—while still aborting mid-stream if a later chunk in a multi-chunk
// file is tampered—it buffers at most the first chunk before flushing HTTP 200 headers.
func (h *FileHandler) DownloadContent(w http.ResponseWriter, r *http.Request) {
	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	rawFileID := r.PathValue("file_id")
	fileID, err := uuid.Parse(rawFileID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	prep, err := h.svc.PrepareDownload(r.Context(), client, principal, fileID)
	if err != nil {
		h.logger.WarnContext(r.Context(), "file download prepare failed",
			slog.String("client_id", client.ID.String()),
			slog.String("file_id", fileID.String()),
		)
		writeDomainError(w, err)
		return
	}

	etag := prep.File.CloudETag
	if etag == "" {
		etag = prep.File.SHA256Plaintext
	}

	sw := &deferredHeaderStreamWriter{
		w:             w,
		contentType:   prep.File.MimeType,
		contentLength: prep.File.SizePlaintextBytes,
		etag:          etag,
		threshold:     domain.DefaultChunkSizeBytes,
	}

	if err := prep.StreamTo(r.Context(), sw); err != nil {
		h.logger.ErrorContext(r.Context(), "file download stream decryption failed",
			slog.String("client_id", client.ID.String()),
			slog.String("file_id", fileID.String()),
		)
		if !sw.headersSent {
			writeDomainError(w, err)
			return
		}
		// Headers and first chunk(s) were already flushed on a multi-chunk stream;
		// panic with http.ErrAbortHandler so net/http abruptly resets the connection
		// and the client sees an incomplete stream / read error rather than a clean 200 EOF.
		panic(http.ErrAbortHandler)
	}

	if err := sw.Finish(); err != nil {
		h.logger.WarnContext(r.Context(), "file download client write failed",
			slog.String("file_id", fileID.String()),
		)
		return
	}

	h.logger.InfoContext(r.Context(), "file downloaded",
		slog.String("file_id", prep.File.ID.String()),
		slog.String("client_id", client.ID.String()),
		slog.Int64("size_plaintext_bytes", prep.File.SizePlaintextBytes),
	)
}

// deferredHeaderStreamWriter buffers up to threshold (1 chunk = 4 MB) in memory before
// committing HTTP 200 headers. For single-chunk files, any GCM auth failure returns a clean
// 500 JSON error envelope. For multi-chunk files (> 4 MB), once chunk 0 succeeds and chunk 1
// begins writing (or exceeds threshold), headers are committed and chunks stream directly to w.
type deferredHeaderStreamWriter struct {
	w             http.ResponseWriter
	contentType   string
	contentLength int64
	etag          string
	threshold     int
	buf           bytes.Buffer
	headersSent   bool
}

func (d *deferredHeaderStreamWriter) Write(p []byte) (int, error) {
	if d.headersSent {
		n, err := d.w.Write(p)
		if f, ok := d.w.(http.Flusher); ok {
			f.Flush()
		}
		return n, err
	}

	if d.buf.Len()+len(p) <= d.threshold {
		return d.buf.Write(p)
	}

	if err := d.commitHeadersAndFlushBuffer(); err != nil {
		return 0, err
	}
	n, err := d.w.Write(p)
	if f, ok := d.w.(http.Flusher); ok {
		f.Flush()
	}
	return n, err
}

func (d *deferredHeaderStreamWriter) Finish() error {
	if !d.headersSent {
		return d.commitHeadersAndFlushBuffer()
	}
	return nil
}

func (d *deferredHeaderStreamWriter) commitHeadersAndFlushBuffer() error {
	d.headersSent = true
	ct := d.contentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	d.w.Header().Set("Content-Type", ct)
	d.w.Header().Set("Content-Length", strconv.FormatInt(d.contentLength, 10))
	if d.etag != "" {
		d.w.Header().Set("ETag", fmt.Sprintf("%q", strings.Trim(d.etag, `"`)))
	}
	d.w.WriteHeader(http.StatusOK)

	if d.buf.Len() > 0 {
		_, err := io.Copy(d.w, &d.buf)
		d.buf.Reset()
		if err != nil {
			return err
		}
	}
	if f, ok := d.w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}
