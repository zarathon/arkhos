package api

import (
	"bytes"
	"encoding/json"
	"errors"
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

// FileHandler handles data-plane file upload, metadata, listing, range download, and presigned upload/download endpoints.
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

	var retainDaysPtr *int
	if rawRetain := strings.TrimSpace(r.Header.Get("X-Retain-Days")); rawRetain != "" {
		days, err := strconv.Atoi(rawRetain)
		if err != nil || days <= 0 {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "X-Retain-Days must be a positive integer")
			return
		}
		retainDaysPtr = &days
	}

	file, err := h.svc.UploadStream(r.Context(), service.UploadInput{
		Client:         client,
		Principal:      principal,
		RawLogicalPath: rawLogicalPath,
		CustomMetadata: customMeta,
		RetainDays:     retainDaysPtr,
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
		slog.Int("version", file.Version),
		slog.Int64("size_plaintext_bytes", file.SizePlaintextBytes),
		slog.Int64("size_stored_bytes", file.SizeStoredBytes),
	)

	writeJSON(w, http.StatusCreated, file)
}

// GetMetadata handles GET /v1/files/{file_id}.
func (h *FileHandler) GetMetadata(w http.ResponseWriter, r *http.Request) {
	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	fileID, err := uuid.Parse(r.PathValue("file_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	file, err := h.svc.GetFileMetadata(r.Context(), client, principal, fileID)
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, file)
}

// DeleteFile handles DELETE /v1/files/{file_id}?shred=false|true.
func (h *FileHandler) DeleteFile(w http.ResponseWriter, r *http.Request) {
	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	fileID, err := uuid.Parse(r.PathValue("file_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	shred := false
	if rawShred := strings.TrimSpace(r.URL.Query().Get("shred")); rawShred != "" {
		parsed, err := strconv.ParseBool(rawShred)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "shred query parameter must be true or false")
			return
		}
		shred = parsed
	}

	file, err := h.svc.DeleteFile(r.Context(), client, principal, fileID, shred)
	if err != nil {
		h.logger.WarnContext(r.Context(), "file delete failed",
			slog.String("client_id", client.ID.String()),
			slog.String("file_id", fileID.String()),
			slog.Bool("shred", shred),
		)
		writeDomainError(w, err)
		return
	}

	h.logger.InfoContext(r.Context(), "file deleted",
		slog.String("client_id", client.ID.String()),
		slog.String("file_id", file.ID.String()),
		slog.Bool("shred", shred),
		slog.String("status", string(file.Status)),
	)

	writeJSON(w, http.StatusOK, file)
}

// ListFiles handles GET /v1/files.
func (h *FileHandler) ListFiles(w http.ResponseWriter, r *http.Request) {
	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	q := r.URL.Query()
	prefix := q.Get("prefix")
	cursor := q.Get("cursor")

	includeVersions := false
	if rawInc := strings.TrimSpace(q.Get("include_versions")); rawInc != "" {
		parsedBool, err := strconv.ParseBool(rawInc)
		if err != nil {
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		includeVersions = parsedBool
	}

	limit := 50
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		parsedLim, err := strconv.Atoi(rawLim)
		if err != nil || parsedLim <= 0 {
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		limit = parsedLim
	}

	metaFilter := map[string]string{}
	for k, vals := range q {
		if strings.HasPrefix(k, "metadata.") {
			metaKey := strings.TrimPrefix(k, "metadata.")
			if metaKey == "" {
				writeDomainError(w, domain.ErrInvalidInput)
				return
			}
			if len(vals) > 0 {
				metaFilter[metaKey] = vals[0]
			}
		}
	}

	out, err := h.svc.ListFiles(r.Context(), service.ListFilesInput{
		Client:          client,
		Principal:       principal,
		Prefix:          prefix,
		IncludeVersions: includeVersions,
		MetadataFilter:  metaFilter,
		Limit:           limit,
		Cursor:          cursor,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, out)
}

type presignDownloadRequest struct {
	TTLSeconds  *int   `json:"ttl_seconds"`
	Disposition string `json:"disposition"`
}

// PresignDownload handles POST /v1/files/{file_id}/presign-download.
func (h *FileHandler) PresignDownload(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	fileID, err := uuid.Parse(r.PathValue("file_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	ttlSeconds := 0
	disposition := ""
	if r.Body != nil {
		rawBody, readErr := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if readErr != nil {
			writeDomainError(w, domain.ErrInvalidInput)
			return
		}
		if len(bytes.TrimSpace(rawBody)) > 0 {
			var req presignDownloadRequest
			if err := json.Unmarshal(rawBody, &req); err != nil {
				writeDomainError(w, domain.ErrInvalidInput)
				return
			}
			if req.TTLSeconds != nil {
				if *req.TTLSeconds <= 0 {
					writeDomainError(w, domain.ErrInvalidInput)
					return
				}
				ttlSeconds = *req.TTLSeconds
			}
			disposition = req.Disposition
		}
	}

	out, err := h.svc.PresignDownload(r.Context(), service.PresignDownloadInput{
		Client:      client,
		Principal:   principal,
		FileID:      fileID,
		TTLSeconds:  ttlSeconds,
		Disposition: disposition,
	})
	if err != nil {
		writeDomainError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, out)
}

// DownloadContent handles GET /v1/files/{file_id}/content in O(1) RAM streaming mode,
// supporting both full downloads (200 OK) and HTTP Range requests (206 Partial Content / 416).
func (h *FileHandler) DownloadContent(w http.ResponseWriter, r *http.Request) {
	principal, okP := auth.PrincipalFromContext(r.Context())
	client, okC := auth.ClientFromContext(r.Context())
	if !okP || !okC {
		writeDomainError(w, domain.ErrUnauthorized)
		return
	}

	fileID, err := uuid.Parse(r.PathValue("file_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	byteRange, rangeInvalid := parseHTTPRangeHeader(r.Header.Get("Range"))
	if rangeInvalid {
		meta, metaErr := h.svc.GetFileMetadata(r.Context(), client, principal, fileID)
		if metaErr != nil {
			writeDomainError(w, metaErr)
			return
		}
		writeRangeNotSatisfiable(w, meta.SizePlaintextBytes)
		return
	}

	prep, err := h.svc.PrepareRangeDownload(r.Context(), client, principal, fileID, byteRange)
	if err != nil {
		if errors.Is(err, domain.ErrRangeNotSatisfiable) && prep != nil && prep.File != nil {
			writeRangeNotSatisfiable(w, prep.File.SizePlaintextBytes)
			return
		}
		h.logger.WarnContext(r.Context(), "file download prepare failed",
			slog.String("client_id", client.ID.String()),
			slog.String("file_id", fileID.String()),
		)
		writeDomainError(w, err)
		return
	}

	h.streamPreparedDownload(w, r, prep, client.ID)
}

// DownloadWithToken handles public GET /v1/files/{file_id}/download?token=<hmac_token>
// with full and HTTP Range support.
func (h *FileHandler) DownloadWithToken(w http.ResponseWriter, r *http.Request) {
	fileID, err := uuid.Parse(r.PathValue("file_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_ID", "file_id must be a valid UUID")
		return
	}

	token := r.URL.Query().Get("token")
	byteRange, rangeInvalid := parseHTTPRangeHeader(r.Header.Get("Range"))
	if rangeInvalid {
		// Verify token and file first so unauthenticated probes cannot leak file sizes on invalid tokens.
		prep, prepErr := h.svc.PrepareTokenDownload(r.Context(), fileID, token, nil)
		if prepErr != nil {
			writeDomainError(w, prepErr)
			return
		}
		_ = prep.Close()
		writeRangeNotSatisfiable(w, prep.File.SizePlaintextBytes)
		return
	}

	prep, err := h.svc.PrepareTokenDownload(r.Context(), fileID, token, byteRange)
	if err != nil {
		if errors.Is(err, domain.ErrRangeNotSatisfiable) && prep != nil && prep.File != nil {
			writeRangeNotSatisfiable(w, prep.File.SizePlaintextBytes)
			return
		}
		writeDomainError(w, err)
		return
	}

	h.streamPreparedDownload(w, r, prep, prep.File.ClientID)
}

func (h *FileHandler) streamPreparedDownload(w http.ResponseWriter, r *http.Request, prep *service.PreparedDownload, clientID uuid.UUID) {
	etag := prep.File.CloudETag
	if etag == "" {
		etag = prep.File.SHA256Plaintext
	}

	statusCode := http.StatusOK
	contentRange := ""
	if prep.IsRange {
		statusCode = http.StatusPartialContent
		contentRange = fmt.Sprintf("bytes %d-%d/%d", prep.RangeStart, prep.RangeEnd, prep.File.SizePlaintextBytes)
	}

	contentDisposition := ""
	if prep.Disposition != "" {
		contentDisposition = fmt.Sprintf("%s; filename=%q", prep.Disposition, prep.File.OriginalFilename)
	}

	sw := &deferredHeaderStreamWriter{
		w:                  w,
		statusCode:         statusCode,
		contentType:        prep.File.MimeType,
		contentLength:      prep.ContentLength(),
		contentRange:       contentRange,
		contentDisposition: contentDisposition,
		etag:               etag,
		threshold:          domain.DefaultChunkSizeBytes,
	}

	if err := prep.StreamTo(r.Context(), sw); err != nil {
		h.logger.ErrorContext(r.Context(), "file download stream decryption failed",
			slog.String("client_id", clientID.String()),
			slog.String("file_id", prep.File.ID.String()),
		)
		if !sw.headersSent {
			writeDomainError(w, err)
			return
		}
		panic(http.ErrAbortHandler)
	}

	if err := sw.Finish(); err != nil {
		h.logger.WarnContext(r.Context(), "file download client write failed",
			slog.String("file_id", prep.File.ID.String()),
		)
		return
	}

	h.logger.InfoContext(r.Context(), "file downloaded",
		slog.String("file_id", prep.File.ID.String()),
		slog.String("client_id", clientID.String()),
		slog.Int64("size_plaintext_bytes", prep.ContentLength()),
		slog.Bool("range_request", prep.IsRange),
	)
}

func writeRangeNotSatisfiable(w http.ResponseWriter, totalSize int64) {
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
	writeDomainError(w, domain.ErrRangeNotSatisfiable)
}

// parseHTTPRangeHeader parses "Range: bytes=start-end" or "Range: bytes=start-".
// Returns (nil, false) when rawHeader is empty.
// Returns (nil, true) when rawHeader is present but syntactically invalid or unsatisfiable.
func parseHTTPRangeHeader(rawHeader string) (*service.ByteRangeRequest, bool) {
	trimmed := strings.TrimSpace(rawHeader)
	if trimmed == "" {
		return nil, false
	}
	if !strings.HasPrefix(trimmed, "bytes=") {
		return nil, true
	}
	spec := strings.TrimSpace(strings.TrimPrefix(trimmed, "bytes="))
	if spec == "" || strings.Contains(spec, ",") {
		return nil, true
	}
	startStr, endStr, ok := strings.Cut(spec, "-")
	if !ok {
		return nil, true
	}
	startStr = strings.TrimSpace(startStr)
	endStr = strings.TrimSpace(endStr)
	if startStr == "" {
		return nil, true
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 {
		return nil, true
	}
	if endStr == "" {
		return &service.ByteRangeRequest{
			Start:  start,
			HasEnd: false,
		}, false
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || end < start {
		return nil, true
	}
	return &service.ByteRangeRequest{
		Start:  start,
		End:    end,
		HasEnd: true,
	}, false
}

// deferredHeaderStreamWriter buffers up to threshold (1 chunk = 4 MB) in memory before
// committing HTTP 200/206 headers.
type deferredHeaderStreamWriter struct {
	w                  http.ResponseWriter
	statusCode         int
	contentType        string
	contentLength      int64
	contentRange       string
	contentDisposition string
	etag               string
	threshold          int
	buf                bytes.Buffer
	headersSent        bool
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
	status := d.statusCode
	if status == 0 {
		status = http.StatusOK
	}
	d.w.Header().Set("Accept-Ranges", "bytes")
	d.w.Header().Set("Content-Type", ct)
	d.w.Header().Set("Content-Length", strconv.FormatInt(d.contentLength, 10))
	if d.contentRange != "" {
		d.w.Header().Set("Content-Range", d.contentRange)
	}
	if d.contentDisposition != "" {
		d.w.Header().Set("Content-Disposition", d.contentDisposition)
	}
	if d.etag != "" {
		d.w.Header().Set("ETag", fmt.Sprintf("%q", strings.Trim(d.etag, `"`)))
	}
	d.w.WriteHeader(status)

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
