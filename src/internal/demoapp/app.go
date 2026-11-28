package demoapp

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zarathon/arkhos/pkg/arkhos"
)

//go:embed templates/*.html
var templateFS embed.FS

// Config holds configuration for the Arkhos Demo Web Application.
type Config struct {
	ListenAddr       string
	ArkhosBaseURL    string
	ArkhosAdminToken string
	ArkhosAPIKey     string
	ClientSlug       string
	ClientName       string
	BucketName       string
}

type adminCreateClientRequest struct {
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	CloudProvider string `json:"cloud_provider"`
	BucketName    string `json:"bucket_name"`
	EnsureBucket  bool   `json:"ensure_bucket"`
}

type adminCreateClientResponse struct {
	ID string `json:"id"`
}

type adminCreateAPIKeyRequest struct {
	Name                string   `json:"name"`
	Scopes              []string `json:"scopes"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
}

type adminCreateAPIKeyResponse struct {
	APIKey string `json:"api_key"`
}

// BootstrapLocalClient ensures a LOCAL_DISK client and full-access API key exist on the Arkhos server.
// If cfg.ArkhosAPIKey is already provided, it returns it directly.
func BootstrapLocalClient(ctx context.Context, httpClient *http.Client, cfg Config) (clientID, apiKey string, err error) {
	if strings.TrimSpace(cfg.ArkhosAPIKey) != "" {
		return "", strings.TrimSpace(cfg.ArkhosAPIKey), nil
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.ArkhosBaseURL), "/")
	adminToken := strings.TrimSpace(cfg.ArkhosAdminToken)
	if baseURL == "" || adminToken == "" {
		return "", "", errors.New("demoapp: ArkhosBaseURL and ArkhosAdminToken (or ArkhosAPIKey) are required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	slug := strings.TrimSpace(cfg.ClientSlug)
	if slug == "" {
		slug = fmt.Sprintf("demo-vault-%d", time.Now().UTC().Unix())
	}
	name := strings.TrimSpace(cfg.ClientName)
	if name == "" {
		name = "Arkhos Demo Document Portal"
	}
	bucket := strings.TrimSpace(cfg.BucketName)
	if bucket == "" {
		bucket = slug + "-bucket"
	}

	cBody, err := json.Marshal(adminCreateClientRequest{
		Slug:          slug,
		Name:          name,
		CloudProvider: "LOCAL_DISK",
		BucketName:    bucket,
		EnsureBucket:  true,
	})
	if err != nil {
		return "", "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/admin/clients", bytes.NewReader(cBody))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("demoapp: onboard client at %s: %w", baseURL, err)
	}
	rawResp, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusConflict {
		// Slug already exists; generate a unique timestamped slug so restarts always work seamlessly.
		slug = fmt.Sprintf("%s-%d", slug, time.Now().UTC().UnixNano()%100000)
		bucket = slug + "-bucket"
		cBody, _ = json.Marshal(adminCreateClientRequest{
			Slug:          slug,
			Name:          name,
			CloudProvider: "LOCAL_DISK",
			BucketName:    bucket,
			EnsureBucket:  true,
		})
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/admin/clients", bytes.NewReader(cBody))
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err = httpClient.Do(req)
		if err != nil {
			return "", "", err
		}
		rawResp, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	if resp.StatusCode != http.StatusCreated {
		return "", "", fmt.Errorf("demoapp: create client failed with HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var cOut adminCreateClientResponse
	if err := json.Unmarshal(rawResp, &cOut); err != nil || cOut.ID == "" {
		return "", "", fmt.Errorf("demoapp: decode client response: %w", err)
	}

	kBody, err := json.Marshal(adminCreateAPIKeyRequest{
		Name: "demo-web-portal-key",
		Scopes: []string{
			"files:read",
			"files:write",
			"files:delete",
			"presign:download",
			"audit:read",
		},
		AllowedPathPrefixes: []string{"*"},
	})
	if err != nil {
		return "", "", err
	}

	kReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/admin/clients/"+cOut.ID+"/api-keys", bytes.NewReader(kBody))
	if err != nil {
		return "", "", err
	}
	kReq.Header.Set("Authorization", "Bearer "+adminToken)
	kReq.Header.Set("Content-Type", "application/json")

	kResp, err := httpClient.Do(kReq)
	if err != nil {
		return "", "", fmt.Errorf("demoapp: create api key: %w", err)
	}
	kRaw, _ := io.ReadAll(kResp.Body)
	_ = kResp.Body.Close()

	if kResp.StatusCode != http.StatusCreated {
		return "", "", fmt.Errorf("demoapp: create api key failed with HTTP %d: %s", kResp.StatusCode, strings.TrimSpace(string(kRaw)))
	}

	var kOut adminCreateAPIKeyResponse
	if err := json.Unmarshal(kRaw, &kOut); err != nil || kOut.APIKey == "" {
		return "", "", fmt.Errorf("demoapp: decode api key response: %w", err)
	}

	return cOut.ID, kOut.APIKey, nil
}

// App is the Arkhos sample web client application.
type App struct {
	sdk           *arkhos.Client
	arkhosBaseURL string
	clientSlug    string
	bucketName    string
	tmpl          *template.Template
	logger        *slog.Logger
}

// NewApp constructs the sample web application backed by an Arkhos SDK client.
func NewApp(sdk *arkhos.Client, arkhosBaseURL, clientSlug, bucketName string, logger *slog.Logger) (*App, error) {
	if sdk == nil {
		return nil, errors.New("demoapp: arkhos SDK client is required")
	}
	if logger == nil {
		logger = slog.Default()
	}

	funcs := template.FuncMap{
		"formatBytes": formatBytes,
		"formatTime": func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return t.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"formatTimePtr": func(t *time.Time) string {
			if t == nil || t.IsZero() {
				return "-"
			}
			return t.UTC().Format("2006-01-02 15:04:05 UTC")
		},
		"jsonString": func(v any) string {
			if v == nil {
				return "{}"
			}
			b, err := json.Marshal(v)
			if err != nil {
				return "{}"
			}
			return string(b)
		},
	}

	tmpl, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("demoapp: parse html templates: %w", err)
	}

	return &App{
		sdk:           sdk,
		arkhosBaseURL: strings.TrimRight(arkhosBaseURL, "/"),
		clientSlug:    clientSlug,
		bucketName:    bucketName,
		tmpl:          tmpl,
		logger:        logger,
	}, nil
}

// Handler returns the HTTP handler for the sample web application.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", a.handleIndex)
	mux.HandleFunc("GET /documents/new", a.handleNewDocumentForm)
	mux.HandleFunc("POST /documents", a.handleUploadDocument)
	mux.HandleFunc("GET /documents/{id}/download", a.handleDownloadDocument)
	mux.HandleFunc("POST /documents/{id}/share", a.handleShareDocument)
	mux.HandleFunc("POST /documents/{id}/delete", a.handleDeleteDocument)
	return mux
}

type pageData struct {
	Title           string
	ActiveTab       string
	ArkhosBaseURL   string
	ClientSlug      string
	BucketName      string
	Prefix          string
	CategoryFilter  string
	IncludeVersions bool
	FlashMessage    string
	ErrorMessage    string
	ShareURL        string
	Documents       []arkhos.FileMetadata
	AuditLogs       []arkhos.AuditEntry
	AuditVerified   *arkhos.AuditVerification
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	q := r.URL.Query()
	prefix := strings.TrimSpace(q.Get("prefix"))
	category := strings.TrimSpace(q.Get("category"))
	includeVersions := q.Get("include_versions") == "true" || q.Get("include_versions") == "1"
	flash := strings.TrimSpace(q.Get("msg"))
	errMsg := strings.TrimSpace(q.Get("err"))
	shareURL := strings.TrimSpace(q.Get("share_url"))

	metaFilter := map[string]string{}
	if category != "" {
		metaFilter["category"] = category
	}

	listRes, err := a.sdk.ListFiles(r.Context(), arkhos.ListFilesOptions{
		Prefix:          prefix,
		IncludeVersions: includeVersions,
		MetadataFilter:  metaFilter,
		Limit:           100,
	})
	if err != nil {
		errMsg = fmt.Sprintf("Failed to list documents from Arkhos: %v", err)
	}

	var docs []arkhos.FileMetadata
	if listRes != nil {
		docs = listRes.Items
	}

	var auditItems []arkhos.AuditEntry
	var auditVer *arkhos.AuditVerification
	if auditRes, aErr := a.sdk.GetAuditLogs(r.Context(), 10, true); aErr == nil && auditRes != nil {
		auditItems = auditRes.Items
		auditVer = auditRes.Verification
	}

	data := pageData{
		Title:           "Documents — Arkhos Vault Portal",
		ActiveTab:       "list",
		ArkhosBaseURL:   a.arkhosBaseURL,
		ClientSlug:      a.clientSlug,
		BucketName:      a.bucketName,
		Prefix:          prefix,
		CategoryFilter:  category,
		IncludeVersions: includeVersions,
		FlashMessage:    flash,
		ErrorMessage:    errMsg,
		ShareURL:        shareURL,
		Documents:       docs,
		AuditLogs:       auditItems,
		AuditVerified:   auditVer,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpl.ExecuteTemplate(w, "index.html", data); err != nil {
		a.logger.Error("render index template failed", slog.String("error", err.Error()))
	}
}

func (a *App) handleNewDocumentForm(w http.ResponseWriter, r *http.Request) {
	data := pageData{
		Title:         "Register New Document — Arkhos Vault Portal",
		ActiveTab:     "new",
		ArkhosBaseURL: a.arkhosBaseURL,
		ClientSlug:    a.clientSlug,
		BucketName:    a.bucketName,
		ErrorMessage:  strings.TrimSpace(r.URL.Query().Get("err")),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpl.ExecuteTemplate(w, "new.html", data); err != nil {
		a.logger.Error("render new template failed", slog.String("error", err.Error()))
	}
}

func (a *App) handleUploadDocument(w http.ResponseWriter, r *http.Request) {
	mr, err := r.MultipartReader()
	if err != nil {
		redirectWithError(w, r, "/documents/new", "Invalid multipart form upload")
		return
	}

	var (
		folder      string
		LogicalPath string
		category    string
		author      string
		description string
		retainDays  int
		uploaded    *arkhos.FileMetadata
	)

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			redirectWithError(w, r, "/documents/new", fmt.Sprintf("Failed reading upload form: %v", err))
			return
		}

		formName := part.FormName()
		if formName != "file" {
			valBytes, _ := io.ReadAll(io.LimitReader(part, 8192))
			_ = part.Close()
			val := strings.TrimSpace(string(valBytes))
			switch formName {
			case "folder":
				folder = strings.Trim(val, "/")
			case "logical_path":
				LogicalPath = strings.TrimPrefix(val, "/")
			case "category":
				category = val
			case "author":
				author = val
			case "description":
				description = val
			case "retain_days":
				if n, pErr := strconv.Atoi(val); pErr == nil && n > 0 {
					retainDays = n
				}
			}
			continue
		}

		// Stream the "file" part directly to Arkhos in O(1) RAM!
		filename := strings.TrimSpace(part.FileName())
		if LogicalPath == "" {
			if filename == "" {
				filename = "document.bin"
			}
			if folder != "" {
				LogicalPath = folder + "/" + filename
			} else {
				LogicalPath = filename
			}
		}

		meta := map[string]any{}
		if category != "" {
			meta["category"] = category
		}
		if author != "" {
			meta["author"] = author
		}
		if description != "" {
			meta["description"] = description
		}

		res, upErr := a.sdk.UploadStream(r.Context(), arkhos.UploadOptions{
			LogicalPath:    LogicalPath,
			CustomMetadata: meta,
			RetainDays:     retainDays,
		}, part)
		_ = part.Close()
		if upErr != nil {
			redirectWithError(w, r, "/documents/new", fmt.Sprintf("Upload failed: %v", upErr))
			return
		}
		uploaded = res
		break
	}

	if uploaded == nil {
		redirectWithError(w, r, "/documents/new", "Please select a document file to upload")
		return
	}

	msg := fmt.Sprintf("Document '%s' (v%d, %s) encrypted and sealed in Arkhos Vault!", uploaded.LogicalPath, uploaded.Version, formatBytes(uploaded.SizePlaintextBytes))
	http.Redirect(w, r, "/?msg="+urlQueryEscape(msg), http.StatusSeeOther)
}

func (a *App) handleDownloadDocument(w http.ResponseWriter, r *http.Request) {
	fileID := strings.TrimSpace(r.PathValue("id"))
	meta, err := a.sdk.GetFileMetadata(r.Context(), fileID)
	if err != nil {
		redirectWithError(w, r, "/", fmt.Sprintf("Failed fetching document metadata: %v", err))
		return
	}

	rc, hdr, err := a.sdk.DownloadStream(r.Context(), fileID)
	if err != nil {
		redirectWithError(w, r, "/", fmt.Sprintf("Failed downloading document stream: %v", err))
		return
	}
	defer rc.Close()

	ct := hdr.Get("Content-Type")
	if ct == "" {
		ct = meta.MimeType
	}
	if ct == "" {
		ct = "application/octet-stream"
	}

	disposition := "attachment"
	if r.URL.Query().Get("inline") == "true" {
		disposition = "inline"
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disposition, meta.OriginalFilename))
	if cl := hdr.Get("Content-Length"); cl != "" {
		w.Header().Set("Content-Length", cl)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (a *App) handleShareDocument(w http.ResponseWriter, r *http.Request) {
	fileID := strings.TrimSpace(r.PathValue("id"))
	res, err := a.sdk.PresignDownload(r.Context(), fileID, arkhos.PresignDownloadRequest{
		TTLSeconds:  300,
		Disposition: "inline",
	})
	if err != nil {
		redirectWithError(w, r, "/", fmt.Sprintf("Failed generating temporary HMAC link: %v", err))
		return
	}

	fullURL := res.DownloadURL
	if strings.HasPrefix(fullURL, "/") {
		fullURL = a.arkhosBaseURL + fullURL
	}

	msg := fmt.Sprintf("Generated 5-minute stateless HMAC-SHA256 download link for file %s", fileID)
	http.Redirect(w, r, "/?msg="+urlQueryEscape(msg)+"&share_url="+urlQueryEscape(fullURL), http.StatusSeeOther)
}

func (a *App) handleDeleteDocument(w http.ResponseWriter, r *http.Request) {
	fileID := strings.TrimSpace(r.PathValue("id"))
	shred := r.URL.Query().Get("shred") == "true" || r.FormValue("shred") == "true"

	deleted, err := a.sdk.DeleteFile(r.Context(), fileID, shred)
	if err != nil {
		redirectWithError(w, r, "/", fmt.Sprintf("Delete rejected by Arkhos: %v", err))
		return
	}

	actionLabel := "Soft-deleted (status=DELETED)"
	if shred {
		actionLabel = "Crypto-shredded (DEK destroyed & physical file removed, status=SHREDDED)"
	}
	msg := fmt.Sprintf("Document '%s' (v%d) %s", deleted.LogicalPath, deleted.Version, actionLabel)
	http.Redirect(w, r, "/?msg="+urlQueryEscape(msg), http.StatusSeeOther)
}

func redirectWithError(w http.ResponseWriter, r *http.Request, path, errMsg string) {
	http.Redirect(w, r, path+"?err="+urlQueryEscape(errMsg), http.StatusSeeOther)
}

func urlQueryEscape(s string) string {
	r := strings.NewReplacer(" ", "%20", "\n", "%20", "&", "%26", "+", "%2B", "#", "%23", "?", "%3F")
	return r.Replace(s)
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
