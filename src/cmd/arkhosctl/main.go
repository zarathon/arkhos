package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultServerURL = "http://localhost:8080"

type cliConfig struct {
	serverURL  string
	adminToken string
	apiKey     string
}

type cliApp struct {
	httpClient *http.Client
	getenv     func(string) string
	stdout     io.Writer
	stderr     io.Writer
}

func main() {
	app := &cliApp{
		httpClient: &http.Client{Timeout: 30 * time.Second},
		getenv:     os.Getenv,
		stdout:     os.Stdout,
		stderr:     os.Stderr,
	}
	os.Exit(app.run(os.Args[1:]))
}

func (a *cliApp) run(args []string) int {
	if a.httpClient == nil {
		a.httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	if a.getenv == nil {
		a.getenv = os.Getenv
	}

	cfg := cliConfig{
		serverURL:  firstNonEmpty(a.getenv("ARKHOS_SERVER_URL"), defaultServerURL),
		adminToken: strings.TrimSpace(a.getenv("ARKHOS_ADMIN_TOKEN")),
		apiKey:     strings.TrimSpace(a.getenv("ARKHOS_API_KEY")),
	}

	globalFS := flag.NewFlagSet("arkhosctl", flag.ContinueOnError)
	globalFS.SetOutput(a.stderr)
	bindGlobalFlags(globalFS, &cfg)

	if err := globalFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			a.printUsage()
			return 0
		}
		return 2
	}

	rest := globalFS.Args()
	if len(rest) == 0 {
		a.printUsage()
		return 2
	}

	var err error
	switch rest[0] {
	case "client":
		err = a.runClient(cfg, rest[1:])
	case "apikey":
		err = a.runAPIKey(cfg, rest[1:])
	case "policy":
		err = a.runPolicy(cfg, rest[1:])
	case "audit":
		err = a.runAudit(cfg, rest[1:])
	case "help", "-h", "--help":
		a.printUsage()
		return 0
	default:
		fmt.Fprintf(a.stderr, "unknown command %q\n", rest[0])
		a.printUsage()
		return 2
	}

	if err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintln(a.stderr, exitErr.msg)
			}
			return exitErr.code
		}
		fmt.Fprintf(a.stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string {
	return e.msg
}

func bindGlobalFlags(fs *flag.FlagSet, cfg *cliConfig) {
	fs.StringVar(&cfg.serverURL, "server-url", cfg.serverURL, "Arkhos API base URL (env: ARKHOS_SERVER_URL)")
	fs.StringVar(&cfg.adminToken, "admin-token", cfg.adminToken, "Admin bearer token (env: ARKHOS_ADMIN_TOKEN)")
	fs.StringVar(&cfg.apiKey, "api-key", cfg.apiKey, "Client API key (env: ARKHOS_API_KEY)")
}

func (a *cliApp) printUsage() {
	fmt.Fprintln(a.stderr, `Usage: arkhosctl [global flags] <command> <subcommand> [flags]

Global Flags:
  --server-url    Arkhos server base URL (env: ARKHOS_SERVER_URL, default: http://localhost:8080)
  --admin-token   Admin bearer token (env: ARKHOS_ADMIN_TOKEN)
  --api-key       Client API key (env: ARKHOS_API_KEY)

Commands:
  client create   --slug <slug> --name <name> --provider <provider> --bucket <bucket> [--region <region>] [--ensure-bucket]
  apikey create   --client-id <uuid> --name <name> [--scopes files:read,files:write] [--prefixes *]
  policy set      --client-id <uuid> --prefix <prefix> [--upload-mode ...] [--max-size ...] [--mime-types ...] [--retention-days ...] [--ttl-seconds ...]
  policy list     --client-id <uuid>
  audit verify    [--chain-key SYSTEM|<client_uuid>] [--client-id <uuid>] [--limit 100]`)
}

func (a *cliApp) runClient(cfg cliConfig, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return &exitCodeError{code: 2, msg: "usage: arkhosctl client create --slug <slug> --name <name> --provider <provider> --bucket <bucket> [--region <region>] [--ensure-bucket]"}
	}

	fs := flag.NewFlagSet("client create", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	bindGlobalFlags(fs, &cfg)

	var (
		slug         string
		name         string
		provider     string
		bucket       string
		region       string
		ensureBucket bool
	)
	fs.StringVar(&slug, "slug", "", "Client slug (required)")
	fs.StringVar(&name, "name", "", "Client display name (required)")
	fs.StringVar(&provider, "provider", "", "Cloud provider: AWS_S3, GCP_GCS, AZURE_BLOB, LOCAL_DISK (required)")
	fs.StringVar(&bucket, "bucket", "", "Big Bucket or container name (required)")
	fs.StringVar(&region, "region", "", "Cloud region")
	fs.BoolVar(&ensureBucket, "ensure-bucket", false, "Create bucket/container if missing")

	if err := fs.Parse(args[1:]); err != nil {
		return &exitCodeError{code: 2}
	}
	if strings.TrimSpace(slug) == "" || strings.TrimSpace(name) == "" || strings.TrimSpace(provider) == "" || strings.TrimSpace(bucket) == "" {
		return &exitCodeError{code: 2, msg: "client create requires --slug, --name, --provider, and --bucket"}
	}
	if cfg.adminToken == "" {
		return &exitCodeError{code: 2, msg: "admin token is required (--admin-token or ARKHOS_ADMIN_TOKEN)"}
	}

	payload := map[string]any{
		"slug":           strings.TrimSpace(slug),
		"name":           strings.TrimSpace(name),
		"cloud_provider": strings.TrimSpace(provider),
		"bucket_name":    strings.TrimSpace(bucket),
		"ensure_bucket":  ensureBucket,
	}
	if strings.TrimSpace(region) != "" {
		payload["cloud_region"] = strings.TrimSpace(region)
	}

	body, err := a.doJSONRequest(http.MethodPost, cfg.serverURL, "/v1/admin/clients", "Bearer "+cfg.adminToken, payload)
	if err != nil {
		return err
	}
	return writePrettyJSON(a.stdout, body)
}

func (a *cliApp) runAPIKey(cfg cliConfig, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return &exitCodeError{code: 2, msg: "usage: arkhosctl apikey create --client-id <uuid> --name <name> [--scopes files:read,files:write] [--prefixes *]"}
	}

	fs := flag.NewFlagSet("apikey create", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	bindGlobalFlags(fs, &cfg)

	var (
		clientID string
		name     string
		scopes   string
		prefixes string
	)
	fs.StringVar(&clientID, "client-id", "", "Client UUID (required)")
	fs.StringVar(&name, "name", "", "API key name (required)")
	fs.StringVar(&scopes, "scopes", "files:read,files:write", "Comma-separated scopes")
	fs.StringVar(&prefixes, "prefixes", "*", "Comma-separated allowed path prefixes")

	if err := fs.Parse(args[1:]); err != nil {
		return &exitCodeError{code: 2}
	}
	clientID = strings.TrimSpace(clientID)
	if clientID == "" || strings.TrimSpace(name) == "" {
		return &exitCodeError{code: 2, msg: "apikey create requires --client-id and --name"}
	}
	if cfg.adminToken == "" {
		return &exitCodeError{code: 2, msg: "admin token is required (--admin-token or ARKHOS_ADMIN_TOKEN)"}
	}

	payload := map[string]any{
		"name":                  strings.TrimSpace(name),
		"scopes":                splitCSV(scopes),
		"allowed_path_prefixes": splitCSV(prefixes),
	}

	path := fmt.Sprintf("/v1/admin/clients/%s/api-keys", url.PathEscape(clientID))
	body, err := a.doJSONRequest(http.MethodPost, cfg.serverURL, path, "Bearer "+cfg.adminToken, payload)
	if err != nil {
		return err
	}
	return writePrettyJSON(a.stdout, body)
}

func (a *cliApp) runPolicy(cfg cliConfig, args []string) error {
	if len(args) == 0 {
		return &exitCodeError{code: 2, msg: "usage: arkhosctl policy <set|list> ..."}
	}

	switch args[0] {
	case "set":
		fs := flag.NewFlagSet("policy set", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		bindGlobalFlags(fs, &cfg)

		var (
			clientID      string
			prefix        string
			uploadMode    string
			maxSize       int64
			mimeTypes     string
			retentionDays int
			ttlSeconds    int
		)
		fs.StringVar(&clientID, "client-id", "", "Client UUID (required)")
		fs.StringVar(&prefix, "prefix", "", "Logical path prefix (required)")
		fs.StringVar(&uploadMode, "upload-mode", "", "Required upload mode (STREAM_ENVELOPE or PRESIGNED_CLOUD)")
		fs.Int64Var(&maxSize, "max-size", -1, "Maximum file size in bytes")
		fs.StringVar(&mimeTypes, "mime-types", "", "Comma-separated allowed MIME types")
		fs.IntVar(&retentionDays, "retention-days", -1, "WORM legal retention period in days")
		fs.IntVar(&ttlSeconds, "ttl-seconds", -1, "Default file expiration TTL in seconds")

		if err := fs.Parse(args[1:]); err != nil {
			return &exitCodeError{code: 2}
		}
		clientID = strings.TrimSpace(clientID)
		prefix = strings.TrimSpace(prefix)
		if clientID == "" || prefix == "" {
			return &exitCodeError{code: 2, msg: "policy set requires --client-id and --prefix"}
		}
		if cfg.adminToken == "" {
			return &exitCodeError{code: 2, msg: "admin token is required (--admin-token or ARKHOS_ADMIN_TOKEN)"}
		}

		payload := map[string]any{
			"path_prefix": prefix,
		}
		if strings.TrimSpace(uploadMode) != "" {
			payload["upload_mode"] = strings.TrimSpace(uploadMode)
		}
		if maxSize >= 0 {
			payload["max_file_size_bytes"] = maxSize
		}
		if list := splitCSV(mimeTypes); len(list) > 0 {
			payload["allowed_mime_types"] = list
		}
		if retentionDays >= 0 {
			payload["retention_days"] = retentionDays
		}
		if ttlSeconds >= 0 {
			payload["default_ttl_seconds"] = ttlSeconds
		}

		path := fmt.Sprintf("/v1/admin/clients/%s/path-policies", url.PathEscape(clientID))
		body, err := a.doJSONRequest(http.MethodPost, cfg.serverURL, path, "Bearer "+cfg.adminToken, payload)
		if err != nil {
			return err
		}
		return writePrettyJSON(a.stdout, body)

	case "list":
		fs := flag.NewFlagSet("policy list", flag.ContinueOnError)
		fs.SetOutput(a.stderr)
		bindGlobalFlags(fs, &cfg)

		var clientID string
		fs.StringVar(&clientID, "client-id", "", "Client UUID (required)")

		if err := fs.Parse(args[1:]); err != nil {
			return &exitCodeError{code: 2}
		}
		clientID = strings.TrimSpace(clientID)
		if clientID == "" {
			return &exitCodeError{code: 2, msg: "policy list requires --client-id"}
		}
		if cfg.adminToken == "" {
			return &exitCodeError{code: 2, msg: "admin token is required (--admin-token or ARKHOS_ADMIN_TOKEN)"}
		}

		path := fmt.Sprintf("/v1/admin/clients/%s/path-policies", url.PathEscape(clientID))
		body, err := a.doJSONRequest(http.MethodGet, cfg.serverURL, path, "Bearer "+cfg.adminToken, nil)
		if err != nil {
			return err
		}
		return writePrettyJSON(a.stdout, body)

	default:
		return &exitCodeError{code: 2, msg: "usage: arkhosctl policy <set|list> ..."}
	}
}

func (a *cliApp) runAudit(cfg cliConfig, args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return &exitCodeError{code: 2, msg: "usage: arkhosctl audit verify [--chain-key SYSTEM|<client_uuid>] [--client-id <uuid>] [--limit 100]"}
	}

	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	bindGlobalFlags(fs, &cfg)

	var (
		chainKey string
		clientID string
		limit    int
	)
	fs.StringVar(&chainKey, "chain-key", "", "Audit chain key (SYSTEM or client UUID)")
	fs.StringVar(&clientID, "client-id", "", "Alias for --chain-key when verifying a client chain")
	fs.IntVar(&limit, "limit", 100, "Maximum number of latest audit entries to return")

	if err := fs.Parse(args[1:]); err != nil {
		return &exitCodeError{code: 2}
	}

	chainKey = strings.TrimSpace(chainKey)
	clientID = strings.TrimSpace(clientID)
	if chainKey == "" && clientID != "" {
		chainKey = clientID
	}

	q := url.Values{}
	q.Set("verify", "true")
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}

	var (
		reqPath    string
		authHeader string
	)
	if cfg.apiKey != "" && cfg.adminToken == "" && chainKey == "" {
		reqPath = "/v1/audit-logs?" + q.Encode()
		authHeader = "ApiKey " + cfg.apiKey
	} else {
		if cfg.adminToken == "" {
			return &exitCodeError{code: 2, msg: "either --admin-token (ARKHOS_ADMIN_TOKEN) or --api-key (ARKHOS_API_KEY) is required"}
		}
		if chainKey == "" {
			chainKey = "SYSTEM"
		}
		q.Set("chain_key", chainKey)
		reqPath = "/v1/admin/audit-logs?" + q.Encode()
		authHeader = "Bearer " + cfg.adminToken
	}

	body, err := a.doJSONRequest(http.MethodGet, cfg.serverURL, reqPath, authHeader, nil)
	if err != nil {
		return err
	}
	if err := writePrettyJSON(a.stdout, body); err != nil {
		return err
	}

	var parsed struct {
		Verification *struct {
			IntegrityValid bool   `json:"integrity_valid"`
			BrokenAtSeqNum *int64 `json:"broken_at_seq_num"`
			Reason         string `json:"reason"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Verification != nil && !parsed.Verification.IntegrityValid {
		return &exitCodeError{
			code: 1,
			msg:  fmt.Sprintf("audit chain integrity FAILED: %s", parsed.Verification.Reason),
		}
	}
	return nil
}

func (a *cliApp) doJSONRequest(method, baseURL, path, authHeader string, payload any) ([]byte, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = defaultServerURL
	}
	fullURL := base + path

	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("encode request JSON: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request %s %s: %w", method, fullURL, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return respBytes, nil
}

func writePrettyJSON(w io.Writer, raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, trimmed, "", "  "); err != nil {
		_, writeErr := fmt.Fprintln(w, string(trimmed))
		return writeErr
	}
	_, err := fmt.Fprintln(w, pretty.String())
	return err
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
