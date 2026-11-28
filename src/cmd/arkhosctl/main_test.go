package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestArkhosctlClientCreate(t *testing.T) {
	t.Parallel()

	var capturedMethod, capturedPath, capturedAuth string
	var capturedBody map[string]any

	app := &cliApp{
		httpClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				capturedMethod = r.Method
				capturedPath = r.URL.RequestURI()
				capturedAuth = r.Header.Get("Authorization")
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &capturedBody)
				return jsonResponse(http.StatusCreated, `{"id":"01900000-0000-7000-8000-000000000001","slug":"acme"}`), nil
			}),
		},
		getenv: func(k string) string {
			switch k {
			case "ARKHOS_SERVER_URL":
				return "http://arkhos.local:8080"
			case "ARKHOS_ADMIN_TOKEN":
				return "secret-admin"
			default:
				return ""
			}
		},
	}

	var stdout, stderr bytes.Buffer
	app.stdout = &stdout
	app.stderr = &stderr

	code := app.run([]string{
		"client", "create",
		"--slug", "acme",
		"--name", "Acme Corp",
		"--provider", "AWS_S3",
		"--bucket", "arkhos-acme",
		"--region", "sa-east-1",
		"--ensure-bucket",
	})
	if code != 0 {
		t.Fatalf("client create exit code = %d, stderr=%s", code, stderr.String())
	}
	if capturedMethod != http.MethodPost || capturedPath != "/v1/admin/clients" {
		t.Fatalf("unexpected request: %s %s", capturedMethod, capturedPath)
	}
	if capturedAuth != "Bearer secret-admin" {
		t.Fatalf("Authorization = %q, want Bearer secret-admin", capturedAuth)
	}
	if capturedBody["slug"] != "acme" || capturedBody["bucket_name"] != "arkhos-acme" || capturedBody["ensure_bucket"] != true || capturedBody["cloud_region"] != "sa-east-1" {
		t.Fatalf("unexpected request payload: %+v", capturedBody)
	}
	if !strings.Contains(stdout.String(), `"slug": "acme"`) {
		t.Fatalf("expected pretty JSON output, got: %s", stdout.String())
	}
}

func TestArkhosctlAPIKeyAndPolicyCommands(t *testing.T) {
	t.Parallel()

	const clientID = "01900000-0000-7000-8000-000000000001"
	var requests []struct {
		method string
		path   string
		body   map[string]any
	}

	app := &cliApp{
		httpClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var parsed map[string]any
				if r.Body != nil {
					raw, _ := io.ReadAll(r.Body)
					if len(raw) > 0 {
						_ = json.Unmarshal(raw, &parsed)
					}
				}
				requests = append(requests, struct {
					method string
					path   string
					body   map[string]any
				}{method: r.Method, path: r.URL.RequestURI(), body: parsed})
				return jsonResponse(http.StatusOK, `{"ok":true}`), nil
			}),
		},
		getenv: func(string) string { return "" },
	}

	var stdout, stderr bytes.Buffer
	app.stdout = &stdout
	app.stderr = &stderr

	// apikey create
	code := app.run([]string{
		"--server-url", "http://arkhos.local",
		"--admin-token", "adm",
		"apikey", "create",
		"--client-id", clientID,
		"--name", "backend-key",
		"--scopes", "files:read,files:write,audit:read",
		"--prefixes", "financeiro/,rh/",
	})
	if code != 0 {
		t.Fatalf("apikey create exit = %d, stderr=%s", code, stderr.String())
	}

	// policy set
	code = app.run([]string{
		"policy", "set",
		"--server-url", "http://arkhos.local",
		"--admin-token", "adm",
		"--client-id", clientID,
		"--prefix", "financeiro/contratos/",
		"--upload-mode", "STREAM_ENVELOPE",
		"--max-size", "10485760",
		"--mime-types", "application/pdf,image/png",
		"--retention-days", "365",
		"--ttl-seconds", "86400",
	})
	if code != 0 {
		t.Fatalf("policy set exit = %d, stderr=%s", code, stderr.String())
	}

	// policy list
	code = app.run([]string{
		"policy", "list",
		"--admin-token", "adm",
		"--client-id", clientID,
	})
	if code != 0 {
		t.Fatalf("policy list exit = %d, stderr=%s", code, stderr.String())
	}

	if len(requests) != 3 {
		t.Fatalf("expected 3 HTTP calls, got %d", len(requests))
	}
	if requests[0].method != http.MethodPost || requests[0].path != "/v1/admin/clients/"+clientID+"/api-keys" {
		t.Fatalf("unexpected apikey request: %+v", requests[0])
	}
	if requests[1].method != http.MethodPost || requests[1].path != "/v1/admin/clients/"+clientID+"/path-policies" {
		t.Fatalf("unexpected policy set request: %+v", requests[1])
	}
	if requests[1].body["path_prefix"] != "financeiro/contratos/" || requests[1].body["upload_mode"] != "STREAM_ENVELOPE" {
		t.Fatalf("unexpected policy set payload: %+v", requests[1].body)
	}
	if requests[2].method != http.MethodGet || requests[2].path != "/v1/admin/clients/"+clientID+"/path-policies" {
		t.Fatalf("unexpected policy list request: %+v", requests[2])
	}
}

func TestArkhosctlAuditVerifyAdminAndClientAndTamperExitCode(t *testing.T) {
	t.Parallel()

	t.Run("admin verify valid chain returns 0", func(t *testing.T) {
		var capturedPath, capturedAuth string
		var stdout, stderr bytes.Buffer
		app := &cliApp{
			httpClient: &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					capturedPath = r.URL.RequestURI()
					capturedAuth = r.Header.Get("Authorization")
					return jsonResponse(http.StatusOK, `{"chain_key":"SYSTEM","items":[],"verification":{"chain_key":"SYSTEM","total_entries":2,"integrity_valid":true}}`), nil
				}),
			},
			getenv: func(string) string { return "" },
			stdout: &stdout,
			stderr: &stderr,
		}
		code := app.run([]string{"audit", "verify", "--admin-token", "adm", "--chain-key", "SYSTEM"})
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		if capturedAuth != "Bearer adm" || !strings.HasPrefix(capturedPath, "/v1/admin/audit-logs?") || !strings.Contains(capturedPath, "chain_key=SYSTEM") || !strings.Contains(capturedPath, "verify=true") {
			t.Fatalf("unexpected admin verify request: auth=%q path=%q", capturedAuth, capturedPath)
		}
	})

	t.Run("client api-key verify broken chain returns 1", func(t *testing.T) {
		var capturedPath, capturedAuth string
		var stdout, stderr bytes.Buffer
		app := &cliApp{
			httpClient: &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					capturedPath = r.URL.RequestURI()
					capturedAuth = r.Header.Get("Authorization")
					return jsonResponse(http.StatusOK, `{"chain_key":"c1","items":[],"verification":{"chain_key":"c1","total_entries":3,"integrity_valid":false,"broken_at_seq_num":2,"reason":"entry_hash mismatch at seq_num 2"}}`), nil
				}),
			},
			getenv: func(k string) string {
				if k == "ARKHOS_API_KEY" {
					return "ak_live_acme_0123456789abcdef0123456789abcdef"
				}
				return ""
			},
			stdout: &stdout,
			stderr: &stderr,
		}
		code := app.run([]string{"audit", "verify"})
		if code != 1 {
			t.Fatalf("expected exit 1 on broken audit chain, got %d", code)
		}
		if !strings.HasPrefix(capturedAuth, "ApiKey ak_live_acme_") || !strings.HasPrefix(capturedPath, "/v1/audit-logs?") {
			t.Fatalf("unexpected client verify request: auth=%q path=%q", capturedAuth, capturedPath)
		}
		if !strings.Contains(stderr.String(), "integrity FAILED") {
			t.Fatalf("expected failure message on stderr, got: %s", stderr.String())
		}
	})

	t.Run("missing flags returns 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		app := &cliApp{
			getenv: func(string) string { return "" },
			stdout: &stdout,
			stderr: &stderr,
		}
		if code := app.run([]string{"client", "create", "--slug", "only-slug"}); code != 2 {
			t.Fatalf("expected exit 2 for missing flags, got %d", code)
		}
	})
}
