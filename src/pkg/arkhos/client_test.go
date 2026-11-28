package arkhos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zarathon/arkhos/pkg/arkhos"
)

func TestSDKClientEndToEndContract(t *testing.T) {
	t.Parallel()

	payload := []byte("hello from arkhos go sdk")
	fileID := "019345a8-7c20-7000-8000-000000000099"

	mux := http.NewServeMux()

	mux.HandleFunc("POST /v1/files/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiKey ak_live_acme_123" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": "UNAUTHORIZED", "message": "invalid key"},
			})
			return
		}
		if r.Header.Get("X-Logical-Path") != "docs/sdk.txt" {
			t.Errorf("X-Logical-Path = %q, want docs/sdk.txt", r.Header.Get("X-Logical-Path"))
		}
		if r.Header.Get("X-Retain-Days") != "30" {
			t.Errorf("X-Retain-Days = %q, want 30", r.Header.Get("X-Retain-Days"))
		}
		got, _ := io.ReadAll(r.Body)
		if !bytes.Equal(got, payload) {
			t.Errorf("uploaded payload = %q, want %q", string(got), string(payload))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(arkhos.FileMetadata{
			ID:                 fileID,
			LogicalPath:        "docs/sdk.txt",
			Version:            1,
			SizePlaintextBytes: int64(len(payload)),
			Status:             "SEALED",
		})
	})

	mux.HandleFunc("GET /v1/files/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(arkhos.FileMetadata{
			ID:          r.PathValue("id"),
			LogicalPath: "docs/sdk.txt",
			Version:     1,
			Status:      "SEALED",
		})
	})

	mux.HandleFunc("GET /v1/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("prefix") != "docs/" || r.URL.Query().Get("metadata.env") != "prod" {
			t.Errorf("unexpected query %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(arkhos.ListFilesResponse{
			Items: []arkhos.FileMetadata{{ID: fileID, LogicalPath: "docs/sdk.txt", Version: 1}},
		})
	})

	mux.HandleFunc("GET /v1/files/{id}/content", func(w http.ResponseWriter, r *http.Request) {
		if rng := r.Header.Get("Range"); rng != "" {
			if rng != "bytes=0-4" {
				t.Errorf("Range = %q, want bytes=0-4", rng)
			}
			w.Header().Set("Content-Range", "bytes 0-4/24")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:5])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})

	mux.HandleFunc("POST /v1/files/{id}/presign-download", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(arkhos.PresignDownloadResponse{
			FileID:      r.PathValue("id"),
			DownloadURL: "/v1/files/" + r.PathValue("id") + "/download?token=abc",
			ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		})
	})

	mux.HandleFunc("DELETE /v1/files/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("shred") != "true" {
			w.WriteHeader(http.StatusLocked)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": "WORM_LOCKED", "message": "file is locked by WORM"},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(arkhos.FileMetadata{
			ID:     r.PathValue("id"),
			Status: "SHREDDED",
		})
	})

	mux.HandleFunc("GET /v1/audit-logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(arkhos.AuditLogsResponse{
			Items: []arkhos.AuditEntry{{SeqNum: 1, Action: "FILE_UPLOADED"}},
			Verification: &arkhos.AuditVerification{
				IntegrityValid: true,
				TotalEntries:   1,
			},
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := arkhos.NewClient(srv.URL, arkhos.WithAPIKey("ak_live_acme_123"), arkhos.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx := context.Background()

	meta, err := client.UploadStream(ctx, arkhos.UploadOptions{
		LogicalPath:    "docs/sdk.txt",
		CustomMetadata: map[string]any{"env": "prod"},
		RetainDays:     30,
	}, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("UploadStream: %v", err)
	}
	if meta.ID != fileID || meta.Status != "SEALED" {
		t.Fatalf("unexpected upload meta: %+v", meta)
	}

	fetched, err := client.GetFileMetadata(ctx, fileID)
	if err != nil || fetched.ID != fileID {
		t.Fatalf("GetFileMetadata: %v (%+v)", err, fetched)
	}

	listed, err := client.ListFiles(ctx, arkhos.ListFilesOptions{
		Prefix:         "docs/",
		MetadataFilter: map[string]string{"env": "prod"},
	})
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("ListFiles: %v (%+v)", err, listed)
	}

	rc, _, err := client.DownloadStream(ctx, fileID)
	if err != nil {
		t.Fatalf("DownloadStream: %v", err)
	}
	fullBytes, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(fullBytes, payload) {
		t.Fatalf("DownloadStream bytes mismatch")
	}

	rangeRC, hdr, err := client.DownloadRangeStream(ctx, fileID, 0, 4)
	if err != nil {
		t.Fatalf("DownloadRangeStream: %v", err)
	}
	partBytes, _ := io.ReadAll(rangeRC)
	_ = rangeRC.Close()
	if string(partBytes) != "hello" || !strings.HasPrefix(hdr.Get("Content-Range"), "bytes 0-4/") {
		t.Fatalf("DownloadRangeStream = %q (Content-Range=%q)", string(partBytes), hdr.Get("Content-Range"))
	}

	presigned, err := client.PresignDownload(ctx, fileID, arkhos.PresignDownloadRequest{TTLSeconds: 300, Disposition: "inline"})
	if err != nil || !strings.Contains(presigned.DownloadURL, "token=abc") {
		t.Fatalf("PresignDownload: %v (%+v)", err, presigned)
	}

	// Soft-delete simulated WORM 423 Locked error mapping
	_, err = client.DeleteFile(ctx, fileID, false)
	var apiErr *arkhos.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusLocked || apiErr.Code != "WORM_LOCKED" {
		t.Fatalf("expected 423 WORM_LOCKED APIError, got %v", err)
	}

	shredded, err := client.DeleteFile(ctx, fileID, true)
	if err != nil || shredded.Status != "SHREDDED" {
		t.Fatalf("DeleteFile(shred=true): %v (%+v)", err, shredded)
	}

	auditOut, err := client.GetAuditLogs(ctx, 50, true)
	if err != nil || auditOut.Verification == nil || !auditOut.Verification.IntegrityValid {
		t.Fatalf("GetAuditLogs: %v (%+v)", err, auditOut)
	}
}
