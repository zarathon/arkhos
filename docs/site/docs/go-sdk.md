---
id: go-sdk
title: Go Client SDK & Demo Web App
sidebar_position: 5
---

# Go Client SDK (`pkg/arkhos`) & Sample Web Application

For Go applications, Arkhos provides an exportable zero-dependency client SDK in `github.com/zarathon/arkhos/pkg/arkhos` that preserves $O(1)$ RAM streaming for uploads, downloads, and byte-range requests.

---

## 1. Installing & Initializing the Go SDK

```go
package main

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/zarathon/arkhos/pkg/arkhos"
)

func main() {
	ctx := context.Background()

	// Initialize with an API Key (or use arkhos.WithBearerToken(jwtToken))
	client, err := arkhos.NewClient(
		"http://127.0.0.1:8080",
		arkhos.WithAPIKey("ak_live_your_client_key"),
	)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Stream-upload a document in O(1) RAM
	payload := strings.NewReader("Confidential Q4 Financial Summary")
	uploaded, err := client.UploadStream(ctx, arkhos.UploadOptions{
		LogicalPath: "finance/2026/q4-summary.txt",
		CustomMetadata: map[string]any{
			"category": "report",
			"author":   "cfo@acme.corp",
		},
		RetainDays: 365,
	}, payload)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Uploaded %s (v%d) -> ID: %s\n", uploaded.LogicalPath, uploaded.Version, uploaded.ID)

	// 2. List documents filtered by folder prefix and JSONB metadata
	list, err := client.ListFiles(ctx, arkhos.ListFilesOptions{
		Prefix:         "finance/2026/",
		MetadataFilter: map[string]string{"category": "report"},
		Limit:          20,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Found %d matching documents\n", len(list.Items))

	// 3. Generate a 5-minute temporary stateless HMAC download link
	share, err := client.PresignDownload(ctx, uploaded.ID, arkhos.PresignDownloadRequest{
		TTLSeconds:  300,
		Disposition: "inline",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Temporary download URL: %s\n", share.DownloadURL)

	// 4. Verify the tenant's hash-chained audit trail
	audit, err := client.GetAuditLogs(ctx, 10, true)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Audit chain valid: %v (%d entries checked)\n",
		audit.Verification.Valid, audit.Verification.EntriesChecked)
}
```

---

## 2. Streaming Downloads & Partial `HTTP Range` Reads in Go

```go
// Full decrypted stream download (caller closes rc)
rc, headers, err := client.DownloadStream(ctx, fileID)
if err != nil {
	log.Fatal(err)
}
defer rc.Close()
// Stream directly to an http.ResponseWriter or os.File in O(1) RAM:
// io.Copy(dst, rc)

// Partial byte-range download (HTTP 206 Partial Content)
rangeRC, rangeHeaders, err := client.DownloadRange(ctx, fileID, 0, 1023)
if err != nil {
	log.Fatal(err)
}
defer rangeRC.Close()
fmt.Println("Content-Range:", rangeHeaders.Get("Content-Range"))
```

---

## 3. Running the Reference Web Client Application (`arkhos-demo`)

The repository includes a complete reference web application (`src/cmd/arkhos-demo` and `src/internal/demoapp`) built on top of `pkg/arkhos` and `LOCAL_DISK`:

- **Auto-Bootstrap:** On startup, if `ARKHOS_API_KEY` is not set, `arkhos-demo` automatically calls `POST /v1/admin/clients` (`LOCAL_DISK`, `ensure_bucket: true`) and `POST /v1/admin/clients/{id}/api-keys`.
- **Register & Encrypt New Document (`GET /documents/new` & `POST /documents`):** Streams browser multipart uploads directly into `sdk.UploadStream` via `r.MultipartReader()` in $O(1)$ RAM.
- **List, Filter, Share & Shred (`GET /`):** Lists documents in the Big Bucket, filters by folder prefix and `metadata.category`, toggles immutable version history (`v1, v2...`), generates 5-minute `HMAC-SHA256` share links, triggers Crypto-Shredding, and displays live verification of the Hash-Chained Audit Trail.

```bash
# Build and run the sample web client application on port 3000
cd src
go build -o ../dist/arkhos-demo ./cmd/arkhos-demo
cd ..

export ARKHOS_SERVER_URL="http://127.0.0.1:8080"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"
export DEMO_PORT=3000

./dist/arkhos-demo
# Open http://127.0.0.1:3000 in your browser
```
