---
id: go-sdk
title: Client SDKs (Go, Node.js, Java/Kotlin, Rust) & Demo App
sidebar_label: Multi-Language SDKs
sidebar_position: 5
---

# Official Client SDKs (Go, Node.js/TypeScript, Java/Kotlin, Rust) & Demo Web App

Arkhos ships with four official, **zero-dependency** client SDKs that preserve constant $O(1)$ RAM streaming for uploads, full downloads, and partial `HTTP Range` (`206 Partial Content`) reads:

1. **Go SDK:** `src/pkg/arkhos` (`github.com/zarathon/arkhos/pkg/arkhos`)
2. **Node.js 18+ / TypeScript SDK:** `sdks/node` (`@arkhos/sdk`)
3. **Java 11+ & Kotlin SDK:** `sdks/java-kotlin` (`io.arkhos:arkhos-sdk`)
4. **Rust SDK:** `sdks/rust` (`arkhos-sdk` crate)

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

---

## 4. Node.js 18+ & TypeScript SDK (`sdks/node` — `@arkhos/sdk`)

```javascript
import { Readable } from 'node:stream';
import { ArkhosClient } from '@arkhos/sdk';

const client = new ArkhosClient('http://127.0.0.1:8080', {
  apiKey: process.env.ARKHOS_API_KEY,
});

// 1. Stream-upload in O(1) RAM
const uploaded = await client.uploadStream(
  {
    logicalPath: 'finance/2026/invoice-101.pdf',
    customMetadata: { category: 'invoice', env: 'prod' },
    retainDays: 365,
  },
  Readable.from(['%PDF-1.7 ...'])
);

// 2. Partial HTTP Range stream download (HTTP 206 Partial Content)
const { stream, statusCode } = await client.downloadRangeStream(uploaded.id, 0, 63);
```

---

## 5. Java 11+ & Kotlin SDK (`sdks/java-kotlin` — `io.arkhos:arkhos-sdk`)

```kotlin
import io.arkhos.sdk.ArkhosKotlinDsl.arkhosClient
import io.arkhos.sdk.upload
import io.arkhos.sdk.useDownloadRange
import java.io.ByteArrayInputStream

val client = arkhosClient("http://127.0.0.1:8080") {
    apiKey(System.getenv("ARKHOS_API_KEY"))
}

// 1. Stream-upload InputStream in O(1) RAM
val uploaded = client.upload(
    logicalPath = "legal/2026/msa-contract.pdf",
    bodyStream = ByteArrayInputStream("Confidential MSA".toByteArray()),
    customMetadata = mapOf("category" to "contract"),
    retainDays = 365
)

// 2. Partial byte-range download with automatic resource cleanup
client.useDownloadRange(uploaded.id, 0, 11) { res ->
    println("HTTP ${res.statusCode}: ${String(res.readAllBytes())}")
}
```

---

## 6. Rust SDK (`sdks/rust` — `arkhos-sdk` crate)

```rust
use arkhos_sdk::{ArkhosClient, UploadOptions};
use std::io::{Cursor, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = ArkhosClient::with_api_key("http://127.0.0.1:8080", "ak_live_...")?;

    // 1. Stream-upload any std::io::Read in O(1) RAM (8 KB chunked transfer)
    let opts = UploadOptions::new("audit/2026/ledger.txt")
        .with_metadata("department", "treasury")
        .with_retain_days(365);
    let uploaded = client.upload_stream(&opts, Cursor::new(b"Encrypted ledger payload"))?;

    // 2. Partial HTTP 206 Range read
    let mut range_dl = client.download_range_stream(&uploaded.id, 0, 8)?;
    let mut slice = String::new();
    range_dl.reader.read_to_string(&mut slice)?;
    println!("Decrypted slice: {}", slice);
    Ok(())
}
```
