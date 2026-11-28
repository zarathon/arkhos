---
id: go-sdk
title: SDKs Clientes (Go, Node.js, Java/Kotlin, Rust) & App Demo
sidebar_label: SDKs Multi-Linguagem
sidebar_position: 5
---

# SDKs Clientes Oficiais (Go, Node.js/TypeScript, Java/Kotlin, Rust) & Aplicação Web de Exemplo

O Arkhos disponibiliza quatro SDKs clientes oficiais **sem dependências externas** que preservam o streaming em memória constante ($O(1)$ RAM) para uploads, downloads completos e leituras parciais via `HTTP Range` (`206 Partial Content`):

1. **SDK Go:** `src/pkg/arkhos` (`github.com/zarathon/arkhos/pkg/arkhos`)
2. **SDK Node.js 18+ / TypeScript:** `sdks/node` (`@arkhos/sdk`)
3. **SDK Java 11+ & Kotlin:** `sdks/java-kotlin` (`io.arkhos:arkhos-sdk`)
4. **SDK Rust:** `sdks/rust` (`arkhos-sdk` crate)

---

## 1. Inicializando e Utilizando o SDK em Go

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

	// Inicialize com uma API Key (ou use arkhos.WithBearerToken(jwtToken))
	client, err := arkhos.NewClient(
		"http://127.0.0.1:8080",
		arkhos.WithAPIKey("ak_live_sua_chave_de_cliente"),
	)
	if err != nil {
		log.Fatal(err)
	}

	// 1. Upload em stream com consumo constante O(1) de RAM
	payload := strings.NewReader("Resumo Financeiro Confidencial Q4")
	uploaded, err := client.UploadStream(ctx, arkhos.UploadOptions{
		LogicalPath: "financeiro/2026/resumo-q4.txt",
		CustomMetadata: map[string]any{
			"category": "report",
			"author":   "cfo@acme.corp",
		},
		RetainDays: 365,
	}, payload)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Enviado %s (v%d) -> ID: %s\n", uploaded.LogicalPath, uploaded.Version, uploaded.ID)

	// 2. Listagem filtrando por prefixo de pasta e metadado JSONB
	list, err := client.ListFiles(ctx, arkhos.ListFilesOptions{
		Prefix:         "financeiro/2026/",
		MetadataFilter: map[string]string{"category": "report"},
		Limit:          20,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Encontrados %d documentos\n", len(list.Items))

	// 3. Geração de link temporário stateless HMAC-SHA256 de 5 minutos
	share, err := client.PresignDownload(ctx, uploaded.ID, arkhos.PresignDownloadRequest{
		TTLSeconds:  300,
		Disposition: "inline",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("URL temporária de download: %s\n", share.DownloadURL)

	// 4. Verificação da trilha de auditoria encadeada por hash
	audit, err := client.GetAuditLogs(ctx, 10, true)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Cadeia de auditoria íntegra: %v (%d eventos verificados)\n",
		audit.Verification.Valid, audit.Verification.EntriesChecked)
}
```

---

## 2. Download em Stream & Leituras Parciais (`HTTP Range`) em Go

```go
// Download completo descriptografado em stream (o chamador fecha rc)
rc, headers, err := client.DownloadStream(ctx, fileID)
if err != nil {
	log.Fatal(err)
}
defer rc.Close()
// Copie diretamente para um http.ResponseWriter ou os.File em O(1) RAM:
// io.Copy(dst, rc)

// Download parcial de intervalo de bytes (HTTP 206 Partial Content)
rangeRC, rangeHeaders, err := client.DownloadRange(ctx, fileID, 0, 1023)
if err != nil {
	log.Fatal(err)
}
defer rangeRC.Close()
fmt.Println("Content-Range:", rangeHeaders.Get("Content-Range"))
```

---

## 3. Executando a Aplicação Web Cliente de Referência (`arkhos-demo`)

O repositório inclui uma aplicação web cliente completa (`src/cmd/arkhos-demo` e `src/internal/demoapp`) construída sobre o SDK `pkg/arkhos` utilizando armazenamento em disco local (`LOCAL_DISK`):

- **Auto-Bootstrap:** Ao iniciar sem `ARKHOS_API_KEY`, o `arkhos-demo` chama automaticamente `POST /v1/admin/clients` (`LOCAL_DISK`, `ensure_bucket: true`) e `POST /v1/admin/clients/{id}/api-keys`.
- **Cadastro e Criptografia de Novos Documentos (`GET /documents/new` & `POST /documents`):** Faz streaming do upload multipart do navegador diretamente para `sdk.UploadStream` via `r.MultipartReader()` em $O(1)$ RAM.
- **Listagem, Filtros, Compartilhamento e Shredding (`GET /`):** Lista documentos do Big Bucket, filtra por prefixo de pasta e `metadata.category`, alterna histórico de versões imutáveis (`v1, v2...`), gera links `HMAC-SHA256` de 5 minutos, executa *Crypto-Shredding* e exibe a verificação ao vivo da trilha de auditoria.

```bash
# Compile e execute a aplicação web cliente na porta 3000
cd src
go build -o ../dist/arkhos-demo ./cmd/arkhos-demo
cd ..

export ARKHOS_SERVER_URL="http://127.0.0.1:8080"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"
export DEMO_PORT=3000

./dist/arkhos-demo
# Acesse http://127.0.0.1:3000 no seu navegador
```

---

## 4. SDK Node.js 18+ & TypeScript (`sdks/node` — `@arkhos/sdk`)

```javascript
import { Readable } from 'node:stream';
import { ArkhosClient } from '@arkhos/sdk';

const client = new ArkhosClient('http://127.0.0.1:8080', {
  apiKey: process.env.ARKHOS_API_KEY,
});

// 1. Upload em stream com consumo constante O(1) de RAM
const uploaded = await client.uploadStream(
  {
    logicalPath: 'financeiro/2026/nf-101.pdf',
    customMetadata: { category: 'invoice', env: 'prod' },
    retainDays: 365,
  },
  Readable.from(['%PDF-1.7 ...'])
);

// 2. Download parcial via HTTP Range (HTTP 206 Partial Content)
const { stream, statusCode } = await client.downloadRangeStream(uploaded.id, 0, 63);
```

---

## 5. SDK Java 11+ & Kotlin (`sdks/java-kotlin` — `io.arkhos:arkhos-sdk`)

```kotlin
import io.arkhos.sdk.ArkhosKotlinDsl.arkhosClient
import io.arkhos.sdk.upload
import io.arkhos.sdk.useDownloadRange
import java.io.ByteArrayInputStream

val client = arkhosClient("http://127.0.0.1:8080") {
    apiKey(System.getenv("ARKHOS_API_KEY"))
}

// 1. Upload de InputStream em O(1) RAM
val uploaded = client.upload(
    logicalPath = "juridico/2026/contrato-msa.pdf",
    bodyStream = ByteArrayInputStream("Contrato Confidencial".toByteArray()),
    customMetadata = mapOf("category" to "contract"),
    retainDays = 365
)

// 2. Leitura parcial de bytes (HTTP 206) com fechamento automático do stream
client.useDownloadRange(uploaded.id, 0, 8) { res ->
    println("HTTP ${res.statusCode}: ${String(res.readAllBytes())}")
}
```

---

## 6. SDK Rust (`sdks/rust` — `arkhos-sdk` crate)

```rust
use arkhos_sdk::{ArkhosClient, UploadOptions};
use std::io::{Cursor, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = ArkhosClient::with_api_key("http://127.0.0.1:8080", "ak_live_...")?;

    // 1. Upload em stream de qualquer std::io::Read em O(1) RAM (blocos de 8 KB)
    let opts = UploadOptions::new("auditoria/2026/razao.txt")
        .with_metadata("department", "tesouraria")
        .with_retain_days(365);
    let uploaded = client.upload_stream(&opts, Cursor::new(b"Payload criptografado"))?;

    // 2. Leitura parcial HTTP 206 Range
    let mut range_dl = client.download_range_stream(&uploaded.id, 0, 6)?;
    let mut slice = String::new();
    range_dl.reader.read_to_string(&mut slice)?;
    println!("Fatia descriptografada: {}", slice);
    Ok(())
}
```
