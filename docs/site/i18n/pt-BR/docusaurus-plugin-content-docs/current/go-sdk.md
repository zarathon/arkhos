---
id: go-sdk
title: SDK Cliente em Go & App Web Demo
sidebar_label: SDK Go & App Demo
sidebar_position: 5
---

# SDK Cliente em Go (`pkg/arkhos`) & Aplicação Web de Exemplo

Para aplicações escritas em Go, o Arkhos disponibiliza um SDK cliente oficial sem dependências externas em `github.com/zarathon/arkhos/pkg/arkhos`, preservando o streaming em memória constante ($O(1)$ RAM) para uploads, downloads e leituras parciais via `HTTP Range`.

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
