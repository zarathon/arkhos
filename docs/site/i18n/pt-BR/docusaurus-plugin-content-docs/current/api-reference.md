---
id: api-reference
title: Referência da API REST & Exemplos
sidebar_label: Referência da API & Exemplos
sidebar_position: 4
---

# Referência da API REST do Cliente & Exemplos

Todos os endpoints de clientes utilizam o prefixo `/v1` e aceitam autenticação via `X-API-Key: <api_key>` ou `Authorization: Bearer <jwt>`.

---

## 1. Upload & Criptografia em Stream (`POST /v1/files/upload`)

Recebe um arquivo via `multipart/form-data` e o criptografa em stream com consumo constante de memória (`O(1)` RAM) usando `AES-256-GCM`.

:::tip Ordem dos Campos Multipart para Streaming em O(1) RAM
Envie sempre os campos de metadados (`logical_path`, `custom_metadata`, `retain_days`, `expires_in_days`) **antes** do campo binário `file` na requisição `multipart/form-data`, permitindo que o Arkhos processe o stream do arquivo imediatamente sem bufferizar em memória.
:::

### Requisição (`cURL`)

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/files/upload" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -F "logical_path=finance/2026/q4-audit-report.pdf" \
  -F 'custom_metadata={"category":"invoice","author":"cfo@acme.corp"}' \
  -F "retain_days=365" \
  -F "file=@./q4-audit-report.pdf"
```

### Resposta (`201 Created`)

```json
{
  "id": "01a2228e-13ac-76d9-bd11-3c1779edf8b9",
  "client_id": "01a2228d-1613-7278-9c5a-b889d838662b",
  "logical_path": "finance/2026/q4-audit-report.pdf",
  "version": 1,
  "is_latest": true,
  "original_filename": "q4-audit-report.pdf",
  "mime_type": "application/pdf",
  "size_plaintext_bytes": 123,
  "size_encrypted_bytes": 139,
  "sha256_plaintext": "de8d44bedb90951c4c57e3a4202960e5c828416337b59a7a42c5742c1a036c6e",
  "upload_mode": "STREAM_ENVELOPE",
  "status": "AVAILABLE",
  "custom_metadata": {
    "author": "cfo@acme.corp",
    "category": "invoice"
  },
  "retain_until": "2027-11-28T14:27:47Z",
  "created_at": "2026-11-28T14:27:46Z"
}
```

---

## 2. Listar e Filtrar Arquivos (`GET /v1/files`)

Lista documentos do Big Bucket do cliente com suporte a filtro por prefixo de pasta, filtro por metadados JSONB (`metadata.<chave>=<valor>`), histórico de versões e paginação por cursor.

### Parâmetros de Query

| Parâmetro | Tipo | Descrição |
| :--- | :--- | :--- |
| `prefix` | `string` | Filtra pelo prefixo do `logical_path` (ex: `finance/2026/`). |
| `include_versions` | `boolean` | Quando `true`, retorna todas as versões (`v1, v2...`). Padrão: `false` (apenas `is_latest = true`). |
| `metadata.<chave>` | `string` | Filtra por qualquer chave JSONB dentro de `custom_metadata` (ex: `metadata.category=invoice`). |
| `limit` | `int` | Quantidade máxima de itens por página (`1..100`, padrão `50`). |
| `cursor` | `string` | Cursor opaco de paginação retornado em `next_cursor`. |

### Requisição (`cURL`)

```bash
curl -sS "http://127.0.0.1:8080/v1/files?prefix=finance/2026/&metadata.category=invoice&include_versions=true&limit=20" \
  -H "X-API-Key: ${ARKHOS_API_KEY}"
```

### Resposta (`200 OK`)

```json
{
  "items": [
    {
      "id": "01a2228e-19a9-7a44-94c9-27e9a35c563c",
      "client_id": "01a2228d-1613-7278-9c5a-b889d838662b",
      "logical_path": "finance/2026/q4-audit-report.pdf",
      "version": 2,
      "is_latest": true,
      "original_filename": "q4-audit-report.pdf",
      "mime_type": "application/pdf",
      "size_plaintext_bytes": 145,
      "size_encrypted_bytes": 161,
      "sha256_plaintext": "7fdea68f5dc3cc0e3d03f8c264927a92140119a92a54b2f45c6782d88e2524a1",
      "upload_mode": "STREAM_ENVELOPE",
      "status": "AVAILABLE",
      "custom_metadata": {
        "author": "cfo@acme.corp",
        "category": "invoice"
      },
      "created_at": "2026-11-28T14:27:47Z"
    }
  ],
  "next_cursor": ""
}
```

---

## 3. Consultar Metadados de um Arquivo (`GET /v1/files/{id}`)

Retorna os metadados completos de uma versão específica pelo seu UUIDv7. Também aciona a **Verificação Lazy** caso o arquivo estivesse em `PENDING_UPLOAD` com prazo `upload_expires_at` vencido.

```bash
curl -sS "http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c" \
  -H "X-API-Key: ${ARKHOS_API_KEY}"
```

---

## 4. Download Descriptografado & `HTTP Range` (`GET /v1/files/{id}/content`)

Faz o streaming do arquivo descriptografado (`200 OK`) ou descriptografa apenas a fatia de bytes solicitada (`206 Partial Content` quando enviado o cabeçalho `Range: bytes=start-end`).

```bash
# Download completo descriptografado em stream
curl -sS "http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/content" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -o q4-audit-report.pdf

# Download parcial de intervalo de bytes (HTTP 206 Partial Content)
curl -i "http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/content" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Range: bytes=0-63"
```

---

## 5. Gerar Link Temporário de Download (`POST /v1/files/{id}/presign-download`)

Gera uma URL temporária de download (token `HMAC-SHA256` stateless para arquivos `STREAM_ENVELOPE` ou URL `GET` pré-assinada nativa da cloud para arquivos `PRESIGNED_CLOUD`).

### Requisição (`cURL`)

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/presign-download" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "ttl_seconds": 300,
    "disposition": "inline"
  }'
```

### Resposta (`200 OK`)

```json
{
  "file_id": "01a2228e-19a9-7a44-94c9-27e9a35c563c",
  "download_url": "/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/download?token=eyJmaWxlX2lkI...",
  "expires_at": "2026-11-28T14:32:49Z"
}
```

---

## 6. Pré-Assinar Upload Direto na Cloud (`POST /v1/files/presign-upload`) & Confirmar (`POST /v1/files/{id}/confirm`)

### Passo A: Solicitar Slot de Upload Pré-Assinado

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/files/presign-upload" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "logical_path": "backups/2026-11/db-snapshot.tar.zst",
    "content_type": "application/zstd",
    "max_size_bytes": 104857600,
    "ttl_seconds": 900,
    "custom_metadata": {"env": "production"}
  }'
```

### Resposta (`201 Created`)

```json
{
  "file_id": "01a22300-44b1-7c10-8a11-90123456789a",
  "logical_path": "backups/2026-11/db-snapshot.tar.zst",
  "version": 1,
  "status": "PENDING_UPLOAD",
  "method": "PUT",
  "upload_url": "https://...",
  "required_headers": {
    "Content-Type": "application/zstd"
  },
  "max_size_bytes": 104857600,
  "upload_expires_at": "2026-11-28T14:45:00Z"
}
```

### Passo B: Confirmar Upload Concluído

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/files/01a22300-44b1-7c10-8a11-90123456789a/confirm" \
  -H "X-API-Key: ${ARKHOS_API_KEY}"
```

---

## 7. Soft Delete & Crypto-Shredding (`DELETE /v1/files/{id}`)

- `?shred=false` (padrão): Exclusão lógica (`status = DELETED`).
- `?shred=true`: **Crypto-Shredding** — sobrescreve `encrypted_dek` e `nonce_prefix` com `NULL`, define `status = SHREDDED` e remove o arquivo físico criptografado do bucket/disco.
- Se o arquivo possuir bloqueio **WORM ativo** (`retain_until > NOW()`), o Arkhos rejeita ambas as operações com **`HTTP 423 Locked` (`WORM_LOCKED`)**.

```bash
curl -sS -X DELETE "http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c?shred=true" \
  -H "X-API-Key: ${ARKHOS_API_KEY}"
```

---

## 8. Consultar e Verificar a Trilha de Auditoria Encadeada (`GET /v1/audit-logs`)

Retorna os eventos imutáveis de auditoria do cliente e valida criptograficamente a cadeia de hashes `SHA-256` (`verify=true`).

```bash
curl -sS "http://127.0.0.1:8080/v1/audit-logs?limit=10&verify=true" \
  -H "X-API-Key: ${ARKHOS_API_KEY}"
```

### Resposta (`200 OK`)

```json
{
  "items": [
    {
      "id": 8,
      "chain_key": "01a2228d-1613-7278-9c5a-b889d838662b",
      "seq_num": 8,
      "client_id": "01a2228d-1613-7278-9c5a-b889d838662b",
      "actor": "apikey:01a2228d-162f-7ab2-8988-21f53128dbc5",
      "action": "FILE_SHREDDED",
      "resource_type": "FILE",
      "resource_id": "01a2228e-19a9-7a44-94c9-27e9a35c563c",
      "prev_hash": "61e5d2ff31a1e39983...",
      "entry_hash": "a576ad45ebca3bf8a1...",
      "created_at": "2026-11-28T14:27:51Z"
    }
  ],
  "verification": {
    "chain_key": "01a2228d-1613-7278-9c5a-b889d838662b",
    "valid": true,
    "entries_checked": 8
  }
}
```
