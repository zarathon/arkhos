# Product Requirements Document (PRD): Arkhos (`arkhos`)

| Metadado | Detalhe |
| :--- | :--- |
| **Nome do Projeto** | `arkhos` (**Arkhos**) |
| **Versão do Documento** | `2.0.0` |
| **Status** | Especificação Consolidada (Pronto para Implementação) |
| **Stack Principal** | Go (Golang), PostgreSQL, Multi-Cloud Object Storage (AWS S3, GCP Cloud Storage, Azure Blob Storage, Local Disk) |
| **Tipo de Sistema** | Microserviço Open-Source Multi-Cliente de Segurança, Envelope Encryption e Abstração Multi-Cloud de Arquivos |

---

## 1. Visão Geral e Objetivo do Produto

O **Arkhos** (`arkhos`) é um microserviço backend open-source desenvolvido em **Go (Golang)** projetado para centralizar, proteger e abstrair a camada de armazenamento de arquivos para aplicações e serviços consumidores.

O sistema opera com um modelo **Dinâmico por Cliente (Tenant/Application Client)**:
- Cada **Cliente** cadastrado no **Arkhos** é associado a **um Big Bucket (ou Container)** exclusivo em seu provedor de nuvem definido (**AWS S3**, **Google Cloud Storage**, **Azure Blob Storage** ou **Local Disk**).
- Dentro desse Big Bucket, o cliente tem total liberdade para organizar seus arquivos usando **divisões lógicas livres** (`logical_path`, pastas/prefixos dinâmicos, contextos ou departamentos) sem precisar provisionar novos recursos físicos na nuvem a cada nova necessidade.
- O serviço oferece dois modos claros e distintos de operação (`upload_mode`):
  1. **`STREAM_ENVELOPE` (Server-Side Envelope Encryption via Stream):** O arquivo passa em stream ($O(1)$ RAM) pelo Arkhos (`POST /v1/files/upload`), tem `SHA-256` e *Magic Bytes* validados on-the-fly, é criptografado em chunks enumerados de `4 MB` (`AES-256-GCM`) com uma `DEK` única por arquivo (envelopada pela `KEK` do cliente) e salvo no Big Bucket.
  2. **`PRESIGNED_CLOUD` (Upload/Download Direto via URL Assinada da Cloud):** O Arkhos gera URLs temporárias assinadas nativamente na AWS, GCP ou Azure (`POST /v1/files/presign-upload`). O cliente envia o binário direto para a Cloud (utilizando a criptografia server-side nativa da Cloud, sem Envelope Encryption do Arkhos), com validação estrita de submissão no prazo via **Callback Síncrono (`POST /confirm`)** e **Worker de Reconciliação + Lazy Check**.

---

## 2. Análise Comparativa (Delta de Funcionalidades): AWS S3 vs. Google Cloud Storage vs. Azure Blob Storage

As 3 grandes clouds suportam nativamente upload e download por URL assinada, porém possuem mecânicas, limites e headers obrigatórios diferentes que a interface `storage.Provider` do Arkhos equaliza.

### 2.1. Matriz Comparativa (O "Delta" entre as 3 Clouds)

| Funcionalidade / Critério | AWS S3 (`aws-sdk-go-v2`) | Google Cloud Storage (`cloud.google.com/go/storage`) | Azure Blob Storage (`azblob`) | Como o Arkhos Equaliza (Abstração) |
| :--- | :--- | :--- | :--- | :--- |
| **Nome do Conceito de URL Assinada** | **Presigned URL** (SigV4) | **Signed URL** (V4 Signing) | **SAS Token / SAS URL** (*Shared Access Signature* - Service/User Delegation SAS) | Interface única `GeneratePresignedUpload()` retornando `URL`, `HTTP Method` (`PUT`) e `RequiredHeaders`. |
| **Nome do "Big Bucket"** | Bucket | Bucket | Container (dentro de uma *Storage Account*) | Mapeado na tabela `clients` como `bucket_name`. |
| **Trava de Tamanho Exato / Máximo no Upload (`PUT`)** | No `PUT` assinado simples, assina-se o header `Content-Length` exato. | Suporta assinar o header `Content-Length` exato ou header `x-goog-content-length-range: min,max` direto na Signed URL V4. | O SAS Token de `PUT` não trava o `Content-Length` máximo criptograficamente na URL, exigindo validação pós-upload via `GetProperties`. | O Arkhos assina `Content-Length` + `Content-Type` quando suportado e faz validação estrita via `Stat/Head/GetProperties` antes de selar o arquivo (`SEALED`). |
| **Trava de Checksum / Hash Nativo na URL** | Suporta assinar `x-amz-checksum-sha256`. | Suporta assinar `Content-MD5` ou validar `CRC32C` / `MD5`. | Suporta header `Content-MD5` ou `x-ms-content-crc64` validado pelo Azure no `PUT`. | O Arkhos valida `size_bytes`, `ETag` e metadados no callback de confirmação (`/confirm`) e no Worker de Reconciliação. |
| **Revogação Antes do Prazo Expirar** | Só revoga se invalidar a credencial IAM/STS que gerou a URL. | Só revoga se invalidar a chave da Service Account / Token IAM. | Suporta **Stored Access Policy** ou revogação de *User Delegation Key*. | Uso de **TTL curto** por padrão (ex: `5 a 15 minutos`) em todas as 3 clouds. |
| **Headers Obrigatórios Específicos no Cliente** | Apenas os headers assinados (ex: `Content-Type`). | Apenas os headers assinados (ex: `Content-Type`). | **ATENÇÃO (Delta Crítico):** O Azure exige obrigatoriamente o header `x-ms-blob-type: BlockBlob` na requisição `PUT` do cliente. | O endpoint `presign-upload` do Arkhos sempre retorna um mapa `required_headers`. Para o Azure, inclui `"x-ms-blob-type": "BlockBlob"`. |
| **Criptografia Nativa da Cloud (`PRESIGNED_CLOUD`)** | `SSE-S3` (padrão) ou `SSE-KMS`. | Google-managed key (padrão) ou `CMEK`. | Microsoft-managed key (padrão) ou *Encryption Scope*. | Transparente no bucket do cliente para arquivos `PRESIGNED_CLOUD`. |

---

### 2.2. Validação de Upload Submetido no Prazo (Callback & Reconciliação)

Quando o Arkhos gera uma URL assinada nativa da AWS, GCP ou Azure (modo `PRESIGNED_CLOUD`), o upload ocorre direto entre o cliente e a Cloud.

No **MVP**, a validação de prazo e integridade opera com **Dupla Garantia Síncrona + Assíncrona (Sem dependência de infraestrutura de eventos externos como SNS/PubSub/EventGrid)**:

```mermaid
sequenceDiagram
    participant Client as Aplicação / Frontend
    participant Arkhos as Arkhos API (Go)
    participant DB as PostgreSQL
    participant Cloud as AWS S3 / GCP GCS / Azure Blob
    participant Worker as Reconciler Worker (Go)

    Note over Client,Arkhos: 1. Solicitação de Upload Assinado (PRESIGNED_CLOUD)
    Client->>Arkhos: POST /v1/files/presign-upload (logical_path, size_bytes, content_type, ttl_seconds: 600)
    Arkhos->>DB: Cria registro status=PENDING_UPLOAD (upload_expires_at = NOW + 600s)
    Arkhos->>Cloud: Gera URL Assinada (PUT) com expiração de 600s
    Arkhos-->>Client: Retorna file_id (UUIDv7), upload_url, required_headers, expires_at

    Note over Client,Cloud: 2. Upload Direto na Cloud (Dentro da janela de TTL)
    Client->>Cloud: HTTP PUT upload_url + required_headers
    Cloud-->>Client: 200 OK / 201 Created (ETag)

    Note over Client,Cloud: 3. Validação e Confirmação
    alt Caminho A: Callback Explícito da Aplicação (Síncrono - Fluxo Principal)
        Client->>Arkhos: POST /v1/files/{file_id}/confirm
        Arkhos->>Cloud: Stat / HeadObject / GetProperties
        alt Objeto válido e dentro da política (size_bytes exato e prazo válido)
            Arkhos->>DB: Atualiza status=SEALED, sealed_at=NOW(), grava Audit Log
            Arkhos-->>Client: 200 OK (Arquivo Validado e Selado)
        else Objeto viola size_bytes ou política
            Arkhos->>Cloud: DeleteObject (Remove objeto inválido imediatamente)
            Arkhos->>DB: Atualiza status=CORRUPTED, grava Audit Log
            Arkhos-->>Client: 422 Unprocessable Entity
        end
    else Caminho B: Prazo Expirou sem Callback (Worker de Reconciliação + Lazy Check no GET)
        Worker->>DB: Busca arquivos com status=PENDING_UPLOAD e upload_expires_at < NOW()
        Worker->>Cloud: Stat / HeadObject / GetProperties
        alt Objeto foi enviado dentro do prazo (LastModified <= upload_expires_at) e size_bytes bate
            Worker->>DB: Recupera e marca como status=SEALED, sealed_at=NOW(), grava Audit Log
        else Objeto NÃO existe ou violou tamanho/prazo
            Worker->>Cloud: DeleteObject (Limpa objeto órfão/inválido se existir)
            Worker->>DB: Marca como status=EXPIRED, grava Audit Log
        end
    end
```

> [!NOTE]
> **Roadmap Pós-MVP (Fase Futura):** A ingestão de webhooks nativos de eventos das clouds (`AWS SNS/EventBridge`, `GCP Pub/Sub`, `Azure EventGrid` em `/v1/webhooks/cloud/{provider}`) e o disparo de webhooks de saída (`callback_webhook_url`) ficam reservados para evolução futura pós-MVP, mantendo o core do MVP enxuto e 100% autocontido.

---

## 3. Especificação Criptográfica: Chunked Envelope Encryption & KMS

### 3.1. Layout Binário do Chunked AEAD (`AES-256-GCM`)
Todo arquivo enviado via **`STREAM_ENVELOPE`** (`POST /v1/files/upload`) é processado em stream ($O(1)$ RAM) com as seguintes invariantes:

1. **Sem Header Binário no Objeto do Bucket:** O objeto salvo no Cloud Storage contém estritamente a sequência contígua de chunks criptografados. Todos os parâmetros criptográficos (`encrypted_dek`, `chunk_size_bytes`, `nonce_prefix`) residem apenas no PostgreSQL.
2. **Tamanho do Chunk:** Padrão de **`4 MB` (`4194304 bytes`)** de texto claro por chunk.
   - Cada chunk criptografado ocupa `len(plaintext_chunk) + 16 bytes` (GCM Auth Tag de 128 bits), totalizando `4194320 bytes` para chunks cheios.
3. **Chave do Arquivo (`DEK`):** 32 bytes (256 bits) gerados via `crypto/rand` exclusivamente para cada versão de arquivo.
4. **Estrutura Determinística do Nonce (12 bytes por Chunk):**
   - `Bytes 0..6 (7 bytes)`: `nonce_prefix` aleatório gerado via `crypto/rand` por arquivo (salvo na coluna `files.nonce_prefix`).
   - `Bytes 7..10 (4 bytes)`: `chunk_index` como `uint32` em **Big-Endian** (`0, 1, 2, ...`).
   - `Byte 11 (1 byte)`: `final_flag` (`0x00` para chunk intermediário; `0x01` obrigatoriamente no último chunk do arquivo).
5. **Estrutura Exata do AAD (*Additional Authenticated Data* — 21 bytes):**
   - Vincula criptograficamente cada chunk ao arquivo, à sua posição e ao marcador de fim de stream (impedindo ataques de truncamento, reordenação ou substituição de chunks entre arquivos):
   ```text
   AAD (21 bytes) = file_id (16 bytes raw UUIDv7) || chunk_index (4 bytes uint32 Big-Endian) || final_flag (1 byte: 0x00 ou 0x01)
   ```
6. **Cálculo Matemático para `HTTP Range Requests` (`Range: bytes=start-end`):**
   - Dado `chunk_Plain = 4194304` e `chunk_Cipher = 4194320`:
   - `first_chunk = start / chunk_Plain`
   - `last_chunk = end / chunk_Plain`
   - O Arkhos solicita ao Cloud Storage apenas o intervalo `cipher_start = first_chunk * chunk_Cipher` até `cipher_end = ((last_chunk + 1) * chunk_Cipher) - 1` (ajustado ao `size_stored_bytes`), descriptografa apenas os chunks `first_chunk..last_chunk` em stream, recorta os bytes exatos e retorna `206 Partial Content`.
7. **Higiene de Memória:** Ao término de cada operação de upload ou download, os slices `plaintextDEK` e `plaintextKEK` devem ser zerados (`clear(buf)` / loop `buf[i] = 0`).

### 3.2. Interface Híbrida de KMS (`KMSProvider`)

```go
package kms

import "context"

type ProviderType string

const (
    ProviderInternalMasterKey ProviderType = "INTERNAL_MASTER_KEY" // Padrão Dia 1
    ProviderAWSKMS            ProviderType = "AWS_KMS"
    ProviderGCPKMS            ProviderType = "GCP_KMS"
    ProviderAzureKeyVault     ProviderType = "AZURE_KEYVAULT"
)

type KMSProvider interface {
    Provider() ProviderType
    WrapKEK(ctx context.Context, keyRef string, plaintextKEK []byte, aad []byte) (encryptedKEK []byte, err error)
    UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK []byte, aad []byte) (plaintextKEK []byte, err error)
}
```

- **Implementação `INTERNAL_MASTER_KEY`:**
  1. Deriva uma chave de wrapping via `HKDF-SHA256` a partir da variável de ambiente `ARKHOS_MASTER_KEY` (32 bytes, codificados em hex ou base64) usando os 16 bytes do `client_id` como *salt/info*.
  2. Criptografa a `KEK` do cliente (ou as credenciais `cloud_credentials_enc`) com `AES-256-GCM` passando `client_id` (16 bytes UUIDv7) como `AAD`.
  3. Suporta versionamento de chave raiz (`v1`, `v2`) via `kms_key_ref` e cache em memória com TTL configurável.

---

## 4. Multi-Tenancy ("Big Bucket"), Versionamento e Autenticação

### 4.1. O Conceito "Um Big Bucket por Cliente + Divisão Livre" e Versionamento Imutável
1. **Cadastro do Cliente e Provisionamento do Big Bucket:**
   - Cada cliente possui um `cloud_provider` (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, `LOCAL_DISK`) e um `bucket_name`.
   - O cadastro aceita credenciais dedicadas por cliente (`cloud_credentials`, que são criptografadas com `AES-256-GCM` via `INTERNAL_MASTER_KEY` e salvas em `cloud_credentials_enc`, suportando inclusive `endpoint_url` customizada para MinIO/Cloudflare R2/Azurite/fake-gcs-server) ou `NULL` para usar as credenciais padrão do ambiente/cluster.
   - Se a flag `ensure_bucket: true` for enviada no cadastro do cliente, o Arkhos verifica/cria o bucket ou container automaticamente na Cloud via SDK.
2. **Mapeamento de `logical_path` para `storage_object_key` e Versionamento:**
   - O cliente informa qualquer caminho lógico válido (ex: `financeiro/2026/11/nf-123.pdf`).
   - O Arkhos sanitiza o `logical_path` (rejeitando `..`, barras iniciais/duplicadas, caminhos vazios ou caracteres de controle).
   - **Formato no Bucket:** `storage_object_key = "<logical_dir>/<file_id>_<sanitized_filename>"` (ou `"<file_id>_<sanitized_filename>"` se estiver na raiz).
   - **Histórico Imutável de Versões:** Enviar um novo arquivo para um `logical_path` já existente para o mesmo `client_id` **não sobrescreve** o objeto anterior. O Arkhos cria um novo registro com um novo `file_id` (`UUIDv7`) e incrementa `version = MAX(version) + 1` para aquele `(client_id, logical_path)`.
   - Na listagem `GET /v1/files?prefix=...`, o comportamento padrão retorna apenas a **última versão ativa (`SEALED`)** de cada `logical_path`. Passar `?include_versions=true` retorna todas as versões históricas.

### 4.2. Precedência de Políticas por Pasta (`client_path_policies`)
- Um cliente pode cadastrar políticas para prefixos específicos dentro do seu Big Bucket (ex: `financeiro/` e `financeiro/contratos-criticos/`).
- **Regra de Precedência:** **Longest-Prefix Match** (a política cujo `path_prefix` normalizado for o prefixo mais longo/específico que casa com o `logical_path` do arquivo vence). Caso nenhuma política case, aplicam-se os padrões da tabela `clients`.

### 4.3. Autenticação Dual de Clientes (API Key + JWT) e Autenticação Admin
1. **Rotas Administrativas (`/v1/admin/*`) e CLI `arkhosctl`:**
   - Protegidas por um **Admin Token estático de bootstrap** configurado via variável de ambiente `ARKHOS_ADMIN_TOKEN` (enviado via `Authorization: Bearer <ARKHOS_ADMIN_TOKEN>` e validado com `subtle.ConstantTimeCompare`).
   - O binário CLI `arkhosctl` consome a API Admin (ou opera direto no banco para bootstrap/manutenção) para provisionar clientes, emitir API Keys e configurar path policies.
2. **Rotas de Dados (`/v1/files/*` e `/v1/audit-logs`):**
   - **API Key:** Header `Authorization: ApiKey ak_live_<slug>_<random>` (ou `Bearer ak_live_...`). Validada por hash `SHA-256` na tabela `client_api_keys`, verificando `scopes`, `allowed_path_prefixes` e `expires_at`/`revoked_at`.
   - **JWT:** Header `Authorization: Bearer <jwt>`. Validado contra o `jwt_config` do cliente (`issuer`, `audience`, `jwks_uri` ou `hmac_secret_enc`).

---

## 5. Modelo de Dados Consolidado (PostgreSQL)

> [!IMPORTANT]
> **Padrão Único de Identificadores:** Todas as chaves primárias (`id`) e chaves estrangeiras utilizam **`UUIDv7`** armazenado no tipo nativo `UUID` (16 bytes) do PostgreSQL, garantindo ordenação temporal nativa (índice B-Tree sem fragmentação) e representação de 16 bytes exatos para o `AAD` criptográfico.

### 5.1. Tabela `clients`
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` do cliente. |
| `slug` | `VARCHAR(64)` (UNIQUE) | Identificador legível (ex: `acme-corp`). |
| `name` | `VARCHAR(255)` | Nome do cliente / aplicação. |
| `status` | `VARCHAR(32)` | `ACTIVE`, `SUSPENDED`, `REVOKED`. |
| `cloud_provider` | `VARCHAR(32)` | `AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, `LOCAL_DISK`. |
| `bucket_name` | `VARCHAR(255)` | Nome do **Big Bucket** (ou Container no Azure) exclusivo deste cliente. |
| `cloud_region` | `VARCHAR(64)` | Região do bucket (ex: `sa-east-1`, `us-east1`, `brazilsouth`). |
| `cloud_credentials_enc` | `BYTEA NULL` | JSON de credenciais da cloud (incluindo `endpoint_url` opcional) criptografado com `AES-256-GCM` via `INTERNAL_MASTER_KEY` (`AAD = client.id`), ou `NULL` para credenciais default do ambiente. |
| `default_upload_mode` | `VARCHAR(32)` | `STREAM_ENVELOPE` (padrão) ou `PRESIGNED_CLOUD`. |
| `kms_provider` | `VARCHAR(32)` | `INTERNAL_MASTER_KEY`, `AWS_KMS`, `GCP_KMS`, `AZURE_KEYVAULT`. |
| `kms_key_ref` | `VARCHAR(255)` | Versão da chave interna (ex: `v1`) ou ARN/ID da chave no KMS externo. |
| `encrypted_kek` | `BYTEA` | Chave `KEK` de 32 bytes exclusiva deste cliente envelopada pelo KMS (`AAD = client.id`). |
| `jwt_config` | `JSONB NULL` | Configuração opcional de JWT (`issuer`, `jwks_uri`, `audience`, `secret`, `allowed_scopes`). |
| `storage_quota_bytes` | `BIGINT NULL` | Quota máxima opcional do Big Bucket em bytes. |
| `created_at` / `updated_at` | `TIMESTAMPTZ` | Timestamps de controle. |

### 5.2. Tabela `client_api_keys`
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` da chave. |
| `client_id` | `UUID` (FK -> `clients.id`) | Cliente dono da chave. |
| `name` | `VARCHAR(100)` | Nome descritivo da credencial. |
| `key_prefix` | `VARCHAR(32)` | Prefixo visível para logs (ex: `ak_live_acme_8f9a`). |
| `key_hash` | `CHAR(64)` (UNIQUE) | Hash `SHA-256` (hex) da chave completa. |
| `scopes` | `TEXT[]` | Ex: `['files:read', 'files:write', 'files:delete', 'presign:upload', 'presign:download', 'audit:read']`. |
| `allowed_path_prefixes` | `TEXT[]` | Ex: `['*']` ou `['financeiro/nf/', 'rh/holerites/']`. |
| `expires_at` / `revoked_at` | `TIMESTAMPTZ NULL` | Controle de validade e revogação. |
| `created_at` | `TIMESTAMPTZ` | Data de criação. |

### 5.3. Tabela `client_path_policies`
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` da política. |
| `client_id` | `UUID` (FK -> `clients.id`) | Cliente dono da política (`UNIQUE(client_id, path_prefix)`). |
| `path_prefix` | `VARCHAR(512)` | Prefixo normalizado (ex: `financeiro/contratos-criticos/`). |
| `upload_mode` | `VARCHAR(32) NULL` | Força `STREAM_ENVELOPE` ou `PRESIGNED_CLOUD` neste prefixo. |
| `max_file_size_bytes` | `BIGINT NULL` | Tamanho máximo permitido por arquivo neste prefixo. |
| `allowed_mime_types` | `TEXT[] NULL` | Lista de MIME types autorizados (validados por Magic Bytes no stream ou `Stat` no presigned). |
| `retention_days` | `INT NULL` | Se definido, aplica `retain_until = NOW() + retention_days` automaticamente (WORM). |
| `default_ttl_seconds` | `INT NULL` | Se definido, aplica `expires_at = NOW() + default_ttl_seconds` automaticamente. |
| `created_at` | `TIMESTAMPTZ` | Data de criação. |

### 5.4. Tabela `files`
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` do arquivo (usado como os 16 primeiros bytes do `AAD` no `STREAM_ENVELOPE`). |
| `client_id` | `UUID` (FK -> `clients.id`) | Cliente dono do arquivo. |
| `logical_path` | `VARCHAR(1024)` | Caminho lógico sanitizado (ex: `juridico/2026/processo-123/anexo.pdf`). |
| `storage_object_key` | `VARCHAR(1024)` | Chave física no Big Bucket: `<logical_dir>/<file_id>_<filename>`. |
| `version` | `INT` | Versão sequencial por `(client_id, logical_path)` iniciando em `1`. |
| `original_filename` | `VARCHAR(255)` | Nome base do arquivo extraído do `logical_path`. |
| `mime_type` | `VARCHAR(128)` | MIME type detectado via Magic Bytes (stream) ou validado na Cloud (presigned). |
| `size_plaintext_bytes` | `BIGINT` | Tamanho do arquivo original em bytes. |
| `size_stored_bytes` | `BIGINT` | Tamanho real ocupado no bucket (inclui tags GCM de 16B por chunk no modo `STREAM_ENVELOPE`). |
| `sha256_plaintext` | `CHAR(64) NULL` | Hash `SHA-256` (hex) calculado on-the-fly no upload em stream ou informado pelo cliente. |
| `upload_mode` | `VARCHAR(32)` | `STREAM_ENVELOPE` ou `PRESIGNED_CLOUD`. |
| `status` | `VARCHAR(32)` | `PENDING_UPLOAD`, `SEALED`, `EXPIRED`, `CORRUPTED`, `DELETED`, `SHREDDED`. |
| `upload_expires_at` | `TIMESTAMPTZ NULL` | Prazo limite para conclusão do upload assinado (`PRESIGNED_CLOUD`). |
| `cloud_etag` | `VARCHAR(255) NULL` | ETag retornado pela Cloud. |
| `encrypted_dek` | `BYTEA NULL` | `DEK` de 32 bytes criptografada pela `KEK` do cliente (`AAD = file.id`). `NULL` para `PRESIGNED_CLOUD` ou após `SHREDDED`. |
| `chunk_size_bytes` | `INT NULL` | Tamanho do chunk de plaintext (padrão `4194304`). `NULL` para `PRESIGNED_CLOUD`. |
| `nonce_prefix` | `BYTEA NULL` | Prefixo aleatório de 7 bytes do nonce. `NULL` para `PRESIGNED_CLOUD` ou após `SHREDDED`. |
| `custom_metadata` | `JSONB` | Metadados arbitrários em JSON indexáveis via GIN. |
| `retain_until` | `TIMESTAMPTZ NULL` | Trava WORM (*Write-Once-Read-Many*). Enquanto `retain_until > NOW()`, bloqueia qualquer `DELETE` com `423 Locked`. |
| `expires_at` | `TIMESTAMPTZ NULL` | Data de expiração automática do arquivo (processada pelo Worker). |
| `created_at` / `sealed_at` / `deleted_at` | `TIMESTAMPTZ NULL` | Timestamps de ciclo de vida. |

### 5.5. Tabela `audit_logs` (Cadeia de Hashes Imutável Particionada por Cliente)
Para evitar contenção global entre diferentes clientes em alta concorrência, a cadeia criptográfica é **particionada por `chain_key`** (`client_id::text` para eventos de clientes, ou `'SYSTEM'` para eventos administrativos globais), utilizando `pg_advisory_xact_lock(hashtext(chain_key))` dentro da transação de escrita:

| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` do evento de auditoria. |
| `chain_key` | `VARCHAR(64)` | `client_id` (UUID string) ou `'SYSTEM'`. |
| `client_id` | `UUID NULL` | FK opcional para `clients.id` (`NULL` apenas quando `chain_key = 'SYSTEM'`). |
| `seq_num` | `BIGINT` | Número sequencial monotônico (`1, 2, 3...`) dentro da `chain_key` (`UNIQUE(chain_key, seq_num)`). |
| `actor` | `VARCHAR(255)` | Identificador de quem executou a ação (ex: `apikey:<id>`, `jwt:<sub>`, `admin`, `worker:reconciler`). |
| `action` | `VARCHAR(64)` | Ex: `CLIENT_CREATED`, `FILE_UPLOADED`, `FILE_PRESIGNED`, `FILE_CONFIRMED`, `FILE_DOWNLOADED`, `FILE_DELETED`, `FILE_SHREDDED`. |
| `resource_id` | `UUID NULL` | ID do recurso afetado (ex: `file_id` ou `client_id`). |
| `payload` | `JSONB` | Dados canônicos do evento (`logical_path`, `version`, `sha256`, `status`, etc.). |
| `ip_address` | `VARCHAR(64) NULL` | IP de origem da requisição. |
| `prev_hash` | `CHAR(64)` | `entry_hash` do registro `seq_num - 1` da mesma `chain_key` (ou `64 zeros` para `seq_num = 1`). |
| `entry_hash` | `CHAR(64)` | `SHA256(prev_hash || "|" || chain_key || "|" || seq_num || "|" || created_at_utc_nano || "|" || actor || "|" || action || "|" || resource_id || "|" || canonical_json(payload))`. |
| `created_at` | `TIMESTAMPTZ` | Timestamp UTC da gravação. |

---

## 6. Contratos da API Consolidados

### 6.1. Administração (`/v1/admin/...`) — Autenticação via `ARKHOS_ADMIN_TOKEN`
- **`POST /v1/admin/clients`**
  - Cria um cliente, gera sua `KEK` de 256 bits envelopada pelo `KMSProvider`, criptografa `cloud_credentials` (se fornecidas) e, se `ensure_bucket: true`, garante a criação do Big Bucket na Cloud.
- **`POST /v1/admin/clients/{client_id}/api-keys`**
  - Gera uma nova API Key (`ak_live_<slug>_<random32>`), salva apenas seu hash `SHA-256` e retorna a chave em texto claro uma única vez no `201 Created`.
- **`POST /v1/admin/clients/{client_id}/path-policies`**
  - Cria ou atualiza políticas para um `path_prefix` específico dentro do Big Bucket do cliente.

### 6.2. Operações de Arquivos (`/v1/files/...`) — Autenticação via API Key ou JWT do Cliente

#### 1. Upload em Stream com Envelope Encryption (`STREAM_ENVELOPE`)
- **`POST /v1/files/upload`**
  - **Headers:**
    - `Authorization: ApiKey <key>` ou `Bearer <jwt_or_key>`
    - `X-Logical-Path: financeiro/2026/11/nota_fiscal_001.pdf` (Obrigatório)
    - `X-File-Metadata: {"invoice_id": "9981", "supplier": "XPTO"}` (Opcional, JSON)
    - `X-Retain-Days: 365` (Opcional, sobrescreve retenção se maior que a política do prefixo)
  - **Body:** Stream binário (`application/octet-stream` ou `multipart/form-data`).
  - **Comportamento:**
    1. Valida permissão de escrita e resolve a `client_path_policy` (por *longest-prefix match*).
    2. Lê os primeiros `512 bytes` do stream para detectar o MIME type real via *Magic Bytes* (`http.DetectContentType`) sem perder os bytes do stream.
    3. Calcula a próxima `version` para `(client_id, logical_path)`, gera `file_id` (`UUIDv7`), `DEK` (32B) e `nonce_prefix` (7B).
    4. Processa o stream em chunks de `4 MB`, calculando `SHA-256` do texto claro on-the-fly, criptografando cada chunk com `AES-256-GCM` (`AAD = file_id || chunk_idx || final_flag`) e enviando ao Big Bucket do cliente.
    5. Persiste o registro com `status = SEALED` e grava evento no `audit_logs`.

#### 2. Solicitar Upload Direto por URL Assinada (`PRESIGNED_CLOUD`)
- **`POST /v1/files/presign-upload`**
  - **Body:**
    ```json
    {
      "logical_path": "midia/vistorias/2026/video_991.mp4",
      "content_type": "video/mp4",
      "size_bytes": 52428800,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "ttl_seconds": 600,
      "metadata": { "vistoria_id": "v_991" }
    }
    ```
  - **Resposta (`201 Created`):**
    ```json
    {
      "file_id": "019345a8-7c20-7000-8000-1a2b3c4d5e6f",
      "version": 1,
      "client_bucket": "arkhos-client-acme-prod",
      "cloud_provider": "AZURE_BLOB",
      "logical_path": "midia/vistorias/2026/video_991.mp4",
      "upload_url": "https://arkhosacme.blob.core.windows.net/arkhos-client-acme-prod/midia/...?sv=2024-11-04&se=...",
      "http_method": "PUT",
      "required_headers": {
        "Content-Type": "video/mp4",
        "x-ms-blob-type": "BlockBlob"
      },
      "expires_at": "2026-11-19T22:00:00Z",
      "confirm_url": "/v1/files/019345a8-7c20-7000-8000-1a2b3c4d5e6f/confirm"
    }
    ```

#### 3. Confirmação do Upload Assinado
- **`POST /v1/files/{file_id}/confirm`**
  - Executa `Stat / HeadObject / GetProperties` no Big Bucket do cliente:
    - Verifica se o objeto existe, se foi enviado dentro de `upload_expires_at` e se o `size_bytes` na Cloud é idêntico ao `size_plaintext_bytes` autorizado.
    - Se válido: atualiza `status = SEALED`, `sealed_at = NOW()`, salva `cloud_etag` e grava no `audit_logs`.
    - Se inválido (ex: tamanho divergente): deleta o objeto da Cloud imediatamente, marca `status = CORRUPTED`, grava no `audit_logs` e retorna `422 Unprocessable Entity`.

#### 4. Download Autenticado e Download via URL Assinada (`presign-download`)
- **`GET /v1/files/{file_id}`** — Retorna os metadados do arquivo (se `status == PENDING_UPLOAD`, executa *Lazy Check* na Cloud antes de responder).
- **`GET /v1/files/{file_id}/content`** — Faz o stream do arquivo autenticado via API Key/JWT (suporta `Range: bytes=start-end` com status `206 Partial Content`).
- **`POST /v1/files/{file_id}/presign-download`**
  - Recebe `{ "ttl_seconds": 300, "disposition": " inline | attachment " }`.
  - **Comportamento por Modo:**
    - Se o arquivo for **`PRESIGNED_CLOUD`**: gera e retorna a URL assinada nativa de leitura (`GET`) direto da Cloud (AWS S3, GCP GCS ou Azure Blob).
    - Se o arquivo for **`STREAM_ENVELOPE`**: gera uma URL temporária apontando para o próprio Arkhos (`GET /v1/files/{file_id}/download?token=<hmac_token>`) onde `<hmac_token>` é um token **stateless assinado via `HMAC-SHA256`** contendo `file_id`, `client_id`, `expires_at` e `disposition`.
- **`GET /v1/files/{file_id}/download?token=<hmac_token>`**
  - Endpoint público (sem header `Authorization`) que valida a assinatura `HMAC-SHA256` e a expiração do token em tempo constante, busca os chunks no bucket, descriptografa em stream ($O(1)$ RAM, suportando `Range` requests) e entrega o arquivo original ao navegador/cliente.

#### 5. Listagem por Pasta/Prefixo, Soft-Delete, Crypto-Shredding e Auditoria
- **`GET /v1/files?prefix=financeiro/2026/11/&include_versions=false`**
  - Lista arquivos do cliente filtrando por prefixo de `logical_path` e filtros opcionais de `custom_metadata`. Por padrão (`include_versions=false`), retorna apenas a versão `SEALED` mais recente de cada `logical_path`.
- **`DELETE /v1/files/{file_id}?shred=false|true`**
  - **Verificação WORM:** Se `retain_until != NULL && retain_until > NOW()`, rejeita imediatamente com **`423 Locked`**.
  - **Modo Padrão (`?shred=false` ou omitido):** Executa *Soft-Delete* (`status = DELETED`, `deleted_at = NOW()`), mantendo o registro e os bytes para eventual auditoria/recuperação.
  - **Modo Crypto-Shredding (`?shred=true`):** Define `encrypted_dek = NULL` e `nonce_prefix = NULL` no PostgreSQL (destruição criptográfica irreversível), remove o objeto físico (`DeleteObject`) do Big Bucket na Cloud e define `status = SHREDDED`, `deleted_at = NOW()`.
- **`GET /v1/audit-logs?verify=true`**
  - Lista a trilha de auditoria do cliente autenticado e, quando `verify=true`, recalcula e atesta a integridade criptográfica de toda a cadeia `prev_hash -> entry_hash` daquele cliente.

---

## 7. Padrões de Engenharia e Estrutura de Diretórios (`arkhos`)

> [!IMPORTANT]
> **100% English Codebase (Invariante de Código):** Todo o código-fonte em Go, nomes de pacotes, tipos, funções, variáveis, comentários, logs estruturados (`slog`), mensagens de erro HTTP/internas, migrations SQL, testes e arquivos de IaC (`docker-compose.yml`, scripts) **devem ser escritos estritamente em inglês**.

```text
arkhos/
├── AGENTS.md            # Guia de engenharia e regras arquiteturais
├── docs/                # Documentação de arquitetura, análise de mercado e PRD
│   ├── ANALISE_MERCADO_E_ARQUITETURA.md
│   └── PRD.md
├── iac/                 # Infraestrutura como Código (Docker Compose com Postgres, MinIO, Azurite, fake-gcs-server)
├── src/                 # Código-fonte da aplicação Go (go.mod, cmd/arkhos, cmd/arkhosctl, internal/, pkg/, migrations/)
└── dist/                # Artefatos compilados (binários dist/arkhos e dist/arkhosctl)
```

---

## 8. Roadmap de Implementação (Fases)

- **Fase 1 — Fundação (`src/` & `iac/`), Modelo de Dados & Motor Criptográfico:**
  - Setup do módulo Go em `src/go.mod` (`github.com/zarathon/arkhos`) e `iac/docker-compose.yml` (PostgreSQL, MinIO, Azurite e fake-gcs-server).
  - Migrations SQL (`clients`, `client_api_keys`, `client_path_policies`, `files`, `audit_logs`) usando `UUIDv7`.
  - Motor de **Chunked Envelope Encryption (`AES-256-GCM`)** em stream ($O(1)$ RAM, chunks de 4 MB, AAD de 21 bytes, suporte a `HTTP Range`) + `KMSProvider` (`INTERNAL_MASTER_KEY` via `HKDF-SHA256`) + Tokens `HMAC-SHA256` para download.
- **Fase 2 — Adaptadores Multi-Cloud (`storage.Provider`):**
  - Implementação completa e testes para **AWS S3**, **Google Cloud Storage**, **Azure Blob Storage** e **Local Disk** (streaming upload/download com Range, `EnsureBucket`, `Stat`, `Delete`, `GeneratePresignedUpload` com `required_headers` e `GeneratePresignedDownload`).
- **Fase 3 — Domínio, Repositórios, Auditoria Hash-Chained & Autenticação:**
  - Camada `repository` com `pgx`, encadeamento `audit_logs` particionado por cliente com advisory lock, resolução de `client_path_policies` por *longest-prefix match*, middleware de Admin Token e Auth Dual (API Key + JWT).
- **Fase 4 — API HTTP REST, Reconciler Worker, CLI `arkhosctl` & Coleção Postman:**
  - Handlers HTTP completos, Worker de reconciliação de `PENDING_UPLOAD` e expiração (`expires_at`), CLI `arkhosctl`, compilação dos binários em `dist/arkhos` e `dist/arkhosctl`, testes de integração multi-cloud e coleção Postman.
