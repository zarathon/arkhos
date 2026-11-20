# Product Requirements Document (PRD): Arkhos (`arkhos`)

| Metadado | Detalhe |
| :--- | :--- |
| **Nome do Projeto** | `arkhos` (**Arkhos**) |
| **Versão do Documento** | `1.2.0` |
| **Status** | Em Refinamento Arquitetural (Open Source Ready) |
| **Stack Principal** | Go (Golang), PostgreSQL, Multi-Cloud Object Storage (AWS S3, GCP Cloud Storage, Azure Blob Storage) |
| **Tipo de Sistema** | Microserviço Open-Source Multi-Cliente de Segurança, Envelope Encryption e Abstração Multi-Cloud de Arquivos |

---

## 1. Visão Geral e Objetivo do Produto

O **Arkhos** (`arkhos`) é um microserviço backend open-source desenvolvido em **Go (Golang)** projetado para centralizar, proteger e abstrair a camada de armazenamento de arquivos para aplicações e serviços consumidores.

O sistema opera com um modelo **Dinâmico por Cliente (Tenant/Application Client)**:
- Cada **Cliente** cadastrado no **Arkhos** é provisionado dinamicamente com **um Big Bucket (ou Container)** exclusivo em seu provedor de nuvem definido (**AWS S3**, **Google Cloud Storage** ou **Azure Blob Storage**).
- Dentro desse Big Bucket, o cliente tem total liberdade para organizar seus arquivos usando **divisões lógicas livres** (pastas/prefixos dinâmicos, contextos, departamentos ou vaults internos) sem precisar provisionar novos recursos físicos na nuvem a cada nova necessidade.
- O serviço oferece dois fluxos principais:
  1. **Server-Side Envelope Encryption (Stream via Arkhos):** O arquivo passa em stream pelo Arkhos, é validado, criptografado em chunks (`AES-256-GCM`) e salvo no bucket do cliente.
  2. **Upload/Download Direto via URL Assinada (Cloud Pre-signed URLs):** O Arkhos gera URLs temporárias assinadas nativamente na AWS, GCP ou Azure, com validação estrita de submissão no prazo (via **Callback do Cliente**, **Webhooks/Eventos da Cloud** e **Reconciliação Ativa/Lazy**).

---

## 2. Análise Comparativa (Delta de Funcionalidades): AWS S3 vs. Google Cloud Storage vs. Azure Blob Storage

Sim, **as 3 grandes clouds suportam nativamente upload e download por URL assinada**, porém elas possuem mecânicas, limites e comportamentos de callback/notificação diferentes que nossa camada de abstração em Go (`StorageProvider`) precisa equalizar.

### 2.1. Matriz Comparativa (O "Delta" entre as 3 Clouds)

| Funcionalidade / Critério | AWS S3 (`aws-sdk-go-v2`) | Google Cloud Storage (`cloud.google.com/go/storage`) | Azure Blob Storage (`azblob`) | Como o File Vault vai Equalizar (Abstração) |
| :--- | :--- | :--- | :--- | :--- |
| **Nome do Conceito de URL Assinada** | **Presigned URL** (SigV4) | **Signed URL** (V4 Signing) | **SAS Token / SAS URL** (*Shared Access Signature* - Service/User Delegation SAS) | Interface única `GeneratePresignedUpload()` retornando `URL`, `HTTP Method` (`PUT`) e `RequiredHeaders`. |
| **Nome do "Big Bucket"** | Bucket | Bucket | Container (dentro de uma *Storage Account*) | Mapeado na tabela do cliente como `root_bucket_name`. |
| **Trava de Tamanho Exato / Máximo no Upload (`PUT`)** | No `PUT` assinado simples, assina-se o header `Content-Length` exato. Para range de tamanho (`min` a `max`), exige `Presigned POST Policy` ou validação no `HeadObject`. | Suporta assinar o header `Content-Length` exato ou header `x-goog-content-length-range: min,max` direto na Signed URL V4! | O SAS Token de `PUT` não trava o `Content-Length` máximo criptograficamente na URL (limite de 5000 MB num único `PutBlob`), exigindo validação pós-upload ou via header assinado/policy. | O File Vault assinará o `Content-Length` exato + `Content-Type` como `RequiredHeaders` no `PUT` das 3 clouds, e fará validação estrita via `Stat/Head` antes de selar o arquivo. |
| **Trava de Checksum / Hash Nativo na URL** | Suporta assinar `x-amz-checksum-sha256` (o próprio S3 rejeita o upload se o hash dos bytes não bater!). | Suporta assinar `Content-MD5` ou validar `CRC32C` / `MD5` via precondições. | Suporta header `Content-MD5` ou `x-ms-content-crc64` validado pelo Azure no `PUT`. | O File Vault pode exigir `Content-MD5` / `SHA256` quando disponível e sempre verifica o `ETag`/Checksum no callback de confirmação. |
| **Revogação Antes do Prazo Expirar** | Só revoga se invalidar a credencial IAM/STS que gerou a URL. | Só revoga se invalidar a chave da Service Account / Token IAM. | Suporta **Stored Access Policy** no container (permite revogar um SAS instantaneamente deletando/alterando a policy) ou revogação de *User Delegation Key*. | Usar **TTL curto** por padrão (ex: `5 a 15 minutos`) em todas as 3 clouds. |
| **Headers Obrigatórios Específicos no Cliente** | Apenas os headers assinados (ex: `Content-Type`). | Apenas os headers assinados (ex: `Content-Type`). | **ATENÇÃO (Delta Crítico):** O Azure exige obrigatoriamente o header `x-ms-blob-type: BlockBlob` na requisição `PUT` do cliente! | O endpoint `presign-upload` do File Vault sempre retorna um mapa `required_headers`. Para o Azure, já inclui `"x-ms-blob-type": "BlockBlob"`. O frontend apenas injeta esse mapa no `fetch/axios`! |
| **Criptografia Nativa da Cloud (Quando o upload é direto via URL assinada)** | `SSE-S3` (padrão) ou `SSE-KMS` (`x-amz-server-side-encryption`). | Google-managed key (padrão) ou `CMEK` (`x-goog-encryption-kms-key-name`). | Microsoft-managed key (padrão) ou Customer-managed key (*Encryption Scope* via `x-ms-encryption-scope`). | Configurável no cadastro do cliente no File Vault. |

---

### 2.2. Como Funciona a Validação de Upload Submetido no Prazo (Callback & Reconciliação)

Quando o File Vault gera uma URL assinada nativa da AWS, GCP ou Azure (ex: com validade de `10 minutos`), o upload acontece **direto entre o cliente/frontend e a Cloud**. Como o File Vault sabe se o arquivo realmente foi enviado dentro do prazo, se não foi adulterado e quando expirar registros abandonados?

Usaremos uma **Arquitetura de Tripla Garantia (Defesa em Profundidade)** que funciona de forma idêntica para AWS, GCP e Azure:

```mermaid
sequenceDiagram
    participant Client as Aplicação / Frontend
    participant FV as File Vault API (Go)
    participant DB as PostgreSQL
    participant Cloud as AWS S3 / GCP GCS / Azure Blob
    participant Worker as Reconciler Worker (Go)

    Note over Client,FV: 1. Solicitação de Upload Assinado
    Client->>FV: POST /v1/files/presign-upload (path, size: 5MB, mime: application/pdf, ttl: 600s)
    FV->>DB: Cria registro status=PENDING_UPLOAD (expires_at = NOW + 600s)
    FV->>Cloud: Gera URL Assinada (PUT) com expiração de 600s
    FV-->>Client: Retorna file_id, upload_url, required_headers, expires_at

    Note over Client,Cloud: 2. Upload Direto na Cloud (Dentro dos 10 min)
    Client->>Cloud: HTTP PUT upload_url (envia binário direto para S3/GCS/Azure)
    Cloud-->>Client: 200 OK / 201 Created (ETag)

    Note over Client,Cloud: 3. Validação e Confirmação (3 Caminhos Suportados)
    alt Caminho A: Callback Explícito da Aplicação (Síncrono - Recomendado)
        Client->>FV: POST /v1/files/{file_id}/confirm
        FV->>Cloud: HeadObject / GetMetadata (Verifica se existe, tamanho real, MIME, timestamp e ETag)
        FV->>DB: Atualiza status=SEALED, grava Audit Log
        FV-->>Client: 200 OK (Arquivo Validado e Selado)
    else Caminho B: Webhook Nativo da Cloud (Assíncrono - Event-Driven)
        Cloud->>FV: POST /v1/webhooks/cloud-events/{provider} (ObjectCreated / BlobCreated)
        FV->>Cloud: Valida assinatura do evento + Metadados do Objeto
        FV->>DB: Atualiza status=SEALED
        FV-->>Client: (Opcional) Dispara Webhook do File Vault para a Aplicação Cliente
    else Caminho C: Prazo Expirou sem Callback (Worker de Reconciliação)
        Worker->>DB: Busca arquivos com status=PENDING_UPLOAD e expires_at < NOW()
        Worker->>Cloud: HeadObject (O cliente enviou no último segundo e caiu a conexão antes do callback?)
        alt Objeto existe e é válido na Cloud
            Worker->>DB: Recupera e marca como status=SEALED
        else Objeto NÃO existe ou violou tamanho/política
            Worker->>Cloud: DeleteObject / AbortMultipart (Limpa lixo se houver)
            Worker->>DB: Marca como status=EXPIRED (Fim do ciclo)
        end
    end
```

#### Como funcionam os Eventos Nativos (Caminho B) em cada uma das 3 Clouds:
Caso você queira ativar o callback automático da própria nuvem para o File Vault (além do endpoint `/confirm` e do Worker):
1. **AWS S3:** *S3 Event Notifications* (`s3:ObjectCreated:Put`) -> envia para um tópico **SNS** ou **EventBridge API Destination** -> faz `POST` no endpoint `/v1/webhooks/cloud/aws` do File Vault.
2. **Google Cloud Storage:** *Cloud Storage Pub/Sub Notifications* (`OBJECT_FINALIZE`) -> **Cloud Pub/Sub Push Subscription** -> faz `POST` autenticado (JWT OIDC) no endpoint `/v1/webhooks/cloud/gcp` do File Vault.
3. **Azure Blob Storage:** *Azure Event Grid* (`Microsoft.Storage.BlobCreated`) -> **Event Grid Webhook** -> faz `POST` no endpoint `/v1/webhooks/cloud/azure` do File Vault.

> **Vantagem da Nossa Arquitetura em Go:** Mesmo que você **não** queira configurar SNS/PubSub/EventGrid na infraestrutura no Dia 1, a combinação do **Caminho A (`POST /confirm`) + Caminho C (`Reconciler Worker em Go` + *Lazy Check* no `GET`)** já garante 100% de precisão na validação de prazo usando apenas a API padrão do S3, GCS e Azure!

---

## 3. Arquitetura de KMS (Key Management Service) — Decisão: Interface Híbrida (`KMSProvider`)

**Decisão Consolidada:** Adotaremos a **Arquitetura Híbrida com Interface Plugável (`KMSProvider`) + Cache de KEK em Memória**.
Isso permite que o File Vault rode no Dia 1 utilizando **`INTERNAL_MASTER_KEY`** (custo zero, latência zero, sem serviços extras para manter na infraestrutura) e permite plugar **AWS KMS**, **GCP Cloud KMS** ou **Azure Key Vault** individualmente por cliente quando houver exigência contratual/regulatória de HSM externo.

### 3.1. Como o Envelope Encryption + `KMSProvider` Funciona
No modelo de **Envelope Encryption**, cada arquivo tem sua própria chave (`DEK` - *Data Encryption Key*), que é guardada criptografada no PostgreSQL. Quem criptografa as `DEKs` dos arquivos é a chave exclusiva do Cliente (`KEK` - *Key Encryption Key*). E quem protege a `KEK` de cada cliente é o `KMSProvider` configurado para aquele cliente.

### 3.2. Contrato da Interface `KMSProvider` em Go

```go
package kms

import "context"

type ProviderType string

const (
    ProviderInternalMasterKey ProviderType = "INTERNAL_MASTER_KEY" // Padrão Dia 1 (Zero custo / Zero latência)
    ProviderAWSKMS            ProviderType = "AWS_KMS"
    ProviderGCPKMS            ProviderType = "GCP_KMS"
    ProviderAzureKeyVault     ProviderType = "AZURE_KEYVAULT"
)

// KMSProvider abstrai a proteção da KEK (Key Encryption Key) de cada Cliente.
type KMSProvider interface {
    // Provider retorna o identificador do provedor (ex: INTERNAL_MASTER_KEY).
    Provider() ProviderType

    // WrapKEK criptografa a KEK em texto plano usando a chave raiz do KMS.
    // O parâmetro aad (Additional Authenticated Data) vincula criptograficamente a KEK ao client_id,
    // impedindo que a encrypted_kek de um cliente seja copiada para outro registro no banco.
    WrapKEK(ctx context.Context, keyRef string, plaintextKEK []byte, aad []byte) (encryptedKEK []byte, err error)

    // UnwrapKEK descriptografa a KEK armazenada no banco para uso em memória.
    UnwrapKEK(ctx context.Context, keyRef string, encryptedKEK []byte, aad []byte) (plaintextKEK []byte, err error)
}
```

### 3.3. Detalhes de Segurança da Implementação `INTERNAL_MASTER_KEY`
1. **Derivação via HKDF (`crypto/hkdf` + `SHA-256`):** A partir da `VAULT_MASTER_KEY` (32 bytes / 256 bits injetada via Secret/Env), derivamos subchaves específicas por contexto usando o `client_id` como *salt/info*.
2. **Vínculo de Contexto via AAD (*Additional Authenticated Data*):** Ao criptografar a `KEK` do cliente com `AES-256-GCM`, passamos `client_id + kms_key_version` como `AAD`. Se alguém tentar copiar a coluna `encrypted_kek` do Cliente A para o Cliente B no PostgreSQL, a autenticação GCM falhará imediatamente.
3. **Suporte a Rotação de Master Key (`keyRef` / `v1`, `v2`):** O provedor interno aceita um mapa de versões de chaves raiz (ex: `v1` ativa para leitura, `v2` ativa para novas escritas), permitindo rotacionar a `VAULT_MASTER_KEY` sem downtime.
4. **Cache Seguro em Memória com TTL Curto:** Para quando um cliente usar KMS externo (AWS/GCP/Azure), a KEK descriptografada pode ser mantida em cache na memória RAM por um TTL configurável (ex: `5 minutos`) protegida por mutex, evitando chamadas de rede ao KMS a cada upload/download de arquivo.

### 3.4. Comparativo dos Provedores Suportados pela Interface

| Provedor (`kms_provider`) | Como Funciona | Quando Usar | Custo Extra |
| :--- | :--- | :--- | :--- |
| **`INTERNAL_MASTER_KEY`** *(Padrão Dia 1)* | Usa `AES-256-GCM` + `HKDF-SHA256` em memória no Go a partir da `VAULT_MASTER_KEY` do ambiente. | Padrão para todas as aplicações internas e clientes gerais. Máxima velocidade e zero complexidade operacional. | **$0.00 / mês** |
| **`AWS_KMS` / `GCP_KMS` / `AZURE_KEYVAULT`** | Chama a API `Encrypt`/`Decrypt` (ou `WrapKey`/`UnwrapKey`) do HSM da nuvem onde o Big Bucket do cliente está hospedado. | Clientes Enterprise / Regulados que exigem *Customer-Managed Keys (CMK)* em HSM FIPS 140-3 externo. | **~$1.00 / mês por chave** + ~$0.03 / 10k chamadas. |

---

## 4. Cadastro Dinâmico de Clientes, Autenticação Dual (API Key + JWT) e "Big Bucket"

Conforme sua definição nos itens **3 e 4**, a arquitetura de Multi-Tenancy e roteamento funcionará da seguinte maneira:

### 4.1. O Conceito "Um Big Bucket por Cliente + Divisão Livre"
1. **Cadastro do Cliente (`Tenant / Client App`):**
   - Ao cadastrar um novo cliente no File Vault (ex: `erp-financeiro`, `portal-rh`, `cliente-acme`), definimos qual é o **Cloud Provider** dele (`AWS_S3`, `GCP_GCS` ou `AZURE_BLOB`) e qual é o seu **Big Bucket** (ex: `fv-client-acme-prod`).
   - O File Vault pode **usar um bucket existente** informado no cadastro ou **criar o bucket/container automaticamente** na cloud via SDK (`CreateBucket` / `CreateContainer`) no momento do cadastro do cliente!
2. **Divisão Livre Dentro do Big Bucket (`Logical Paths / Partitions`):**
   - O cliente **não** fica engessado em estruturas fixas. Ao fazer upload (via stream ou URL assinada), ele pode informar qualquer caminho lógico ou partição (`logical_path` / `folder`, ex: `"contratos/2026/novembro"`, `"usuarios/99812/documentos/cnh"`, `"notas-fiscais/sp"`).
   - **Sanitização e Isolamento:** O File Vault sanitiza o caminho (impedindo *path traversal* como `../../`) e organiza no Big Bucket do cliente mantendo metadados indexados no PostgreSQL.
   - Além disso, o cliente pode opcionalmente definir **Regras por Prefixo** (*Path Policies*) dentro do seu Big Bucket (ex: tudo em `publico/*` usa URL assinada direta da Cloud; tudo em `confidencial/*` exige Envelope Encryption em stream e retenção de 5 anos).

### 4.2. Autenticação Dual: API Keys + JWT Vinculados ao Cadastro de Clientes
Todo request para o File Vault passa por um Middleware de Autenticação que identifica **qual Cliente (`client_id`)** está chamando:

```mermaid
flowchart LR
    Req["Requisição HTTP"] --> AuthMW{"Header Authorization?"}
    
    AuthMW -->|"ApiKey fv_live_..."| KeyVal["Valida Hash SHA-256 da API Key no Banco/Cache"]
    AuthMW -->|"Bearer eyJhbGci..."| JWTVal["Valida Assinatura JWT (JWKS / OIDC / Secret) + Claim client_id"]
    
    KeyVal --> ClientCtx["Carrega Contexto do Cliente (Big Bucket + Cloud Creds + KEK + Escopos)"]
    JWTVal --> ClientCtx
    
    ClientCtx --> Handler["Executa Operação Isolada no Big Bucket do Cliente"]
```

1. **Autenticação via API Key (Service-to-Service):**
   - Cada cliente cadastrado pode gerar múltiplas API Keys (ex: `fv_live_<client_slug>_<random>`).
   - No banco, salvamos apenas o `SHA-256` da chave, um prefixo de identificação, os **escopos permitidos** (`files:write`, `files:read`, `files:delete`, `presign:create`), **restrição opcional de prefixo de pasta** (ex: uma chave que só pode gravar em `faturas/*`) e data de expiração.
2. **Autenticação via JWT (Identity Provider / OAuth2 / OIDC):**
   - No cadastro do cliente, podemos associar um `jwt_issuer` + `jwks_url` (ou chave pública/secret compartilhado) e o mapeamento da claim (ex: `client_id` ou `azp` / `aud`).
   - Assim, aplicações ou usuários autenticados no seu IDP (Keycloak, Auth0, Cognito, ou JWT interno) podem chamar o File Vault diretamente, e o File Vault extrai o `client_id`, `actor_id` (usuário final) e permissões diretamente dos claims do token JWT!

---

## 5. Modelo de Dados Atualizado (PostgreSQL)

### 5.1. Tabela `clients` (Cadastro de Clientes e seu Big Bucket)
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | Identificador único do cliente. |
| `slug` | `VARCHAR(64)` (UNIQUE) | Identificador legível (ex: `acme-corp`, `billing-service`). |
| `name` | `VARCHAR(255)` | Nome do cliente / aplicação. |
| `status` | `ENUM` | `ACTIVE`, `SUSPENDED`, `REVOKED`. |
| `cloud_provider` | `ENUM` | `AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, `LOCAL_DISK`. |
| `bucket_name` | `VARCHAR(255)` | Nome do **Big Bucket** (ou Container no Azure) exclusivo deste cliente. |
| `cloud_region` | `VARCHAR(64)` | Região do bucket (ex: `sa-east-1`, `us-east1`, `brazilsouth`). |
| `cloud_credentials_enc` | `BYTEA` | Credenciais específicas da cloud criptografadas (ou `NULL` se usar IAM Role/Workload Identity padrão do cluster). |
| `default_encryption_mode` | `ENUM` | `ENVELOPE_STREAM` (padrão) ou `CLOUD_DIRECT_PRESIGNED`. |
| `kms_provider` | `ENUM` | `INTERNAL_MASTER_KEY`, `AWS_KMS`, `GCP_KMS`, `AZURE_KEYVAULT`. |
| `kms_key_ref` | `VARCHAR(255)` | ARN / ID da chave caso use KMS externo. |
| `encrypted_kek` | `BYTEA` | Chave KEK de 256-bits exclusiva deste cliente (envelopada pelo KMS). |
| `jwt_config` | `JSONB NULL` | Configuração para aceitar JWT deste cliente (`issuer`, `jwks_uri`, `audience`, `allowed_scopes`). |
| `storage_quota_bytes` | `BIGINT NULL` | Quota máxima opcional do Big Bucket. |
| `created_at` / `updated_at` | `TIMESTAMPTZ` | Timestamps de controle. |

### 5.2. Tabela `client_api_keys` (Credenciais de API do Cliente)
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | ID da chave. |
| `client_id` | `UUID` (FK -> `clients.id`) | Cliente dono da chave. |
| `name` | `VARCHAR(100)` | Nome descritivo (ex: `Worker de Produção`, `Backend Pagamentos`). |
| `key_prefix` | `VARCHAR(20)` | Prefixo visível para identificação em logs (ex: `fv_live_acme_8f9a`). |
| `key_hash` | `CHAR(64)` (UNIQUE) | Hash `SHA-256` da chave completa. |
| `scopes` | `TEXT[]` | Ex: `['files:read', 'files:write', 'presign:upload', 'presign:download']`. |
| `allowed_path_prefixes` | `TEXT[]` | Ex: `['*']` (acesso a todo o Big Bucket) ou `['financeiro/nf/*', 'rh/holerites/*']` (isolamento de subpastas!). |
| `expires_at` / `revoked_at` | `TIMESTAMPTZ NULL` | Controle de validade da credencial. |

### 5.3. Tabela `client_path_policies` (Regras Opcionais por Divisão/Pasta dentro do Big Bucket)
Permite ao cliente configurar regras específicas para determinadas pastas/divisões dentro do seu Big Bucket:
- `client_id` (FK), `path_prefix` (ex: `contratos-criticos/`), `encryption_mode`, `max_file_size_bytes`, `allowed_mime_types`, `retention_days` (WORM), `default_ttl_seconds`.

### 5.4. Tabela `files` (Arquivos no Big Bucket)
- `id` (`UUID` / `ULID`)
- `client_id` (`UUID` FK)
- `logical_path` (`VARCHAR(1024)`) — O caminho/divisão livre que o cliente escolheu (ex: `departamento-juridico/2026/processo-123/anexo.pdf`).
- `storage_object_key` (`VARCHAR(1024)`) — Chave real salva dentro do Big Bucket na Cloud (pode refletir o `logical_path` sanitizado ou usar prefixo + UUID para evitar colisão de versões).
- `version` (`INT`, default `1`)
- `original_filename`, `mime_type`, `size_plaintext_bytes`, `size_stored_bytes`, `sha256_plaintext`
- `upload_mode` (`ENUM`: `STREAM_ENVELOPE`, `PRESIGNED_CLOUD`, `PRESIGNED_VAULT_PROXY`)
- `status` (`ENUM`: `PENDING_UPLOAD`, `SEALED`, `EXPIRED`, `CORRUPTED`, `SHREDDED`)
- `upload_expires_at` (`TIMESTAMPTZ NULL`) — Prazo limite para o upload assinado ser concluído.
- `cloud_etag` (`VARCHAR NULL`) — ETag/VersionID retornado pelo S3/GCS/Azure na confirmação.
- `encrypted_dek` (`BYTEA NULL`), `chunk_size_bytes` (`INT NULL`), `nonce_prefix` (`BYTEA NULL`)
- `custom_metadata` (`JSONB`)
- `retain_until`, `expires_at`, `created_at`, `sealed_at`, `deleted_at` (`TIMESTAMPTZ`)

---

## 6. Contratos da API Atualizados (Multi-Cliente & Big Bucket)

### 6.1. Administração de Clientes e Credenciais (`/v1/admin/...`)
- **`POST /v1/admin/clients`** — Cadastra um novo cliente, define a Cloud (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`), configura/cria o **Big Bucket**, gera a chave criptográfica `KEK` do cliente e configura regras de JWT.
- **`POST /v1/admin/clients/{client_id}/api-keys`** — Gera uma nova API Key para o cliente (com escopos e restrição opcional de pastas dentro do Big Bucket).
- **`POST /v1/admin/clients/{client_id}/path-policies`** — Define políticas específicas para divisões/pastas dentro do Big Bucket do cliente.

### 6.2. Operações de Arquivos (Autenticadas via API Key ou JWT do Cliente)

#### 1. Upload Direto em Stream (Server-Side Envelope Encryption)
- **`POST /v1/files/upload`**
  - **Headers:**
    - `Authorization: Bearer <JWT_OU_API_KEY>`
    - `X-Logical-Path: financeiro/2026/11/nota_fiscal_001.pdf` *(a divisão livre que o cliente quiser dentro do Big Bucket)*
    - `X-File-Metadata: {"invoice_id": "9981", "supplier": "XPTO"}`
  - **Body:** Stream binário (`application/octet-stream` ou `multipart/form-data`).
  - **Comportamento:** O File Vault identifica o cliente pelo token, valida se a credencial tem permissão no prefixo `financeiro/2026/11/`, criptografa em chunks de `4 MB` com uma DEK única (envelopada pela KEK daquele cliente) e faz stream para o Big Bucket do cliente na AWS, GCP ou Azure.

#### 2. Solicitar Upload por URL Assinada (Com Prazo e Validação)
- **`POST /v1/files/presign-upload`**
  - **Body:**
    ```json
    {
      "logical_path": "midia/vistorias/2026/video_991.mp4",
      "content_type": "video/mp4",
      "size_bytes": 52428800,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "ttl_seconds": 600,
      "mode": "DIRECT_CLOUD",
      "callback_webhook_url": "https://api.aplicacao-cliente.internal/webhooks/file-ready",
      "metadata": { "vistoria_id": "v_991" }
    }
    ```
  - **Resposta (`201 Created`):**
    ```json
    {
      "file_id": "01JDF9K2M3N4P5Q6R7S8T9U0V1",
      "client_bucket": "fv-client-acme-prod",
      "cloud_provider": "AZURE_BLOB",
      "logical_path": "midia/vistorias/2026/video_991.mp4",
      "upload_url": "https://fvacme.blob.core.windows.net/fv-client-acme-prod/midia/...?sv=2024-11-04&se=2026-11-19T21%3A30%3A00Z&sr=b&sp=cw&sig=...",
      "http_method": "PUT",
      "required_headers": {
        "Content-Type": "video/mp4",
        "x-ms-blob-type": "BlockBlob"
      },
      "expires_at": "2026-11-19T21:30:00Z",
      "confirm_url": "/v1/files/01JDF9K2M3N4P5Q6R7S8T9U0V1/confirm"
    }
    ```

#### 3. Callback de Confirmação do Upload Assinado
- **`POST /v1/files/{file_id}/confirm`**
  - **Comportamento:**
    1. Verifica se `NOW() <= upload_expires_at` (ou se o arquivo foi gravado na Cloud dentro da janela permitida através do atributo `LastModified` retornado pela Cloud).
    2. Executa `HeadObject` (AWS), `Attrs` (GCP) ou `GetProperties` (Azure) no Big Bucket do cliente.
    3. Confere se o objeto existe, se o `Content-Length` bate exatamente com o `size_bytes` autorizado e se o checksum/ETag é íntegro.
    4. Se tudo estiver válido, muda o status de `PENDING_UPLOAD` para `SEALED` e dispara o webhook de confirmação (se configurado). Se violar qualquer regra (ex: tamanho adulterado no Azure), deleta o objeto imediatamente da cloud e marca como `REJECTED`!

#### 4. Download em Stream, Download Assinado, Listagem por Pasta e Shredding
- **`GET /v1/files/{file_id}/content`** — Stream do arquivo (descriptografando chunks em tempo real se for `STREAM_ENVELOPE`, com suporte a `Range`).
- **`POST /v1/files/{file_id}/presign-download`** — Gera URL assinada temporária de leitura (direto da Cloud AWS/GCP/Azure se não usar Envelope Encryption, ou URL assinada do File Vault se usar Envelope Encryption).
- **`GET /v1/files?prefix=financeiro/2026/11/&metadata.supplier=XPTO`** — Lista e navega pelas divisões/pastas que o cliente criou dentro do seu Big Bucket.
- **`DELETE /v1/files/{file_id}?shred=true`** — Destrói a DEK (Crypto-Shredding) e remove o arquivo do Big Bucket na AWS/GCP/Azure.

---

## 7. Estrutura de Diretórios do Repositório (`arkhos`)

O projeto segue a organização de pastas definida na raiz do workspace:

```text
arkhos/
├── AGENTS.md            # Guia de engenharia e regras arquiteturais
├── docs/                # Documentação de arquitetura, análise de mercado e PRD
│   ├── ANALISE_MERCADO_E_ARQUITETURA.md
│   └── PRD.md
├── iac/                 # Infraestrutura como Código (Docker Compose, Terraform, Kubernetes, Local Emulators)
├── src/                 # Código-fonte da aplicação Go (go.mod, cmd/arkhos, internal/, pkg/, migrations/)
└── dist/                # Artefatos compilados (binários dist/arkhos e dist/arkhosctl)
```

---

## 8. Roadmap de Implementação Sugerido (Fases)

Para entregarmos código funcional, testável e limpo em Go rapidamente, sugiro dividirmos a construção em **4 etapas incrementais**:

- **Fase 1 — Fundação (`src/` & `iac/`), Modelo de Dados & KMS Interno:**
  - Setup do módulo Go em `src/` (`go.mod`, `pgx`, `chi`/`stdlib`, `slog`) e infraestrutura local em `iac/` (`docker-compose.yml` com Postgres, MinIO/LocalStack, Azurite e fake-gcs-server para testarmos AWS, GCP e Azure localmente).
  - Migrations do PostgreSQL (`clients`, `client_api_keys`, `files`, `audit_logs`).
  - Motor de **Chunked Envelope Encryption (`AES-256-GCM`)** em stream (`io.Reader`/`io.Writer`) + `KMSProvider` com `INTERNAL_MASTER_KEY` e cache de KEKs.
- **Fase 2 — Adaptadores Multi-Cloud (AWS S3, GCP GCS, Azure Blob) & Validação de URL Assinada:**
  - Implementação da interface `StorageProvider` para **AWS S3**, **Google Cloud Storage**, **Azure Blob Storage** e **Local Disk**.
  - Geração de URLs assinadas (`Presigned PUT/GET`, `Signed URL V4`, `Blob SAS`) + Endpoint de confirmação (`/confirm`) + Worker em background para expirar/reconciliar uploads fora do prazo.
- **Fase 3 — Cadastro de Clientes, Auth Dual (API Key + JWT) & API Completa:**
  - Endpoints administrativos de clientes e geração de API Keys / validação JWT (JWKS).
  - Endpoints de Upload em Stream, Download com `HTTP Range`, Busca por prefixo (`logical_path`) no Big Bucket e `Crypto-Shredding`.
- **Fase 4 — Auditoria Imutável (Hash-Chained), Webhooks Cloud & Testes End-to-End:**
  - Trilha de auditoria encadeada por SHA-256, métricas Prometheus, build de binários em `dist/` e suíte de testes automatizados validando os fluxos nas 3 clouds.
