# Product Requirements Document (PRD): Arkhos (`arkhos`)

| Metadado | Detalhe |
| :--- | :--- |
| **Nome do Projeto** | `arkhos` (**Arkhos**) |
| **Versão do Documento** | `3.0.0` |
| **Status** | Especificação Orientada por Jornadas Evolutivas (Pronto para Implementação) |
| **Stack Principal** | Go (Golang), PostgreSQL, OpenTofu (IaC), Multi-Cloud Object Storage (AWS S3, GCP Cloud Storage, Azure Blob Storage, Local Disk) |
| **Tipo de Sistema** | Microserviço Open-Source Multi-Cliente de Segurança, Envelope Encryption e Abstração Multi-Cloud de Arquivos |

---

## 1. Visão Geral e Filosofia Evolutiva do Produto

O **Arkhos** (`arkhos`) é um microserviço backend open-source desenvolvido em **Go (Golang)** projetado para centralizar, proteger e abstrair a camada de armazenamento de arquivos para aplicações e serviços consumidores.

### 1.1. Pilares do Produto
- **Multi-Tenancy Dinâmico ("1 Big Bucket por Cliente + Divisão Livre"):** Cada Cliente cadastrado possui **um Big Bucket (ou Container)** exclusivo em seu provedor definido (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB` ou `LOCAL_DISK`). Dentro dele, organiza arquivos livremente via caminhos lógicos sanitizados (`logical_path`), com versionamento imutável.
- **Dois Modos Claros de Operação (`upload_mode`):**
  1. **`STREAM_ENVELOPE` (Server-Side Envelope Encryption via Stream):** O arquivo passa em stream ($O(1)$ RAM) pelo Arkhos, tem `SHA-256` e *Magic Bytes* validados on-the-fly, é criptografado em chunks enumerados de `4 MB` (`AES-256-GCM`) com uma `DEK` única por arquivo (envelopada pela `KEK` do cliente via `KMSProvider`) e salvo no Big Bucket.
  2. **`PRESIGNED_CLOUD` (Upload/Download Direto via URL Assinada da Cloud):** O Arkhos gera URLs temporárias assinadas nativamente na AWS, GCP ou Azure. O cliente envia o binário direto para a Cloud (com criptografia server-side nativa da Cloud), com validação estrita de submissão no prazo via **Callback Síncrono (`POST /confirm`)** e **Worker de Reconciliação + Lazy Check**.

### 1.2. Estratégia de Construção por Jornadas Evolutivas (Vertical Slices)
Em vez de construir o sistema em camadas horizontais isoladas (que só funcionam quando 100% do projeto termina), o desenvolvimento do **Arkhos** é estruturado em **5 Jornadas Evolutivas**. Cada jornada entrega uma **fatia vertical completa e funcional do produto** (Banco de Dados + Criptografia/Storage + Regra de Negócio + API HTTP + Testes Unitários/Integração + Coleção Postman):

```mermaid
flowchart LR
    J1["Jornada 1\nOnboarding & Cofre\nCriptográfico Base"] --> J2["Jornada 2\nVersionamento, Listagem,\nHTTP Range & Links HMAC"]
    J2 --> J3["Jornada 3\nParidade Multi-Cloud\n& Presigned URLs + Worker"]
    J3 --> J4["Jornada 4\nGovernança, Path Policies,\nWORM, Shredding & JWT"]
    J4 --> J5["Jornada 5\nAuditoria Hash-Chained,\nCLI arkhosctl & OpenTofu"]
```

> [!IMPORTANT]
> **Invariantes de Engenharia Aplicáveis a Todas as Jornadas:**
> 1. **100% English Codebase:** Todo código-fonte Go, pacotes, structs, funções, variáveis, comentários, logs estruturados (`slog`), mensagens de erro, migrations SQL, testes e módulos OpenTofu devem ser escritos estritamente em inglês.
> 2. **TDD & Qualidade Contínua:** Toda feature inicia pelos testes. Ao fim de cada jornada, `go vet ./...` e `go test -race ./...` devem passar 100% verdes, o binário deve compilar em `dist/` e a coleção Postman em `docs/` deve ser criada/atualizada.
> 3. **Identificadores `UUIDv7`:** Todas as tabelas e APIs usam `UUIDv7` (16 bytes nativos no tipo `UUID` do PostgreSQL).

---

## 2. As 5 Jornadas Evolutivas do Produto

---

### Jornada 1 (J1): Onboarding de Cliente & Cofre Criptográfico Base (`STREAM_ENVELOPE`)

#### 2.1.1. Objetivo e Valor de Produto
Entregar o **coração criptográfico do Arkhos** funcionando de ponta a ponta. Ao final da J1, um administrador já consegue provisionar um Cliente com seu Big Bucket (em `LOCAL_DISK` ou `AWS_S3`/MinIO), gerar sua chave criptográfica `KEK` envelopada pelo KMS interno, emitir uma `API Key` e permitir que a aplicação cliente faça upload e download de arquivos em stream ($O(1)$ RAM) protegidos com Chunked `AES-256-GCM`.

#### 2.1.2. Escopo Funcional e Técnico da J1
1. **Infraestrutura Local Base (`iac/docker-compose.yml`):**
   - Containers para **PostgreSQL 16** e **MinIO** (S3-compatible) para desenvolvimento e testes de integração locais.
2. **KMS Interno (`internal/kms`) e Motor Chunked AEAD (`internal/crypto`):**
   - Implementação da interface `KMSProvider` com `INTERNAL_MASTER_KEY` (`HKDF-SHA256` a partir de `ARKHOS_MASTER_KEY` + `AES-256-GCM` com `AAD = client_id`).
   - Pipeline de streaming `AES-256-GCM` em chunks de `4 MB` (`4194304 bytes` plaintext -> `4194320 bytes` ciphertext), cálculo de `SHA-256` on-the-fly (`io.TeeReader`) e detecção de MIME type real via *Magic Bytes* nos primeiros `512 bytes`.
   - Limpeza explícita de memória (`zero-out`) de `plaintextDEK` e `plaintextKEK` ao término de cada stream.
3. **Storage Providers Iniciais (`internal/storage`):**
   - Interface `storage.Provider` implementada para **`LOCAL_DISK`** e **`AWS_S3`** (`aws-sdk-go-v2`, suportando `endpoint_url` customizado para MinIO/R2 e criação automática de bucket via `ensure_bucket: true`).
4. **Onboarding Administrativo e Autenticação por API Key (`internal/auth`):**
   - Proteção das rotas `/v1/admin/*` via `ARKHOS_ADMIN_TOKEN` (`subtle.ConstantTimeCompare`).
   - Geração e validação de API Keys (`ak_live_<slug>_<random32>`) verificadas por hash `SHA-256`, validando status do cliente (`ACTIVE`), `scopes` (`files:write`, `files:read`), `allowed_path_prefixes` e `expires_at`.

#### 2.1.3. Contratos de API Entregues na J1
- **`POST /v1/admin/clients`**
  - Cria o cliente, gera a `KEK` de 32 bytes envelopada pelo KMS, criptografa `cloud_credentials` (se enviadas) e executa `EnsureBucket` se `ensure_bucket: true`.
- **`POST /v1/admin/clients/{client_id}/api-keys`**
  - Emite uma API Key para o cliente com `scopes` e `allowed_path_prefixes`, retornando o segredo em texto claro apenas no `201 Created`.
- **`POST /v1/files/upload`**
  - Headers: `Authorization: ApiKey <key>` (ou `Bearer <key>`), `X-Logical-Path: <path>`, `X-File-Metadata: <json_opcional>`.
  - Sanitiza `logical_path`, valida escopo/prefixo, faz stream criptografado em chunks de `4 MB` para o Big Bucket do cliente (`storage_object_key = "<logical_dir>/<file_id>_<filename>"`), persiste com `status = SEALED`, `version = 1` e retorna metadados do arquivo (`201 Created`).
- **`GET /v1/files/{file_id}/content`**
  - Valida que o arquivo pertence ao `client_id` autenticado e está `SEALED`, descriptografa os chunks em stream ($O(1)$ RAM), verificando cada tag GCM e `AAD`, e entrega o binário original com `Content-Type` e `ETag`.

#### 2.1.4. Incremento de Banco de Dados da J1
- Migration inicial criando as tabelas `clients`, `client_api_keys` e `files`.

#### 2.1.5. Critérios de Aceite (Definition of Done — J1)
- [ ] Testes unitários do motor `internal/crypto` validando arquivos vazios, arquivos menores que 1 chunk, arquivos exatamente de 4 MB, arquivos multi-chunk (ex: 10 MB), rejeição imediata em caso de byte adulterado, reordenação de chunks ou truncamento do último chunk (`final_flag != 0x01`).
- [ ] Testes unitários de `internal/kms` validando `WrapKEK`/`UnwrapKEK` e falha de autenticação se o `client_id` (`AAD`) for trocado.
- [ ] Testes de integração de ponta a ponta (Onboarding -> API Key -> Upload Stream -> Download Stream) rodando contra `LOCAL_DISK` e `AWS_S3` (MinIO).
- [ ] Criação da coleção Postman (`docs/arkhos.postman_collection.json`) cobrindo todos os fluxos da J1.

---

### Jornada 2 (J2): Ciclo de Vida de Leitura, Versionamento Imutável, HTTP Range & Links Temporários HMAC

#### 2.2.1. Objetivo e Valor de Produto
Transformar o cofre criptográfico básico da J1 em um sistema rico de gestão e entrega de arquivos. Ao final da J2, o cliente pode atualizar arquivos mantendo histórico imutável de versões (`v1, v2, v3...`), navegar pelas divisões/pastas do seu Big Bucket, fazer streaming parcial de vídeos/PDFs grandes criptografados (`HTTP Range 206 Partial Content`) sem descriptografar o arquivo inteiro, e gerar links temporários de download (`HMAC-SHA256`) para entregar ao frontend/usuário final.

#### 2.2.2. Escopo Funcional e Técnico da J2
1. **Versionamento Imutável por `(client_id, logical_path)`:**
   - Novos uploads no mesmo `logical_path` calculam atomicamente `version = COALESCE(MAX(version), 0) + 1`, geram novo `file_id` (`UUIDv7`), nova `DEK` e novo `storage_object_key`, preservando as versões anteriores intactas.
2. **Suporte a `HTTP Range Requests` em Chunks Criptografados:**
   - Ao receber `Range: bytes=start-end` no download, o Arkhos calcula exatamente quais chunks criptografados (`first_chunk..last_chunk`) cobrem o intervalo, solicita apenas os bytes correspondentes (`cipher_start..cipher_end`) ao Storage Provider, descriptografa somente esses chunks e retorna a fatia exata com status `206 Partial Content` e headers `Content-Range` e `Accept-Ranges: bytes`.
3. **Links Temporários de Download para `STREAM_ENVELOPE` (Stateless HMAC):**
   - Token assinado via `HMAC-SHA256` (derivado da `ARKHOS_MASTER_KEY`) contendo `file_id`, `client_id`, `expires_at` (Unix timestamp) e `disposition` (`inline` ou `attachment`).
   - Validação stateless em memória em tempo constante, permitindo download direto no navegador com suporte a `Range`.

#### 2.2.3. Contratos de API Entregues na J2
- **`GET /v1/files/{file_id}`**
  - Retorna todos os metadados do arquivo (`id`, `logical_path`, `version`, `mime_type`, `size_plaintext_bytes`, `sha256_plaintext`, `status`, `custom_metadata`, `created_at`, `sealed_at`) sem trafegar o binário.
- **`GET /v1/files?prefix=financeiro/2026/&include_versions=false&limit=50&cursor=...`**
  - Lista arquivos dentro do Big Bucket do cliente filtrando por prefixo de `logical_path` (respeitando `allowed_path_prefixes` da credencial) e filtros de `custom_metadata`.
  - Por padrão (`include_versions=false`), retorna apenas a última versão `SEALED` de cada `logical_path`. Com `include_versions=true`, lista todo o histórico de versões.
- **`GET /v1/files/{file_id}/content` (Evolução: Suporte a Header `Range`)**
  - Suporta `Range: bytes=start-end` retornando `206 Partial Content`.
- **`POST /v1/files/{file_id}/presign-download`**
  - Recebe `{ "ttl_seconds": 300, "disposition": "inline" }` e retorna `{ "download_url": ".../v1/files/{file_id}/download?token=...", "expires_at": "..." }`.
- **`GET /v1/files/{file_id}/download?token=<hmac_token>`**
  - Endpoint público (autenticado exclusivamente pelo `token` HMAC na query string) que faz stream descriptografado do arquivo (com suporte a `Range`).

#### 2.2.4. Incremento de Banco de Dados da J2
- Índices otimizados em `files` para busca por prefixo, versionamento `(client_id, logical_path, version DESC)` e índice GIN em `custom_metadata`.

#### 2.2.5. Critérios de Aceite (Definition of Done — J2)
- [ ] Testes unitários e de integração validando upload de 3 versões seguidas no mesmo `logical_path`, verificando que a listagem padrão retorna `v3` e `include_versions=true` retorna `v3, v2, v1`, todas baixáveis individualmente por seu `file_id`.
- [ ] Testes de `HTTP Range` cobrindo bytes dentro do primeiro chunk, bytes cruzando a fronteira entre o chunk 0 e o chunk 1, bytes no último chunk e ranges inválidos (`416 Range Not Satisfiable`).
- [ ] Testes do token HMAC de download cobrindo download válido, token expirado (`401/403`), token adulterado e tentativa de usar o token de um `file_id` em outro `file_id`.
- [ ] Coleção Postman atualizada com cenários da J2.

---

### Jornada 3 (J3): Paridade Multi-Cloud (AWS S3, GCP GCS, Azure Blob) & URLs Assinadas com Reconciliação (`PRESIGNED_CLOUD`)

#### 2.3.1. Objetivo e Valor de Produto
Habilitar a **abstração Multi-Cloud completa nas 3 grandes nuvens** e o segundo modo de operação do Arkhos (`PRESIGNED_CLOUD`). Clientes que precisam de offload de banda para arquivos pesados (como vídeos e mídias enviados direto pelo frontend/mobile para a Cloud) passam a contar com geração unificada de URLs assinadas nativas para AWS S3, Google Cloud Storage e Azure Blob Storage, com validação estrita de prazo e tamanho via Callback Síncrono (`/confirm`), *Lazy Check* e Worker de Reconciliação.

#### 2.3.2. Escopo Funcional e Técnico da J3
1. **Expansão Multi-Cloud no Ambiente Local (`iac/docker-compose.yml`):**
   - Adição dos emuladores **Azurite** (Azure Blob Storage) e **fake-gcs-server** (Google Cloud Storage) ao lado do PostgreSQL e MinIO.
2. **Adaptadores `GCP_GCS` e `AZURE_BLOB` (`internal/storage`):**
   - Implementação completa de `storage.Provider` para Google Cloud Storage e Azure Blob Storage (suportando tanto `STREAM_ENVELOPE` quanto `PRESIGNED_CLOUD`).
   - Equalização do delta de URLs assinadas (`required_headers`, incluindo obrigatoriamente `"x-ms-blob-type": "BlockBlob"` no Azure).
3. **Fluxo `PRESIGNED_CLOUD` e Reconciler Worker (`internal/worker`):**
   - Registro inicial com `status = PENDING_UPLOAD` e `upload_expires_at = NOW() + ttl_seconds`.
   - Endpoint `/confirm` que executa `Stat / HeadObject / GetProperties` na Cloud: valida existência, janela de prazo e tamanho exato (`size_bytes == size_plaintext_bytes`). Se violar a política (ex: upload maior/menor que o autorizado), deleta o objeto da Cloud imediatamente e marca `status = CORRUPTED` (`422 Unprocessable Entity`).
   - **Reconciler Worker em Background + Lazy Check no `GET /v1/files/{id}`:** Varre periodicamente registros `PENDING_UPLOAD` cujo `upload_expires_at < NOW()`. Se o objeto existir na Cloud, tiver sido enviado dentro do prazo (`LastModified <= upload_expires_at`) e tiver o tamanho exato, promove para `SEALED`; caso contrário, deleta qualquer lixo na Cloud e marca como `EXPIRED`.
   - **`presign-download` Polimórfico:** Para arquivos com `upload_mode == PRESIGNED_CLOUD`, o endpoint `POST /v1/files/{id}/presign-download` retorna a URL assinada nativa de leitura (`GET`) direto do S3, GCS ou Azure Blob.

#### 2.3.3. Contratos de API Entregues na J3
- **`POST /v1/files/presign-upload`**
  - Recebe `logical_path`, `content_type`, `size_bytes`, `sha256` (opcional), `ttl_seconds` e `metadata`.
  - Retorna `file_id`, `version`, `client_bucket`, `cloud_provider`, `upload_url`, `http_method: "PUT"`, `required_headers`, `expires_at` e `confirm_url`.
- **`POST /v1/files/{file_id}/confirm`**
  - Valida o objeto na Cloud via `Stat`, sela o arquivo (`status = SEALED`) ou rejeita/deleta em caso de violação de tamanho/prazo.
- **`POST /v1/files/{file_id}/presign-download` (Evolução Polimórfica)**
  - Retorna URL assinada nativa da Cloud para `PRESIGNED_CLOUD` e URL assinada HMAC do Arkhos para `STREAM_ENVELOPE`.

#### 2.3.4. Matriz de Equalização Multi-Cloud Implementada na J3

| Critério | AWS S3 (`aws-sdk-go-v2`) | GCP Cloud Storage (`storage`) | Azure Blob Storage (`azblob`) | Comportamento Unificado no Arkhos |
| :--- | :--- | :--- | :--- | :--- |
| **Mecanismo de Presign** | Presigned URL (SigV4) | Signed URL (V4 Signing) | Service / User Delegation SAS | `GeneratePresignedUpload()` retorna `URL`, `PUT` e `RequiredHeaders`. |
| **Headers Obrigatórios** | `Content-Type` | `Content-Type` | `Content-Type` + **`x-ms-blob-type: BlockBlob`** | Mapa `required_headers` injetado automaticamente pelo cliente. |
| **Validação de Tamanho** | Header assinado + `HeadObject` | Header assinado + `Attrs` | Validação pós-upload via `GetProperties` | `Stat()` no `/confirm` e no Worker; deleta objeto imediatamente se `size != size_plaintext_bytes`. |

#### 2.3.5. Critérios de Aceite (Definition of Done — J3)
- [ ] Testes de integração passando para as 3 clouds (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`) tanto no modo `STREAM_ENVELOPE` quanto no modo `PRESIGNED_CLOUD`.
- [ ] Teste de segurança garantindo que se um cliente fizer upload via URL assinada com tamanho diferente do declarado em `size_bytes`, o `/confirm` deleta o objeto do bucket, marca `CORRUPTED` e retorna `422`.
- [ ] Teste do `Reconciler Worker` validando: (a) recuperação automática para `SEALED` de arquivo enviado no prazo mas sem chamada ao `/confirm`, e (b) transição para `EXPIRED` quando o upload nunca ocorreu.
- [ ] Coleção Postman atualizada com fluxos Presigned Upload -> PUT -> Confirm -> Presigned Download.

---

### Jornada 4 (J4): Governança, Path Policies, WORM, Crypto-Shredding & Autenticação JWT

#### 2.4.1. Objetivo e Valor de Produto
Adicionar governança corporativa, conformidade regulatória (LGPD/GDPR/WORM) e federação de identidade ao Arkhos. Ao final da J4, os clientes podem autenticar via **JWT (OIDC/JWKS ou HMAC)** além de API Keys, configurar regras granulares por pasta (`client_path_policies`), proteger arquivos contra exclusão com trava **WORM (`retain_until`)**, executar **Crypto-Shredding** instantâneo (`DELETE ?shred=true`) e contar com expiração automática de arquivos (`expires_at`).

#### 2.4.2. Escopo Funcional e Técnico da J4
1. **Autenticação Dual Completa (API Key + JWT por Cliente):**
   - Validação de tokens `Bearer <JWT>` contra o `jwt_config` cadastrado no cliente (`issuer`, `audience`, `jwks_uri` com cache de chaves públicas ou `secret`, extraindo `actor` e `scopes`).
2. **Motor de Políticas por Pasta (`client_path_policies` com *Longest-Prefix Match*):**
   - Resolução automática da política cujo `path_prefix` normalizado for o prefixo mais longo que casa com o `logical_path` do arquivo.
   - Aplicação de restrições da política: `upload_mode` obrigatório (ex: forçar `STREAM_ENVELOPE` em `confidencial/`), `max_file_size_bytes`, `allowed_mime_types` (validado contra *Magic Bytes* no stream ou `Stat` no presigned), `retention_days` (calcula `retain_until`) e `default_ttl_seconds` (calcula `expires_at`), além da validação de `storage_quota_bytes` do cliente.
3. **Retenção Legal WORM (`retain_until`), Soft-Delete e Crypto-Shredding:**
   - Qualquer tentativa de `DELETE` (seja soft-delete ou shred) em um arquivo com `retain_until != NULL && retain_until > NOW()` é bloqueada com **`423 Locked`**.
   - `DELETE /v1/files/{id}` (ou `?shred=false`): executa *Soft-Delete* (`status = DELETED`, `deleted_at = NOW()`). Arquivos `DELETED` não aparecem nas listagens nem podem ser baixados.
   - `DELETE /v1/files/{id}?shred=true`: executa **Crypto-Shredding** — define `encrypted_dek = NULL` e `nonce_prefix = NULL` no PostgreSQL, deleta o objeto físico (`DeleteObject`) no Big Bucket da Cloud e marca `status = SHREDDED`, `deleted_at = NOW()`.
4. **Expiração Automática de Arquivos (`expires_at`) no Worker:**
   - O background worker identifica arquivos `SEALED` com `expires_at < NOW()` (e sem trava WORM ativa) e executa o shredding/limpeza automática no bucket e no banco (`status = EXPIRED`).

#### 2.4.3. Contratos de API Entregues na J4
- **`POST /v1/admin/clients/{client_id}/path-policies`**
  - Cria ou atualiza uma política de prefixo (`path_prefix`, `upload_mode`, `max_file_size_bytes`, `allowed_mime_types`, `retention_days`, `default_ttl_seconds`).
- **`GET /v1/admin/clients/{client_id}/path-policies`**
  - Lista as políticas configuradas para o Big Bucket do cliente.
- **`DELETE /v1/files/{file_id}?shred=false|true`**
  - Executa Soft-Delete ou Crypto-Shredding respeitando a trava WORM (`423 Locked`).

#### 2.4.4. Incremento de Banco de Dados da J4
- Migration criando a tabela `client_path_policies`.

#### 2.4.5. Critérios de Aceite (Definition of Done — J4)
- [ ] Testes unitários e de integração do resolvedor *Longest-Prefix Match* (ex: políticas para `financeiro/` e `financeiro/critico/`, garantindo que um upload em `financeiro/critico/2026/contrato.pdf` aplique a política mais específica).
- [ ] Teste comprovando rejeição de upload quando o arquivo real (detectado via *Magic Bytes*, ex: um executável ou texto renomeado para `.pdf`) viola o `allowed_mime_types` da pasta.
- [ ] Testes de WORM (`retain_until` no futuro retornando `423 Locked`), Soft-Delete (`status = DELETED`) e Crypto-Shredding (`status = SHREDDED`, `encrypted_dek IS NULL`, `nonce_prefix IS NULL` e objeto removido do bucket).
- [ ] Testes de autenticação JWT validando assinatura, `issuer`, `audience`, expiração e escopos.
- [ ] Coleção Postman atualizada com cenários da J4.

---

### Jornada 5 (J5): Auditoria Imutável Hash-Chained, CLI `arkhosctl`, Observabilidade & OpenTofu IaC

#### 2.5.1. Objetivo e Valor de Produto
Fechar o ciclo de prontidão para produção (*Production Readiness*) e auditabilidade criptográfica. Ao final da J5, toda operação sensível do Arkhos gera um registro encadeado criptograficamente por cliente (`SHA-256` hash chain) verificável matematicamente via API ou CLI, operadores contam com o binário administrativo **`arkhosctl`** e endpoints de observabilidade, e a infraestrutura multi-cloud pode ser provisionada via **OpenTofu (`tofu`)**.

#### 2.5.2. Escopo Funcional e Técnico da J5
1. **Trilha de Auditoria Imutável Particionada por Cliente (`audit_logs`):**
   - Cadeia criptográfica particionada por `chain_key` (`client_id::text` para operações de clientes, ou `'SYSTEM'` para operações administrativas), usando `pg_advisory_xact_lock(hashtext(chain_key))` na transação para garantir `seq_num` monotônico sem gargalo entre tenants diferentes.
   - Cálculo determinístico: `entry_hash = SHA256(prev_hash || "|" || chain_key || "|" || seq_num || "|" || created_at_utc_nano || "|" || actor || "|" || action || "|" || resource_id || "|" || canonical_json(payload))`.
   - Eventos auditados automaticamente: `CLIENT_CREATED`, `API_KEY_CREATED`, `PATH_POLICY_UPSERTED`, `FILE_UPLOADED`, `FILE_PRESIGNED`, `FILE_CONFIRMED`, `FILE_CORRUPTED`, `FILE_DOWNLOADED`, `FILE_DELETED`, `FILE_SHREDDED`, `FILE_EXPIRED`.
2. **Verificação Matemática da Cadeia (`GET /v1/audit-logs?verify=true`):**
   - Recalcula todos os hashes da cadeia do cliente desde `seq_num = 1` (`prev_hash = 64 zeros`) até o último evento e retorna `integrity_valid: true/false` (indicando o `broken_at_seq_num` caso qualquer linha tenha sido adulterada ou removida no banco).
3. **CLI Administrativo `arkhosctl` (`src/cmd/arkhosctl` -> `dist/arkhosctl`):**
   - Comandos para operadores:
     - `arkhosctl client create / list`
     - `arkhosctl apikey create`
     - `arkhosctl policy set / list`
     - `arkhosctl audit verify --client-id <uuid>`
4. **Observabilidade & Health Probes:**
   - Endpoints `GET /healthz` (liveness) e `GET /readyz` (readiness verificando conectividade com PostgreSQL) e logs estruturados JSON (`log/slog`) com redaction estrito de segredos.
5. **Infraestrutura como Código com OpenTofu (`iac/tofu/`):**
   - Módulos OpenTofu (`versions.tf`, `variables.tf`, `main.tf`, `outputs.tf`) para provisionamento reprodutível de Big Buckets e recursos base (AWS S3, GCP Cloud Storage, Azure Blob Storage) compatíveis com `tofu init` e `tofu validate`.

#### 2.5.3. Contratos de API Entregues na J5
- **`GET /v1/audit-logs?limit=100&verify=true`** (Para o cliente autenticado)
- **`GET /v1/admin/audit-logs?chain_key=SYSTEM&verify=true`** (Para auditoria administrativa global)
- **`GET /healthz`** e **`GET /readyz`**

#### 2.5.4. Incremento de Banco de Dados da J5
- Migration criando a tabela `audit_logs` com constraint `UNIQUE(chain_key, seq_num)`.

#### 2.5.5. Critérios de Aceite (Definition of Done — J5)
- [ ] Teste de concorrência disparando múltiplas operações paralelas para o mesmo cliente e para clientes distintos, provando que `seq_num` e `prev_hash -> entry_hash` permanecem 100% íntegros sem race condition.
- [ ] Teste de detecção de fraude: alterar manualmente 1 byte do `payload` ou deletar 1 linha de `audit_logs` diretamente no PostgreSQL e comprovar que `GET /v1/audit-logs?verify=true` detecta a quebra exata da cadeia (`integrity_valid: false`).
- [ ] Build limpo dos dois binários em `dist/arkhos` e `dist/arkhosctl`.
- [ ] Validação dos módulos OpenTofu em `iac/tofu/` e coleção Postman completa cobrindo da J1 à J5.

---

## 3. Especificações Técnicas de Referência (Transversais às Jornadas)

### 3.1. Layout Binário do Chunked AEAD (`AES-256-GCM`) & `HTTP Range`
1. **Sem Header Binário no Objeto do Bucket:** O objeto salvo no Cloud Storage contém estritamente a sequência contígua de chunks criptografados (`[chunk_0][chunk_1]...[chunk_N]`). Os parâmetros (`encrypted_dek`, `chunk_size_bytes`, `nonce_prefix`) ficam exclusivamente no PostgreSQL.
2. **Tamanho do Chunk:** Padrão de **`4 MB` (`4194304 bytes`)** de texto claro por chunk. Cada chunk criptografado ocupa `len(plaintext_chunk) + 16 bytes` (GCM Auth Tag), totalizando `4194320 bytes` para chunks cheios.
3. **Estrutura Determinística do Nonce (12 bytes por Chunk):**
   - `Bytes 0..6 (7 bytes)`: `nonce_prefix` aleatório gerado via `crypto/rand` por arquivo.
   - `Bytes 7..10 (4 bytes)`: `chunk_index` como `uint32` em **Big-Endian** (`0, 1, 2, ...`).
   - `Byte 11 (1 byte)`: `final_flag` (`0x00` para chunk intermediário; `0x01` obrigatoriamente no último chunk do arquivo).
4. **Estrutura Exata do AAD (*Additional Authenticated Data* — 21 bytes):**
   ```text
   AAD (21 bytes) = file_id (16 bytes raw UUIDv7) || chunk_index (4 bytes uint32 Big-Endian) || final_flag (1 byte: 0x00 ou 0x01)
   ```
5. **Fórmula de Offset para `HTTP Range` (`Range: bytes=start-end`):**
   - `chunk_Plain = 4194304`, `chunk_Cipher = 4194320`
   - `first_chunk = start / chunk_Plain`, `last_chunk = end / chunk_Plain`
   - Intervalo buscado no bucket: `cipher_start = first_chunk * chunk_Cipher` até `cipher_end = min(size_stored_bytes - 1, ((last_chunk + 1) * chunk_Cipher) - 1)`.

### 3.2. Interface `KMSProvider`

```go
package kms

import "context"

type ProviderType string

const (
    ProviderInternalMasterKey ProviderType = "INTERNAL_MASTER_KEY" // Padrão (J1)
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

---

## 4. Modelo de Dados Completo (PostgreSQL — `UUIDv7`)

### 4.1. Tabela `clients` *(Introduzida na J1)*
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
| `jwt_config` | `JSONB NULL` | Configuração opcional de JWT (`issuer`, `jwks_uri`, `audience`, `secret`, `allowed_scopes`) — ativada na J4. |
| `storage_quota_bytes` | `BIGINT NULL` | Quota máxima opcional do Big Bucket em bytes — validada na J4. |
| `created_at` / `updated_at` | `TIMESTAMPTZ` | Timestamps de controle. |

### 4.2. Tabela `client_api_keys` *(Introduzida na J1)*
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

### 4.3. Tabela `files` *(Introduzida na J1 e evoluída nas J2–J4)*
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` do arquivo (16 primeiros bytes do `AAD` no `STREAM_ENVELOPE`). |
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
| `expires_at` | `TIMESTAMPTZ NULL` | Data de expiração automática do arquivo (processada pelo Worker na J4). |
| `created_at` / `sealed_at` / `deleted_at` | `TIMESTAMPTZ NULL` | Timestamps de ciclo de vida. |

### 4.4. Tabela `client_path_policies` *(Introduzida na J4)*
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` da política. |
| `client_id` | `UUID` (FK -> `clients.id`) | Cliente dono da política (`UNIQUE(client_id, path_prefix)`). |
| `path_prefix` | `VARCHAR(512)` | Prefixo normalizado (ex: `financeiro/contratos-criticos/`). |
| `upload_mode` | `VARCHAR(32) NULL` | Força `STREAM_ENVELOPE` ou `PRESIGNED_CLOUD` neste prefixo. |
| `max_file_size_bytes` | `BIGINT NULL` | Tamanho máximo permitido por arquivo neste prefixo. |
| `allowed_mime_types` | `TEXT[] NULL` | Lista de MIME types autorizados. |
| `retention_days` | `INT NULL` | Se definido, aplica `retain_until = NOW() + retention_days` automaticamente (WORM). |
| `default_ttl_seconds` | `INT NULL` | Se definido, aplica `expires_at = NOW() + default_ttl_seconds` automaticamente. |
| `created_at` | `TIMESTAMPTZ` | Data de criação. |

### 4.5. Tabela `audit_logs` *(Introduzida na J5)*
| Coluna | Tipo | Descrição |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | `UUIDv7` do evento de auditoria. |
| `chain_key` | `VARCHAR(64)` | `client_id` (UUID string) ou `'SYSTEM'`. |
| `client_id` | `UUID NULL` | FK opcional para `clients.id` (`NULL` apenas quando `chain_key = 'SYSTEM'`). |
| `seq_num` | `BIGINT` | Número sequencial monotônico (`1, 2, 3...`) dentro da `chain_key` (`UNIQUE(chain_key, seq_num)`). |
| `actor` | `VARCHAR(255)` | Identificador de quem executou a ação (ex: `apikey:<id>`, `jwt:<sub>`, `admin`, `worker:reconciler`). |
| `action` | `VARCHAR(64)` | Ex: `CLIENT_CREATED`, `FILE_UPLOADED`, `FILE_PRESIGNED`, `FILE_CONFIRMED`, `FILE_DOWNLOADED`, `FILE_DELETED`, `FILE_SHREDDED`. |
| `resource_id` | `UUID NULL` | ID do recurso afetado (`file_id` ou `client_id`). |
| `payload` | `JSONB` | Dados canônicos do evento (`logical_path`, `version`, `sha256`, `status`, etc.). |
| `ip_address` | `VARCHAR(64) NULL` | IP de origem da requisição. |
| `prev_hash` | `CHAR(64)` | `entry_hash` do registro `seq_num - 1` da mesma `chain_key` (ou `64 zeros` para `seq_num = 1`). |
| `entry_hash` | `CHAR(64)` | `SHA256(prev_hash || "|" || chain_key || "|" || seq_num || "|" || created_at_utc_nano || "|" || actor || "|" || action || "|" || resource_id || "|" || canonical_json(payload))`. |
| `created_at` | `TIMESTAMPTZ` | Timestamp UTC da gravação. |

---

## 5. Estrutura de Diretórios do Repositório (`arkhos`)

```text
arkhos/
├── AGENTS.md            # Guia de engenharia e regras arquiteturais
├── docs/                # Documentação de arquitetura, análise de mercado, PRD, Plano, Glossário e Postman
│   ├── ANALISE_MERCADO_E_ARQUITETURA.md
│   ├── GLOSSARIO.md
│   ├── PLANO_IMPLEMENTACAO.md
│   ├── PRD.md
│   └── arkhos.postman_collection.json
├── iac/                 # Infraestrutura como Código (OpenTofu em iac/tofu/ e Docker Compose local)
├── src/                 # Código-fonte da aplicação Go (go.mod, cmd/arkhos, cmd/arkhosctl, internal/, pkg/, migrations/)
└── dist/                # Artefatos compilados (binários dist/arkhos e dist/arkhosctl)
```
