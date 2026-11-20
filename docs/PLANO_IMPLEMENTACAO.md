# Plano de Implementação Orientado por Jornadas — Arkhos (`arkhos`)

> **Documento Derivado de:** [docs/PRD.md](file:///Users/zarathon/Devel/arkhos/docs/PRD.md) (`v3.0.0`) e [AGENTS.md](file:///Users/zarathon/Devel/arkhos/AGENTS.md)
> **Glossário de Referência:** [docs/GLOSSARIO.md](file:///Users/zarathon/Devel/arkhos/docs/GLOSSARIO.md)

Este plano traduz as **5 Jornadas Evolutivas (Vertical Slices)** do PRD em tarefas de engenharia acionáveis, arquivos exatos a serem criados/modificados, estratégia de **TDD (Test-Driven Development)**, grafo de paralelismo para execução multi-agente e checklist de verificação (**DoD**) por incremento.

---

## 1. Regras Globais de Execução (Invariantes)

1. **100% English Codebase:** Todo código Go, SQL, scripts, comentários, logs (`log/slog`) e mensagens de erro devem ser escritos exclusivamente em inglês.
2. **Ciclo TDD Estrito em Cada Tarefa:**
   - **Passo 1 (Red):** Escrever o arquivo `*_test.go` definindo o contrato e os casos de borda; rodar `go test` e confirmar a falha.
   - **Passo 2 (Green):** Implementar o código mais simples e direto (KISS) para passar no teste.
   - **Passo 3 (Refactor & Verify):** Rodar `cd /Users/zarathon/Devel/arkhos/src && go vet ./... && go test -race ./...`.
3. **Paths e Artefatos:**
   - Código Go em `src/` (`module github.com/zarathon/arkhos`).
   - Infraestrutura local e OpenTofu em `iac/`.
   - Binários compilados em `dist/arkhos` e `dist/arkhosctl`.
   - Coleção Postman atualizada incrementalmente em `docs/arkhos.postman_collection.json`.

---

## 2. Mapa de Dependências e Paralelismo entre Jornadas

```mermaid
flowchart TD
    subgraph Wave1 ["Onda 1: Fundação Sequencial (Jornada 1)"]
        J1A["J1.1 Contratos & Setup\nsrc/go.mod, internal/domain,\niac/docker-compose.yml, migrations/001"]
        J1B["J1.2 Crypto & KMS\ninternal/crypto, internal/kms"]
        J1C["J1.3 Storage Base\ninternal/storage (local + s3)"]
        J1D["J1.4 Repo, Auth, Service & API\ninternal/repository, auth, service, api, cmd/arkhos"]
        J1A --> J1B & J1C & J1D
        J1B & J1C --> J1D
    end

    subgraph Wave2 ["Onda 2: Evolução Altamente Paralela (Jornadas 2, 3, 4 e 5-Core)"]
        J2["Jornada 2 (Leitura & Range)\nVersionamento, Listagem, HTTP Range 206,\nTokens HMAC de Download"]
        J3["Jornada 3 (Multi-Cloud & Presigned)\nAdaptadores GCS + Azure, presign-upload,\n/confirm, Lazy Check & Reconciler Worker"]
        J4["Jornada 4 (Governança & Compliance)\nJWT Auth, Path Policies (Longest-Prefix),\nWORM (423 Locked), Soft-Delete & Crypto-Shredding"]
        J5Core["Jornada 5-Core (Audit Repo & OpenTofu)\nMigrations 003 (audit_logs), Audit Repository\nHash-Chained & Módulos OpenTofu (iac/tofu/)"]
    end

    subgraph Wave3 ["Onda 3: Consolidação Final (Jornada 5-Fechamento)"]
        J5Final["Jornada 5-Fechamento\nInjeção dos Hooks de Audit em todos os Services,\nGET /v1/audit-logs?verify=true, Health Probes,\nCLI dist/arkhosctl & Coleção Postman Completa"]
    end

    J1D --> J2 & J3 & J4 & J5Core
    J2 & J3 & J4 & J5Core --> J5Final
```

---

## 3. Detalhamento Passo a Passo por Jornada

---

### JORNADA 1 (J1): Onboarding de Cliente & Cofre Criptográfico Base (`STREAM_ENVELOPE`)

**Meta da J1:** Ao final desta jornada, o servidor `dist/arkhos` sobe conectado ao PostgreSQL e MinIO, permite criar Clientes (`POST /v1/admin/clients`), emitir API Keys (`POST /v1/admin/clients/{id}/api-keys`), fazer upload criptografado em stream de 4 MB (`POST /v1/files/upload`) e baixar o arquivo descriptografado em stream (`GET /v1/files/{id}/content`).

#### Tarefa J1.1 — Bootstrap do Módulo Go, Ambiente Local e Contratos de Domínio
- **Arquivos a criar:**
  - `src/go.mod` (`module github.com/zarathon/arkhos`, Go 1.23+, dependências iniciais: `pgx/v5`, `google/uuid`, `aws-sdk-go-v2`).
  - `iac/docker-compose.yml` (PostgreSQL 16 na porta `5432`, MinIO nas portas `9000/9001` com healthchecks).
  - `src/migrations/000001_init_core_schema.up.sql` e `.down.sql` (Tabelas `clients`, `client_api_keys`, `files` usando `UUID` para `UUIDv7`).
  - `src/internal/config/config.go` (Carregamento de variáveis de ambiente: `ARKHOS_PORT`, `ARKHOS_DATABASE_URL`, `ARKHOS_MASTER_KEY`, `ARKHOS_ADMIN_TOKEN`, `ARKHOS_LOCAL_STORAGE_DIR`).
  - `src/internal/domain/client.go`, `src/internal/domain/apikey.go`, `src/internal/domain/file.go`, `src/internal/domain/errors.go` (Entidades, enums e utilitário de sanitização `SanitizeLogicalPath` + construção de `StorageObjectKey`).
- **Testes TDD (`src/internal/domain/file_test.go`):**
  - Testar `SanitizeLogicalPath` bloqueando `..`, `//`, caminhos vazios, caracteres de controle e gerando `<logical_dir>/<file_id>_<filename>`.

#### Tarefa J1.2 — KMS Interno (`INTERNAL_MASTER_KEY`) e Motor Chunked `AES-256-GCM` ($O(1)$ RAM)
*(Pode rodar em paralelo com J1.3)*
- **Arquivos a criar:**
  - `src/internal/kms/kms.go` (Interface `KMSProvider` + cache em memória com TTL).
  - `src/internal/kms/internal_master.go` (`HKDF-SHA256` + `AES-256-GCM` com `AAD = client_id` raw 16 bytes).
  - `src/internal/kms/internal_master_test.go`.
  - `src/internal/crypto/stream.go` (implementação de `EncryptStream` e `DecryptStream` em chunks fixos de `4 MB`, Nonce de 12B = `7B prefix || 4B chunk_idx BE || 1B final_flag`, `AAD` de 21B = `16B file_id || 4B chunk_idx BE || 1B final_flag`, cálculo de `SHA-256` on-the-fly, detecção de *Magic Bytes* nos primeiros `512 bytes`, e zero-out de chaves).
  - `src/internal/crypto/stream_test.go`.
- **Testes TDD:**
  - `internal_master_test.go`: `WrapKEK` -> `UnwrapKEK` com sucesso; falha imediata ao tentar `UnwrapKEK` com `client_id` (`AAD`) diferente ou `ARKHOS_MASTER_KEY` incorreta.
  - `stream_test.go`:
    1. Payload vazio (`0 bytes`), payload pequeno (`1 KB`), payload exato de 1 chunk (`4 MB`), payload multi-chunk (`10.5 MB` -> 3 chunks).
    2. Adulteração de 1 bit no meio do ciphertext -> deve retornar erro de autenticação GCM.
    3. Troca da ordem do chunk 0 com o chunk 1 -> deve falhar no `AAD`/`Nonce`.
    4. Truncamento do último chunk (arquivo cortado no chunk 1 onde `final_flag == 0x00`) -> deve detectar truncamento e retornar erro antes de concluir o `io.Reader`.

#### Tarefa J1.3 — Adaptadores de Storage Base (`LOCAL_DISK` e `AWS_S3`)
*(Pode rodar em paralelo com J1.2)*
- **Arquivos a criar:**
  - `src/internal/storage/provider.go` (Interface `Provider`: `EnsureBucket`, `PutStream`, `GetStream`, `Stat`, `Delete`, `GeneratePresignedUpload`, `GeneratePresignedDownload` + Factory por `client`).
  - `src/internal/storage/local.go` e `src/internal/storage/local_test.go`.
  - `src/internal/storage/s3.go` e `src/internal/storage/s3_test.go` (Suporte a `endpoint_url` e `use_path_style` para compatibilidade nativa com MinIO e AWS S3).
- **Testes TDD:**
  - Ciclo completo `EnsureBucket` -> `PutStream` -> `Stat` -> `GetStream` -> `Delete` em diretório temporário (`t.TempDir()`) e no MinIO.

#### Tarefa J1.4 — Repositórios PostgreSQL, Auth (Admin + API Key), Services e Handlers HTTP
- **Arquivos a criar:**
  - `src/internal/repository/db.go`, `client_repo.go`, `apikey_repo.go`, `file_repo.go`.
  - `src/internal/auth/admin.go` (Middleware `ARKHOS_ADMIN_TOKEN` com `subtle.ConstantTimeCompare`).
  - `src/internal/auth/apikey.go` (Geração `ak_live_<slug>_<random32>`, hash `SHA-256`, middleware validando escopos e `allowed_path_prefixes`).
  - `src/internal/service/admin_service.go` e `src/internal/service/file_service.go`.
  - `src/internal/api/router.go`, `admin_handler.go`, `file_handler.go`, `response.go`.
  - `src/cmd/arkhos/main.go` (Entrypoint com graceful shutdown e auto-migrate/conexão `pgxpool`).
  - `docs/arkhos.postman_collection.json` (Coleção Postman inicial da J1).
- **Checklist de Verificação (DoD — J1):**
  - `cd src && go vet ./... && go test -race ./...`
  - `cd src && go build -o ../dist/arkhos ./cmd/arkhos`
  - Teste de integração executando `POST /v1/admin/clients` -> `POST /v1/admin/clients/{id}/api-keys` -> `POST /v1/files/upload` -> `GET /v1/files/{id}/content` e comparando o `SHA-256` do arquivo enviado e recebido.

---

### JORNADA 2 (J2): Versionamento Imutável, Listagem, `HTTP Range` & Links Temporários HMAC
*(Pode ser executada em paralelo com J3, J4 e J5-Core após a conclusão da J1)*

**Meta da J2:** Evoluir a experiência de leitura e organização no Big Bucket para arquivos `STREAM_ENVELOPE`.

#### Tarefa J2.1 — Cálculo de Offsets e Streaming Parcial (`HTTP Range 206 Partial Content`)
- **Arquivos a criar/modificar:**
  - `src/internal/crypto/range.go` e `src/internal/crypto/range_test.go` (Cálculo de `first_chunk`, `last_chunk`, `cipher_start`, `cipher_end` e `DecryptRangeStream` que descarta o prefixo do primeiro chunk e o sufixo do último chunk para entregar apenas os bytes solicitados em `Range: bytes=start-end`).
  - `src/internal/storage/local.go` e `s3.go` (Garantir que `GetStream` aceite `offset` e `length` para buscar apenas o intervalo `cipher_start..cipher_end`).
- **Testes TDD (`range_test.go`):**
  - Arquivo de `10 MB` (3 chunks de 4 MB, 4 MB, 2 MB):
    - Range dentro do chunk 0 (`bytes=100-500`).
    - Range cruzando a fronteira entre chunk 0 e chunk 1 (`bytes=4194000-4195000`).
    - Range até o último byte do chunk 2 (`bytes=10000000-10485759`).
    - Range aberto (`bytes=8388608-`) e range inválido retornando `416 Range Not Satisfiable`.

#### Tarefa J2.2 — Tokens Stateless `HMAC-SHA256` para Download Temporário
- **Arquivos a criar:**
  - `src/internal/auth/download_token.go` e `src/internal/auth/download_token_test.go`.
- **Comportamento:**
  - Deriva subchave dedicada de assinatura de tokens via `HKDF-SHA256` (`info = "arkhos-download-token-v1"`).
  - Assina e verifica payload compacto `file_id + client_id + expires_at + disposition` codificado em Base64URL.

#### Tarefa J2.3 — Versionamento Automático (`v1, v2...`), Metadados e Listagem por Prefixo
- **Arquivos a criar/modificar:**
  - `src/migrations/000002_indexes_versioning_metadata.up.sql` (Índices `(client_id, logical_path, version DESC)` e GIN em `custom_metadata`).
  - `src/internal/repository/file_repo.go` (Incremento atômico de `version` no upload; query `ListByPrefix` com `DISTINCT ON (client_id, logical_path) ... ORDER BY client_id, logical_path, version DESC` quando `include_versions=false`, e histórico completo quando `include_versions=true`).
  - `src/internal/api/file_handler.go`:
    - `GET /v1/files/{file_id}` (Metadados).
    - `GET /v1/files?prefix=...&include_versions=false` (Listagem e filtro JSONB).
    - `POST /v1/files/{file_id}/presign-download` (Emite link HMAC para `STREAM_ENVELOPE`).
    - `GET /v1/files/{file_id}/download?token=...` (Stream público validado por HMAC com suporte a `Range`).
- **Checklist de Verificação (DoD — J2):**
  - Testes de integração de versionamento (`v1, v2, v3`), listagem por pasta, `HTTP 206 Partial Content` e download via token HMAC.
  - Atualização de `docs/arkhos.postman_collection.json`.

---

### JORNADA 3 (J3): Paridade Multi-Cloud (S3, GCS, Azure) & URLs Assinadas com Reconciliação (`PRESIGNED_CLOUD`)
*(Pode ser executada em paralelo com J2, J4 e J5-Core após a conclusão da J1)*

**Meta da J3:** Plugar Google Cloud Storage e Azure Blob Storage, habilitar `POST /v1/files/presign-upload` e `POST /v1/files/{id}/confirm` nas 3 clouds e rodar o `Reconciler Worker`.

#### Tarefa J3.1 — Emuladores Multi-Cloud e Adaptadores `GCP_GCS` e `AZURE_BLOB`
- **Arquivos a criar/modificar:**
  - `iac/docker-compose.yml` (Adicionar `fake-gcs-server` na porta `4443` e `Azurite` na porta `10000`).
  - `src/internal/storage/gcs.go` e `src/internal/storage/gcs_test.go` (`cloud.google.com/go/storage`, incluindo `SignedURL` V4 para `PUT` e `GET`).
  - `src/internal/storage/azure.go` e `src/internal/storage/azure_test.go` (`github.com/Azure/azure-sdk-for-go/sdk/storage/azblob`, incluindo geração de Blob SAS URL e injeção obrigatória de `"x-ms-blob-type": "BlockBlob"` em `RequiredHeaders`).
  - `src/internal/storage/s3.go` (Completar `GeneratePresignedUpload` e `GeneratePresignedDownload` com `s3.NewPresignClient`).

#### Tarefa J3.2 — Fluxo `PRESIGNED_CLOUD` (`/presign-upload`, `/confirm`, *Lazy Check*) e `Reconciler Worker`
- **Arquivos a criar/modificar:**
  - `src/internal/service/presign_service.go` e `src/internal/service/presign_service_test.go`:
    - `CreatePresignedUpload`: grava registro `PENDING_UPLOAD` com `upload_expires_at = NOW() + ttl_seconds` e retorna URL assinada + `required_headers`.
    - `ConfirmUpload`: executa `provider.Stat(ctx, bucket, key)`. Verifica se o objeto existe, se foi enviado dentro do prazo e se `stat.SizeBytes == file.SizePlaintextBytes`. Se violar tamanho/política, chama `provider.Delete()` imediatamente, marca `status = CORRUPTED` e retorna erro `422 Unprocessable Entity`. Se válido, marca `status = SEALED`, `sealed_at = NOW()`.
    - Evolução polimórfica de `PresignDownload`: se `upload_mode == PRESIGNED_CLOUD`, retorna URL assinada nativa da Cloud (`S3/GCS/Azure`); se `STREAM_ENVELOPE`, retorna URL HMAC do Arkhos.
    - *Lazy Check* no `GetFileMetadata`: se o arquivo consultado estiver `PENDING_UPLOAD`, tenta reconciliar via `Stat` em tempo real antes de retornar.
  - `src/internal/worker/reconciler.go` e `src/internal/worker/reconciler_test.go`:
    - Ticker em background que busca lotes de arquivos `PENDING_UPLOAD` com `upload_expires_at < NOW()`, reconciliando para `SEALED` (se enviado a tempo e íntegro) ou deletando lixo na Cloud e marcando `EXPIRED`.
- **Checklist de Verificação (DoD — J3):**
  - Testes de integração de upload assinado, `PUT` real nos emuladores (MinIO, fake-gcs-server, Azurite), `/confirm` (caso feliz + caso de tamanho adulterado retornando `422` e apagando o blob) e `Reconciler Worker`.
  - Atualização de `docs/arkhos.postman_collection.json`.

---

### JORNADA 4 (J4): Governança, Path Policies, WORM, Crypto-Shredding & Autenticação JWT
*(Pode ser executada em paralelo com J2, J3 e J5-Core após a conclusão da J1)*

**Meta da J4:** Entregar controles enterprise de conformidade, políticas por pasta, retenção legal imutável (WORM), destruição criptográfica e autenticação JWT.

#### Tarefa J4.1 — Autenticação Dual Completa (Validador JWT / JWKS / HMAC por Cliente)
- **Arquivos a criar/modificar:**
  - `src/internal/auth/jwt.go` e `src/internal/auth/jwt_test.go` (Validação de tokens JWT contra o `jwt_config` do cliente: verificação de assinatura via segredo HMAC ou chaves públicas JWKS com cache, validação de `iss`, `aud`, `exp` e extração de `scopes` e `actor`).
  - `src/internal/auth/middleware.go` (Dispatcher unificado: se o token começar com `ak_live_` ou usar esquema `ApiKey`, valida via `apikey.go`; caso contrário, se for um JWT de 3 partes em `Bearer`, valida via `jwt.go`).

#### Tarefa J4.2 — Políticas por Pasta (`client_path_policies`) com *Longest-Prefix Match*
- **Arquivos a criar:**
  - `src/migrations/000003_client_path_policies.up.sql` e `.down.sql`.
  - `src/internal/domain/policy.go` e `src/internal/domain/policy_test.go` (Algoritmo puro de *Longest-Prefix Match* + validação de `upload_mode`, `max_file_size_bytes`, `allowed_mime_types`, cálculo de `retain_until` a partir de `retention_days` e `expires_at` a partir de `default_ttl_seconds`).
  - `src/internal/repository/policy_repo.go`.
  - Rotas `POST /v1/admin/clients/{client_id}/path-policies` e `GET /v1/admin/clients/{client_id}/path-policies`.

#### Tarefa J4.3 — WORM (`retain_until`), Soft-Delete, Crypto-Shredding (`?shred=true`) e Expiração (`expires_at`)
- **Arquivos a criar/modificar:**
  - `src/internal/service/file_service.go`:
    - `DeleteFile(ctx, clientID, fileID, shred bool)`:
      1. Verifica se `file.RetainUntil != nil && file.RetainUntil.After( time.Now() )` -> se verdadeiro, retorna `domain.ErrWORMLocked` (`HTTP 423 Locked`).
      2. Se `shred == false`: atualiza `status = DELETED`, `deleted_at = NOW()`.
      3. Se `shred == true`: chama `provider.Delete(ctx, bucket, key)`, executa `UPDATE files SET encrypted_dek = NULL, nonce_prefix = NULL, status = 'SHREDDED', deleted_at = NOW() WHERE id = $1`.
  - `src/internal/worker/reconciler.go`:
    - Adicionar passo de expiração automática para arquivos `SEALED` com `expires_at < NOW()` (e sem WORM ativo), removendo os bytes da Cloud, zerando a `DEK` e marcando `status = EXPIRED`.
- **Checklist de Verificação (DoD — J4):**
  - Testes unitários e de integração cobrindo *Longest-Prefix Match*, bloqueio de MIME type falso via *Magic Bytes*, bloqueio WORM (`423 Locked`), Soft-Delete vs. Crypto-Shredding e JWT Auth.
  - Atualização de `docs/arkhos.postman_collection.json`.

---

### JORNADA 5 (J5): Auditoria Imutável Hash-Chained, CLI `arkhosctl`, Observabilidade & OpenTofu IaC

**Meta da J5:** Garantir rastreabilidade matemática à prova de adulteração, ferramenta de linha de comando para operadores e provisionamento multi-cloud com OpenTofu.

#### Tarefa J5.1 (J5-Core) — Repositório e Verificador de Auditoria Hash-Chained Particionada
*(Pode rodar em paralelo logo após a J1)*
- **Arquivos a criar:**
  - `src/migrations/000004_audit_logs.up.sql` e `.down.sql` (Tabela `audit_logs` com `UNIQUE(chain_key, seq_num)`).
  - `src/internal/domain/audit.go` e `src/internal/domain/audit_test.go` (Serialização JSON canônica e função determinística `ComputeAuditEntryHash`).
  - `src/internal/repository/audit_repo.go` e `src/internal/repository/audit_repo_test.go`:
    - Gravação transacional com `SELECT pg_advisory_xact_lock(hashtext($1))` sobre a `chain_key` (`client_id` ou `'SYSTEM'`), buscando o último `(seq_num, entry_hash)` daquela cadeia e inserindo `seq_num + 1`.
    - Método `VerifyChain(ctx, chainKey)` que percorre os registros ordenados por `seq_num ASC`, recalculando cada `entry_hash` e validando `prev_hash`.

#### Tarefa J5.2 (J5-Core) — Módulos OpenTofu Multi-Cloud (`iac/tofu/`)
*(100% paralelo desde o início do projeto)*
- **Arquivos a criar:**
  - `iac/tofu/versions.tf` (OpenTofu >= 1.6, providers `aws`, `google`, `azurerm`).
  - `iac/tofu/variables.tf`, `iac/tofu/main.tf`, `iac/tofu/outputs.tf` (Provisionamento modular de Big Buckets com bloqueio de acesso público, versionamento/criptografia nativa e políticas mínimas de IAM).
  - `iac/tofu/terraform.tfvars.example`.

#### Tarefa J5.3 (J5-Fechamento) — Integração de Auditoria, Health Probes e CLI `arkhosctl`
- **Arquivos a criar/modificar:**
  - Conectar chamadas de auditoria em `admin_service.go`, `file_service.go`, `presign_service.go` e `reconciler.go`.
  - Endpoints `GET /v1/audit-logs?verify=true`, `GET /v1/admin/audit-logs?chain_key=...&verify=true`, `GET /healthz` e `GET /readyz`.
  - `src/cmd/arkhosctl/main.go` (CLI administrativo compilado para `dist/arkhosctl` com subcomandos `client`, `apikey`, `policy` e `audit verify`).
- **Checklist de Verificação Final (DoD — J5):**
  - Teste de concorrência com goroutines gravando logs simultâneos no mesmo `client_id` e em múltiplos `client_id`s.
  - Teste de adulteração direta no banco provando que `VerifyChain` retorna `integrity_valid: false` no `seq_num` exato modificado.
  - Compilação dos binários finais: `dist/arkhos` e `dist/arkhosctl`.
  - Coleção Postman finalizada cobrindo todas as 5 jornadas.
