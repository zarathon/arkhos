---
id: intro
title: Visão Geral & Quickstart do Cliente
sidebar_label: Visão Geral & Quickstart
sidebar_position: 1
slug: /
---

# Guia do Cliente & Integração — Arkhos File Vault

<p align="center">
  <img src="/img/arkhos-banner.png" alt="Arkhos — Secure Multi-Tenant Object Storage Abstraction" width="760" />
</p>

Bem-vindo à documentação do cliente do **Arkhos File Vault**. O Arkhos é um microserviço backend multi-tenant que fornece à sua aplicação uma API única e padronizada para armazenar, criptografar, versionar, compartilhar e auditar arquivos na **AWS S3**, **Google Cloud Storage**, **Azure Blob Storage** e **Disco Local (`LOCAL_DISK`)**.

---

## Por que Consumir o Arkhos na sua Aplicação Cliente?

Em vez de acoplar SDKs específicos de cada nuvem (`aws-sdk`, `cloud.google.com/go/storage`, `azblob`), gerenciar chaves criptográficas manualmente ou reescrever validações de arquivos em cada microserviço, sua aplicação consome o **Arkhos** via chamadas REST padronizadas ou pelo SDK oficial em Go (`pkg/arkhos`):

```mermaid
flowchart LR
    subgraph ClientApp["Sua Aplicação Cliente (Web, Mobile ou Microserviço)"]
        UI["Frontend / Navegador"]
        Backend["Serviço Backend (REST / pkg/arkhos)"]
    end

    subgraph Arkhos["Arkhos File Vault (:8080)"]
        Auth["Autenticação Dual (API Key / JWT)"]
        Stream["Motor AES-256-GCM Chunked em O(1) RAM"]
        Presign["Presigner Multi-Cloud Unificado & Reconciliador"]
        Audit["Trilha de Auditoria Encadeada por Hash"]
    end

    subgraph Clouds["Big Bucket do seu Tenant"]
        S3["AWS S3 / MinIO"]
        GCS["Google Cloud Storage"]
        Azure["Azure Blob Storage"]
        Disk["Disco Local (LOCAL_DISK)"]
    end

    Backend -->|"1. STREAM_ENVELOPE (Upload / Download / Range)"| Auth
    Backend -->|"2. PRESIGNED_CLOUD (Solicita PUT/GET Assinado)"| Auth
    Auth --> Stream
    Auth --> Presign
    Auth --> Audit
    Stream --> Clouds
    UI -.->|"PUT Direto Assinado (com required_headers)"| Clouds
    Presign -.->|"Valida Tamanho & Prazo (/confirm)"| Clouds
```

### Capacidades Principais Disponíveis para sua Aplicação

1. **"1 Big Bucket por Cliente + Divisão Lógica Livre":**
   Seu tenant recebe um bucket isolado na nuvem (ou diretório local). Dentro desse bucket, sua aplicação organiza os documentos livremente passando qualquer `logical_path` (ex: `financeiro/2026/11/nf-901.pdf` ou `rh/contratos/func-42.docx`).
2. **Dois Modos de Upload e Entrega:**
   - **`STREAM_ENVELOPE` (Cofre Criptografado Zero-Trust):** Sua aplicação envia arquivos em stream com consumo constante de memória ($O(1)$ RAM) para o Arkhos. O Arkhos inspeciona os *Magic Bytes*, calcula o `SHA-256` em tempo real e criptografa o fluxo em blocos de `4 MB` com `AES-256-GCM` usando uma **DEK** (*Data Encryption Key*) exclusiva por arquivo, protegida pela **KEK** (*Key Encryption Key*) do seu cliente.
   - **`PRESIGNED_CLOUD` (Offload Direto para a Cloud):** Seu backend solicita uma URL assinada com prazo e limite estrito de bytes (`POST /v1/files/presign-upload`), seu frontend faz o `PUT` direto no S3/GCS/Azure repassando os `required_headers` normalizados, e seu backend confirma a conclusão (`POST /v1/files/{id}/confirm`).
3. **Versionamento Imutável Automático (`v1, v2, ...`):**
   Enviar um novo arquivo para um `logical_path` já existente nunca sobrescreve o anterior; o Arkhos cria automaticamente a `v2`, marca-a como `is_latest = true` e preserva a `v1` intacta para auditoria e histórico.
4. **Governança Corporativa (WORM, Crypto-Shredding e Auditoria Encadeada):**
   Proteja documentos regulatórios com bloqueio **WORM** (*Write Once, Read Many*, retornando `HTTP 423 Locked` em tentativas de exclusão), destrua dados sensíveis instantaneamente via **Crypto-Shredding** (`DELETE /v1/files/{id}?shred=true`) e verifique cada operação criptograficamente via `GET /v1/audit-logs?verify=true`.

---

## Quickstart do Cliente em 5 Minutos

### Passo 1: Suba o Arkhos e a Infraestrutura Local

```bash
# 1. Suba o PostgreSQL 16, MinIO (S3), fake-gcs-server (GCS) e Azurite (Azure)
docker compose -f iac/docker-compose.yml up -d

# 2. Compile o servidor Arkhos e o CLI arkhosctl
cd src
go build -o ../dist/arkhos ./cmd/arkhos
go build -o ../dist/arkhosctl ./cmd/arkhosctl
cd ..

# 3. Inicie o servidor Arkhos na porta 8080
export ARKHOS_PORT=8080
export ARKHOS_DATABASE_URL="postgres://arkhos:arkhos@127.0.0.1:5432/arkhos?sslmode=disable"
export ARKHOS_MASTER_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"
export ARKHOS_LOCAL_STORAGE_DIR="./data/storage"

./dist/arkhos
```

### Passo 2: Cadastre sua Aplicação Cliente e Emita uma API Key

Use o `arkhosctl` (ou a API REST Admin) para cadastrar seu tenant e obter sua `X-API-Key`:

```bash
export ARKHOS_SERVER_URL="http://127.0.0.1:8080"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"

# Crie um cliente usando LOCAL_DISK (ou AWS_S3, GCP_GCS, AZURE_BLOB)
./dist/arkhosctl client create \
  --slug acme-portal \
  --name "Acme Customer Portal" \
  --provider LOCAL_DISK \
  --bucket arkhos-acme-bucket \
  --ensure-bucket

# Emita uma API Key com escopos definidos para sua aplicação
./dist/arkhosctl apikey create \
  --client-id <UUID_DO_SEU_CLIENTE> \
  --name "acme-backend-key" \
  --scopes "files:read,files:write,files:delete,presign:upload,presign:download,audit:read" \
  --prefixes "*"
```

### Passo 3: Faça Upload e Download do seu Primeiro Arquivo Criptografado

```bash
export ARKHOS_API_KEY="ak_live_..."

# 1. Envie e criptografe um documento em stream O(1) RAM
curl -sS -X POST "http://127.0.0.1:8080/v1/files/upload" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -F "logical_path=financeiro/2026/11/nf-001.pdf" \
  -F 'custom_metadata={"category":"invoice","customer_id":"cust_99"}' \
  -F "retain_days=365" \
  -F "file=@./nf-001.pdf" | jq .

# 2. Liste documentos do seu Big Bucket filtrando por prefixo de pasta e metadado JSONB
curl -sS "http://127.0.0.1:8080/v1/files?prefix=financeiro/2026/&metadata.category=invoice" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" | jq .

# 3. Baixe o documento descriptografado em stream
curl -sS "http://127.0.0.1:8080/v1/files/<FILE_UUID>/content" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -o nf-001-descriptografada.pdf
```
