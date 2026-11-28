---
id: configuration
title: Onboarding do Cliente & Configuração
sidebar_label: Onboarding & Configuração
sidebar_position: 2
---

# Onboarding do Cliente, Autenticação e Políticas de Governança

Antes que uma aplicação cliente possa enviar ou consultar documentos, um administrador provisiona um **Tenant Cliente** (tabela `clients`) vinculado ao seu **Big Bucket**, configura a autenticação (**API Keys** e/ou **JWT**) e, opcionalmente, define **Políticas de Governança por Prefixo de Pasta**.

---

## 1. Provisionando um Tenant Cliente (Multi-Cloud ou Disco Local)

Cada cliente cadastrado é associado a um provedor de armazenamento (`LOCAL_DISK`, `AWS_S3`, `GCP_GCS` ou `AZURE_BLOB`) e recebe uma **KEK (`Key Encryption Key`)** exclusiva de 256 bits envelopada pelo `KMSProvider`.

### Opção A: Disco Local (`LOCAL_DISK`)

Ideal para desenvolvimento local, ambientes on-premises ou PersistentVolumes em Kubernetes:

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-local",
    "name": "Acme Local Portal",
    "cloud_provider": "LOCAL_DISK",
    "bucket_name": "arkhos-acme-local-bucket",
    "ensure_bucket": true
  }'
```

### Opção B: Amazon S3 ou Compatíveis (`AWS_S3`)

Compatível com AWS S3, MinIO, Ceph RGW ou Cloudflare R2:

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-s3-prod",
    "name": "Acme Production S3 Vault",
    "cloud_provider": "AWS_S3",
    "bucket_name": "arkhos-acme-s3-bucket",
    "ensure_bucket": true,
    "provider_config": {
      "region": "us-east-1",
      "endpoint": "http://127.0.0.1:9000",
      "access_key_id": "arkhosminio",
      "secret_access_key": "arkhosminiosecret",
      "use_path_style": true
    }
  }'
```

### Opção C: Google Cloud Storage (`GCP_GCS`)

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-gcs-prod",
    "name": "Acme GCS Vault",
    "cloud_provider": "GCP_GCS",
    "bucket_name": "arkhos-acme-gcs-bucket",
    "ensure_bucket": true,
    "provider_config": {
      "endpoint": "http://127.0.0.1:4443/storage/v1/",
      "access_id": "service-account@acme-project.iam.gserviceaccount.com"
    }
  }'
```

### Opção D: Azure Blob Storage (`AZURE_BLOB`)

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "acme-azure-prod",
    "name": "Acme Azure Blob Vault",
    "cloud_provider": "AZURE_BLOB",
    "bucket_name": "arkhos-acme-azure-container",
    "ensure_bucket": true,
    "provider_config": {
      "account_name": "devstoreaccount1",
      "account_key": "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
      "endpoint": "http://127.0.0.1:10000/devstoreaccount1"
    }
  }'
```

---

## 2. Configurando Autenticação Dual (API Keys & JWT)

As aplicações clientes podem se autenticar no Arkhos utilizando **API Keys** (`X-API-Key: ak_live_...`) ou **Tokens JWT** (`Authorization: Bearer <jwt>`).

### Emitindo API Keys com Escopos e Restrição de Pastas

Você pode emitir múltiplas API Keys por cliente, restringindo cada chave a **escopos** específicos e a **prefixos de pastas lógicas** autorizados:

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients/${CLIENT_ID}/api-keys" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "faturamento-writer",
    "scopes": ["files:read", "files:write", "presign:download"],
    "allowed_path_prefixes": ["financeiro/2026/", "relatorios/publicos/"]
  }'
```

| Escopo | Operações Permitidas ao Cliente |
| :--- | :--- |
| `files:read` | `GET /v1/files`, `GET /v1/files/{id}`, `GET /v1/files/{id}/content` (incluindo `HTTP Range`) |
| `files:write` | `POST /v1/files/upload` |
| `files:delete` | `DELETE /v1/files/{id}?shred=false\|true` |
| `presign:upload` | `POST /v1/files/presign-upload`, `POST /v1/files/{id}/confirm` |
| `presign:download` | `POST /v1/files/{id}/presign-download` |
| `audit:read` | `GET /v1/audit-logs?verify=true` |

:::caution Exibição Única do Segredo
O Arkhos nunca armazena API Keys em texto claro no PostgreSQL — apenas seu hash `SHA-256` (`key_hash`). Salve o valor `"api_key": "ak_live_..."` retornado no cofre de segredos da sua aplicação no momento da criação.
:::

### Configurando Autenticação JWT por Cliente (`HS256`, `RS256`, `ES256` / JWKS)

Se a sua aplicação ou Identity Provider (Keycloak, Auth0, AWS Cognito, Microsoft Entra ID) emite tokens JWT, configure o bloco `jwt_config` no cadastro do cliente:

```json
{
  "slug": "acme-jwt-tenant",
  "name": "Acme OIDC Tenant",
  "cloud_provider": "LOCAL_DISK",
  "bucket_name": "arkhos-acme-jwt-bucket",
  "ensure_bucket": true,
  "jwt_config": {
    "enabled": true,
    "issuer": "https://auth.acme.corp/",
    "audience": "arkhos-vault",
    "algorithms": ["RS256", "ES256"],
    "jwks_url": "https://auth.acme.corp/.well-known/jwks.json",
    "scopes_claim": "scope",
    "prefixes_claim": "allowed_prefixes"
  }
}
```

Quando o cliente envia `Authorization: Bearer <JWT>`, o Arkhos valida assinatura, `issuer`, `audience` e expiração, extraindo os escopos e prefixos permitidos diretamente das claims do token.

---

## 3. Políticas de Governança por Prefixo de Pasta (*Longest-Prefix Match*)

Você pode impor regras automáticas de governança em pastas específicas dentro do Big Bucket de um cliente via `POST /v1/admin/clients/{id}/path-policies`. A cada upload, o Arkhos aplica a política do **prefixo mais específico** (*longest-prefix match*):

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/admin/clients/${CLIENT_ID}/path-policies" \
  -H "Authorization: Bearer ${ARKHOS_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "path_prefix": "financeiro/notas-fiscais/",
    "max_size_bytes": 10485760,
    "allowed_mime_types": ["application/pdf", "text/xml", "application/xml"],
    "default_retain_days": 365,
    "auto_expire_days": 1825,
    "auto_shred_on_expire": true
  }'
```

- **`max_size_bytes`:** Rejeita qualquer upload em `financeiro/notas-fiscais/` maior que 10 MB (`HTTP 413`).
- **`allowed_mime_types`:** Valida os *Magic Bytes* reais do arquivo (primeiros 512 bytes) contra a lista permitida (`HTTP 415` caso não corresponda).
- **`default_retain_days`:** Aplica automaticamente 365 dias de **Retenção Legal WORM** (`retain_until`) mesmo que o cliente não envie `retain_days`.
- **`auto_expire_days` & `auto_shred_on_expire`:** Define `expires_at` automaticamente e instrui o Worker de Reconciliação a executar *Crypto-Shredding* quando o arquivo expirar.
