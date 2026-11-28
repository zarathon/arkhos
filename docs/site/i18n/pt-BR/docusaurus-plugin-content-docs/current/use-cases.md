---
id: use-cases
title: Casos de Uso & Fluxos do Cliente
sidebar_label: Casos de Uso & Fluxos
sidebar_position: 3
---

# Casos de Uso & Fluxos de Integração do Cliente

Este guia apresenta os **6 principais casos de uso** para aplicações clientes que consomem o Arkhos, mostrando quando e como utilizar cada padrão.

---

## Caso de Uso 1: Cofre de Documentos Confidenciais (`STREAM_ENVELOPE`)

**Quando usar:** Notas fiscais, prontuários médicos, contratos jurídicos, declarações fiscais ou qualquer arquivo que exija Envelope Encryption (`AES-256-GCM`) no servidor, inspeção de *Magic Bytes* e prova criptográfica de integridade.

```mermaid
sequenceDiagram
    participant App as Aplicação Cliente
    participant Arkhos as Arkhos Vault (:8080)
    participant KMS as KMSProvider (MasterKey -> KEK)
    participant Storage as Big Bucket (S3 / GCS / Azure / Disco)

    App->>Arkhos: POST /v1/files/upload (stream multipart)
    Arkhos->>KMS: Desenvelopa KEK do Cliente (cache em memória com TTL)
    Arkhos->>Arkhos: Gera DEK única de 256 bits via crypto/rand
    loop A cada Chunk de 4 MB em Texto Claro
        Arkhos->>Arkhos: Inspeciona Magic Bytes (chunk 0) + Atualiza SHA-256
        Arkhos->>Arkhos: Criptografa chunk com AES-256-GCM (7B rand + 4B seq + 1B flag EOF)
        Arkhos->>Storage: Grava chunk criptografado em stream no Big Bucket
    end
    Arkhos->>Arkhos: Envelopa DEK com a KEK do Cliente & Zera DEK em texto claro na RAM
    Arkhos-->>App: 201 Created (File ID, Versão, SHA-256, MIME Detectado)
```

### Exemplo: Upload de PDF Confidencial com Metadados Customizados

```bash
curl -sS -X POST "http://127.0.0.1:8080/v1/files/upload" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -F "logical_path=rh/folha/2026-11-bonus-executivo.pdf" \
  -F 'custom_metadata={"department":"rh","classification":"confidential","approver":"cfo@acme.corp"}' \
  -F "file=@./2026-11-bonus-executivo.pdf"
```

---

## Caso de Uso 2: Offload de Upload Direto Multi-Cloud (`PRESIGNED_CLOUD`)

**Quando usar:** Arquivos grandes de mídia, backups, vídeos ou uploads direto do navegador/app mobile onde você deseja que o frontend envie o binário diretamente para **AWS S3**, **Google Cloud Storage** ou **Azure Blob Storage**, enquanto o Arkhos garante autorização, janela máxima de prazo (`upload_expires_at`) e tamanho máximo exato (`max_size_bytes`).

### Equalizando o Delta Multi-Cloud (`required_headers`)

Provedores de nuvem exigem cabeçalhos HTTP diferentes em requisições `PUT` pré-assinadas (por exemplo, o Azure Blob Storage exige obrigatoriamente `x-ms-blob-type: BlockBlob`). O Arkhos abstrai essa diferença: sua aplicação cliente apenas itera sobre o mapa `required_headers` retornado pelo Arkhos e inclui esses cabeçalhos no `PUT`.

```mermaid
sequenceDiagram
    participant Frontend as Navegador / App Mobile
    participant Backend as Seu Backend Cliente
    participant Arkhos as Arkhos Vault (:8080)
    participant Cloud as AWS S3 / GCP GCS / Azure Blob

    Frontend->>Backend: Solicita slot de upload (nome, tamanho=1048576)
    Backend->>Arkhos: POST /v1/files/presign-upload (logical_path, max_size_bytes, ttl_seconds)
    Arkhos-->>Backend: 201 Created (file_id, upload_url, required_headers, expires_at)
    Backend-->>Frontend: Retorna upload_url & required_headers
    Frontend->>Cloud: PUT upload_url (com required_headers + binário)
    Cloud-->>Frontend: 200 OK / 201 Created
    Frontend->>Backend: Notifica conclusão do upload (file_id)
    Backend->>Arkhos: POST /v1/files/{file_id}/confirm
    Arkhos->>Cloud: HeadObject / Stat (Valida existência, prazo & tamanho <= max_size_bytes)
    alt Violação de Política (Tamanho Excedido ou Prazo Expirado)
        Arkhos->>Cloud: Deleta o Objeto da Cloud Imediatamente!
        Arkhos-->>Backend: 422 Unprocessable Entity (status=REJECTED_POLICY_VIOLATION)
    else Validado com Sucesso
        Arkhos-->>Backend: 200 OK (status=AVAILABLE, size_bytes real registrado)
    end
```

### Passo a Passo de Chamadas

```bash
# 1. Solicite uma URL de Upload Pré-Assinada (Máx 5 MB, prazo de 10 minutos)
PRESIGN_RES=$(curl -sS -X POST "http://127.0.0.1:8080/v1/files/presign-upload" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "logical_path": "midia/treinamento/onboarding-video.mp4",
    "content_type": "video/mp4",
    "max_size_bytes": 5242880,
    "ttl_seconds": 600,
    "custom_metadata": {"course": "security-101"}
  }')

FILE_ID=$(echo "$PRESIGN_RES" | jq -r '.file_id')
UPLOAD_URL=$(echo "$PRESIGN_RES" | jq -r '.upload_url')

# 2. Faça o PUT diretamente na URL da Cloud (incluindo os required_headers retornados)
curl -i -X PUT "${UPLOAD_URL}" \
  -H "Content-Type: video/mp4" \
  --data-binary "@./onboarding-video.mp4"

# 3. Confirme o Upload no Arkhos
curl -sS -X POST "http://127.0.0.1:8080/v1/files/${FILE_ID}/confirm" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" | jq .
```

---

## Caso de Uso 3: Versionamento Imutável de Documentos e Auditoria de Histórico

**Quando usar:** Revisões de contratos, retificações contábeis ou documentos normativos onde cada alteração deve preservar todas as versões anteriores intactas.

1. Envie `contratos/2026/fornecedor-msa.pdf` $\rightarrow$ O Arkhos cria a **`v1`** (`is_latest: true`).
2. Envie uma versão revisada para o mesmo `logical_path=contratos/2026/fornecedor-msa.pdf` $\rightarrow$ O Arkhos cria a **`v2`** (`is_latest: true`) e atualiza atomicamente a `v1` para `is_latest: false`.
3. Por padrão, `GET /v1/files?prefix=contratos/2026/` retorna apenas a versão ativa mais recente (`v2`).
4. Passe `include_versions=true` para listar toda a árvore de versões (`v2` e `v1`):

```bash
curl -sS "http://127.0.0.1:8080/v1/files?prefix=contratos/2026/fornecedor-msa.pdf&include_versions=true" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" | jq .
```

---

## Caso de Uso 4: Streaming Parcial e Navegação em Mídia (`HTTP Range`)

**Quando usar:** Leitura parcial de PDFs grandes, streaming de áudio ou vídeo criptografado onde o player/navegador solicita intervalos específicos de bytes (`Range: bytes=start-end`).

Como o Arkhos criptografa arquivos em **chunks determinísticos de `4 MB` (`4.194.304 bytes`)** (+ `16 bytes` da tag GCM por chunk), ele nunca precisa descriptografar o arquivo inteiro para atender um `Range`. Ele calcula exatamente quais chunks cobrem `start..end`, busca apenas esses blocos no storage, valida a autenticidade GCM e retorna o slice exato com **`HTTP 206 Partial Content`**:

```bash
# Solicita apenas os bytes 100 a 499 de um documento criptografado
curl -i "http://127.0.0.1:8080/v1/files/${FILE_ID}/content" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Range: bytes=100-499"
```

---

## Caso de Uso 5: Compartilhamento de Links Temporários com Usuários Finais

**Quando usar:** Permitir que o navegador do usuário final visualize ou baixe um documento diretamente sem expor a `X-API-Key` do seu backend e sem trafegar o binário pelo servidor da sua aplicação.

- Para arquivos **`STREAM_ENVELOPE`**: O Arkhos gera um **token stateless `HMAC-SHA256`** vinculado a `file_id`, `client_id`, `expires_at` e `disposition` (`inline` ou `attachment`). Quando o navegador acessa `/v1/files/{id}/download?token=...`, o Arkhos valida a assinatura HMAC e faz o stream descriptografado diretamente ao usuário.
- Para arquivos **`PRESIGNED_CLOUD`**: O Arkhos gera uma URL `GET` pré-assinada nativa apontando diretamente para o S3, GCS ou Azure Blob.

```bash
# Gera um link temporário de 5 minutos para visualização inline no navegador
curl -sS -X POST "http://127.0.0.1:8080/v1/files/${FILE_ID}/presign-download" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "ttl_seconds": 300,
    "disposition": "inline"
  }' | jq .
```

---

## Caso de Uso 6: Retenção Legal WORM, Crypto-Shredding (LGPD/GDPR) e Auditoria

**Quando usar:**
- **Compliance Regulatório (BACEN / Receita Federal / SEC Rule 17a-4):** Bloqueie documentos sob retenção **WORM** (`retain_days`) para que nem aplicações clientes nem administradores possam deletá-los antes do vencimento (`HTTP 423 Locked`).
- **Direito ao Esquecimento (LGPD / GDPR):** Destrua permanentemente dados sensíveis de um titular via **Crypto-Shredding** (`DELETE /v1/files/{id}?shred=true`). O Arkhos zera a `encrypted_dek` do arquivo no PostgreSQL, marca `status = SHREDDED` e remove o ciphertext físico do disco/cloud.
- **Auditorias com Prova Criptográfica Contra Adulteração:** Consulte `GET /v1/audit-logs?verify=true` para recalcular e validar toda a cadeia de hashes `SHA-256` (`entry_hash = SHA256(prev_hash | seq_num | action | actor | payload | timestamp)`).

```bash
# 1. Executa Crypto-Shredding em um arquivo (destruição irreversível da DEK + remoção física)
curl -sS -X DELETE "http://127.0.0.1:8080/v1/files/${FILE_ID}?shred=true" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" | jq .

# 2. Verifica a integridade criptográfica da trilha de auditoria do seu tenant
curl -sS "http://127.0.0.1:8080/v1/audit-logs?limit=20&verify=true" \
  -H "X-API-Key: ${ARKHOS_API_KEY}" | jq .
```
