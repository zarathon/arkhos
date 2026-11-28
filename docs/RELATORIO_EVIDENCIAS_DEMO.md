# Relatório de Evidências End-to-End — Aplicação Cliente Web (`arkhos-demo`)

Este relatório documenta a execução real end-to-end da aplicação web cliente de exemplo ([`src/cmd/arkhos-demo/main.go`](../src/cmd/arkhos-demo/main.go) / [`src/internal/demoapp/app.go`](../src/internal/demoapp/app.go)) consumindo o servidor **Arkhos** ([`src/cmd/arkhos/main.go`](../src/cmd/arkhos/main.go)) através do SDK oficial em Go ([`src/pkg/arkhos/client.go`](../src/pkg/arkhos/client.go)) utilizando o provedor **`LOCAL_DISK`**.

---

## 1. Arquitetura do Fluxo Executado

```mermaid
sequenceDiagram
    participant Browser as Navegador / Usuário (:3000)
    participant DemoApp as arkhos-demo (pkg/arkhos SDK)
    participant Arkhos as Arkhos Vault Server (:8080)
    participant PG as PostgreSQL 16 (Metadados & Audit Chain)
    participant Disk as LOCAL_DISK (Big Bucket Ciphertext)

    Note over DemoApp,Arkhos: 1. Auto-Bootstrap na Inicialização
    DemoApp->>Arkhos: POST /v1/admin/clients (LOCAL_DISK, ensure_bucket=true)
    Arkhos->>Disk: Cria diretório arkhos-acme-local-bucket/
    Arkhos->>PG: Persiste Tenant + KEK envelopada (HKDF-SHA256 + AES-256-GCM)
    DemoApp->>Arkhos: POST /v1/admin/clients/{id}/api-keys

    Note over Browser,Disk: 2. Cadastro e Upload em Stream O(1) RAM
    Browser->>DemoApp: POST /documents (multipart/form-data stream)
    DemoApp->>Arkhos: POST /v1/files/upload (sdk.UploadStream)
    Arkhos->>Disk: Grava chunks AES-256-GCM (4 MB) + SHA-256 + Magic Bytes on-the-fly
    Arkhos->>PG: Grava File (v1 / v2) + Audit Log (#3, #4, #5)

    Note over Browser,Disk: 3. Listagem, Filtros, Download & Link HMAC
    Browser->>DemoApp: GET /?prefix=...&category=...&include_versions=true
    DemoApp->>Arkhos: GET /v1/files & GET /v1/audit-logs?verify=true
    Browser->>DemoApp: POST /documents/{id}/share
    DemoApp->>Arkhos: POST /v1/files/{id}/presign-download (HMAC-SHA256 stateless)
    Browser->>Arkhos: GET /v1/files/{id}/download?token=... (Stream Descriptografado)

    Note over Browser,Disk: 4. Governança WORM (423 Locked) & Crypto-Shredding
    Browser->>DemoApp: POST /documents/{worm_id}/delete?shred=true
    DemoApp->>Arkhos: DELETE /v1/files/{worm_id}?shred=true -> HTTP 423 WORM_LOCKED
    Browser->>DemoApp: POST /documents/{v2_id}/delete?shred=true
    DemoApp->>Arkhos: DELETE /v1/files/{v2_id}?shred=true
    Arkhos->>PG: Zera encrypted_dek (status=SHREDDED) + Audit Log (#8)
    Arkhos->>Disk: Remove arquivo físico criptografado do disco
```

---

## 2. Ambiente e Inicialização dos Serviços

| Componente | Endpoint / Recurso | Status | Evidência de Log / Probe |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 16** | `127.0.0.1:5433/arkhos` | `healthy` | Migrations `000001`..`000004` aplicadas automaticamente |
| **Servidor Arkhos (`dist/arkhos`)** | `http://127.0.0.1:8080` | `status: ok / ready` | `GET /healthz` $\rightarrow$ `{"status":"ok"}` / `GET /readyz` $\rightarrow$ `{"status":"ready"}` |
| **App Cliente (`dist/arkhos-demo`)** | `http://127.0.0.1:3000` | `running` | Auto-provisionou tenant `acme-local-portal-2026` (`ID: 01a2228d-1613-7278-9c5a-b889d838662b`) |
| **Big Bucket (`LOCAL_DISK`)** | `arkhos-acme-local-bucket` | `active` | Diretório físico criado automaticamente pelo `EnsureBucket` |

---

## 3. Evidências Visuais e Técnicas por Fluxo

### Fluxo 1: Auto-Onboarding em `LOCAL_DISK` e Dashboard Inicial (`GET /`)
- Ao iniciar sem `ARKHOS_API_KEY`, o `arkhos-demo` invocou `POST /v1/admin/clients` e `POST /v1/admin/clients/{id}/api-keys`.
- O painel inicial exibe o Big Bucket `arkhos-acme-local-bucket`, o tenant `acme-local-portal-2026` e os **2 eventos iniciais na trilha de auditoria** (`#1 CLIENT_CREATED` com `prev_hash = 0000...0000` e `#2 API_KEY_CREATED`), com o selo verde **`Chain Integrity Verified (2 entries)`**.

![Fluxo 1 — Dashboard Inicial e Auto-Onboarding](assets/evidence/evidence_01_empty_dashboard.png)

---

### Fluxo 2: Página Web de Cadastro de Novos Documentos (`GET /documents/new`)
- Renderiza o formulário completo ([`src/internal/demoapp/templates/new.html`](../src/internal/demoapp/templates/new.html)) permitindo informar:
  - **Logical Folder / Partition** (divisão livre dentro do Big Bucket do cliente);
  - **Category (`custom_metadata.category`)**, **Author (`custom_metadata.author`)** e **Description (`custom_metadata.description`)** indexados em JSONB (`GIN`) no PostgreSQL;
  - **WORM Retention Lock (`retain_days`)** para proteção contra exclusão/alteração;
  - **Document File** enviado via stream multipart (`O(1)` RAM).

![Fluxo 2 — Página de Cadastro de Novo Documento](assets/evidence/evidence_02_new_document_form.png)

---

### Fluxo 3: Upload em Stream `O(1)` RAM com Detecção por *Magic Bytes* (`POST /documents`)
- **Arquivo enviado:** `q4-audit-report.pdf` na pasta lógica `finance/2026`.
- **Resultado no Arkhos:**
  - `ID`: `01a2228e-13ac-76d9-bd11-3c1779edf8b9`
  - `LogicalPath`: `finance/2026/q4-audit-report.pdf` (**`v1`**)
  - `MimeType` detectado nos primeiros 512 bytes: `application/pdf`
  - Tamanho Plaintext vs. Criptografado: **`123 B` plaintext $\rightarrow$ `139 B` criptografado** (`+16 bytes` da tag de autenticação `AES-256-GCM`).
  - Evento `#3 FILE_UPLOADED` encadeado na trilha de auditoria.

![Fluxo 3 — Primeiro Documento Criptografado (PDF v1)](assets/evidence/evidence_03_first_upload_success.png)

---

### Fluxo 4: Cadastro de Contrato com Retenção Legal WORM de 365 Dias
- **Arquivo enviado:** `master-service-agreement.txt` na pasta `legal/contracts` com `retain_days = 365` e metadado `category = contract`.
- **Resultado no Arkhos:**
  - `ID`: `01a2228e-16d6-75ad-95c0-6d6064fd54f2`
  - `MimeType` detectado: `text/plain; charset=utf-8`
  - Selo laranja exibido na tabela: **`WORM Locked until 2027-11-28 14:27:47 UTC`**.

![Fluxo 4 — Segundo Documento com Retenção WORM de 365 Dias](assets/evidence/evidence_04_second_upload_worm_locked.png)

---

### Fluxo 5: Versionamento Imutável Automático (`v1` $\rightarrow$ `v2`)
- **Ação:** Novo upload de `q4-audit-report.pdf` para o mesmo caminho lógico `finance/2026/q4-audit-report.pdf`.
- **Resultado:**
  - O Arkhos preservou a `v1` intacta (`123 B`) e criou automaticamente a **`v2`** (`ID: 01a2228e-19a9-7a44-94c9-27e9a35c563c`, `145 B` plaintext / `161 B` criptografado) marcada como `is_latest = true`.
  - Ao marcar o checkbox **`Show all versions (v1, v2...)`**, a listagem exibe lado a lado as versões `v2` e `v1` com seus respectivos hashes `SHA-256` e metadados.

![Fluxo 5 — Versionamento Imutável Automático (v1 e v2)](assets/evidence/evidence_05_version_history_v1_v2.png)

---

### Fluxo 6: Filtragem Combinada por Prefixo de Pasta e Metadados JSONB
- **Consulta:** `GET /?prefix=legal/&category=contract`
- **Resultado:** O SDK repassou `prefix=legal/` e `metadata.category=contract` para `GET /v1/files`, retornando exclusivamente o contrato `legal/contracts/master-service-agreement.txt`.

![Fluxo 6 — Filtro por Prefixo de Pasta e Metadado JSONB](assets/evidence/evidence_06_filtered_by_prefix_and_category.png)

---

### Fluxo 7: Download Descriptografado e Link Temporário Stateless (`HMAC-SHA256`)
- **Download via App Cliente (`GET /documents/{id}/download`):** Retornou o PDF descriptografado byte-a-byte idêntico ao payload original da `v2` (registrando o evento `#6 FILE_DOWNLOADED` com `actor = apikey:...`).
- **Geração de Link Temporário (`POST /documents/{id}/share`):** Gerou a URL assinada stateless válida por 5 minutos:
  ```text
  http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/download?token=eyJmaWxlX2lkIjoiMDFhMjIyOGUtMTlhOS03YTQ0LTk0YzktMjdlOWEzNWM1NjNjIiwiY2xpZW50X2lkIjoiMDFhMjIyOGQtMTYxMy03Mjc4LTljNWEtYjg4OWQ4Mzg2NjJiIiwiZXhwaXJlc19hdCI6MTc5NTg3NjM2OSwiZGlzcG9zaXRpb24iOiJpbmxpbmUifQ.jppb_f6ldiMoP3kuYJnijuXmVGhizmkdjaomCESFZlw
  ```
- **Acesso direto ao Link HMAC:** Retornou o conteúdo descriptografado sem exigir cabeçalho `X-API-Key` e registrou o evento `#7 FILE_DOWNLOADED` com **`actor = token:hmac`**.

![Fluxo 7 — Geração e Consumo de Link Temporário Stateless HMAC-SHA256](assets/evidence/evidence_07_stateless_hmac_share_link.png)

---

### Fluxo 8: Tentativa de Exclusão de Arquivo Protegido por WORM (`HTTP 423 Locked`)
- **Ação:** Acionamento do botão **`Crypto-Shred`** sobre o contrato `legal/contracts/master-service-agreement.txt` (protegido por WORM até `2027-11-28`).
- **Resultado:** O Arkhos bloqueou a operação com **`HTTP 423 (WORM_LOCKED): file is locked by WORM retention policy`**, exibido no banner de alerta vermelho da aplicação cliente, mantendo o arquivo intacto no banco e no disco.

![Fluxo 8 — Bloqueio de Exclusão por Política WORM (HTTP 423 Locked)](assets/evidence/evidence_08_worm_compliance_lock_423_rejected.png)

---

### Fluxo 9: Crypto-Shredding Instantâneo e Remoção Física no `LOCAL_DISK`
- **Ação:** Acionamento do botão **`Crypto-Shred`** (`POST /documents/01a2228e-19a9-7a44-94c9-27e9a35c563c/delete?shred=true`) sobre a versão `v2` de `finance/2026/q4-audit-report.pdf`.
- **Evidência em Disco (`LOCAL_DISK`) Antes vs. Depois do Crypto-Shredding:**
  - **Antes do Shredding (3 arquivos criptografados em disco):**
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-13ac-76d9-bd11-3c1779edf8b9_q4-audit-report.pdf` (`139 bytes`)
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-19a9-7a44-94c9-27e9a35c563c_q4-audit-report.pdf` (`161 bytes`)
    - `arkhos-acme-local-bucket/legal/contracts/01a2228e-16d6-75ad-95c0-6d6064fd54f2_master-service-agreement.txt` (`171 bytes`)
  - **Amostra Hexadecimal do Ciphertext `AES-256-GCM` em Disco (nenhum byte em texto claro):**
    ```text
    c6a5fa25907437d9f26a09acffcf1309b24a5af33bcbc20e289e2ea333f16eb8e303a973a2d36f9f9d4cab17be8d718d1439236c5264945d30d8e9bd8668b303
    ```
  - **Depois do Shredding (arquivo físico da `v2` destruído e `DEK` zerada no PostgreSQL):**
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-13ac-76d9-bd11-3c1779edf8b9_q4-audit-report.pdf` (`139 bytes`)
    - `arkhos-acme-local-bucket/legal/contracts/01a2228e-16d6-75ad-95c0-6d6064fd54f2_master-service-agreement.txt` (`171 bytes`)
  - **Trilha de Auditoria Encadeada:** Evento `#8 FILE_SHREDDED` registrado com `entry_hash = a576ad45ebca3bf8a1...` encadeado ao `prev_hash = 61e5d2ff31a1e39983...` (evento `#7`), validado com **`Chain Integrity Verified (8 entries)`**.

![Fluxo 9 — Crypto-Shredding Instantâneo e Trilha de Auditoria Verificada](assets/evidence/evidence_09_crypto_shredding_and_audit_chain.png)
