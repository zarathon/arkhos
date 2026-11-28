# End-to-End Evidence Report — Sample Web Client Application (`arkhos-demo`)

This report documents the live end-to-end execution of the sample web client application ([`src/cmd/arkhos-demo/main.go`](../src/cmd/arkhos-demo/main.go) / [`src/internal/demoapp/app.go`](../src/internal/demoapp/app.go)) consuming the **Arkhos** File Vault server ([`src/cmd/arkhos/main.go`](../src/cmd/arkhos/main.go)) through the official Go client SDK ([`src/pkg/arkhos/client.go`](../src/pkg/arkhos/client.go)) backed by the **`LOCAL_DISK`** storage provider.

> **Language Versions:** [English (`docs/DEMO_EVIDENCE_REPORT.md`)](DEMO_EVIDENCE_REPORT.md) | [Português (`docs/RELATORIO_EVIDENCIAS_DEMO.md`)](RELATORIO_EVIDENCIAS_DEMO.md)

---

## 1. Executed Flow Architecture

```mermaid
sequenceDiagram
    participant Browser as Browser / End User (:3000)
    participant DemoApp as arkhos-demo (pkg/arkhos SDK)
    participant Arkhos as Arkhos Vault Server (:8080)
    participant PG as PostgreSQL 16 (Metadata & Audit Chain)
    participant Disk as LOCAL_DISK (Big Bucket Ciphertext)

    Note over DemoApp,Arkhos: 1. Auto-Bootstrap on Startup
    DemoApp->>Arkhos: POST /v1/admin/clients (LOCAL_DISK, ensure_bucket=true)
    Arkhos->>Disk: Create directory arkhos-acme-local-bucket/
    Arkhos->>PG: Persist Tenant + Wrapped KEK (HKDF-SHA256 + AES-256-GCM)
    DemoApp->>Arkhos: POST /v1/admin/clients/{id}/api-keys

    Note over Browser,Disk: 2. Document Registration & O(1) RAM Streaming Upload
    Browser->>DemoApp: POST /documents (multipart/form-data stream)
    DemoApp->>Arkhos: POST /v1/files/upload (sdk.UploadStream)
    Arkhos->>Disk: Write 4 MB AES-256-GCM chunks + on-the-fly SHA-256 + Magic Bytes
    Arkhos->>PG: Persist File (v1 / v2) + Audit Log (#3, #4, #5)

    Note over Browser,Disk: 3. Listing, Filtering, Decrypted Download & Stateless HMAC Link
    Browser->>DemoApp: GET /?prefix=...&category=...&include_versions=true
    DemoApp->>Arkhos: GET /v1/files & GET /v1/audit-logs?verify=true
    Browser->>DemoApp: POST /documents/{id}/share
    DemoApp->>Arkhos: POST /v1/files/{id}/presign-download (Stateless HMAC-SHA256)
    Browser->>Arkhos: GET /v1/files/{id}/download?token=... (Decrypted Stream)

    Note over Browser,Disk: 4. WORM Governance (423 Locked) & Instant Crypto-Shredding
    Browser->>DemoApp: POST /documents/{worm_id}/delete?shred=true
    DemoApp->>Arkhos: DELETE /v1/files/{worm_id}?shred=true -> HTTP 423 WORM_LOCKED
    Browser->>DemoApp: POST /documents/{v2_id}/delete?shred=true
    DemoApp->>Arkhos: DELETE /v1/files/{v2_id}?shred=true
    Arkhos->>PG: Zero-out encrypted_dek (status=SHREDDED) + Audit Log (#8)
    Arkhos->>Disk: Delete physical encrypted file from disk
```

---

## 2. Environment & Service Initialization

| Component | Endpoint / Resource | Status | Log / Probe Evidence |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 16** | `127.0.0.1:5433/arkhos` | `healthy` | Migrations `000001`..`000004` applied automatically |
| **Arkhos Server (`dist/arkhos`)** | `http://127.0.0.1:8080` | `status: ok / ready` | `GET /healthz` $\rightarrow$ `{"status":"ok"}` / `GET /readyz` $\rightarrow$ `{"status":"ready"}` |
| **Web Client App (`dist/arkhos-demo`)** | `http://127.0.0.1:3000` | `running` | Auto-onboarded tenant `acme-local-portal-2026` (`ID: 01a2228d-1613-7278-9c5a-b889d838662b`) |
| **Big Bucket (`LOCAL_DISK`)** | `arkhos-acme-local-bucket` | `active` | Local storage directory automatically provisioned via `EnsureBucket` |

---

## 3. Visual & Technical Evidence by Flow

### Flow 1: `LOCAL_DISK` Auto-Onboarding & Initial Dashboard (`GET /`)
- When started without an explicit `ARKHOS_API_KEY`, `arkhos-demo` called `POST /v1/admin/clients` and `POST /v1/admin/clients/{id}/api-keys`.
- The initial dashboard displays the `arkhos-acme-local-bucket` Big Bucket, tenant `acme-local-portal-2026`, and the **first 2 events in the hash-chained audit trail** (`#1 CLIENT_CREATED` with `prev_hash = 0000...0000` and `#2 API_KEY_CREATED`), along with the green **`Chain Integrity Verified (2 entries)`** badge.

![Flow 1 — Initial Dashboard & Auto-Onboarding](assets/evidence/evidence_01_empty_dashboard.png)

---

### Flow 2: New Document Registration Web Page (`GET /documents/new`)
- Renders the registration form ([`src/internal/demoapp/templates/new.html`](../src/internal/demoapp/templates/new.html)) allowing users to specify:
  - **Logical Folder / Partition** (free logical hierarchy inside the client's Big Bucket);
  - **Category (`custom_metadata.category`)**, **Author (`custom_metadata.author`)**, and **Description (`custom_metadata.description`)** indexed in PostgreSQL JSONB (`GIN`);
  - **WORM Retention Lock (`retain_days`)** to prevent premature deletion or tampering;
  - **Document File** streamed via multipart form upload in constant ($O(1)$) RAM.

![Flow 2 — New Document Registration Form](assets/evidence/evidence_02_new_document_form.png)

---

### Flow 3: $O(1)$ RAM Streaming Upload with Magic Bytes Detection (`POST /documents`)
- **Uploaded File:** `q4-audit-report.pdf` under logical folder `finance/2026`.
- **Arkhos Vault Output:**
  - `ID`: `01a2228e-13ac-76d9-bd11-3c1779edf8b9`
  - `LogicalPath`: `finance/2026/q4-audit-report.pdf` (**`v1`**)
  - `MimeType` detected from the first 512 bytes (*Magic Bytes*): `application/pdf`
  - Plaintext vs. Encrypted Size: **`123 B` plaintext $\rightarrow$ `139 B` encrypted** (`+16 bytes` from the `AES-256-GCM` authentication tag).
  - Event `#3 FILE_UPLOADED` appended and hash-linked in the audit trail.

![Flow 3 — First Encrypted Document Upload (PDF v1)](assets/evidence/evidence_03_first_upload_success.png)

---

### Flow 4: Registering a Contract with 365-Day WORM Legal Hold Retention
- **Uploaded File:** `master-service-agreement.txt` under folder `legal/contracts` with `retain_days = 365` and `category = contract`.
- **Arkhos Vault Output:**
  - `ID`: `01a2228e-16d6-75ad-95c0-6d6064fd54f2`
  - Detected `MimeType`: `text/plain; charset=utf-8`
  - Orange governance badge rendered in the table: **`WORM Locked until 2027-11-28 14:27:47 UTC`**.

![Flow 4 — Second Document Uploaded with 365-Day WORM Lock](assets/evidence/evidence_04_second_upload_worm_locked.png)

---

### Flow 5: Automatic Immutable Versioning (`v1` $\rightarrow$ `v2`)
- **Action:** Uploaded an updated `q4-audit-report.pdf` to the exact same logical path `finance/2026/q4-audit-report.pdf`.
- **Outcome:**
  - Arkhos preserved `v1` untouched (`123 B`) and automatically created **`v2`** (`ID: 01a2228e-19a9-7a44-94c9-27e9a35c563c`, `145 B` plaintext / `161 B` encrypted) marked as `is_latest = true`.
  - Toggling **`Show all versions (v1, v2...)`** displays both `v2` and `v1` side-by-side with their independent `SHA-256` digests and metadata.

![Flow 5 — Immutable Version History (v1 & v2)](assets/evidence/evidence_05_version_history_v1_v2.png)

---

### Flow 6: Combined Folder Prefix & JSONB Metadata Filtering
- **Query:** `GET /?prefix=legal/&category=contract`
- **Outcome:** The SDK forwarded `prefix=legal/` and `metadata.category=contract` to `GET /v1/files`, returning exclusively the matching contract `legal/contracts/master-service-agreement.txt`.

![Flow 6 — Filtered by Folder Prefix and JSONB Metadata Category](assets/evidence/evidence_06_filtered_by_prefix_and_category.png)

---

### Flow 7: Decrypted Stream Download & 5-Minute Stateless `HMAC-SHA256` Share Link
- **Download via Web Client (`GET /documents/{id}/download`):** Streamed the decrypted PDF byte-for-byte identical to the original `v2` payload (recording audit event `#6 FILE_DOWNLOADED` with `actor = apikey:...`).
- **Temporary Link Generation (`POST /documents/{id}/share`):** Generated a 5-minute stateless signed download URL:
  ```text
  http://127.0.0.1:8080/v1/files/01a2228e-19a9-7a44-94c9-27e9a35c563c/download?token=eyJmaWxlX2lkIjoiMDFhMjIyOGUtMTlhOS03YTQ0LTk0YzktMjdlOWEzNWM1NjNjIiwiY2xpZW50X2lkIjoiMDFhMjIyOGQtMTYxMy03Mjc4LTljNWEtYjg4OWQ4Mzg2NjJiIiwiZXhwaXJlc19hdCI6MTc5NTg3NjM2OSwiZGlzcG9zaXRpb24iOiJpbmxpbmUifQ.jppb_f6ldiMoP3kuYJnijuXmVGhizmkdjaomCESFZlw
  ```
- **Direct Access via HMAC Link:** Returned the decrypted document directly from Arkhos without requiring an `X-API-Key` header and logged audit event `#7 FILE_DOWNLOADED` with **`actor = token:hmac`**.

![Flow 7 — Stateless HMAC-SHA256 Share Link Generation & Audit](assets/evidence/evidence_07_stateless_hmac_share_link.png)

---

### Flow 8: Attempting to Shred a WORM-Protected Document (`HTTP 423 Locked`)
- **Action:** Clicked **`Crypto-Shred`** on `legal/contracts/master-service-agreement.txt` (locked under WORM retention until `2027-11-28`).
- **Outcome:** Arkhos rejected the deletion with **`HTTP 423 (WORM_LOCKED): file is locked by WORM retention policy`**, displayed in the web application's red error alert banner while keeping the database record and disk ciphertext untouched.

![Flow 8 — WORM Compliance Lock Rejection (HTTP 423 Locked)](assets/evidence/evidence_08_worm_compliance_lock_423_rejected.png)

---

### Flow 9: Instant Crypto-Shredding & Physical File Removal on `LOCAL_DISK`
- **Action:** Clicked **`Crypto-Shred`** (`POST /documents/01a2228e-19a9-7a44-94c9-27e9a35c563c/delete?shred=true`) on version `v2` of `finance/2026/q4-audit-report.pdf`.
- **`LOCAL_DISK` Physical Storage Evidence Before vs. After Crypto-Shredding:**
  - **Before Shredding (3 encrypted files on disk):**
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-13ac-76d9-bd11-3c1779edf8b9_q4-audit-report.pdf` (`139 bytes`)
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-19a9-7a44-94c9-27e9a35c563c_q4-audit-report.pdf` (`161 bytes`)
    - `arkhos-acme-local-bucket/legal/contracts/01a2228e-16d6-75ad-95c0-6d6064fd54f2_master-service-agreement.txt` (`171 bytes`)
  - **Hexadecimal Sample of `AES-256-GCM` Ciphertext on Disk (zero plaintext leakage):**
    ```text
    c6a5fa25907437d9f26a09acffcf1309b24a5af33bcbc20e289e2ea333f16eb8e303a973a2d36f9f9d4cab17be8d718d1439236c5264945d30d8e9bd8668b303
    ```
  - **After Shredding (`v2` physical ciphertext deleted from disk and `encrypted_dek` zeroed out in PostgreSQL):**
    - `arkhos-acme-local-bucket/finance/2026/01a2228e-13ac-76d9-bd11-3c1779edf8b9_q4-audit-report.pdf` (`139 bytes`)
    - `arkhos-acme-local-bucket/legal/contracts/01a2228e-16d6-75ad-95c0-6d6064fd54f2_master-service-agreement.txt` (`171 bytes`)
  - **Hash-Chained Audit Trail:** Event `#8 FILE_SHREDDED` recorded with `entry_hash = a576ad45ebca3bf8a1...` chained to `prev_hash = 61e5d2ff31a1e39983...` (event `#7`), verified live with **`Chain Integrity Verified (8 entries)`**.

![Flow 9 — Instant Crypto-Shredding & Verified Hash-Chained Audit Trail](assets/evidence/evidence_09_crypto_shredding_and_audit_chain.png)
