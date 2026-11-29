# Security Policy

## Supported Versions

The **Arkhos File Vault** team actively maintains and provides security patches for the latest minor release line on the `main` branch:

| Version | Supported |
| :--- | :---: |
| `1.x` (`main`) | ✅ |
| `< 1.0` | ❌ |

---

## Reporting a Vulnerability (Responsible Disclosure)

Because Arkhos is a cryptographic storage gateway handling **Envelope Encryption (`AES-256-GCM`)**, **Key Derivation (`HKDF-SHA256`)**, **Multi-Cloud Pre-signed URLs**, **WORM Legal Hold Locks**, and **Hash-Chained Audit Trails**, we take security vulnerabilities extremely seriously.

> **IMPORTANT:** Please **DO NOT** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

### How to Report Privately

1. **GitHub Private Vulnerability Reporting (Preferred):**
   Navigate to the [**Security Advisories**](https://github.com/zarathon/arkhos/security/advisories/new) tab of the `zarathon/arkhos` repository and click **"Report a vulnerability"**.
2. **What to Include in Your Report:**
   - Affected component or package (e.g., `src/internal/crypto`, `src/internal/kms`, `src/internal/auth`, `src/internal/storage`, or one of the client SDKs in `sdks/`).
   - Step-by-step reproduction instructions or a minimal proof-of-concept (`PoC`) test.
   - Potential security impact (e.g., nonce reuse, AAD bypass, path traversal, WORM lock bypass, tenant isolation breach, or memory exhaustion violating the $O(1)$ RAM streaming invariant).

### Response SLA

- **Initial Acknowledgment:** Within **48 hours** of submission.
- **Triage & Impact Assessment:** Within **5 business days**.
- **Patch & Coordinated Disclosure:** Critical cryptographic or tenant-isolation fixes are prioritized immediately and released with a published GitHub Security Advisory (CVE) crediting the reporter.

---

## Cryptographic & Architectural Security Invariants

When auditing or contributing to Arkhos, the following security invariants must never be weakened:

1. **Chunked AEAD Integrity (`AES-256-GCM`):**
   - Every file uses a unique 256-bit `DEK` generated via `crypto/rand`.
   - Every 4 MB chunk uses a deterministic, non-repeating 12-byte nonce (`7-byte random file prefix || 4-byte big-endian chunk index || 1-byte EOF flag: 0x00 intermediate / 0x01 final`) and binds chunk metadata as Additional Authenticated Data (`AAD`) to prevent chunk reordering or truncation attacks.
   - Plaintext `DEK` and `KEK` byte slices are zeroed out in memory immediately after use.
2. **Constant-Memory Streaming ($O(1)$ RAM):**
   - File upload and download paths must never call `io.ReadAll` on untrusted file streams or buffer full files in memory/unencrypted temporary files, preventing Denial-of-Service (`OOM`) attacks.
3. **Strict Path Sanitization & Tenant Isolation:**
   - Every `logical_path` is sanitized against directory traversal (`..`), control characters, and empty segments before composing the storage object key inside the tenant's Big Bucket.
4. **Secret Redaction in Observability (`log/slog`):**
   - Structured JSON logs must never output plaintext `MasterKey`, `KEK`, `DEK`, `API Key`, database passwords, or full pre-signed URLs containing query tokens.
