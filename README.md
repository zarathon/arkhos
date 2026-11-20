# Arkhos (`arkhos`)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**Arkhos** is an open-source, multi-tenant File Vault backend microservice written in **Go (Golang)**. It centralizes, secures, and abstracts file storage across **AWS S3**, **Google Cloud Storage**, **Azure Blob Storage**, and **Local Disk** using constant-memory ($O(1)$ RAM) **Chunked Envelope Encryption (`AES-256-GCM`)** and unified **Multi-Cloud Pre-signed URLs**.

---

## Core Architecture Highlights

- **"1 Big Bucket per Client + Free Logical Partitions":** Each tenant/client application is mapped to an isolated cloud bucket or container (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, or `LOCAL_DISK`) and organizes files freely via sanitized `logical_path` hierarchies with immutable versioning (`v1, v2, ...`).
- **Dual Upload & Delivery Modes:**
  1. **`STREAM_ENVELOPE`:** $O(1)$ RAM streaming pipeline with on-the-fly `SHA-256`, Magic Bytes MIME detection, `4 MB` chunked `AES-256-GCM` encryption (with per-file `DEK` wrapped by the client's `KEK`), random-access `HTTP Range` decryption (`206 Partial Content`), and stateless `HMAC-SHA256` temporary download links.
  2. **`PRESIGNED_CLOUD`:** Unified pre-signed `PUT`/`GET` URLs across AWS S3, GCP Cloud Storage, and Azure Blob Storage (normalizing provider-specific deltas such as `required_headers`), backed by strict deadline and size enforcement via synchronous confirmation (`/confirm`), lazy checks, and a background Reconciler Worker.
- **Pluggable KMS (`KMSProvider`):** Ships with zero-cost, zero-latency `INTERNAL_MASTER_KEY` (`HKDF-SHA256` + `AES-256-GCM` bound to `client_id` via `AAD`), ready to plug into `AWS_KMS`, `GCP_KMS`, and `AZURE_KEYVAULT`.
- **Enterprise Governance & Compliance:** Dual Authentication (`API Key` + `JWT`), prefix-based path policies (*longest-prefix match*), legal hold retention (**WORM** returning `423 Locked`), instant **Crypto-Shredding** (`DELETE ?shred=true`), and partitioned **Hash-Chained Audit Logs**.

---

## Documentation

All project documentation and specifications live in [`docs/`](docs/):

- **[Product Requirements Document (`docs/PRD.md`)](docs/PRD.md)** — Complete specification structured around 5 Evolutionary Journeys (`J1`–`J5`), API contracts, binary format, and PostgreSQL schema (`UUIDv7`).
- **[Implementation Plan (`docs/PLANO_IMPLEMENTACAO.md`)](docs/PLANO_IMPLEMENTACAO.md)** — Step-by-step TDD engineering tasks, parallelism waves, and Definition of Done (DoD) per journey.
- **[Glossary of Concepts & Acronyms (`docs/GLOSSARIO.md`)](docs/GLOSSARIO.md)** — Beginner-friendly explanation of cryptographic/architectural concepts and an A–Z acronym dictionary for open-source contributors.
- **[Market & Architecture Analysis (`docs/ANALISE_MERCADO_E_ARQUITETURA.md`)](docs/ANALISE_MERCADO_E_ARQUITETURA.md)** — Benchmarks and cryptographic design references.
- **[Agent & Engineering Guidelines (`AGENTS.md`)](AGENTS.md)** — Strict directory responsibilities, architectural invariants, and Go coding standards.

---

## Repository Structure

```text
arkhos/
├── AGENTS.md            # Engineering guide and architectural invariants
├── LICENSE              # Apache License 2.0
├── NOTICE               # Apache 2.0 attribution notice
├── README.md            # Project overview
├── docs/                # PRD, Implementation Plan, Glossary, Market Analysis & Postman Collection
├── iac/                 # Local Docker Compose (Postgres, MinIO, Azurite, fake-gcs-server) & OpenTofu (tofu)
├── src/                 # Go source code (module github.com/zarathon/arkhos)
│   ├── cmd/arkhos/      # Main HTTP server & background workers
│   ├── cmd/arkhosctl/   # Administrative CLI
│   ├── internal/        # Domain packages (api, auth, config, crypto, domain, kms, repository, service, storage, worker)
│   ├── migrations/      # PostgreSQL SQL migrations
│   └── pkg/arkhos/      # Exportable Go client SDK
└── dist/                # Compiled binaries (dist/arkhos, dist/arkhosctl)
```

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
