<p align="center">
  <img src="docs/assets/brand/arkhos-banner.png" alt="Arkhos — Secure Multi-Tenant Object Storage Abstraction" width="840" />
</p>

<h1 align="center">Arkhos (<code>arkhos</code>)</h1>

<p align="center">
  <a href="https://opensource.org/licenses/Apache-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
  <a href="https://github.com/zarathon/arkhos/actions/workflows/ci.yml"><img src="https://github.com/zarathon/arkhos/actions/workflows/ci.yml/badge.svg" alt="Arkhos CI" /></a>
  <a href="https://zarathon.github.io/arkhos/"><img src="https://img.shields.io/badge/Docs-GitHub_Pages_(EN_%2F_PT--BR)-38bdf8.svg" alt="Documentation: GitHub Pages" /></a>
</p>

<p align="center">
  <strong>📚 Live Documentation Portal:</strong>
  <a href="https://zarathon.github.io/arkhos/"><strong>English (<code>zarathon.github.io/arkhos</code>)</strong></a>
  &nbsp;|&nbsp;
  <a href="https://zarathon.github.io/arkhos/pt-BR/"><strong>Português (<code>zarathon.github.io/arkhos/pt-BR</code>)</strong></a>
</p>

**Arkhos** is an open-source, multi-tenant File Vault backend microservice written in **Go (Golang)**. It centralizes, secures, and abstracts file storage across **AWS S3**, **Google Cloud Storage**, **Azure Blob Storage**, and **Local Disk** using constant-memory ($O(1)$ RAM) **Chunked Envelope Encryption (`AES-256-GCM`)** and unified **Multi-Cloud Pre-signed URLs**.

---

## Core Architecture Highlights

- **"1 Big Bucket per Client + Free Logical Partitions":** Each tenant/client application is mapped to an isolated cloud bucket or container (`AWS_S3`, `GCP_GCS`, `AZURE_BLOB`, or `LOCAL_DISK`) and organizes files freely via sanitized `logical_path` hierarchies with immutable versioning (`v1, v2, ...`).
- **Dual Upload & Delivery Modes:**
  1. **`STREAM_ENVELOPE`:** $O(1)$ RAM streaming pipeline with on-the-fly `SHA-256`, Magic Bytes MIME detection, `4 MB` chunked `AES-256-GCM` encryption (with per-file `DEK` wrapped by the client's `KEK`), random-access `HTTP Range` decryption (`206 Partial Content`), and stateless `HMAC-SHA256` temporary download links.
  2. **`PRESIGNED_CLOUD`:** Unified pre-signed `PUT`/`GET` URLs across AWS S3, GCP Cloud Storage, and Azure Blob Storage (normalizing provider-specific deltas such as `required_headers`, including `"x-ms-blob-type": "BlockBlob"` on Azure), backed by strict deadline and size enforcement via synchronous confirmation (`/confirm`), lazy checks, and a background Reconciler Worker.
- **Pluggable KMS (`KMSProvider`):** Ships with zero-cost, zero-latency `INTERNAL_MASTER_KEY` (`HKDF-SHA256` + `AES-256-GCM` bound to `client_id` via `AAD`), ready to plug into `AWS_KMS`, `GCP_KMS`, and `AZURE_KEYVAULT`.
- **Enterprise Governance & Compliance:** Dual Authentication (`API Key` + `JWT` via `HS256`/`RS256`/`ES256` JWKS), prefix-based path policies (*longest-prefix match*), legal hold retention (**WORM** returning `423 Locked`), instant **Crypto-Shredding** (`DELETE ?shred=true`), and partitioned **Hash-Chained Audit Logs** (`?verify=true`).

---

## Quickstart

### 1. Start Local Infrastructure (PostgreSQL 16, MinIO, fake-gcs-server, Azurite)

```bash
docker compose -f iac/docker-compose.yml up -d
```

### 2. Build `arkhos`, `arkhosctl`, and `arkhos-demo`

```bash
cd src
go build -o ../dist/arkhos ./cmd/arkhos
go build -o ../dist/arkhosctl ./cmd/arkhosctl
go build -o ../dist/arkhos-demo ./cmd/arkhos-demo
cd ..
```

### 3. Run the Arkhos Server

```bash
export ARKHOS_PORT=8080
export ARKHOS_DATABASE_URL="postgres://arkhos:arkhos@127.0.0.1:5432/arkhos?sslmode=disable"
export ARKHOS_MASTER_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"
export ARKHOS_LOCAL_STORAGE_DIR="./data/storage"

./dist/arkhos
```

### 4. Onboard a Client, Issue an API Key, and Verify Audit Logs via `arkhosctl`

```bash
export ARKHOS_SERVER_URL="http://127.0.0.1:8080"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"

# 1. Create a client backed by local disk or S3/MinIO
./dist/arkhosctl client create \
  --slug acme-corp \
  --name "Acme Corp" \
  --provider LOCAL_DISK \
  --bucket arkhos-acme-local \
  --ensure-bucket

# 2. Issue an API Key for the client
./dist/arkhosctl apikey create \
  --client-id <CLIENT_UUID> \
  --name "backend-service" \
  --scopes "files:read,files:write,files:delete,presign:upload,presign:download,audit:read" \
  --prefixes "*"

# 3. Verify cryptographic integrity of the hash-chained audit log
./dist/arkhosctl audit verify --chain-key SYSTEM
```

### 5. Run the Sample Web Client Application (`arkhos-demo`)

Arkhos includes a reference web application (`cmd/arkhos-demo`) that consumes the Go client SDK (`pkg/arkhos`) and showcases `LOCAL_DISK` storage with $O(1)$ RAM streaming uploads, document listing/filtering, version history, temporary stateless `HMAC-SHA256` download links, Crypto-Shredding, and live Hash-Chained Audit Log verification.

When started without an explicit `ARKHOS_API_KEY`, `arkhos-demo` automatically onboards a `LOCAL_DISK` client and provisions an API key on the running Arkhos server:

```bash
export ARKHOS_SERVER_URL="http://127.0.0.1:8080"
export ARKHOS_ADMIN_TOKEN="arkhos-dev-admin-token"
export DEMO_PORT=3000

./dist/arkhos-demo
# Open http://127.0.0.1:3000 in your browser
```

### 6. Run the Bilingual Client Documentation Portal (`Docusaurus`)

The repository includes a bilingual (**English `en`** and **Português `pt-BR`**) client and operations documentation portal in [`docs/site/`](docs/site/) covering onboarding, multi-cloud configuration, 6 client use cases, REST API reference with `cURL` examples, the Go SDK, and **Standalone (`systemd` / Docker) & Cloud / Kubernetes (EKS / GKE / AKS)** deployment guides:

```bash
cd docs/site
npm install
npm run build
npx docusaurus serve --port 4000 --host 127.0.0.1
# English:   http://127.0.0.1:4000/
# Português: http://127.0.0.1:4000/pt-BR/
```

---

## Documentation

> **🌐 Official Online Documentation Portal (GitHub Pages):**
> - **English (`en`):** [https://zarathon.github.io/arkhos/](https://zarathon.github.io/arkhos/)
> - **Português (`pt-BR`):** [https://zarathon.github.io/arkhos/pt-BR/](https://zarathon.github.io/arkhos/pt-BR/)

All project documentation and specifications also live in [`docs/`](docs/):

- **[Docusaurus Client & Deployment Portal (`docs/site/`)](https://zarathon.github.io/arkhos/)** ([PT-BR](https://zarathon.github.io/arkhos/pt-BR/) | [Source](docs/site/)) — Bilingual (`en` and `pt-BR`) client integration & operations portal covering onboarding, multi-cloud configuration, 6 client use cases, REST API reference with `cURL` examples, multi-language SDKs, and **Standalone & Kubernetes (EKS/GKE/AKS)** deployment guides.
- **[Product Requirements Document (`docs/PRD.md`)](docs/PRD.md)** — Complete specification structured around 5 Evolutionary Journeys (`J1`–`J5`), API contracts, binary format, and PostgreSQL schema (`UUIDv7`).
- **[Implementation Plan (`docs/PLANO_IMPLEMENTACAO.md`)](docs/PLANO_IMPLEMENTACAO.md)** — Step-by-step TDD engineering tasks, parallelism waves, and Definition of Done (DoD) per journey.
- **[Glossary of Concepts & Acronyms (`docs/GLOSSARIO.md`)](docs/GLOSSARIO.md)** — Beginner-friendly explanation of cryptographic/architectural concepts and an A–Z acronym dictionary for open-source contributors.
- **[Market & Architecture Analysis (`docs/ANALISE_MERCADO_E_ARQUITETURA.md`)](docs/ANALISE_MERCADO_E_ARQUITETURA.md)** — Benchmarks and cryptographic design references.
- **[Postman Collection (`docs/arkhos.postman_collection.json`)](docs/arkhos.postman_collection.json)** — Ready-to-import Postman collection covering all 17 endpoints across Journeys 1–5.
- **[Sample Web Client Evidence Report (`docs/DEMO_EVIDENCE_REPORT.md`)](docs/DEMO_EVIDENCE_REPORT.md)** ([PT-BR (`docs/RELATORIO_EVIDENCIAS_DEMO.md`)](docs/RELATORIO_EVIDENCIAS_DEMO.md)) — End-to-end visual walkthrough and cryptographic evidence report for `arkhos-demo` on `LOCAL_DISK`.
- **[Multi-Language SDKs Test Report (`docs/POLYGLOT_SDKS_TEST_REPORT.md`)](docs/POLYGLOT_SDKS_TEST_REPORT.md)** — Contract & Live E2E test execution report for the official **Node.js/TypeScript** (`sdks/node`), **Java 11+/Kotlin** (`sdks/java-kotlin`), and **Rust** (`sdks/rust`) client SDKs.
- **[Brand Assets & Logos (`docs/assets/brand/`)](docs/assets/brand/)** — Official Arkhos header banner (`arkhos-banner.png`), GitHub dark square avatar (`arkhos-github-avatar.png`), vertical chest logo (`arkhos-logo-vertical.png`), and terminal pixel-art icon (`arkhos-icon-pixel.png`).
- **[Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)**, **[Security Policy (`SECURITY.md`)](SECURITY.md)**, and **[Code of Conduct (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md)** — Open-source contribution guidelines, responsible vulnerability disclosure policy, and community standards.
- **[Agent & Engineering Guidelines (`AGENTS.md`)](AGENTS.md)** — Strict directory responsibilities, architectural invariants, and Go coding standards.

---

## Repository Structure

```text
arkhos/
├── AGENTS.md            # Engineering guide and architectural invariants
├── LICENSE              # Apache License 2.0
├── NOTICE               # Apache 2.0 attribution notice
├── README.md            # Project overview and quickstart
├── docs/                # PRD, Implementation Plan, Glossary, Evidence Reports & Docusaurus Site
│   └── site/            # Bilingual (EN / PT-BR) Docusaurus client & K8s deployment portal
├── iac/                 # Local Docker Compose, multi-stage Dockerfile & OpenTofu (iac/tofu/)
├── sdks/                # Official zero-dependency multi-language client SDKs (O(1) RAM streaming)
│   ├── node/            # Node.js 18+ & TypeScript SDK (@arkhos/sdk)
│   ├── java-kotlin/     # Java 11+ & Kotlin SDK (io.arkhos:arkhos-sdk)
│   └── rust/            # Rust SDK (arkhos-sdk crate)
├── src/                 # Go source code (module github.com/zarathon/arkhos)
│   ├── cmd/arkhos/      # Main HTTP server & background Reconciler Worker
│   ├── cmd/arkhosctl/   # Administrative CLI
│   ├── cmd/arkhos-demo/ # Sample web client application consuming pkg/arkhos on LOCAL_DISK
│   ├── internal/        # Domain packages (api, auth, config, crypto, demoapp, domain, kms, repository, service, storage, worker)
│   ├── migrations/      # Embedded PostgreSQL SQL migrations (000001..000004)
│   ├── pkg/arkhos/      # Exportable Go client SDK
│   └── tests/e2e/       # Multi-tier End-to-End integration test suite
└── dist/                # Compiled binaries (dist/arkhos, dist/arkhosctl, dist/arkhos-demo)
```

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
