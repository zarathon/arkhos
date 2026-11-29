# Contributing to Arkhos (`arkhos`)

Thank you for your interest in contributing to **Arkhos File Vault**! This document outlines our development workflow, architectural invariants, and coding standards.

---

## 1. Non-Negotiable Architectural Invariants

Before writing or modifying code, please review [`AGENTS.md`](AGENTS.md) and [`docs/PRD.md`](docs/PRD.md):

1. **100% English Codebase:** All Go/JS/Java/Kotlin/Rust code, package names, identifiers, comments, SQL migrations, error messages, and structured logs (`log/slog`) **must be written in English**.
2. **Constant-Memory Streaming ($O(1)$ RAM):** Never use `io.ReadAll` on file payloads. All file uploads, downloads, and `HTTP Range` operations must stream in fixed chunks (`4 MB` default in Go).
3. **Chunked `AES-256-GCM` Envelope Encryption:** Preserve the 12-byte chunk nonce layout (`7B random prefix + 4B uint32 index + 1B EOF flag`), `AAD` binding, and in-memory key zeroing (`clear()`).
4. **Multi-Cloud Parity:** Any change to `storage.Provider` must maintain parity across `LOCAL_DISK`, `AWS_S3`, `GCP_GCS`, and `AZURE_BLOB` (including `required_headers` on pre-signed uploads and strict size/deadline validation on `/confirm`).
5. **KISS & TDD:** Write the failing unit or integration test first, then write the simplest implementation that makes it pass.

---

## 2. Repository Directory Layout

- **`src/`** — Go backend module (`github.com/zarathon/arkhos`), including `cmd/arkhos`, `cmd/arkhosctl`, `cmd/arkhos-demo`, `internal/`, `migrations/`, and the Go SDK (`pkg/arkhos`).
- **`sdks/`** — Official zero-dependency multi-language client SDKs:
  - `sdks/node/` — Node.js 18+ & TypeScript (`@arkhos/sdk`)
  - `sdks/java-kotlin/` — Java 11+ & Kotlin (`io.arkhos:arkhos-sdk`)
  - `sdks/rust/` — Rust (`arkhos-sdk` crate)
- **`iac/`** — Local Docker Compose (`Postgres 16`, `MinIO`, `fake-gcs-server`, `Azurite`), multi-stage `Dockerfile`, and OpenTofu (`iac/tofu/`).
- **`docs/`** — Architecture specifications (`PRD.md`, `PLANO_IMPLEMENTACAO.md`, `GLOSSARIO.md`), Postman collection, and the bilingual Docusaurus portal (`docs/site/`).
- **`dist/`** — Target directory for compiled binaries (`dist/arkhos`, `dist/arkhosctl`, `dist/arkhos-demo`).

---

## 3. Local Development & Testing

### Start Local Infrastructure

```bash
docker compose -f iac/docker-compose.yml up -d
```

### Run Go Backend Verification & Race-Detector Tests

```bash
cd src
go vet ./...
go test -race ./...
go build -o ../dist/arkhos ./cmd/arkhos
go build -o ../dist/arkhosctl ./cmd/arkhosctl
go build -o ../dist/arkhos-demo ./cmd/arkhos-demo
```

### Run Multi-Language SDK Contract Tests

```bash
# 1. Node.js / TypeScript SDK
cd sdks/node && npm test

# 2. Rust SDK
cd sdks/rust && cargo test

# 3. Java 11+ / Kotlin SDK
cd sdks/java-kotlin
mkdir -p target/classes target/test-classes
javac -d target/classes src/main/java/io/arkhos/sdk/ArkhosClient.java
javac -cp target/classes -d target/test-classes src/test/java/io/arkhos/sdk/ArkhosClientTest.java
java -cp target/classes:target/test-classes io.arkhos.sdk.ArkhosClientTest
```

### Verify Bilingual Docusaurus Documentation Build

```bash
cd docs/site
npm ci
npm run build
```

---

## 4. Pull Request Process

1. Create a feature branch from `main` using Conventional Commits naming (e.g., `feat/...`, `fix/...`, `docs/...`, `ci/...`).
2. Ensure all unit tests, race-detector checks, SDK tests, and documentation builds pass.
3. Open a Pull Request targeting `main` and complete the PR checklist. Direct pushes to `main` are blocked by branch protection; all changes must pass the automated GitHub Actions CI checks before merging.
