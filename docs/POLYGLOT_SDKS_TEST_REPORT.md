# Multi-Language Client SDKs Test Report (`Node.js / TypeScript`, `Java 11+ / Kotlin`, `Rust`)

This report documents the implementation and automated verification (**Contract Unit Tests** + **Live End-to-End Integration Tests against a running Arkhos Vault Server**) for the three polyglot Arkhos client SDKs in `sdks/`.

---

## 1. Architecture & Zero-Dependency $O(1)$ RAM Design

All three SDKs mirror the official Go SDK (`src/pkg/arkhos`), providing **zero third-party runtime dependencies** and **constant $O(1)$ RAM streaming** for file uploads, full downloads, and partial `HTTP Range` (`206 Partial Content`) reads:

| SDK / Ecosystem | Directory | Key Source & Test Files | $O(1)$ RAM Streaming Transport | External Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| **Node.js 18+ / TypeScript** (`@arkhos/sdk`) | `sdks/node/` | `src/client.mjs`, `src/client.d.ts`, `test/client.test.mjs`, `test/live_e2e.mjs` | `node:http` / `node:https` + `Readable.pipe(req)` | **0** (Pure Node Stdlib + TypeScript `.d.ts`) |
| **Java 11+ & Kotlin** (`io.arkhos:arkhos-sdk`) | `sdks/java-kotlin/` | `ArkhosClient.java`, `ArkhosKotlinExtensions.kt`, `ArkhosClientTest.java`, `LiveArkhosE2ETest.java` | JDK 11+ `HttpClient` + `BodyPublishers.ofInputStream` + `BodyHandlers.ofInputStream` + Kotlin DSL | **0** (Pure JDK 11+ Stdlib) |
| **Rust (2021 Edition)** (`arkhos-sdk` crate) | `sdks/rust/` | `Cargo.toml`, `src/lib.rs`, `tests/live_e2e.rs` | `std::net::TcpStream` + `std::io::Read` with 8 KB `Transfer-Encoding: chunked` streaming | **0** (Pure Rust `std`) |

---

## 2. Consolidated Test Execution Summary

| SDK Implementation | Contract Unit Suite | Live E2E Suite (Real Arkhos Server + PostgreSQL 16 + `LOCAL_DISK`) | Total Verified Assertions | Final Status |
| :--- | :---: | :---: | :---: | :---: |
| **1. Node.js / TypeScript (`@arkhos/sdk`)** | `10 / 10 PASS` (`28.5 ms`) | `10 / 10 PASS` | **20 / 20** | **100% PASSED** |
| **2. Java 11+ / Kotlin (`io.arkhos:arkhos-sdk`)** | `9 / 9 PASS` (`126.5 ms`) | `10 / 10 PASS` | **19 / 19** | **100% PASSED** |
| **3. Rust (`arkhos-sdk` crate)** | `9 / 9 PASS` (`< 10 ms`) | `10 / 10 PASS` (`100 ms`) | **19 / 19** | **100% PASSED** |

---

## 3. Detailed Test Logs by SDK

### 3.1. Node.js / TypeScript SDK (`sdks/node`)

#### Contract Suite (`node --test test/client.test.mjs`)
```text
▶ Arkhos Node.js SDK — Complete Contract & O(1) RAM Streaming Suite
  ✔ 1. uploadStream streams Readable in O(1) RAM (13.780292ms)
  ✔ 2. getFileMetadata retrieves file record (1.5025ms)
  ✔ 3. listFiles filters by prefix, metadata, and versions (0.908959ms)
  ✔ 4. downloadStream streams full decrypted payload (0.797917ms)
  ✔ 5. downloadRangeStream streams HTTP 206 Partial Content slice (0.780167ms)
  ✔ 6. presignUpload & confirmUpload handle direct cloud offload (1.322042ms)
  ✔ 7. presignDownload generates temporary stateless HMAC link (0.553333ms)
  ✔ 8. deleteFile maps HTTP 423 WORM_LOCKED to ArkhosAPIError and supports Crypto-Shredding (2.192625ms)
  ✔ 9. getAuditLogs verifies hash-chained audit trail (0.595917ms)
✔ Arkhos Node.js SDK — Complete Contract & O(1) RAM Streaming Suite (28.5475ms)
ℹ tests 10 | pass 10 | fail 0
```

#### Live End-to-End Suite (`node test/live_e2e.mjs`)
```text
=== [LIVE E2E] Node.js / TypeScript SDK (@arkhos/sdk) against Arkhos Server ===
  [PASS] 1. uploadStream (v1) -> ID=01a223dc-c02c-77f7-b83b-7ca4a21b0e17, status=SEALED, size=58B
  [PASS] 2. uploadStream (v2 immutable version) -> ID=01a223dc-c03d-7cf4-97a0-006265cd2c6e, version=v2
  [PASS] 3. uploadStream (30-day WORM lock) -> ID=01a223dc-c045-779d-a6e4-8319674a5293, retain_until=2026-12-28T20:33:19.431445Z
  [PASS] 4. getFileMetadata -> mime=text/plain; charset=utf-8, sha256=2b236394c97f5b1c60a52fb84508cb6df91f622093c96254d33787df671a635c
  [PASS] 5. listFiles (prefix + JSONB metadata + versions) -> found 3 versions
  [PASS] 6. downloadStream (HTTP 200) -> decrypted matches v2 payload byte-for-byte
  [PASS] 7. downloadRangeStream (HTTP 206) -> slice="Node.js SDK" (bytes 0-10/67)
  [PASS] 8. presignDownload -> stateless HMAC token URL generated
  [PASS] 9. WORM lock enforced (HTTP 423) & deleteFile(shred=true) -> status=SHREDDED
  [PASS] 10. getAuditLogs(verify=true) -> integrity_valid=true, entries=8
```

---

### 3.2. Java 11+ & Kotlin SDK (`sdks/java-kotlin`)

#### Contract Suite (`io.arkhos.sdk.ArkhosClientTest`)
```text
=== Running Arkhos Java 11+ / Kotlin SDK Contract Test Suite ===
Mock Arkhos Vault Server listening at http://127.0.0.1:63818
  [PASS] 1. uploadStream streams InputStream in O(1) RAM (101.17 ms)
  [PASS] 2. getFileMetadata retrieves file record (2.65 ms)
  [PASS] 3. listFiles filters by prefix, metadata, and versions (3.35 ms)
  [PASS] 4. downloadStream streams full decrypted payload (3.86 ms)
  [PASS] 5. downloadRangeStream streams HTTP 206 Partial Content slice (1.99 ms)
  [PASS] 6. presignUpload & confirmUpload handle direct cloud offload (3.70 ms)
  [PASS] 7. presignDownload generates temporary stateless HMAC link (3.58 ms)
  [PASS] 8. deleteFile maps HTTP 423 WORM_LOCKED to ArkhosApiException and supports Crypto-Shredding (4.32 ms)
  [PASS] 9. getAuditLogs verifies hash-chained audit trail (1.87 ms)

[SUCCESS] All 9/9 Java 11+ / Kotlin SDK tests passed!
```

#### Live End-to-End Suite (`io.arkhos.sdk.LiveArkhosE2ETest`)
```text
=== [LIVE E2E] Java 11+ / Kotlin SDK (io.arkhos:arkhos-sdk) against Arkhos Server ===
  [PASS] 1. uploadStream (v1) -> ID=01a223dc-c54b-7d36-a507-ee9ab0b3a0a0, status=SEALED, size=62B
  [PASS] 2. uploadStream (v2 immutable version) -> ID=01a223dc-c570-7a19-b11b-48903ad0b1a1, version=v2
  [PASS] 3. uploadStream (30-day WORM lock) -> ID=01a223dc-c579-7e6b-a48f-165df4947548
  [PASS] 4. getFileMetadata -> ID=01a223dc-c570-7a19-b11b-48903ad0b1a1, logicalPath=polyglot/jvm/contract.txt
  [PASS] 5. listFiles (prefix + JSONB metadata + versions) -> found 3 versions
  [PASS] 6. downloadStream (HTTP 200) -> decrypted matches v2 payload byte-for-byte
  [PASS] 7. downloadRangeStream (HTTP 206) -> slice="Java/Kotlin SDK"
  [PASS] 8. presignDownload -> stateless HMAC token URL generated
  [PASS] 9. WORM lock enforced (HTTP 423) & deleteFile(shred=true) -> status=SHREDDED
  [PASS] 10. getAuditLogs(verify=true) -> integrity_valid=true, entries=14
```

---

### 3.3. Rust SDK (`sdks/rust`)

#### Contract Suite (`cargo test`)
```text
   Compiling arkhos-sdk v1.0.0 (/workspace)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 2.22s
     Running unittests src/lib.rs (target/debug/deps/arkhos_sdk-876ca1110a777006)

running 9 tests
test tests::test_01_upload_stream_in_o1_ram ... ok
test tests::test_02_get_file_metadata ... ok
test tests::test_03_list_files_with_prefix_and_metadata ... ok
test tests::test_04_download_stream_full_payload ... ok
test tests::test_05_download_range_stream_206_partial_content ... ok
test tests::test_06_presign_upload_and_confirm ... ok
test tests::test_07_presign_download_hmac_link ... ok
test tests::test_08_delete_file_worm_423_and_crypto_shredding ... ok
test tests::test_09_get_audit_logs_hash_chain_verification ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

#### Live End-to-End Suite (`cargo test --test live_e2e`)
```text
   Compiling arkhos-sdk v1.0.0 (/workspace)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.93s
     Running tests/live_e2e.rs (target/debug/deps/live_e2e-4d4e348ac38e2404)

running 1 test
=== [LIVE E2E] Rust SDK (arkhos-sdk crate) against Arkhos Server ===
  [PASS] 1. upload_stream (v1) -> ID=01a223dc-cbe9-7cb2-8321-b0dad4dfcf6d, status=SEALED, size=55B
  [PASS] 2. upload_stream (v2 immutable version) -> ID=01a223dc-cbfa-79f6-9ba9-528a31448393, version=v2
  [PASS] 3. upload_stream (30-day WORM lock) -> ID=01a223dc-cc08-7674-906e-9d15e3f1e95c
  [PASS] 4. get_file_metadata -> ID=01a223dc-cbfa-79f6-9ba9-528a31448393, logical_path=polyglot/rust/ledger.txt
  [PASS] 5. list_files (prefix + JSONB metadata + versions) -> found 3 versions
  [PASS] 6. download_stream (HTTP 200) -> decrypted matches v2 payload byte-for-byte
  [PASS] 7. download_range_stream (HTTP 206) -> slice="Rust SDK"
  [PASS] 8. presign_download -> stateless HMAC token URL generated
  [PASS] 9. WORM lock enforced (HTTP 423) & delete_file(shred=true) -> status=SHREDDED
  [PASS] 10. get_audit_logs(verify=true) -> integrity_valid=true, entries=20
test live_e2e_against_arkhos_server ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
```
