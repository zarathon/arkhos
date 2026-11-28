package io.arkhos.sdk;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Live End-to-End Integration Test for the Java 11+ / Kotlin SDK against a running Arkhos Vault server.
 */
public final class LiveArkhosE2ETest {

    public static void main(String[] args) throws Exception {
        String baseUrl = System.getenv("ARKHOS_SERVER_URL");
        if (baseUrl == null || baseUrl.isEmpty()) {
            baseUrl = "http://127.0.0.1:8080";
        }
        String apiKey = System.getenv("ARKHOS_API_KEY");
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalStateException("ARKHOS_API_KEY is required");
        }

        System.out.println("=== [LIVE E2E] Java 11+ / Kotlin SDK (io.arkhos:arkhos-sdk) against Arkhos Server ===");
        ArkhosClient client = ArkhosClient.builder(baseUrl).apiKey(apiKey).build();

        String payloadV1 = "Java/Kotlin SDK Live AES-256-GCM Envelope Encrypted Payload v1";
        String payloadV2 = "Java/Kotlin SDK Live AES-256-GCM Envelope Encrypted Payload v2 (Latest)";

        Map<String, String> meta = new LinkedHashMap<>();
        meta.put("sdk", "java-kotlin");
        meta.put("env", "live-e2e");

        // 1. Upload v1
        ArkhosClient.FileMetadata up1 = client.uploadStream(
                new ArkhosClient.UploadOptions("polyglot/jvm/contract.txt", meta, 0),
                new ByteArrayInputStream(payloadV1.getBytes(StandardCharsets.UTF_8))
        );
        if (up1.getVersion() != 1) throw new AssertionError("Expected v1");
        System.out.printf("  [PASS] 1. uploadStream (v1) -> ID=%s, status=%s, size=%dB%n",
                up1.getId(), up1.getStatus(), up1.getSizePlaintextBytes());

        // 2. Upload v2 (Immutable Versioning)
        ArkhosClient.FileMetadata up2 = client.uploadStream(
                new ArkhosClient.UploadOptions("polyglot/jvm/contract.txt", meta, 0),
                new ByteArrayInputStream(payloadV2.getBytes(StandardCharsets.UTF_8))
        );
        if (up2.getVersion() != 2) throw new AssertionError("Expected v2");
        System.out.printf("  [PASS] 2. uploadStream (v2 immutable version) -> ID=%s, version=v%d%n",
                up2.getId(), up2.getVersion());

        // 3. Upload WORM-protected document
        ArkhosClient.FileMetadata wormDoc = client.uploadStream(
                new ArkhosClient.UploadOptions("polyglot/jvm/worm-legal.txt", meta, 30),
                new ByteArrayInputStream("JVM WORM Protected Legal Record".getBytes(StandardCharsets.UTF_8))
        );
        System.out.printf("  [PASS] 3. uploadStream (30-day WORM lock) -> ID=%s%n", wormDoc.getId());

        // 4. getFileMetadata
        ArkhosClient.FileMetadata fetched = client.getFileMetadata(up2.getId());
        if (!up2.getId().equals(fetched.getId())) throw new AssertionError("ID mismatch");
        System.out.printf("  [PASS] 4. getFileMetadata -> ID=%s, logicalPath=%s%n",
                fetched.getId(), fetched.getLogicalPath());

        // 5. listFiles
        ArkhosClient.ListFilesResponse listed = client.listFiles(
                new ArkhosClient.ListFilesOptions()
                        .prefix("polyglot/jvm/")
                        .includeVersions(true)
                        .putMetadataFilter("sdk", "java-kotlin")
        );
        if (listed.getItems().size() < 3) throw new AssertionError("Expected >= 3 items");
        System.out.printf("  [PASS] 5. listFiles (prefix + JSONB metadata + versions) -> found %d versions%n",
                listed.getItems().size());

        // 6. downloadStream
        try (ArkhosClient.DownloadStreamResult dl = client.downloadStream(up2.getId())) {
            String dlText = new String(dl.readAllBytes(), StandardCharsets.UTF_8);
            if (!payloadV2.equals(dlText)) throw new AssertionError("Decrypted payload mismatch");
            System.out.printf("  [PASS] 6. downloadStream (HTTP %d) -> decrypted matches v2 payload byte-for-byte%n",
                    dl.getStatusCode());
        }

        // 7. downloadRangeStream (HTTP 206)
        try (ArkhosClient.DownloadStreamResult rangeDl = client.downloadRangeStream(up2.getId(), 0, 14)) {
            String slice = new String(rangeDl.readAllBytes(), StandardCharsets.UTF_8);
            if (rangeDl.getStatusCode() != 206 || !"Java/Kotlin SDK".equals(slice)) {
                throw new AssertionError("Range mismatch: " + slice);
            }
            System.out.printf("  [PASS] 7. downloadRangeStream (HTTP %d) -> slice=\"%s\"%n",
                    rangeDl.getStatusCode(), slice);
        }

        // 8. presignDownload
        ArkhosClient.PresignDownloadResponse share = client.presignDownload(up2.getId(), 300, "inline");
        if (!share.getDownloadUrl().contains("token=")) throw new AssertionError("Missing HMAC token");
        System.out.println("  [PASS] 8. presignDownload -> stateless HMAC token URL generated");

        // 9. WORM 423 Locked rejection + Crypto-Shredding
        boolean wormRejected = false;
        try {
            client.deleteFile(wormDoc.getId(), true);
        } catch (ArkhosClient.ArkhosApiException e) {
            if (e.getStatusCode() == 423) {
                wormRejected = true;
            }
        }
        if (!wormRejected) throw new AssertionError("Expected HTTP 423 WORM_LOCKED");

        ArkhosClient.FileMetadata shredded = client.deleteFile(up2.getId(), true);
        if (!"SHREDDED".equals(shredded.getStatus())) throw new AssertionError("Expected SHREDDED");
        System.out.printf("  [PASS] 9. WORM lock enforced (HTTP 423) & deleteFile(shred=true) -> status=%s%n",
                shredded.getStatus());

        // 10. getAuditLogs
        ArkhosClient.AuditLogsResponse audit = client.getAuditLogs(50, true);
        if (!audit.isIntegrityValid()) throw new AssertionError("Audit chain integrity invalid");
        System.out.printf("  [PASS] 10. getAuditLogs(verify=true) -> integrity_valid=%b, entries=%d%n",
                audit.isIntegrityValid(), audit.getTotalEntries());
    }
}
