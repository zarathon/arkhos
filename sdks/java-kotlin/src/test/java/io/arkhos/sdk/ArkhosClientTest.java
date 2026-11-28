package io.arkhos.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * End-to-End Contract & O(1) RAM Streaming Test Runner for the Arkhos Java 11+ / Kotlin SDK.
 */
public final class ArkhosClientTest {

    private static final String PAYLOAD = "hello from arkhos java/kotlin sdk streaming in O(1) RAM";
    private static final String FILE_ID = "019345a8-7c20-7000-8000-000000000202";

    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/", ArkhosClientTest::handleRequest);
        server.start();

        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port;

        System.out.println("=== Running Arkhos Java 11+ / Kotlin SDK Contract Test Suite ===");
        System.out.println("Mock Arkhos Vault Server listening at " + baseUrl);

        try {
            ArkhosClient client = ArkhosClient.builder(baseUrl)
                    .apiKey("ak_live_java_kotlin_key")
                    .build();

            // Test 1: uploadStream
            runTest("1. uploadStream streams InputStream in O(1) RAM", () -> {
                Map<String, String> meta = new LinkedHashMap<>();
                meta.put("env", "prod");
                ArkhosClient.UploadOptions opts = new ArkhosClient.UploadOptions("docs/jvm-sdk.txt", meta, 30);
                ByteArrayInputStream in = new ByteArrayInputStream(PAYLOAD.getBytes(StandardCharsets.UTF_8));
                ArkhosClient.FileMetadata uploaded = client.uploadStream(opts, in);
                assertEquals(FILE_ID, uploaded.getId(), "uploaded.id");
                assertEquals("SEALED", uploaded.getStatus(), "uploaded.status");
                assertEquals(PAYLOAD.length(), uploaded.getSizePlaintextBytes(), "uploaded.sizePlaintextBytes");
            });

            // Test 2: getFileMetadata
            runTest("2. getFileMetadata retrieves file record", () -> {
                ArkhosClient.FileMetadata fetched = client.getFileMetadata(FILE_ID);
                assertEquals(FILE_ID, fetched.getId(), "fetched.id");
                assertEquals("docs/jvm-sdk.txt", fetched.getLogicalPath(), "fetched.logicalPath");
            });

            // Test 3: listFiles
            runTest("3. listFiles filters by prefix, metadata, and versions", () -> {
                ArkhosClient.ListFilesResponse list = client.listFiles(
                        new ArkhosClient.ListFilesOptions()
                                .prefix("docs/")
                                .includeVersions(true)
                                .putMetadataFilter("env", "prod")
                );
                assertEquals(1, list.getItems().size(), "list.items.size");
                assertEquals(FILE_ID, list.getItems().get(0).getId(), "list.items[0].id");
            });

            // Test 4: downloadStream
            runTest("4. downloadStream streams full decrypted payload", () -> {
                try (ArkhosClient.DownloadStreamResult dl = client.downloadStream(FILE_ID)) {
                    assertEquals(200, dl.getStatusCode(), "dl.statusCode");
                    String content = new String(dl.readAllBytes(), StandardCharsets.UTF_8);
                    assertEquals(PAYLOAD, content, "dl.content");
                }
            });

            // Test 5: downloadRangeStream
            runTest("5. downloadRangeStream streams HTTP 206 Partial Content slice", () -> {
                try (ArkhosClient.DownloadStreamResult rangeDl = client.downloadRangeStream(FILE_ID, 0, 4)) {
                    assertEquals(206, rangeDl.getStatusCode(), "rangeDl.statusCode");
                    String contentRange = rangeDl.getHeaders().firstValue("Content-Range").orElse("");
                    assertTrue(contentRange.startsWith("bytes 0-4/"), "Content-Range header: " + contentRange);
                    String slice = new String(rangeDl.readAllBytes(), StandardCharsets.UTF_8);
                    assertEquals("hello", slice, "rangeDl.slice");
                }
            });

            // Test 6: presignUpload & confirmUpload
            runTest("6. presignUpload & confirmUpload handle direct cloud offload", () -> {
                ArkhosClient.PresignUploadResponse presigned = client.presignUpload(
                        new ArkhosClient.PresignUploadRequest("cloud/jvm-direct.bin", "application/octet-stream", 2048L)
                );
                assertEquals("PUT", presigned.getHttpMethod(), "presigned.httpMethod");
                ArkhosClient.FileMetadata confirmed = client.confirmUpload(FILE_ID);
                assertEquals("SEALED", confirmed.getStatus(), "confirmed.status");
            });

            // Test 7: presignDownload
            runTest("7. presignDownload generates temporary stateless HMAC link", () -> {
                ArkhosClient.PresignDownloadResponse share = client.presignDownload(FILE_ID, 300, "inline");
                assertTrue(share.getDownloadUrl().contains("token=hmac_jvm_123"), "share.downloadUrl");
            });

            // Test 8: deleteFile (423 WORM_LOCKED & Crypto-Shredding)
            runTest("8. deleteFile maps HTTP 423 WORM_LOCKED to ArkhosApiException and supports Crypto-Shredding", () -> {
                boolean caughtWorm = false;
                try {
                    client.deleteFile(FILE_ID, false);
                } catch (ArkhosClient.ArkhosApiException e) {
                    caughtWorm = true;
                    assertEquals(423, e.getStatusCode(), "worm.statusCode");
                    assertEquals("WORM_LOCKED", e.getCode(), "worm.code");
                }
                assertTrue(caughtWorm, "Expected ArkhosApiException for HTTP 423 WORM_LOCKED");

                ArkhosClient.FileMetadata shredded = client.deleteFile(FILE_ID, true);
                assertEquals("SHREDDED", shredded.getStatus(), "shredded.status");
            });

            // Test 9: getAuditLogs
            runTest("9. getAuditLogs verifies hash-chained audit trail", () -> {
                ArkhosClient.AuditLogsResponse audit = client.getAuditLogs(50, true);
                assertTrue(audit.isIntegrityValid(), "audit.integrityValid");
                assertEquals(1, audit.getTotalEntries(), "audit.totalEntries");
            });

            System.out.printf("%n[SUCCESS] All %d/9 Java 11+ / Kotlin SDK tests passed!%n", passed);
        } finally {
            server.stop(0);
        }
    }

    @FunctionalInterface
    interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void runTest(String name, ThrowingRunnable fn) throws Exception {
        long startNs = System.nanoTime();
        fn.run();
        double elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0;
        passed++;
        System.out.printf("  [PASS] %s (%.2f ms)%n", name, elapsedMs);
    }

    private static void handleRequest(HttpExchange ex) throws IOException {
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if (!"ApiKey ak_live_java_kotlin_key".equals(auth)) {
            sendJson(ex, 401, "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"invalid key\"}}");
            return;
        }

        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath();
        String query = ex.getRequestURI().getQuery() != null ? ex.getRequestURI().getQuery() : "";

        if ("POST".equals(method) && "/v1/files/upload".equals(path)) {
            String logicalPath = ex.getRequestHeaders().getFirst("X-Logical-Path");
            String retainDays = ex.getRequestHeaders().getFirst("X-Retain-Days");
            String body = readString(ex.getRequestBody());
            if (!"docs/jvm-sdk.txt".equals(logicalPath) || !"30".equals(retainDays) || !PAYLOAD.equals(body)) {
                sendJson(ex, 400, "{\"error\":{\"code\":\"BAD_REQUEST\",\"message\":\"header/body mismatch\"}}");
                return;
            }
            sendJson(ex, 201, String.format(
                    "{\"id\":\"%s\",\"logical_path\":\"docs/jvm-sdk.txt\",\"version\":1,\"size_plaintext_bytes\":%d,\"status\":\"SEALED\"}",
                    FILE_ID, PAYLOAD.length()
            ));
            return;
        }

        if ("GET".equals(method) && ("/v1/files/" + FILE_ID).equals(path)) {
            sendJson(ex, 200, String.format(
                    "{\"id\":\"%s\",\"logical_path\":\"docs/jvm-sdk.txt\",\"version\":1,\"status\":\"SEALED\"}",
                    FILE_ID
            ));
            return;
        }

        if ("GET".equals(method) && "/v1/files".equals(path)) {
            if (!query.contains("prefix=docs") || !query.contains("metadata.env=prod")) {
                sendJson(ex, 400, "{\"error\":{\"code\":\"BAD_QUERY\",\"message\":\"" + query + "\"}}");
                return;
            }
            sendJson(ex, 200, String.format(
                    "{\"items\":[{\"id\":\"%s\",\"logical_path\":\"docs/jvm-sdk.txt\",\"version\":1}],\"next_cursor\":\"\"}",
                    FILE_ID
            ));
            return;
        }

        if ("GET".equals(method) && ("/v1/files/" + FILE_ID + "/content").equals(path)) {
            String range = ex.getRequestHeaders().getFirst("Range");
            if (range != null && !range.isEmpty()) {
                byte[] slice = PAYLOAD.substring(0, 5).getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Content-Type", "text/plain");
                ex.getResponseHeaders().set("Content-Range", "bytes 0-4/" + PAYLOAD.length());
                ex.sendResponseHeaders(206, slice.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(slice);
                }
                return;
            }
            byte[] full = PAYLOAD.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/plain");
            ex.sendResponseHeaders(200, full.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(full);
            }
            return;
        }

        if ("POST".equals(method) && "/v1/files/presign-upload".equals(path)) {
            sendJson(ex, 201, String.format(
                    "{\"file_id\":\"%s\",\"version\":1,\"upload_url\":\"https://s3.example.com/put\",\"http_method\":\"PUT\"}",
                    FILE_ID
            ));
            return;
        }

        if ("POST".equals(method) && ("/v1/files/" + FILE_ID + "/confirm").equals(path)) {
            sendJson(ex, 200, String.format("{\"id\":\"%s\",\"status\":\"SEALED\"}", FILE_ID));
            return;
        }

        if ("POST".equals(method) && ("/v1/files/" + FILE_ID + "/presign-download").equals(path)) {
            sendJson(ex, 200, String.format(
                    "{\"file_id\":\"%s\",\"download_url\":\"/v1/files/%s/download?token=hmac_jvm_123\",\"expires_at\":\"2026-11-28T18:00:00Z\"}",
                    FILE_ID, FILE_ID
            ));
            return;
        }

        if ("DELETE".equals(method) && ("/v1/files/" + FILE_ID).equals(path)) {
            if (!query.contains("shred=true")) {
                sendJson(ex, 423, "{\"error\":{\"code\":\"WORM_LOCKED\",\"message\":\"file is locked by WORM retention policy\"}}");
                return;
            }
            sendJson(ex, 200, String.format("{\"id\":\"%s\",\"status\":\"SHREDDED\"}", FILE_ID));
            return;
        }

        if ("GET".equals(method) && "/v1/audit-logs".equals(path)) {
            sendJson(ex, 200, "{\"items\":[{\"seq_num\":1,\"action\":\"FILE_UPLOADED\"}],\"verification\":{\"integrity_valid\":true,\"total_entries\":1}}");
            return;
        }

        sendJson(ex, 404, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"not found\"}}");
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String readString(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void assertEquals(Object expected, Object actual, String label) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
    }

    private static void assertEquals(long expected, long actual, String label) {
        if (expected != actual) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
    }

    private static void assertTrue(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("Assertion failed: " + label);
        }
    }
}
