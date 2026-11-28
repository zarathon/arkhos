package io.arkhos.sdk;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Official zero-dependency Java 11+ & Kotlin Client SDK for Arkhos Multi-Cloud File Vault.
 * <p>
 * Preserves constant O(1) RAM streaming for file uploads, downloads, and HTTP Range requests
 * using standard JDK {@link HttpClient} and {@link InputStream}.
 */
public final class ArkhosClient {

    private final String baseUrl;
    private final String authHeader;
    private final HttpClient httpClient;
    private final Duration requestTimeout;

    private ArkhosClient(Builder builder) {
        String trimmed = Objects.requireNonNull(builder.baseUrl, "baseUrl is required").trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.isEmpty() || (!trimmed.startsWith("http://") && !trimmed.startsWith("https://"))) {
            throw new IllegalArgumentException("arkhos: invalid baseUrl: " + builder.baseUrl);
        }
        this.baseUrl = trimmed;
        this.authHeader = builder.authHeader != null ? builder.authHeader : "";
        this.requestTimeout = builder.requestTimeout != null ? builder.requestTimeout : Duration.ofSeconds(60);
        this.httpClient = builder.httpClient != null
                ? builder.httpClient
                : HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();
    }

    public static Builder builder(String baseUrl) {
        return new Builder(baseUrl);
    }

    public static final class Builder {
        private final String baseUrl;
        private String authHeader;
        private HttpClient httpClient;
        private Duration requestTimeout = Duration.ofSeconds(60);

        private Builder(String baseUrl) {
            this.baseUrl = baseUrl;
        }

        public Builder apiKey(String apiKey) {
            if (apiKey != null && !apiKey.trim().isEmpty()) {
                this.authHeader = "ApiKey " + apiKey.trim();
            }
            return this;
        }

        public Builder bearerToken(String token) {
            if (token != null && !token.trim().isEmpty()) {
                this.authHeader = "Bearer " + token.trim();
            }
            return this;
        }

        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        public Builder requestTimeout(Duration timeout) {
            this.requestTimeout = timeout;
            return this;
        }

        public ArkhosClient build() {
            return new ArkhosClient(this);
        }
    }

    /**
     * Structured exception thrown when Arkhos returns a non-2xx HTTP response.
     */
    public static final class ArkhosApiException extends RuntimeException {
        private final int statusCode;
        private final String code;
        private final String apiMessage;

        public ArkhosApiException(int statusCode, String code, String apiMessage) {
            super(String.format("arkhos: HTTP %d (%s): %s", statusCode, code, apiMessage));
            this.statusCode = statusCode;
            this.code = code;
            this.apiMessage = apiMessage;
        }

        public int getStatusCode() {
            return statusCode;
        }

        public String getCode() {
            return code;
        }

        public String getApiMessage() {
            return apiMessage;
        }
    }

    /**
     * Represents a stored file metadata record returned by Arkhos.
     */
    public static final class FileMetadata {
        private final String id;
        private final String logicalPath;
        private final int version;
        private final long sizePlaintextBytes;
        private final String status;
        private final String rawJson;

        public FileMetadata(String id, String logicalPath, int version, long sizePlaintextBytes, String status, String rawJson) {
            this.id = id;
            this.logicalPath = logicalPath;
            this.version = version;
            this.sizePlaintextBytes = sizePlaintextBytes;
            this.status = status;
            this.rawJson = rawJson;
        }

        public String getId() { return id; }
        public String getLogicalPath() { return logicalPath; }
        public int getVersion() { return version; }
        public long getSizePlaintextBytes() { return sizePlaintextBytes; }
        public String getStatus() { return status; }
        public String getRawJson() { return rawJson; }

        static FileMetadata fromJson(String json) {
            return new FileMetadata(
                    MiniJson.extractString(json, "id"),
                    MiniJson.extractString(json, "logical_path"),
                    (int) MiniJson.extractLong(json, "version", 1L),
                    MiniJson.extractLong(json, "size_plaintext_bytes", 0L),
                    MiniJson.extractString(json, "status"),
                    json
            );
        }
    }

    /**
     * Options for streaming file uploads.
     */
    public static final class UploadOptions {
        private final String logicalPath;
        private final Map<String, String> customMetadata;
        private final int retainDays;

        public UploadOptions(String logicalPath, Map<String, String> customMetadata, int retainDays) {
            this.logicalPath = logicalPath;
            this.customMetadata = customMetadata != null
                    ? new LinkedHashMap<>(customMetadata)
                    : Collections.emptyMap();
            this.retainDays = retainDays;
        }

        public String getLogicalPath() { return logicalPath; }
        public Map<String, String> getCustomMetadata() { return customMetadata; }
        public int getRetainDays() { return retainDays; }
    }

    /**
     * Options for querying {@code GET /v1/files}.
     */
    public static final class ListFilesOptions {
        private String prefix = "";
        private boolean includeVersions = false;
        private Map<String, String> metadataFilter = new LinkedHashMap<>();
        private int limit = 0;
        private String cursor = "";

        public ListFilesOptions prefix(String prefix) {
            this.prefix = prefix != null ? prefix : "";
            return this;
        }

        public ListFilesOptions includeVersions(boolean includeVersions) {
            this.includeVersions = includeVersions;
            return this;
        }

        public ListFilesOptions putMetadataFilter(String key, String value) {
            this.metadataFilter.put(key, value);
            return this;
        }

        public ListFilesOptions limit(int limit) {
            this.limit = limit;
            return this;
        }

        public ListFilesOptions cursor(String cursor) {
            this.cursor = cursor != null ? cursor : "";
            return this;
        }
    }

    public static final class ListFilesResponse {
        private final List<FileMetadata> items;
        private final String nextCursor;

        public ListFilesResponse(List<FileMetadata> items, String nextCursor) {
            this.items = items;
            this.nextCursor = nextCursor;
        }

        public List<FileMetadata> getItems() { return items; }
        public String getNextCursor() { return nextCursor; }
    }

    public static final class DownloadStreamResult implements AutoCloseable {
        private final InputStream stream;
        private final HttpHeaders headers;
        private final int statusCode;

        public DownloadStreamResult(InputStream stream, HttpHeaders headers, int statusCode) {
            this.stream = stream;
            this.headers = headers;
            this.statusCode = statusCode;
        }

        public InputStream getStream() { return stream; }
        public HttpHeaders getHeaders() { return headers; }
        public int getStatusCode() { return statusCode; }

        public byte[] readAllBytes() throws IOException {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            int n;
            while ((n = stream.read(chunk)) != -1) {
                buffer.write(chunk, 0, n);
            }
            return buffer.toByteArray();
        }

        @Override
        public void close() throws IOException {
            stream.close();
        }
    }

    public static final class PresignUploadRequest {
        private final String logicalPath;
        private final String contentType;
        private final long sizeBytes;

        public PresignUploadRequest(String logicalPath, String contentType, long sizeBytes) {
            this.logicalPath = logicalPath;
            this.contentType = contentType;
            this.sizeBytes = sizeBytes;
        }

        String toJson() {
            return String.format(
                    "{\"logical_path\":\"%s\",\"content_type\":\"%s\",\"size_bytes\":%d}",
                    MiniJson.escape(logicalPath),
                    MiniJson.escape(contentType),
                    sizeBytes
            );
        }
    }

    public static final class PresignUploadResponse {
        private final String fileId;
        private final String uploadUrl;
        private final String httpMethod;
        private final String rawJson;

        public PresignUploadResponse(String fileId, String uploadUrl, String httpMethod, String rawJson) {
            this.fileId = fileId;
            this.uploadUrl = uploadUrl;
            this.httpMethod = httpMethod;
            this.rawJson = rawJson;
        }

        public String getFileId() { return fileId; }
        public String getUploadUrl() { return uploadUrl; }
        public String getHttpMethod() { return httpMethod; }
        public String getRawJson() { return rawJson; }
    }

    public static final class PresignDownloadResponse {
        private final String fileId;
        private final String downloadUrl;
        private final String expiresAt;

        public PresignDownloadResponse(String fileId, String downloadUrl, String expiresAt) {
            this.fileId = fileId;
            this.downloadUrl = downloadUrl;
            this.expiresAt = expiresAt;
        }

        public String getFileId() { return fileId; }
        public String getDownloadUrl() { return downloadUrl; }
        public String getExpiresAt() { return expiresAt; }
    }

    public static final class AuditLogsResponse {
        private final boolean integrityValid;
        private final int totalEntries;
        private final String rawJson;

        public AuditLogsResponse(boolean integrityValid, int totalEntries, String rawJson) {
            this.integrityValid = integrityValid;
            this.totalEntries = totalEntries;
            this.rawJson = rawJson;
        }

        public boolean isIntegrityValid() { return integrityValid; }
        public int getTotalEntries() { return totalEntries; }
        public String getRawJson() { return rawJson; }
    }

    /**
     * Streams {@code bodyStream} to {@code POST /v1/files/upload} in constant O(1) RAM.
     */
    public FileMetadata uploadStream(UploadOptions options, InputStream bodyStream)
            throws IOException, InterruptedException {
        Objects.requireNonNull(options, "options is required");
        Objects.requireNonNull(bodyStream, "bodyStream is required");
        if (options.getLogicalPath() == null || options.getLogicalPath().trim().isEmpty()) {
            throw new IllegalArgumentException("arkhos: logicalPath is required");
        }

        HttpRequest.Builder req = newRequest("/v1/files/upload")
                .header("Content-Type", "application/octet-stream")
                .header("X-Logical-Path", options.getLogicalPath().trim());

        if (!options.getCustomMetadata().isEmpty()) {
            req.header("X-File-Metadata", MiniJson.mapToJson(options.getCustomMetadata()));
        }
        if (options.getRetainDays() > 0) {
            req.header("X-Retain-Days", Integer.toString(options.getRetainDays()));
        }

        req.POST(HttpRequest.BodyPublishers.ofInputStream(() -> bodyStream));
        String json = sendForJson(req.build(), 201);
        return FileMetadata.fromJson(json);
    }

    /**
     * Fetches file metadata via {@code GET /v1/files/{fileId}}.
     */
    public FileMetadata getFileMetadata(String fileId) throws IOException, InterruptedException {
        String id = requireId(fileId);
        HttpRequest req = newRequest("/v1/files/" + urlEncode(id)).GET().build();
        return FileMetadata.fromJson(sendForJson(req, 200));
    }

    /**
     * Lists files via {@code GET /v1/files}.
     */
    public ListFilesResponse listFiles(ListFilesOptions options) throws IOException, InterruptedException {
        ListFilesOptions opts = options != null ? options : new ListFilesOptions();
        List<String> params = new ArrayList<>();
        if (!opts.prefix.isEmpty()) {
            params.add("prefix=" + urlEncode(opts.prefix));
        }
        if (opts.includeVersions) {
            params.add("include_versions=true");
        }
        if (opts.limit > 0) {
            params.add("limit=" + opts.limit);
        }
        if (!opts.cursor.isEmpty()) {
            params.add("cursor=" + urlEncode(opts.cursor));
        }
        for (Map.Entry<String, String> entry : opts.metadataFilter.entrySet()) {
            params.add(urlEncode("metadata." + entry.getKey()) + "=" + urlEncode(entry.getValue()));
        }

        String path = "/v1/files" + (params.isEmpty() ? "" : "?" + String.join("&", params));
        HttpRequest req = newRequest(path).GET().build();
        String json = sendForJson(req, 200);

        List<FileMetadata> items = new ArrayList<>();
        for (String itemObj : MiniJson.extractItemsArrayObjects(json)) {
            items.add(FileMetadata.fromJson(itemObj));
        }
        return new ListFilesResponse(items, MiniJson.extractString(json, "next_cursor"));
    }

    /**
     * Opens a decrypted file stream from {@code GET /v1/files/{fileId}/content} in O(1) RAM.
     */
    public DownloadStreamResult downloadStream(String fileId) throws IOException, InterruptedException {
        return downloadWithRange(fileId, null);
    }

    /**
     * Opens a partial decrypted byte stream from {@code GET /v1/files/{fileId}/content}
     * using {@code Range: bytes=start-end} ({@code HTTP 206 Partial Content}).
     */
    public DownloadStreamResult downloadRangeStream(String fileId, long start, long end)
            throws IOException, InterruptedException {
        if (start < 0 || end < start) {
            throw new IllegalArgumentException("arkhos: invalid byte range");
        }
        return downloadWithRange(fileId, String.format("bytes=%d-%d", start, end));
    }

    private DownloadStreamResult downloadWithRange(String fileId, String rangeHeader)
            throws IOException, InterruptedException {
        String id = requireId(fileId);
        HttpRequest.Builder req = newRequest("/v1/files/" + urlEncode(id) + "/content").GET();
        if (rangeHeader != null && !rangeHeader.isEmpty()) {
            req.header("Range", rangeHeader);
        }
        HttpResponse<InputStream> resp = httpClient.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
        int status = resp.statusCode();
        if (status != 200 && status != 206) {
            try (InputStream errIn = resp.body()) {
                byte[] errBytes = readBytes(errIn);
                throw parseApiError(status, new String(errBytes, StandardCharsets.UTF_8));
            }
        }
        return new DownloadStreamResult(resp.body(), resp.headers(), status);
    }

    /**
     * Requests a pre-signed direct cloud upload URL via {@code POST /v1/files/presign-upload}.
     */
    public PresignUploadResponse presignUpload(PresignUploadRequest request)
            throws IOException, InterruptedException {
        Objects.requireNonNull(request, "request is required");
        HttpRequest req = newRequest("/v1/files/presign-upload")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(request.toJson(), StandardCharsets.UTF_8))
                .build();
        String json = sendForJson(req, 201);
        return new PresignUploadResponse(
                MiniJson.extractString(json, "file_id"),
                MiniJson.extractString(json, "upload_url"),
                MiniJson.extractString(json, "http_method"),
                json
        );
    }

    /**
     * Confirms a direct cloud upload via {@code POST /v1/files/{fileId}/confirm}.
     */
    public FileMetadata confirmUpload(String fileId) throws IOException, InterruptedException {
        String id = requireId(fileId);
        HttpRequest req = newRequest("/v1/files/" + urlEncode(id) + "/confirm")
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        return FileMetadata.fromJson(sendForJson(req, 200));
    }

    /**
     * Generates a temporary download link via {@code POST /v1/files/{fileId}/presign-download}.
     */
    public PresignDownloadResponse presignDownload(String fileId, int ttlSeconds, String disposition)
            throws IOException, InterruptedException {
        String id = requireId(fileId);
        String disp = (disposition != null && !disposition.isEmpty()) ? disposition : "inline";
        String body = String.format("{\"ttl_seconds\":%d,\"disposition\":\"%s\"}", ttlSeconds, MiniJson.escape(disp));
        HttpRequest req = newRequest("/v1/files/" + urlEncode(id) + "/presign-download")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build();
        String json = sendForJson(req, 200);
        return new PresignDownloadResponse(
                MiniJson.extractString(json, "file_id"),
                MiniJson.extractString(json, "download_url"),
                MiniJson.extractString(json, "expires_at")
        );
    }

    /**
     * Soft-deletes ({@code shred=false}) or crypto-shreds ({@code shred=true}) a file via
     * {@code DELETE /v1/files/{fileId}}.
     */
    public FileMetadata deleteFile(String fileId, boolean shred) throws IOException, InterruptedException {
        String id = requireId(fileId);
        String path = "/v1/files/" + urlEncode(id) + (shred ? "?shred=true" : "");
        HttpRequest req = newRequest(path).DELETE().build();
        return FileMetadata.fromJson(sendForJson(req, 200));
    }

    /**
     * Queries {@code GET /v1/audit-logs} and verifies hash-chain cryptographic integrity.
     */
    public AuditLogsResponse getAuditLogs(int limit, boolean verify) throws IOException, InterruptedException {
        List<String> params = new ArrayList<>();
        if (limit > 0) {
            params.add("limit=" + limit);
        }
        if (verify) {
            params.add("verify=true");
        }
        String path = "/v1/audit-logs" + (params.isEmpty() ? "" : "?" + String.join("&", params));
        HttpRequest req = newRequest(path).GET().build();
        String json = sendForJson(req, 200);
        boolean valid = MiniJson.extractBoolean(json, "integrity_valid", false);
        int total = (int) MiniJson.extractLong(json, "total_entries", 0L);
        return new AuditLogsResponse(valid, total, json);
    }

    private HttpRequest.Builder newRequest(String path) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(requestTimeout);
        if (!authHeader.isEmpty()) {
            builder.header("Authorization", authHeader);
        }
        return builder;
    }

    private String sendForJson(HttpRequest req, int expectedStatus) throws IOException, InterruptedException {
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != expectedStatus) {
            throw parseApiError(resp.statusCode(), resp.body());
        }
        return resp.body();
    }

    private static ArkhosApiException parseApiError(int status, String body) {
        String code = MiniJson.extractString(body, "code");
        String msg = MiniJson.extractString(body, "message");
        if (code != null && !code.isEmpty()) {
            return new ArkhosApiException(status, code, msg != null ? msg : "");
        }
        return new ArkhosApiException(status, "HTTP_" + status, body != null ? body.trim() : "");
    }

    private static String requireId(String fileId) {
        if (fileId == null || fileId.trim().isEmpty()) {
            throw new IllegalArgumentException("arkhos: fileId is required");
        }
        return fileId.trim();
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, StandardCharsets.UTF_8.name());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] readBytes(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    /**
     * Minimal zero-dependency JSON helper for Arkhos DTOs.
     */
    static final class MiniJson {
        static String escape(String s) {
            if (s == null) return "";
            return s.replace("\\", "\\\\").replace("\"", "\\\"");
        }

        static String mapToJson(Map<String, String> map) {
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, String> e : map.entrySet()) {
                if (!first) sb.append(",");
                first = false;
                sb.append("\"").append(escape(e.getKey())).append("\":\"")
                  .append(escape(e.getValue())).append("\"");
            }
            sb.append("}");
            return sb.toString();
        }

        static String extractString(String json, String key) {
            if (json == null) return "";
            Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
            Matcher m = p.matcher(json);
            if (m.find()) {
                return m.group(1).replace("\\\"", "\"").replace("\\\\", "\\");
            }
            return "";
        }

        static long extractLong(String json, String key, long defaultVal) {
            if (json == null) return defaultVal;
            Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(-?\\d+)");
            Matcher m = p.matcher(json);
            if (m.find()) {
                try {
                    return Long.parseLong(m.group(1));
                } catch (NumberFormatException ignored) {
                }
            }
            return defaultVal;
        }

        static boolean extractBoolean(String json, String key, boolean defaultVal) {
            if (json == null) return defaultVal;
            Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*(true|false)");
            Matcher m = p.matcher(json);
            if (m.find()) {
                return Boolean.parseBoolean(m.group(1));
            }
            return defaultVal;
        }

        static List<String> extractItemsArrayObjects(String json) {
            List<String> results = new ArrayList<>();
            if (json == null) return results;
            int itemsIdx = json.indexOf("\"items\"");
            if (itemsIdx < 0) return results;
            int arrStart = json.indexOf('[', itemsIdx);
            if (arrStart < 0) return results;

            int depth = 0;
            int objStart = -1;
            boolean inStr = false;
            for (int i = arrStart + 1; i < json.length(); i++) {
                char c = json.charAt(i);
                if (c == '"' && json.charAt(i - 1) != '\\') {
                    inStr = !inStr;
                }
                if (inStr) continue;
                if (c == '{') {
                    if (depth == 0) objStart = i;
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0 && objStart >= 0) {
                        results.add(json.substring(objStart, i + 1));
                        objStart = -1;
                    }
                } else if (c == ']' && depth == 0) {
                    break;
                }
            }
            return results;
        }
    }
}
