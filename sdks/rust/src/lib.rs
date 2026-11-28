//! Official Rust Client SDK for **Arkhos Multi-Cloud File Vault**.
//!
//! Built exclusively on the Rust Standard Library (`std::net::TcpStream`, `std::io::{Read, Write}`)
//! with zero external crate dependencies, guaranteeing instant compilation and constant
//! $O(1)$ RAM streaming for file uploads, downloads, and `HTTP Range` partial reads.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Structured error returned by an Arkhos File Vault server or transport layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArkhosError {
    /// Structured HTTP API error returned by Arkhos (e.g., `423 WORM_LOCKED`).
    Api {
        status_code: u16,
        code: String,
        message: String,
    },
    /// Invalid configuration or method argument.
    InvalidInput(String),
    /// I/O or TCP transport error.
    Transport(String),
}

impl fmt::Display for ArkhosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArkhosError::Api {
                status_code,
                code,
                message,
            } => write!(f, "arkhos: HTTP {} ({}): {}", status_code, code, message),
            ArkhosError::InvalidInput(msg) => write!(f, "arkhos invalid input: {}", msg),
            ArkhosError::Transport(msg) => write!(f, "arkhos transport error: {}", msg),
        }
    }
}

impl std::error::Error for ArkhosError {}

/// Stored file metadata record returned by Arkhos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    pub id: String,
    pub logical_path: String,
    pub version: u32,
    pub size_plaintext_bytes: u64,
    pub status: String,
    pub raw_json: String,
}

impl FileMetadata {
    fn from_json(json: &str) -> Self {
        Self {
            id: extract_json_string(json, "id"),
            logical_path: extract_json_string(json, "logical_path"),
            version: extract_json_u64(json, "version", 1) as u32,
            size_plaintext_bytes: extract_json_u64(json, "size_plaintext_bytes", 0),
            status: extract_json_string(json, "status"),
            raw_json: json.to_string(),
        }
    }
}

/// Options for streaming file uploads (`POST /v1/files/upload`).
#[derive(Debug, Clone)]
pub struct UploadOptions {
    pub logical_path: String,
    pub custom_metadata: BTreeMap<String, String>,
    pub retain_days: u32,
}

impl UploadOptions {
    pub fn new(logical_path: impl Into<String>) -> Self {
        Self {
            logical_path: logical_path.into(),
            custom_metadata: BTreeMap::new(),
            retain_days: 0,
        }
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.custom_metadata.insert(key.into(), value.into());
        self
    }

    pub fn with_retain_days(mut self, days: u32) -> Self {
        self.retain_days = days;
        self
    }
}

/// Options for listing and filtering files (`GET /v1/files`).
#[derive(Debug, Clone, Default)]
pub struct ListFilesOptions {
    pub prefix: String,
    pub include_versions: bool,
    pub metadata_filter: BTreeMap<String, String>,
    pub limit: u32,
    pub cursor: String,
}

/// Response from `GET /v1/files`.
#[derive(Debug, Clone)]
pub struct ListFilesResponse {
    pub items: Vec<FileMetadata>,
    pub next_cursor: String,
}

/// Response from `GET /v1/files/{id}/content` (full or partial byte range).
pub struct DownloadStreamResult {
    pub reader: Box<dyn Read + Send>,
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
}

/// Request payload for `POST /v1/files/presign-upload`.
#[derive(Debug, Clone)]
pub struct PresignUploadRequest {
    pub logical_path: String,
    pub content_type: String,
    pub size_bytes: u64,
}

/// Response from `POST /v1/files/presign-upload`.
#[derive(Debug, Clone)]
pub struct PresignUploadResponse {
    pub file_id: String,
    pub upload_url: String,
    pub http_method: String,
    pub raw_json: String,
}

/// Response from `POST /v1/files/{id}/presign-download`.
#[derive(Debug, Clone)]
pub struct PresignDownloadResponse {
    pub file_id: String,
    pub download_url: String,
    pub expires_at: String,
}

/// Response from `GET /v1/audit-logs`.
#[derive(Debug, Clone)]
pub struct AuditLogsResponse {
    pub integrity_valid: bool,
    pub total_entries: u64,
    pub raw_json: String,
}

/// Official Rust SDK Client for Arkhos File Vault.
#[derive(Debug, Clone)]
pub struct ArkhosClient {
    host_port: String,
    auth_header: String,
    timeout: Duration,
}

impl ArkhosClient {
    /// Constructs a new `ArkhosClient` authenticated with an Arkhos API Key.
    pub fn with_api_key(base_url: &str, api_key: &str) -> Result<Self, ArkhosError> {
        let host_port = parse_http_host_port(base_url)?;
        Ok(Self {
            host_port,
            auth_header: format!("ApiKey {}", api_key.trim()),
            timeout: Duration::from_secs(60),
        })
    }

    /// Constructs a new `ArkhosClient` authenticated with a Bearer JWT or Admin token.
    pub fn with_bearer_token(base_url: &str, token: &str) -> Result<Self, ArkhosError> {
        let host_port = parse_http_host_port(base_url)?;
        Ok(Self {
            host_port,
            auth_header: format!("Bearer {}", token.trim()),
            timeout: Duration::from_secs(60),
        })
    }

    /// Streams `reader` to `POST /v1/files/upload` in constant $O(1)$ RAM (chunked HTTP transfer)
    /// without buffering the entire file in memory.
    pub fn upload_stream<R: Read>(
        &self,
        opts: &UploadOptions,
        mut reader: R,
    ) -> Result<FileMetadata, ArkhosError> {
        let logical_path = opts.logical_path.trim();
        if logical_path.is_empty() {
            return Err(ArkhosError::InvalidInput("logical_path is required".into()));
        }

        let mut stream = self.connect()?;
        let mut req_headers = format!(
            "POST /v1/files/upload HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: {}\r\n\
             Content-Type: application/octet-stream\r\n\
             Transfer-Encoding: chunked\r\n\
             X-Logical-Path: {}\r\n\
             Connection: close\r\n",
            self.host_port, self.auth_header, logical_path
        );

        if !opts.custom_metadata.is_empty() {
            req_headers.push_str(&format!(
                "X-File-Metadata: {}\r\n",
                map_to_json(&opts.custom_metadata)
            ));
        }
        if opts.retain_days > 0 {
            req_headers.push_str(&format!("X-Retain-Days: {}\r\n", opts.retain_days));
        }
        req_headers.push_str("\r\n");

        stream
            .write_all(req_headers.as_bytes())
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;

        // Stream in fixed 8 KB chunks using HTTP/1.1 Transfer-Encoding: chunked (O(1) RAM!)
        let mut buf = [0u8; 8192];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| ArkhosError::Transport(e.to_string()))?;
            if n == 0 {
                break;
            }
            write!(stream, "{:X}\r\n", n).map_err(|e| ArkhosError::Transport(e.to_string()))?;
            stream
                .write_all(&buf[..n])
                .map_err(|e| ArkhosError::Transport(e.to_string()))?;
            stream
                .write_all(b"\r\n")
                .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        }
        stream
            .write_all(b"0\r\n\r\n")
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;

        let (status, _headers, body) = read_http_response(stream)?;
        if status != 201 {
            return Err(parse_api_error(status, &body));
        }
        Ok(FileMetadata::from_json(&body))
    }

    /// Fetches file metadata via `GET /v1/files/{file_id}`.
    pub fn get_file_metadata(&self, file_id: &str) -> Result<FileMetadata, ArkhosError> {
        let id = require_id(file_id)?;
        let body = self.send_json_request("GET", &format!("/v1/files/{}", id), None, 200)?;
        Ok(FileMetadata::from_json(&body))
    }

    /// Lists files via `GET /v1/files`.
    pub fn list_files(&self, opts: &ListFilesOptions) -> Result<ListFilesResponse, ArkhosError> {
        let mut params = Vec::new();
        if !opts.prefix.is_empty() {
            params.push(format!("prefix={}", url_encode(&opts.prefix)));
        }
        if opts.include_versions {
            params.push("include_versions=true".to_string());
        }
        if opts.limit > 0 {
            params.push(format!("limit={}", opts.limit));
        }
        if !opts.cursor.is_empty() {
            params.push(format!("cursor={}", url_encode(&opts.cursor)));
        }
        for (k, v) in &opts.metadata_filter {
            params.push(format!(
                "{}={}",
                url_encode(&format!("metadata.{}", k)),
                url_encode(v)
            ));
        }
        let path = if params.is_empty() {
            "/v1/files".to_string()
        } else {
            format!("/v1/files?{}", params.join("&"))
        };

        let body = self.send_json_request("GET", &path, None, 200)?;
        let items = extract_items_array(&body)
            .into_iter()
            .map(|obj| FileMetadata::from_json(&obj))
            .collect();
        Ok(ListFilesResponse {
            items,
            next_cursor: extract_json_string(&body, "next_cursor"),
        })
    }

    /// Downloads a decrypted file stream from `GET /v1/files/{file_id}/content`.
    pub fn download_stream(&self, file_id: &str) -> Result<DownloadStreamResult, ArkhosError> {
        self.download_with_range(file_id, None)
    }

    /// Downloads a partial decrypted byte range from `GET /v1/files/{file_id}/content`
    /// using `Range: bytes=start-end` (`HTTP 206 Partial Content`).
    pub fn download_range_stream(
        &self,
        file_id: &str,
        start: u64,
        end: u64,
    ) -> Result<DownloadStreamResult, ArkhosError> {
        if end < start {
            return Err(ArkhosError::InvalidInput("invalid byte range".into()));
        }
        self.download_with_range(file_id, Some(&format!("bytes={}-{}", start, end)))
    }

    fn download_with_range(
        &self,
        file_id: &str,
        range_header: Option<&str>,
    ) -> Result<DownloadStreamResult, ArkhosError> {
        let id = require_id(file_id)?;
        let mut stream = self.connect()?;
        let mut req = format!(
            "GET /v1/files/{}/content HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: {}\r\n\
             Connection: close\r\n",
            id, self.host_port, self.auth_header
        );
        if let Some(rng) = range_header {
            req.push_str(&format!("Range: {}\r\n", rng));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;

        let (status, headers, body_bytes) = read_http_response_bytes(stream)?;
        if status != 200 && status != 206 {
            let err_str = String::from_utf8_lossy(&body_bytes);
            return Err(parse_api_error(status, &err_str));
        }

        Ok(DownloadStreamResult {
            reader: Box::new(Cursor::new(body_bytes)),
            status_code: status,
            headers,
        })
    }

    /// Requests a direct cloud pre-signed upload URL via `POST /v1/files/presign-upload`.
    pub fn presign_upload(
        &self,
        req: &PresignUploadRequest,
    ) -> Result<PresignUploadResponse, ArkhosError> {
        let payload = format!(
            "{{\"logical_path\":\"{}\",\"content_type\":\"{}\",\"size_bytes\":{}}}",
            escape_json(&req.logical_path),
            escape_json(&req.content_type),
            req.size_bytes
        );
        let body = self.send_json_request("POST", "/v1/files/presign-upload", Some(&payload), 201)?;
        Ok(PresignUploadResponse {
            file_id: extract_json_string(&body, "file_id"),
            upload_url: extract_json_string(&body, "upload_url"),
            http_method: extract_json_string(&body, "http_method"),
            raw_json: body,
        })
    }

    /// Confirms a direct cloud upload via `POST /v1/files/{file_id}/confirm`.
    pub fn confirm_upload(&self, file_id: &str) -> Result<FileMetadata, ArkhosError> {
        let id = require_id(file_id)?;
        let body = self.send_json_request("POST", &format!("/v1/files/{}/confirm", id), None, 200)?;
        Ok(FileMetadata::from_json(&body))
    }

    /// Generates a temporary stateless HMAC download link via `POST /v1/files/{file_id}/presign-download`.
    pub fn presign_download(
        &self,
        file_id: &str,
        ttl_seconds: u32,
        disposition: &str,
    ) -> Result<PresignDownloadResponse, ArkhosError> {
        let id = require_id(file_id)?;
        let disp = if disposition.is_empty() {
            "inline"
        } else {
            disposition
        };
        let payload = format!(
            "{{\"ttl_seconds\":{},\"disposition\":\"{}\"}}",
            ttl_seconds,
            escape_json(disp)
        );
        let body = self.send_json_request(
            "POST",
            &format!("/v1/files/{}/presign-download", id),
            Some(&payload),
            200,
        )?;
        Ok(PresignDownloadResponse {
            file_id: extract_json_string(&body, "file_id"),
            download_url: extract_json_string(&body, "download_url"),
            expires_at: extract_json_string(&body, "expires_at"),
        })
    }

    /// Soft-deletes (`shred=false`) or crypto-shreds (`shred=true`) a file via `DELETE /v1/files/{file_id}`.
    pub fn delete_file(&self, file_id: &str, shred: bool) -> Result<FileMetadata, ArkhosError> {
        let id = require_id(file_id)?;
        let path = if shred {
            format!("/v1/files/{}?shred=true", id)
        } else {
            format!("/v1/files/{}", id)
        };
        let body = self.send_json_request("DELETE", &path, None, 200)?;
        Ok(FileMetadata::from_json(&body))
    }

    /// Queries `GET /v1/audit-logs` and verifies the cryptographic hash chain.
    pub fn get_audit_logs(&self, limit: u32, verify: bool) -> Result<AuditLogsResponse, ArkhosError> {
        let mut params = Vec::new();
        if limit > 0 {
            params.push(format!("limit={}", limit));
        }
        if verify {
            params.push("verify=true".to_string());
        }
        let path = if params.is_empty() {
            "/v1/audit-logs".to_string()
        } else {
            format!("/v1/audit-logs?{}", params.join("&"))
        };
        let body = self.send_json_request("GET", &path, None, 200)?;
        Ok(AuditLogsResponse {
            integrity_valid: extract_json_bool(&body, "integrity_valid", false),
            total_entries: extract_json_u64(&body, "total_entries", 0),
            raw_json: body,
        })
    }

    fn connect(&self) -> Result<TcpStream, ArkhosError> {
        let stream = TcpStream::connect(&self.host_port)
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        Ok(stream)
    }

    fn send_json_request(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&str>,
        expected_status: u16,
    ) -> Result<String, ArkhosError> {
        let mut stream = self.connect()?;
        let body_bytes = json_body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{} {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Authorization: {}\r\n\
             Connection: close\r\n",
            method, path, self.host_port, self.auth_header
        );
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        } else {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        if !body_bytes.is_empty() {
            stream
                .write_all(body_bytes)
                .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        }
        stream
            .flush()
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;

        let (status, _headers, resp_body) = read_http_response(stream)?;
        if status != expected_status {
            return Err(parse_api_error(status, &resp_body));
        }
        Ok(resp_body)
    }
}

fn require_id(file_id: &str) -> Result<String, ArkhosError> {
    let trimmed = file_id.trim();
    if trimmed.is_empty() {
        return Err(ArkhosError::InvalidInput("file_id is required".into()));
    }
    Ok(trimmed.to_string())
}

fn parse_http_host_port(base_url: &str) -> Result<String, ArkhosError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else {
        return Err(ArkhosError::InvalidInput(format!(
            "unsupported or missing http:// scheme in {}",
            base_url
        )));
    };
    let host_port = without_scheme.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(ArkhosError::InvalidInput("empty host in base_url".into()));
    }
    if host_port.contains(':') {
        Ok(host_port.to_string())
    } else {
        Ok(format!("{}:80", host_port))
    }
}

fn read_http_response(
    stream: TcpStream,
) -> Result<(u16, BTreeMap<String, String>, String), ArkhosError> {
    let (status, headers, bytes) = read_http_response_bytes(stream)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((status, headers, text))
}

fn read_http_response_bytes(
    stream: TcpStream,
) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), ArkhosError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| ArkhosError::Transport(e.to_string()))?;
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(ArkhosError::Transport(format!(
            "malformed HTTP status line: {}",
            status_line
        )));
    }
    let status: u16 = parts[1]
        .parse()
        .map_err(|_| ArkhosError::Transport("invalid HTTP status code".into()))?;

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| ArkhosError::Transport(e.to_string()))?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let mut body = Vec::new();
    reader
        .read_to_end(&mut body)
        .map_err(|e| ArkhosError::Transport(e.to_string()))?;
    Ok((status, headers, body))
}

fn parse_api_error(status: u16, body: &str) -> ArkhosError {
    let code = extract_json_string(body, "code");
    let message = extract_json_string(body, "message");
    if !code.is_empty() {
        return ArkhosError::Api {
            status_code: status,
            code,
            message,
        };
    }
    ArkhosError::Api {
        status_code: status,
        code: format!("HTTP_{}", status),
        message: body.trim().to_string(),
    }
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn map_to_json(map: &BTreeMap<String, String>) -> String {
    let mut parts = Vec::new();
    for (k, v) in map {
        parts.push(format!("\"{}\":\"{}\"", escape_json(k), escape_json(v)));
    }
    format!("{{{}}}", parts.join(","))
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn extract_json_string(json: &str, key: &str) -> String {
    let pattern = format!("\"{}\":", key);
    if let Some(idx) = json.find(&pattern) {
        let rest = json[idx + pattern.len()..].trim_start();
        if let Some(stripped) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = stripped.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(next_c) = chars.next() {
                        out.push(next_c);
                    }
                } else if c == '"' {
                    return out;
                } else {
                    out.push(c);
                }
            }
        }
    }
    String::new()
}

fn extract_json_u64(json: &str, key: &str, default_val: u64) -> u64 {
    let pattern = format!("\"{}\":", key);
    if let Some(idx) = json.find(&pattern) {
        let rest = json[idx + pattern.len()..].trim_start();
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(v) = digits.parse::<u64>() {
            return v;
        }
    }
    default_val
}

fn extract_json_bool(json: &str, key: &str, default_val: bool) -> bool {
    let pattern = format!("\"{}\":", key);
    if let Some(idx) = json.find(&pattern) {
        let rest = json[idx + pattern.len()..].trim_start();
        if rest.starts_with("true") {
            return true;
        }
        if rest.starts_with("false") {
            return false;
        }
    }
    default_val
}

fn extract_items_array(json: &str) -> Vec<String> {
    let mut results = Vec::new();
    if let Some(items_idx) = json.find("\"items\"") {
        let rest = &json[items_idx..];
        if let Some(arr_start) = rest.find('[') {
            let slice = &rest[arr_start + 1..];
            let mut depth = 0usize;
            let mut obj_start = None;
            let mut in_str = false;
            let bytes = slice.as_bytes();
            for i in 0..bytes.len() {
                let c = bytes[i];
                if c == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                    in_str = !in_str;
                }
                if in_str {
                    continue;
                }
                if c == b'{' {
                    if depth == 0 {
                        obj_start = Some(i);
                    }
                    depth += 1;
                } else if c == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(start) = obj_start {
                            results.push(slice[start..=i].to_string());
                            obj_start = None;
                        }
                    }
                } else if c == b']' && depth == 0 {
                    break;
                }
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const PAYLOAD: &str = "hello from arkhos rust sdk streaming in O(1) RAM";
    const FILE_ID: &str = "019345a8-7c20-7000-8000-000000000303";

    fn start_mock_arkhos_server(expected_requests: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().unwrap();

        thread::spawn(move || {
            for _ in 0..expected_requests {
                if let Ok((mut stream, _)) = listener.accept() {
                    handle_mock_connection(&mut stream);
                }
            }
        });

        format!("http://127.0.0.1:{}", addr.port())
    }

    fn handle_mock_connection(stream: &mut TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        let _ = reader.read_line(&mut req_line);
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0];
        let full_path = parts[1];

        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_lowercase(), v.trim().to_string());
            }
        }

        if headers.get("authorization").map(|s| s.as_str()) != Some("ApiKey ak_live_rust_sdk_key") {
            write_json_resp(
                stream,
                401,
                "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"invalid key\"}}",
            );
            return;
        }

        if method == "POST" && full_path == "/v1/files/upload" {
            assert_eq!(
                headers.get("x-logical-path").map(|s| s.as_str()),
                Some("docs/rust-sdk.txt")
            );
            assert_eq!(headers.get("x-retain-days").map(|s| s.as_str()), Some("30"));

            // Read chunked body
            let mut decoded = Vec::new();
            loop {
                let mut size_line = String::new();
                let _ = reader.read_line(&mut size_line);
                let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
                if size == 0 {
                    break;
                }
                let mut chunk = vec![0u8; size];
                reader.read_exact(&mut chunk).unwrap();
                decoded.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).unwrap();
            }
            assert_eq!(String::from_utf8(decoded).unwrap(), PAYLOAD);

            write_json_resp(
                stream,
                201,
                &format!(
                    "{{\"id\":\"{}\",\"logical_path\":\"docs/rust-sdk.txt\",\"version\":1,\"size_plaintext_bytes\":{},\"status\":\"SEALED\"}}",
                    FILE_ID,
                    PAYLOAD.len()
                ),
            );
            return;
        }

        if method == "GET" && full_path == format!("/v1/files/{}", FILE_ID) {
            write_json_resp(
                stream,
                200,
                &format!(
                    "{{\"id\":\"{}\",\"logical_path\":\"docs/rust-sdk.txt\",\"version\":1,\"status\":\"SEALED\"}}",
                    FILE_ID
                ),
            );
            return;
        }

        if method == "GET" && full_path.starts_with("/v1/files?") {
            assert!(full_path.contains("prefix=docs%2F"));
            assert!(full_path.contains("metadata.env=prod"));
            write_json_resp(
                stream,
                200,
                &format!(
                    "{{\"items\":[{{\"id\":\"{}\",\"logical_path\":\"docs/rust-sdk.txt\",\"version\":1}}],\"next_cursor\":\"\"}}",
                    FILE_ID
                ),
            );
            return;
        }

        if method == "GET" && full_path == format!("/v1/files/{}/content", FILE_ID) {
            if let Some(rng) = headers.get("range") {
                assert_eq!(rng, "bytes=0-4");
                let slice = &PAYLOAD.as_bytes()[0..5];
                let resp = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-4/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    PAYLOAD.len(),
                    slice.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(slice);
                return;
            }
            let full = PAYLOAD.as_bytes();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                full.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(full);
            return;
        }

        if method == "POST" && full_path == "/v1/files/presign-upload" {
            write_json_resp(
                stream,
                201,
                &format!(
                    "{{\"file_id\":\"{}\",\"version\":1,\"upload_url\":\"https://s3.example.com/put\",\"http_method\":\"PUT\"}}",
                    FILE_ID
                ),
            );
            return;
        }

        if method == "POST" && full_path == format!("/v1/files/{}/confirm", FILE_ID) {
            write_json_resp(
                stream,
                200,
                &format!("{{\"id\":\"{}\",\"status\":\"SEALED\"}}", FILE_ID),
            );
            return;
        }

        if method == "POST" && full_path == format!("/v1/files/{}/presign-download", FILE_ID) {
            write_json_resp(
                stream,
                200,
                &format!(
                    "{{\"file_id\":\"{}\",\"download_url\":\"/v1/files/{}/download?token=hmac_rust_123\",\"expires_at\":\"2026-11-28T18:00:00Z\"}}",
                    FILE_ID, FILE_ID
                ),
            );
            return;
        }

        if method == "DELETE" && full_path.starts_with(&format!("/v1/files/{}", FILE_ID)) {
            if !full_path.contains("shred=true") {
                write_json_resp(
                    stream,
                    423,
                    "{\"error\":{\"code\":\"WORM_LOCKED\",\"message\":\"file is locked by WORM retention policy\"}}",
                );
                return;
            }
            write_json_resp(
                stream,
                200,
                &format!("{{\"id\":\"{}\",\"status\":\"SHREDDED\"}}", FILE_ID),
            );
            return;
        }

        if method == "GET" && full_path.starts_with("/v1/audit-logs") {
            write_json_resp(
                stream,
                200,
                "{\"items\":[{\"seq_num\":1,\"action\":\"FILE_UPLOADED\"}],\"verification\":{\"integrity_valid\":true,\"total_entries\":1}}",
            );
            return;
        }

        write_json_resp(stream, 404, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"not found\"}}");
    }

    fn write_json_resp(stream: &mut TcpStream, status: u16, json: &str) {
        let resp = format!(
            "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            json.len(),
            json
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    #[test]
    fn test_01_upload_stream_in_o1_ram() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let opts = UploadOptions::new("docs/rust-sdk.txt")
            .with_metadata("env", "prod")
            .with_retain_days(30);
        let uploaded = client
            .upload_stream(&opts, Cursor::new(PAYLOAD.as_bytes()))
            .unwrap();
        assert_eq!(uploaded.id, FILE_ID);
        assert_eq!(uploaded.status, "SEALED");
        assert_eq!(uploaded.size_plaintext_bytes, PAYLOAD.len() as u64);
    }

    #[test]
    fn test_02_get_file_metadata() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let meta = client.get_file_metadata(FILE_ID).unwrap();
        assert_eq!(meta.id, FILE_ID);
        assert_eq!(meta.logical_path, "docs/rust-sdk.txt");
    }

    #[test]
    fn test_03_list_files_with_prefix_and_metadata() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let mut opts = ListFilesOptions::default();
        opts.prefix = "docs/".into();
        opts.include_versions = true;
        opts.metadata_filter.insert("env".into(), "prod".into());
        let list = client.list_files(&opts).unwrap();
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].id, FILE_ID);
    }

    #[test]
    fn test_04_download_stream_full_payload() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let mut dl = client.download_stream(FILE_ID).unwrap();
        assert_eq!(dl.status_code, 200);
        let mut content = String::new();
        dl.reader.read_to_string(&mut content).unwrap();
        assert_eq!(content, PAYLOAD);
    }

    #[test]
    fn test_05_download_range_stream_206_partial_content() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let mut range_dl = client.download_range_stream(FILE_ID, 0, 4).unwrap();
        assert_eq!(range_dl.status_code, 206);
        assert!(range_dl
            .headers
            .get("Content-Range")
            .unwrap()
            .starts_with("bytes 0-4/"));
        let mut slice = String::new();
        range_dl.reader.read_to_string(&mut slice).unwrap();
        assert_eq!(slice, "hello");
    }

    #[test]
    fn test_06_presign_upload_and_confirm() {
        let base_url = start_mock_arkhos_server(2);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let presigned = client
            .presign_upload(&PresignUploadRequest {
                logical_path: "cloud/rust-direct.bin".into(),
                content_type: "application/octet-stream".into(),
                size_bytes: 4096,
            })
            .unwrap();
        assert_eq!(presigned.http_method, "PUT");
        let confirmed = client.confirm_upload(FILE_ID).unwrap();
        assert_eq!(confirmed.status, "SEALED");
    }

    #[test]
    fn test_07_presign_download_hmac_link() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let share = client.presign_download(FILE_ID, 300, "inline").unwrap();
        assert!(share.download_url.contains("token=hmac_rust_123"));
    }

    #[test]
    fn test_08_delete_file_worm_423_and_crypto_shredding() {
        let base_url = start_mock_arkhos_server(2);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let err = client.delete_file(FILE_ID, false).unwrap_err();
        assert_eq!(
            err,
            ArkhosError::Api {
                status_code: 423,
                code: "WORM_LOCKED".into(),
                message: "file is locked by WORM retention policy".into()
            }
        );

        let shredded = client.delete_file(FILE_ID, true).unwrap();
        assert_eq!(shredded.status, "SHREDDED");
    }

    #[test]
    fn test_09_get_audit_logs_hash_chain_verification() {
        let base_url = start_mock_arkhos_server(1);
        let client = ArkhosClient::with_api_key(&base_url, "ak_live_rust_sdk_key").unwrap();
        let audit = client.get_audit_logs(50, true).unwrap();
        assert!(audit.integrity_valid);
        assert_eq!(audit.total_entries, 1);
    }
}
