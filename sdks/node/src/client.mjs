import http from 'node:http';
import https from 'node:https';
import { Readable } from 'node:stream';
import { URL } from 'node:url';

/**
 * Structured error returned by an Arkhos File Vault server.
 */
export class ArkhosAPIError extends Error {
  /**
   * @param {number} statusCode
   * @param {string} code
   * @param {string} message
   */
  constructor(statusCode, code, message) {
    super(`arkhos: HTTP ${statusCode} (${code}): ${message}`);
    this.name = 'ArkhosAPIError';
    this.statusCode = statusCode;
    this.code = code;
    this.apiMessage = message;
  }
}

/**
 * Official Node.js / TypeScript SDK Client for Arkhos File Vault.
 * Preserves constant O(1) RAM streaming for uploads, downloads, and byte-range requests.
 */
export class ArkhosClient {
  /**
   * @param {string} baseURL - Base URL of the Arkhos server (e.g. "http://127.0.0.1:8080")
   * @param {object} [options]
   * @param {string} [options.apiKey] - Arkhos API Key (sent as "Authorization: ApiKey <key>")
   * @param {string} [options.bearerToken] - Bearer JWT or Admin token (sent as "Authorization: Bearer <token>")
   * @param {number} [options.timeoutMs=60000] - Request timeout in milliseconds
   */
  constructor(baseURL, options = {}) {
    const trimmed = String(baseURL || '').trim().replace(/\/+$/, '');
    if (!trimmed) {
      throw new Error('arkhos: baseURL is required');
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`arkhos: invalid baseURL "${baseURL}"`);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`arkhos: invalid baseURL scheme "${parsed.protocol}"`);
    }

    this.baseURL = trimmed;
    this.timeoutMs = options.timeoutMs ?? 60000;
    this.authHeader = '';

    if (options.apiKey && String(options.apiKey).trim() !== '') {
      this.authHeader = `ApiKey ${String(options.apiKey).trim()}`;
    } else if (options.bearerToken && String(options.bearerToken).trim() !== '') {
      this.authHeader = `Bearer ${String(options.bearerToken).trim()}`;
    }
  }

  /**
   * Streams a file payload (`Readable`, `ReadableStream`, `Buffer`, or `Uint8Array`) to
   * `POST /v1/files/upload` in constant O(1) RAM without buffering the entire file in memory.
   *
   * @param {object} options
   * @param {string} options.logicalPath - Sanitized logical path inside the client's Big Bucket
   * @param {Record<string, any>} [options.customMetadata] - Optional JSONB custom metadata
   * @param {number} [options.retainDays] - Optional WORM legal hold retention days
   * @param {Readable | ReadableStream | Buffer | Uint8Array | string} bodyStream - Stream or payload
   * @returns {Promise<object>} FileMetadata
   */
  async uploadStream(options, bodyStream) {
    const logicalPath = String(options?.logicalPath || '').trim();
    if (!logicalPath) {
      throw new Error('arkhos: logicalPath is required');
    }
    if (bodyStream === null || bodyStream === undefined) {
      throw new Error('arkhos: upload bodyStream is required');
    }

    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-Logical-Path': logicalPath,
    };
    if (options.customMetadata && Object.keys(options.customMetadata).length > 0) {
      headers['X-File-Metadata'] = JSON.stringify(options.customMetadata);
    }
    if (typeof options.retainDays === 'number' && options.retainDays > 0) {
      headers['X-Retain-Days'] = String(Math.floor(options.retainDays));
    }

    let nodeReadable;
    if (bodyStream instanceof Readable) {
      nodeReadable = bodyStream;
    } else if (typeof Readable.fromWeb === 'function' && typeof ReadableStream !== 'undefined' && bodyStream instanceof ReadableStream) {
      nodeReadable = Readable.fromWeb(bodyStream);
    } else if (Buffer.isBuffer(bodyStream) || bodyStream instanceof Uint8Array || typeof bodyStream === 'string') {
      nodeReadable = Readable.from([Buffer.from(bodyStream)]);
    } else if (typeof bodyStream[Symbol.asyncIterator] === 'function' || typeof bodyStream[Symbol.iterator] === 'function') {
      nodeReadable = Readable.from(bodyStream);
    } else {
      throw new Error('arkhos: unsupported bodyStream type');
    }

    return this._requestStreamJSON('POST', '/v1/files/upload', headers, nodeReadable, 201);
  }

  /**
   * Fetches file metadata via `GET /v1/files/{fileId}`.
   *
   * @param {string} fileId
   * @returns {Promise<object>} FileMetadata
   */
  async getFileMetadata(fileId) {
    const id = String(fileId || '').trim();
    if (!id) {
      throw new Error('arkhos: fileId is required');
    }
    return this._requestJSON('GET', `/v1/files/${encodeURIComponent(id)}`, null, 200);
  }

  /**
   * Lists files in the client's Big Bucket via `GET /v1/files`.
   *
   * @param {object} [options]
   * @param {string} [options.prefix]
   * @param {boolean} [options.includeVersions]
   * @param {Record<string, string>} [options.metadataFilter]
   * @param {number} [options.limit]
   * @param {string} [options.cursor]
   * @returns {Promise<{items: Array<object>, next_cursor?: string}>}
   */
  async listFiles(options = {}) {
    const params = new URLSearchParams();
    if (options.prefix) {
      params.set('prefix', options.prefix);
    }
    if (options.includeVersions) {
      params.set('include_versions', 'true');
    }
    if (typeof options.limit === 'number' && options.limit > 0) {
      params.set('limit', String(Math.floor(options.limit)));
    }
    if (options.cursor) {
      params.set('cursor', options.cursor);
    }
    if (options.metadataFilter) {
      for (const [k, v] of Object.entries(options.metadataFilter)) {
        params.set(`metadata.${k}`, String(v));
      }
    }
    const qs = params.toString();
    const path = qs ? `/v1/files?${qs}` : '/v1/files';
    return this._requestJSON('GET', path, null, 200);
  }

  /**
   * Opens a decrypted file stream from `GET /v1/files/{fileId}/content` in O(1) RAM.
   *
   * @param {string} fileId
   * @returns {Promise<{stream: Readable, headers: http.IncomingHttpHeaders, statusCode: number}>}
   */
  async downloadStream(fileId) {
    return this._downloadWithRange(fileId, '');
  }

  /**
   * Opens a partial decrypted byte stream from `GET /v1/files/{fileId}/content`
   * using `Range: bytes=start-end` (`HTTP 206 Partial Content`).
   *
   * @param {string} fileId
   * @param {number} start - Inclusive start byte offset
   * @param {number} end - Inclusive end byte offset
   * @returns {Promise<{stream: Readable, headers: http.IncomingHttpHeaders, statusCode: number}>}
   */
  async downloadRangeStream(fileId, start, end) {
    if (typeof start !== 'number' || typeof end !== 'number' || start < 0 || end < start) {
      throw new Error('arkhos: invalid byte range');
    }
    return this._downloadWithRange(fileId, `bytes=${Math.floor(start)}-${Math.floor(end)}`);
  }

  /**
   * Requests a direct cloud presigned upload URL via `POST /v1/files/presign-upload`.
   *
   * @param {object} request
   * @param {string} request.logical_path
   * @param {string} request.content_type
   * @param {number} request.size_bytes
   * @param {string} [request.sha256]
   * @param {number} [request.ttl_seconds]
   * @param {Record<string, any>} [request.metadata]
   * @returns {Promise<object>} PresignUploadResponse
   */
  async presignUpload(request) {
    return this._requestJSON('POST', '/v1/files/presign-upload', request, 201);
  }

  /**
   * Confirms a direct cloud presigned upload via `POST /v1/files/{fileId}/confirm`.
   *
   * @param {string} fileId
   * @returns {Promise<object>} FileMetadata
   */
  async confirmUpload(fileId) {
    const id = String(fileId || '').trim();
    if (!id) {
      throw new Error('arkhos: fileId is required');
    }
    return this._requestJSON('POST', `/v1/files/${encodeURIComponent(id)}/confirm`, null, 200);
  }

  /**
   * Generates a temporary download link via `POST /v1/files/{fileId}/presign-download`.
   *
   * @param {string} fileId
   * @param {object} [options]
   * @param {number} [options.ttl_seconds=300]
   * @param {string} [options.disposition="inline"]
   * @returns {Promise<{file_id: string, download_url: string, expires_at: string}>}
   */
  async presignDownload(fileId, options = {}) {
    const id = String(fileId || '').trim();
    if (!id) {
      throw new Error('arkhos: fileId is required');
    }
    return this._requestJSON(
      'POST',
      `/v1/files/${encodeURIComponent(id)}/presign-download`,
      options,
      200
    );
  }

  /**
   * Soft-deletes (`shred=false`) or crypto-shreds (`shred=true`) a file via `DELETE /v1/files/{fileId}`.
   *
   * @param {string} fileId
   * @param {boolean} [shred=false]
   * @returns {Promise<object>} FileMetadata
   */
  async deleteFile(fileId, shred = false) {
    const id = String(fileId || '').trim();
    if (!id) {
      throw new Error('arkhos: fileId is required');
    }
    const suffix = shred ? '?shred=true' : '';
    return this._requestJSON('DELETE', `/v1/files/${encodeURIComponent(id)}${suffix}`, null, 200);
  }

  /**
   * Queries `GET /v1/audit-logs` and optionally verifies cryptographic hash-chain integrity.
   *
   * @param {number} [limit=50]
   * @param {boolean} [verify=true]
   * @returns {Promise<{items: Array<object>, verification?: object}>}
   */
  async getAuditLogs(limit = 50, verify = true) {
    const params = new URLSearchParams();
    if (limit > 0) {
      params.set('limit', String(Math.floor(limit)));
    }
    if (verify) {
      params.set('verify', 'true');
    }
    const qs = params.toString();
    const path = qs ? `/v1/audit-logs?${qs}` : '/v1/audit-logs';
    return this._requestJSON('GET', path, null, 200);
  }

  async _downloadWithRange(fileId, rangeHeader) {
    const id = String(fileId || '').trim();
    if (!id) {
      throw new Error('arkhos: fileId is required');
    }
    const target = new URL(`${this.baseURL}/v1/files/${encodeURIComponent(id)}/content`);
    const transport = target.protocol === 'https:' ? https : http;

    const headers = {};
    if (this.authHeader) {
      headers['Authorization'] = this.authHeader;
    }
    if (rangeHeader) {
      headers['Range'] = rangeHeader;
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(
        target,
        {
          method: 'GET',
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const status = res.statusCode || 500;
          if (status !== 200 && status !== 206) {
            this._collectError(res, status).then(reject, reject);
            return;
          }
          resolve({
            stream: res,
            headers: res.headers,
            statusCode: status,
          });
        }
      );
      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy(new Error('arkhos: request timeout'));
      });
      req.end();
    });
  }

  async _requestJSON(method, path, bodyObj, expectedStatus) {
    const target = new URL(`${this.baseURL}${path}`);
    const transport = target.protocol === 'https:' ? https : http;

    const headers = {};
    if (this.authHeader) {
      headers['Authorization'] = this.authHeader;
    }
    let payloadBuffer = null;
    if (bodyObj !== null && bodyObj !== undefined) {
      payloadBuffer = Buffer.from(JSON.stringify(bodyObj), 'utf8');
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(payloadBuffer.byteLength);
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(
        target,
        {
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const status = res.statusCode || 500;
          if (status !== expectedStatus) {
            this._collectError(res, status).then(reject, reject);
            return;
          }
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => {
            try {
              const raw = Buffer.concat(chunks).toString('utf8');
              resolve(raw ? JSON.parse(raw) : {});
            } catch (err) {
              reject(err);
            }
          });
          res.on('error', reject);
        }
      );
      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy(new Error('arkhos: request timeout'));
      });
      if (payloadBuffer) {
        req.write(payloadBuffer);
      }
      req.end();
    });
  }

  async _requestStreamJSON(method, path, extraHeaders, readableStream, expectedStatus) {
    const target = new URL(`${this.baseURL}${path}`);
    const transport = target.protocol === 'https:' ? https : http;

    const headers = { ...extraHeaders };
    if (this.authHeader) {
      headers['Authorization'] = this.authHeader;
    }

    return new Promise((resolve, reject) => {
      const req = transport.request(
        target,
        {
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const status = res.statusCode || 500;
          if (status !== expectedStatus) {
            this._collectError(res, status).then(reject, reject);
            return;
          }
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => {
            try {
              const raw = Buffer.concat(chunks).toString('utf8');
              resolve(raw ? JSON.parse(raw) : {});
            } catch (err) {
              reject(err);
            }
          });
          res.on('error', reject);
        }
      );
      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy(new Error('arkhos: request timeout'));
      });
      readableStream.on('error', (err) => {
        req.destroy(err);
      });
      readableStream.pipe(req);
    });
  }

  async _collectError(res, statusCode) {
    const chunks = [];
    for await (const chunk of res) {
      chunks.push(chunk);
    }
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    try {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.error && parsed.error.code) {
        return new ArkhosAPIError(statusCode, parsed.error.code, parsed.error.message || '');
      }
    } catch {
      // Fallback to plain status text
    }
    return new ArkhosAPIError(statusCode, http.STATUS_CODES[statusCode] || 'ERROR', raw);
  }
}
