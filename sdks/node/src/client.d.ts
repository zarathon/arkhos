import { Readable } from 'node:stream';
import { IncomingHttpHeaders } from 'node:http';

export class ArkhosAPIError extends Error {
  statusCode: number;
  code: string;
  apiMessage: string;
  constructor(statusCode: number, code: string, message: string);
}

export interface FileMetadata {
  id: string;
  client_id: string;
  logical_path: string;
  storage_object_key?: string;
  version: number;
  original_filename: string;
  mime_type: string;
  size_plaintext_bytes: number;
  size_stored_bytes: number;
  sha256_plaintext?: string;
  upload_mode: string;
  status: string;
  upload_expires_at?: string;
  cloud_etag?: string;
  chunk_size_bytes?: number;
  custom_metadata?: Record<string, unknown>;
  retain_until?: string;
  expires_at?: string;
  created_at: string;
  sealed_at?: string;
  deleted_at?: string;
}

export interface UploadOptions {
  logicalPath: string;
  customMetadata?: Record<string, unknown>;
  retainDays?: number;
}

export interface ListFilesOptions {
  prefix?: string;
  includeVersions?: boolean;
  metadataFilter?: Record<string, string>;
  limit?: number;
  cursor?: string;
}

export interface ListFilesResponse {
  items: FileMetadata[];
  next_cursor?: string;
}

export interface PresignUploadRequest {
  logical_path: string;
  content_type: string;
  size_bytes: number;
  sha256?: string;
  ttl_seconds?: number;
  metadata?: Record<string, unknown>;
}

export interface PresignUploadResponse {
  file_id: string;
  version: number;
  client_bucket: string;
  cloud_provider: string;
  logical_path: string;
  upload_url: string;
  http_method: string;
  required_headers: Record<string, string>;
  expires_at: string;
  confirm_url: string;
}

export interface PresignDownloadRequest {
  ttl_seconds?: number;
  disposition?: 'inline' | 'attachment';
}

export interface PresignDownloadResponse {
  file_id: string;
  download_url: string;
  expires_at: string;
}

export interface AuditEntry {
  id: string;
  chain_key: string;
  client_id?: string;
  seq_num: number;
  actor: string;
  action: string;
  resource_id?: string;
  payload: Record<string, unknown>;
  ip_address?: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerification {
  chain_key: string;
  total_entries: number;
  integrity_valid: boolean;
  broken_at_seq_num?: number;
  reason?: string;
}

export interface AuditLogsResponse {
  items: AuditEntry[];
  verification?: AuditVerification;
}

export interface ArkhosClientOptions {
  apiKey?: string;
  bearerToken?: string;
  timeoutMs?: number;
}

export interface DownloadStreamResult {
  stream: Readable;
  headers: IncomingHttpHeaders;
  statusCode: number;
}

export class ArkhosClient {
  constructor(baseURL: string, options?: ArkhosClientOptions);
  uploadStream(
    options: UploadOptions,
    bodyStream: Readable | ReadableStream | Buffer | Uint8Array | string
  ): Promise<FileMetadata>;
  getFileMetadata(fileId: string): Promise<FileMetadata>;
  listFiles(options?: ListFilesOptions): Promise<ListFilesResponse>;
  downloadStream(fileId: string): Promise<DownloadStreamResult>;
  downloadRangeStream(fileId: string, start: number, end: number): Promise<DownloadStreamResult>;
  presignUpload(request: PresignUploadRequest): Promise<PresignUploadResponse>;
  confirmUpload(fileId: string): Promise<FileMetadata>;
  presignDownload(fileId: string, options?: PresignDownloadRequest): Promise<PresignDownloadResponse>;
  deleteFile(fileId: string, shred?: boolean): Promise<FileMetadata>;
  getAuditLogs(limit?: number, verify?: boolean): Promise<AuditLogsResponse>;
}
