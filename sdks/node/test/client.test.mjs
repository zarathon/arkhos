import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable } from 'node:stream';
import { ArkhosClient, ArkhosAPIError } from '../src/client.mjs';

async function streamToString(stream) {
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

test('Arkhos Node.js SDK — Complete Contract & O(1) RAM Streaming Suite', async (t) => {
  const expectedPayload = 'hello from arkhos node.js sdk streaming in O(1) RAM';
  const fileId = '019345a8-7c20-7000-8000-000000000101';

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');

    if (req.headers['authorization'] !== 'ApiKey ak_live_node_sdk_key') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'invalid api key' } }));
      return;
    }

    // 1. POST /v1/files/upload
    if (req.method === 'POST' && url.pathname === '/v1/files/upload') {
      assert.equal(req.headers['x-logical-path'], 'docs/node-sdk.txt');
      assert.equal(req.headers['x-retain-days'], '30');
      const metaHeader = JSON.parse(req.headers['x-file-metadata']);
      assert.equal(metaHeader.env, 'prod');

      const bodyText = await streamToString(req);
      assert.equal(bodyText, expectedPayload);

      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          id: fileId,
          logical_path: 'docs/node-sdk.txt',
          version: 1,
          size_plaintext_bytes: Buffer.byteLength(expectedPayload),
          status: 'SEALED',
        })
      );
      return;
    }

    // 2. GET /v1/files/{id}
    if (req.method === 'GET' && url.pathname === `/v1/files/${fileId}`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          id: fileId,
          logical_path: 'docs/node-sdk.txt',
          version: 1,
          status: 'SEALED',
        })
      );
      return;
    }

    // 3. GET /v1/files
    if (req.method === 'GET' && url.pathname === '/v1/files') {
      assert.equal(url.searchParams.get('prefix'), 'docs/');
      assert.equal(url.searchParams.get('metadata.env'), 'prod');
      assert.equal(url.searchParams.get('include_versions'), 'true');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          items: [{ id: fileId, logical_path: 'docs/node-sdk.txt', version: 1 }],
          next_cursor: '',
        })
      );
      return;
    }

    // 4. GET /v1/files/{id}/content (Full & Range)
    if (req.method === 'GET' && url.pathname === `/v1/files/${fileId}/content`) {
      const range = req.headers['range'];
      if (range) {
        assert.equal(range, 'bytes=0-4');
        res.writeHead(206, {
          'Content-Type': 'text/plain',
          'Content-Range': `bytes 0-4/${expectedPayload.length}`,
        });
        res.end(expectedPayload.slice(0, 5));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(expectedPayload);
      return;
    }

    // 5. POST /v1/files/presign-upload
    if (req.method === 'POST' && url.pathname === '/v1/files/presign-upload') {
      const body = JSON.parse(await streamToString(req));
      assert.equal(body.logical_path, 'cloud/direct.bin');
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          file_id: fileId,
          version: 1,
          logical_path: 'cloud/direct.bin',
          upload_url: 'https://s3.example.com/presigned-put',
          http_method: 'PUT',
          required_headers: { 'Content-Type': 'application/octet-stream' },
        })
      );
      return;
    }

    // 6. POST /v1/files/{id}/confirm
    if (req.method === 'POST' && url.pathname === `/v1/files/${fileId}/confirm`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: fileId, status: 'SEALED' }));
      return;
    }

    // 7. POST /v1/files/{id}/presign-download
    if (req.method === 'POST' && url.pathname === `/v1/files/${fileId}/presign-download`) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          file_id: fileId,
          download_url: `/v1/files/${fileId}/download?token=hmac_node_123`,
          expires_at: new Date(Date.now() + 300000).toISOString(),
        })
      );
      return;
    }

    // 8. DELETE /v1/files/{id}
    if (req.method === 'DELETE' && url.pathname === `/v1/files/${fileId}`) {
      if (url.searchParams.get('shred') !== 'true') {
        res.writeHead(423, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: { code: 'WORM_LOCKED', message: 'file is locked by WORM retention policy' },
          })
        );
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: fileId, status: 'SHREDDED' }));
      return;
    }

    // 9. GET /v1/audit-logs
    if (req.method === 'GET' && url.pathname === '/v1/audit-logs') {
      assert.equal(url.searchParams.get('verify'), 'true');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          items: [{ seq_num: 1, action: 'FILE_UPLOADED' }],
          verification: { integrity_valid: true, total_entries: 1 },
        })
      );
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseURL = `http://127.0.0.1:${port}`;

  try {
    const client = new ArkhosClient(baseURL, { apiKey: 'ak_live_node_sdk_key' });

    await t.test('1. uploadStream streams Readable in O(1) RAM', async () => {
      const stream = Readable.from(['hello from arkhos ', 'node.js sdk ', 'streaming in O(1) RAM']);
      const uploaded = await client.uploadStream(
        {
          logicalPath: 'docs/node-sdk.txt',
          customMetadata: { env: 'prod' },
          retainDays: 30,
        },
        stream
      );
      assert.equal(uploaded.id, fileId);
      assert.equal(uploaded.status, 'SEALED');
    });

    await t.test('2. getFileMetadata retrieves file record', async () => {
      const meta = await client.getFileMetadata(fileId);
      assert.equal(meta.id, fileId);
      assert.equal(meta.logical_path, 'docs/node-sdk.txt');
    });

    await t.test('3. listFiles filters by prefix, metadata, and versions', async () => {
      const list = await client.listFiles({
        prefix: 'docs/',
        includeVersions: true,
        metadataFilter: { env: 'prod' },
      });
      assert.equal(list.items.length, 1);
      assert.equal(list.items[0].id, fileId);
    });

    await t.test('4. downloadStream streams full decrypted payload', async () => {
      const { stream, statusCode } = await client.downloadStream(fileId);
      assert.equal(statusCode, 200);
      const text = await streamToString(stream);
      assert.equal(text, expectedPayload);
    });

    await t.test('5. downloadRangeStream streams HTTP 206 Partial Content slice', async () => {
      const { stream, headers, statusCode } = await client.downloadRangeStream(fileId, 0, 4);
      assert.equal(statusCode, 206);
      assert.ok(String(headers['content-range']).startsWith('bytes 0-4/'));
      const slice = await streamToString(stream);
      assert.equal(slice, 'hello');
    });

    await t.test('6. presignUpload & confirmUpload handle direct cloud offload', async () => {
      const presigned = await client.presignUpload({
        logical_path: 'cloud/direct.bin',
        content_type: 'application/octet-stream',
        size_bytes: 1024,
      });
      assert.equal(presigned.http_method, 'PUT');
      const confirmed = await client.confirmUpload(fileId);
      assert.equal(confirmed.status, 'SEALED');
    });

    await t.test('7. presignDownload generates temporary stateless HMAC link', async () => {
      const share = await client.presignDownload(fileId, { ttl_seconds: 300, disposition: 'inline' });
      assert.ok(share.download_url.includes('token=hmac_node_123'));
    });

    await t.test('8. deleteFile maps HTTP 423 WORM_LOCKED to ArkhosAPIError and supports Crypto-Shredding', async () => {
      await assert.rejects(
        () => client.deleteFile(fileId, false),
        (err) => {
          assert.ok(err instanceof ArkhosAPIError);
          assert.equal(err.statusCode, 423);
          assert.equal(err.code, 'WORM_LOCKED');
          return true;
        }
      );

      const shredded = await client.deleteFile(fileId, true);
      assert.equal(shredded.status, 'SHREDDED');
    });

    await t.test('9. getAuditLogs verifies hash-chained audit trail', async () => {
      const audit = await client.getAuditLogs(50, true);
      assert.equal(audit.verification.integrity_valid, true);
      assert.equal(audit.items.length, 1);
    });
  } finally {
    server.close();
  }
});
