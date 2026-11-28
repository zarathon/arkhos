import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { ArkhosClient, ArkhosAPIError } from '../src/client.mjs';

const baseURL = process.env.ARKHOS_SERVER_URL || 'http://127.0.0.1:8080';
const apiKey = process.env.ARKHOS_API_KEY;
if (!apiKey) {
  console.error('ARKHOS_API_KEY is required');
  process.exit(1);
}

async function readStream(s) {
  const chunks = [];
  for await (const c of s) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  console.log('=== [LIVE E2E] Node.js / TypeScript SDK (@arkhos/sdk) against Arkhos Server ===');
  const client = new ArkhosClient(baseURL, { apiKey });
  const payloadV1 = 'Node.js SDK Live AES-256-GCM Envelope Encrypted Payload v1';
  const payloadV2 = 'Node.js SDK Live AES-256-GCM Envelope Encrypted Payload v2 (Latest)';

  // 1. Upload v1
  const up1 = await client.uploadStream(
    {
      logicalPath: 'polyglot/node/report.txt',
      customMetadata: { sdk: 'node', env: 'live-e2e' },
      retainDays: 0,
    },
    Readable.from([payloadV1])
  );
  assert.equal(up1.version, 1);
  console.log(`  [PASS] 1. uploadStream (v1) -> ID=${up1.id}, status=${up1.status}, size=${up1.size_plaintext_bytes}B`);

  // 2. Upload v2 (Immutable Versioning)
  const up2 = await client.uploadStream(
    {
      logicalPath: 'polyglot/node/report.txt',
      customMetadata: { sdk: 'node', env: 'live-e2e' },
      retainDays: 0,
    },
    Readable.from([payloadV2])
  );
  assert.equal(up2.version, 2);
  console.log(`  [PASS] 2. uploadStream (v2 immutable version) -> ID=${up2.id}, version=v${up2.version}`);

  // 3. Upload WORM-protected document
  const wormDoc = await client.uploadStream(
    {
      logicalPath: 'polyglot/node/worm-contract.txt',
      customMetadata: { sdk: 'node', type: 'worm' },
      retainDays: 30,
    },
    Readable.from(['WORM Protected Node.js Contract'])
  );
  console.log(`  [PASS] 3. uploadStream (30-day WORM lock) -> ID=${wormDoc.id}, retain_until=${wormDoc.retain_until}`);

  // 4. getFileMetadata
  const meta = await client.getFileMetadata(up2.id);
  assert.equal(meta.id, up2.id);
  console.log(`  [PASS] 4. getFileMetadata -> mime=${meta.mime_type}, sha256=${meta.sha256_plaintext}`);

  // 5. listFiles (with prefix, metadata.sdk=node, and includeVersions=true)
  const listed = await client.listFiles({
    prefix: 'polyglot/node/',
    includeVersions: true,
    metadataFilter: { sdk: 'node' },
  });
  assert.ok(listed.items.length >= 3);
  console.log(`  [PASS] 5. listFiles (prefix + JSONB metadata + versions) -> found ${listed.items.length} versions`);

  // 6. downloadStream (Full AES-256-GCM Decrypted Stream)
  const dl = await client.downloadStream(up2.id);
  const dlText = await readStream(dl.stream);
  assert.equal(dlText, payloadV2);
  console.log(`  [PASS] 6. downloadStream (HTTP ${dl.statusCode}) -> decrypted matches v2 payload byte-for-byte`);

  // 7. downloadRangeStream (Partial Chunk Decryption HTTP 206)
  const rangeDl = await client.downloadRangeStream(up2.id, 0, 10);
  const rangeText = await readStream(rangeDl.stream);
  assert.equal(rangeDl.statusCode, 206);
  assert.equal(rangeText, 'Node.js SDK');
  console.log(`  [PASS] 7. downloadRangeStream (HTTP ${rangeDl.statusCode}) -> slice="${rangeText}" (${rangeDl.headers['content-range']})`);

  // 8. presignDownload (Stateless HMAC-SHA256 Temporary Link)
  const share = await client.presignDownload(up2.id, { ttl_seconds: 300, disposition: 'inline' });
  assert.ok(share.download_url.includes('token='));
  console.log(`  [PASS] 8. presignDownload -> stateless HMAC token URL generated`);

  // 9. WORM 423 Locked rejection + Crypto-Shredding on v2
  let wormBlocked = false;
  try {
    await client.deleteFile(wormDoc.id, true);
  } catch (err) {
    assert.ok(err instanceof ArkhosAPIError);
    assert.equal(err.statusCode, 423);
    wormBlocked = true;
  }
  assert.ok(wormBlocked);
  const shredded = await client.deleteFile(up2.id, true);
  assert.equal(shredded.status, 'SHREDDED');
  console.log(`  [PASS] 9. WORM lock enforced (HTTP 423) & deleteFile(shred=true) -> status=${shredded.status}`);

  // 10. getAuditLogs (Verify SHA-256 Hash Chain)
  const audit = await client.getAuditLogs(50, true);
  assert.equal(audit.verification.integrity_valid, true);
  console.log(`  [PASS] 10. getAuditLogs(verify=true) -> integrity_valid=${audit.verification.integrity_valid}, entries=${audit.verification.total_entries}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
