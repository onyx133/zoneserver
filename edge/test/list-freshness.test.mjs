import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { timingSafeEqual } from 'node:crypto';
import { database, fixturePublicKey, signedFixture } from './sqlite.mjs';

// Cloudflare exposes this helper on SubtleCrypto; Node provides it separately.
crypto.subtle.timingSafeEqual = (a, b) => timingSafeEqual(a, b);

// Run the real worker route, with only Cloudflare storage/cache and its
// upstream HTTP request replaced. The phone already checks Ed25519 signatures.
const source = (await readFile(new URL('../src/index.js', import.meta.url), 'utf8'))
  .replace(/import PRIVACY_HTML from '[^']+';/, "const PRIVACY_HTML = '';");
const { default: worker } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);

function list(ageMinutes, count) {
  const payload = {
    updated_at: new Date(Date.now() - ageMinutes * 60000).toISOString(),
    count,
    configs: Array.from({ length: count }, () => ({ config: 'vless://fixture' })),
  };
  return signedFixture(payload);
}

async function readMirror({ stored, upstream, upstreamFails = false, cached, backup }) {
  const writes = [];
  const pending = [];
  globalThis.caches = { default: {
    match: async () => cached ? new Response(cached) : undefined,
    put: async () => {},
  } };
  globalThis.fetch = async (url) => {
    assert.equal(new URL(url).host, 'gist.githubusercontent.com');
    if (upstreamFails) throw new Error('origin unavailable');
    return new Response(upstream);
  };
  const env = { DB: database(), SIGNING_PUBLIC_KEY: fixturePublicKey, LIST: {
    get: async key => key === 'backup' ? backup : stored,
    put: async (key, value) => writes.push({ key, value }),
  } };
  const response = await worker.fetch(new Request('https://example.workers.dev/v1/l'), env,
    { waitUntil: promise => pending.push(promise) });
  await Promise.all(pending);
  return { response, writes };
}

test('serves the current publisher list when the stored mirror is a day old', async () => {
  const stale = list(24 * 60, 8);
  const fresh = list(1, 32);
  const { response, writes } = await readMirror({ stored: stale, upstream: fresh });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), fresh);
  assert.deepEqual(writes, [{ key: 'list', value: fresh }]);
});

test('primary outage selects a separately refreshed foreign backup', async () => {
  const backup = list(2, 45);
  const { response } = await readMirror({ stored: list(12, 30), upstreamFails: true, backup });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), backup);
});

test('healthy primary keeps priority even if backup is newer', async () => {
  const primary = list(4, 31);
  const { response } = await readMirror({ stored: primary, upstreamFails: true, backup: list(1, 45) });
  assert.equal(await response.text(), primary);
});

test('expired backup cannot replace an expired primary', async () => {
  const { response } = await readMirror({ stored: list(60, 31), upstreamFails: true, backup: list(60, 45) });
  assert.equal(response.status, 503);
});

test('uses a recent stored list during an upstream outage', async () => {
  const fresh = list(2, 32);
  const { response } = await readMirror({ stored: fresh, upstreamFails: true });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), fresh);
});

test('does not serve a day-old list when upstream is unavailable', async () => {
  const { response } = await readMirror({ stored: list(1440, 8), upstreamFails: true });
  assert.equal(response.status, 503);
});

test('keeps a newer pushed list if upstream temporarily serves an older revision', async () => {
  const stored = list(1, 32);
  const { response, writes } = await readMirror({ stored, upstream: list(5, 8) });
  assert.equal(await response.text(), stored);
  assert.equal(writes.length, 0);
});

test('ignores an expired cached response and fetches the current list', async () => {
  const fresh = list(1, 32);
  const stale = list(1440, 8);
  const { response } = await readMirror({ stored: stale, cached: stale, upstream: fresh });
  assert.equal(await response.text(), fresh);
});

test('Telegram relay rejects unauthenticated writes', async () => {
  const response = await worker.fetch(new Request('https://example.dev/v1/t', {
    method: 'PUT', body: 'vless://fixture',
  }), { BACKUP_KEY: 'test-key' }, {});
  assert.equal(response.status, 401);
});

test('Telegram relay accepts only bounded protocol links', async () => {
  const writes = [];
  const env = { BACKUP_KEY: 'test-key', LIST: { put: async (...args) => writes.push(args) } };
  const put = body => worker.fetch(new Request('https://example.dev/v1/t', {
    method: 'PUT', body, headers: { Authorization: 'Bearer test-key' },
  }), env, {});
  assert.equal((await put('vless://fixture\ntrojan://fixture')).status, 200);
  assert.equal(writes.length, 1);
  assert.equal((await put('<html>unexpected</html>')).status, 400);
  assert.equal((await put('x'.repeat(1024 * 1024 + 1))).status, 413);
  assert.equal(writes.length, 1);
});

test('stale source relay is unavailable rather than relabeled as new', async () => {
  const response = await worker.fetch(new Request('https://example.dev/v1/t'), {
    LIST: { get: async () => ({ at: Date.now() - 31 * 60000, body: 'vless://fixture' }) },
  }, {});
  assert.equal(response.status, 503);
});

test('eleven-minute old primary cannot mask a fresh backup', async () => {
  const backup = list(1, 40);
  const { response } = await readMirror({ cached: list(11, 10), stored: list(11, 10),
    upstreamFails: true, backup });
  assert.equal(await response.text(), backup);
});
