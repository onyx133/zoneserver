import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { timingSafeEqual } from 'node:crypto';
import { database, fixturePublicKey, signedFixture } from './sqlite.mjs';

crypto.subtle.timingSafeEqual = (a, b) => timingSafeEqual(a, b);
const source = (await readFile(new URL('../src/index.js', import.meta.url), 'utf8'))
  .replace(/import PRIVACY_HTML from '[^']+';/, "const PRIVACY_HTML = '';");
const { default: worker } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);

function list(ageMinutes = 0, name = 'primary') {
  return signedFixture({
    updated_at: new Date(Date.now() - ageMinutes * 60000).toISOString(),
    configs: [{ config: `vless://${name}` }],
  });
}

function setup(t, primary = null, backup = null) {
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error('origin unavailable'); };
  const DB = database(), saved = new Map([['list', primary], ['backup', backup]]);
  t.after(() => { DB.close(); globalThis.fetch = oldFetch; });
  const env = { DB, SIGNING_PUBLIC_KEY: fixturePublicKey, PUBLISH_KEY: 'primary-key', BACKUP_KEY: 'backup-key', READ_KEY: 'read-key',
    LIST: { get: async key => saved.get(key), put: async (key, value) => saved.set(key, value) } };
  const request = (path, method = 'GET', body = undefined, key = 'backup-key') =>
    worker.fetch(new Request('https://edge.example' + path, {
      method, body, headers: { authorization: 'Bearer ' + key },
    }), env, { waitUntil() {} });
  return { env, request };
}

test('healthy Iran prevents Finland publication and both read routes return Iran', async t => {
  const primary = list(2), { request } = setup(t, primary, list(1, 'old-backup'));
  assert.equal((await (await request('/v1/p')).json()).backup_allowed, false);
  assert.equal((await request('/v1/b', 'PUT', list(0, 'backup'))).status, 409);
  for (const path of ['/v1/l', '/v1/b']) {
    const response = await request(path);
    assert.equal(response.headers.get('x-zonevpn-origin'), 'primary');
    assert.equal(await response.text(), primary);
  }
});

test('expired Iran allows backup publication and recovery immediately restores Iran', async t => {
  const { request } = setup(t, list(11));
  assert.equal((await (await request('/v1/p')).json()).backup_allowed, true);
  const backup = list(0, 'backup');
  assert.equal((await request('/v1/b', 'PUT', backup)).status, 200);
  assert.equal(await (await request('/v1/l')).text(), backup);
  const recovered = list(0, 'recovered-iran');
  assert.equal((await request('/v1/l', 'PUT', recovered, 'primary-key')).status, 200);
  assert.equal((await request('/v1/b', 'PUT', list(0, 'backup'))).status, 409);
  assert.equal(await (await request('/v1/b')).text(), recovered);
});

test('final conditional write fences a stale grant obtained before primary recovery', async t => {
  const { request } = setup(t);
  assert.equal((await (await request('/v1/p')).json()).backup_allowed, true);
  const recovered = list();
  await request('/v1/l', 'PUT', recovered, 'primary-key');
  const response = await request('/v1/b', 'PUT', list(0, 'late-backup'));
  assert.equal(response.status, 409);
  assert.equal((await response.json()).reason, 'fresh_primary');
});

test('fresh GitHub output protects Iran when its direct edge push is unavailable', async t => {
  const { request } = setup(t, list(60));
  const primary = list(1);
  globalThis.fetch = async () => new Response(primary);
  assert.equal((await request('/v1/b', 'PUT', list(0, 'backup'))).status, 409);
  assert.equal(await (await request('/v1/l')).text(), primary);
});

test('a concurrent origin probe does not grant a backup publication', async t => {
  const { request } = setup(t);
  let release, started;
  const waiting = new Promise(resolve => { release = resolve; });
  const entered = new Promise(resolve => { started = resolve; });
  globalThis.fetch = async () => { started(); return waiting; };
  const first = request('/v1/p');
  await entered;
  try {
    const backup = await request('/v1/b', 'PUT', list(0, 'backup'));
    assert.equal(backup.status, 409);
    assert.equal((await backup.json()).reason, 'checking_primary');
  } finally { release(new Response(list())); }
  assert.equal((await (await first).json()).backup_allowed, false);
});

test('the origin poll is globally bounded across reads and status requests', async t => {
  const { request } = setup(t, list(1));
  let calls = 0;
  globalThis.fetch = async () => { calls++; return new Response(list()); };
  await Promise.all(Array.from({ length: 10 }, (_, n) => request(n % 2 ? '/v1/p' : '/v1/l')));
  assert.equal(calls, 1);
});

test('a temporary failed probe cannot replace a still-fresh primary', async t => {
  const { request } = setup(t, list(9.9));
  assert.equal((await request('/v1/b', 'PUT', list(0, 'backup'))).status, 409);
});

test('unknown publisher keys, stale payloads and empty payloads cannot publish', async t => {
  const { request } = setup(t);
  assert.equal((await request('/v1/b', 'PUT', list(), 'primary-key')).status, 401);
  assert.equal((await request('/v1/l', 'PUT', list(), 'backup-key')).status, 401);
  assert.equal((await request('/v1/b', 'PUT', list(11))).status, 400);
  assert.equal((await request('/v1/b', 'PUT', '')).status, 400);
  assert.equal((await request('/v1/p', 'GET', undefined, 'wrong-key')).status, 401);
  const forged = btoa(JSON.stringify({ data: btoa(JSON.stringify({ updated_at:new Date().toISOString(), configs:[{}] })), sig:'forged' }));
  assert.equal((await request('/v1/l', 'PUT', forged, 'primary-key')).status, 400);
});
