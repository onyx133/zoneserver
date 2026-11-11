import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { timingSafeEqual } from 'node:crypto';

crypto.subtle.timingSafeEqual = (a, b) => timingSafeEqual(a, b);

// The real worker, with only D1 replaced: every statement it prepares and
// every row it binds is recorded.
const source = (await readFile(new URL('../src/index.js', import.meta.url), 'utf8'))
  .replace(/import PRIVACY_HTML from '[^']+';/, "const PRIVACY_HTML = '';");
const { default: worker } = await import(`data:text/javascript;base64,${Buffer.from(source).toString('base64')}`);

function database(results = []) {
  const seen = { sql: [], rows: [] };
  const DB = {
    prepare(sql) {
      seen.sql.push(sql);
      const statement = {
        bind: (...values) => { seen.rows.push(values); return statement; },
        all: async () => ({ results }),
        run: async () => ({}),
      };
      return statement;
    },
    batch: async statements => statements.map(() => ({})),
  };
  return { DB, seen };
}

function columnsOf(sql) {
  return sql.match(/INSERT INTO node_hour \(([^)]+)\)/)[1].split(',').map(s => s.trim());
}

async function report(reports) {
  const { DB, seen } = database();
  const response = await worker.fetch(new Request('https://example.workers.dev/v1/r', {
    method: 'POST',
    body: JSON.stringify({ net: 'cell', op: '43211', cc: 'IR', r: reports }),
  }), { DB }, { waitUntil() {} });
  return { response, seen };
}

// A phone reports a connect that carried too little to use as "sl". Before
// the column existed the worker dropped the outcome as unknown.
test('a slow connect is stored in its own column', async () => {
  const { response, seen } = await report([
    { n: 'abc12', o: 'sl' },
    { n: 'abc12', o: 'sl' },
    { n: 'abc12', o: 'ok', ms: 900 },
  ]);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { stored: 1 });

  const columns = columnsOf(seen.sql[0]);
  const row = Object.fromEntries(columns.map((name, i) => [name, seen.rows[0][i]]));
  assert.equal(row.node, 'abc12');
  assert.equal(row.sl, 2);
  assert.equal(row.ok, 1);
  assert.equal(row.vf, 0);
  assert.equal(row.ms_sum, 900, 'a slow connect adds no latency sample');
  assert.match(seen.sql[0], /sl = sl \+ excluded\.sl/);
});

test('every column written has a value bound to it', async () => {
  const { seen } = await report([{ n: 'abc12', o: 'sl' }]);
  assert.equal(seen.rows[0].length, columnsOf(seen.sql[0]).length);
});

test('an outcome the worker does not know is still ignored', async () => {
  const { response, seen } = await report([{ n: 'abc12', o: 'zz' }]);
  assert.deepEqual(await response.json(), { stored: 0 });
  assert.equal(seen.rows.length, 0);
});

test('the collector is given the slow count', async () => {
  const { DB, seen } = database([{ node: 'abc12', net: 'cell', ok: 1, hs: 0, vf: 0, sl: 7 }]);
  const response = await worker.fetch(
    new Request('https://example.workers.dev/v1/s?hours=6', {
      headers: { authorization: 'Bearer read-key' },
    }), { DB, READ_KEY: 'read-key' }, { waitUntil() {} });
  assert.equal(response.status, 200);
  assert.match(seen.sql[0], /SUM\(sl\) AS sl/);
  assert.equal((await response.json()).nodes[0].sl, 7);
});
