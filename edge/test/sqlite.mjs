import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, sign } from 'node:crypto';

const keys = generateKeyPairSync('ed25519');
export const fixturePublicKey = keys.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
export function signedFixture(payload) {
  const data = Buffer.from(JSON.stringify(payload));
  return btoa(JSON.stringify({ data: data.toString('base64'), sig: sign(null, data, keys.privateKey).toString('base64') }));
}

// Real SQLite executes the exact production SQL, including conditional
// INSERT/UPDATE. Only the D1 transport interface is adapted for Node.
export function database() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  return {
    prepare(sql) {
      let values = [];
      const statement = {
        bind(...args) { values = args; return statement; },
        async all() { return { results: sqlite.prepare(sql).all(...values) }; },
        async first() { return sqlite.prepare(sql).get(...values) || null; },
        async run() { return { meta: { changes: Number(sqlite.prepare(sql).run(...values).changes) } }; },
      };
      return statement;
    },
    close() { sqlite.close(); },
  };
}
