'use strict';
/*
 * Runs the Postgres repository against a real Postgres engine.
 *  - Default: PGlite (Postgres compiled to WASM, in-process; no server needed).
 *  - Set PG_TEST_URL=postgres://... to run against a real server instead (e.g. Neon or Docker).
 */
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { createPostgresRepository } = require('../server/repos/postgres');
const { createApp } = require('../server/app');
const { loadSsoConfig, sign } = require('../server/sso');
const SSO = loadSsoConfig({}, { clientId: 'cid', clientSecret: 'test-secret' });
const SESSION = sign({ oid: 'u1', tid: 'accf4f9d-3eb8-4ecb-9225-309f325fff53', name: 'Asha Rao', email: 'asha@pkfindia.in', exp: Math.floor(Date.now() / 1000) + 3600 }, SSO.sessionKey);

let repo, pglite, server, base;

/** Adapts PGlite to the subset of the node-postgres Pool API the repository uses. */
function pgliteAdapter(db) {
  return {
    async query(text, params = []) {
      if (!params.length && text.trim().split(';').filter(s => s.trim()).length > 1) { await db.exec(text); return { rows: [], rowCount: 0 }; }
      const r = await db.query(text, params);
      return { rows: r.rows, rowCount: r.affectedRows ?? r.rows.length };
    },
  };
}

before(async () => {
  if (process.env.PG_TEST_URL) {
    repo = createPostgresRepository({ connectionString: process.env.PG_TEST_URL });
  } else {
    const { PGlite } = await import('@electric-sql/pglite');
    pglite = new PGlite();
    repo = createPostgresRepository({ pool: pgliteAdapter(pglite) });
  }
  await repo.ready();
  const app = createApp({ repo, sso: SSO, serverless: true, initialAdmins: ['asha@pkfindia.in'] });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => { server.close(); if (repo.close) await repo.close(); if (pglite) await pglite.close(); });

const auth = { Cookie: 'itcl_session=' + SESSION };
const call = (method, url, body, extra = {}) => fetch(base + url, {
  method, headers: { ...auth, ...(body ? { 'Content-Type': 'application/json' } : {}), ...extra },
  body: body === undefined ? undefined : (Buffer.isBuffer(body) ? body : JSON.stringify(body)),
});

test('postgres: full CRUD through the API', async () => {
  const payload = {
    name: 'ORA-PROD', platform: 'db:oracle', notes: 'FY26 Q3',
    evidence: [{ name: 'dba_users.txt', content: 'SYS OPEN\nSYSTEM OPEN\n' }],
    remarks: { 'ORA-01': 'reviewed' }, stats: { PASS: 2, FAIL: 1 }, results: [{ id: 'ORA-01', status: 'PASS' }],
  };
  const created = await (await call('POST', '/api/assessments', payload)).json();
  assert.ok(created.id);
  assert.strictEqual(created.evidenceCount, 1);
  assert.strictEqual(created.evidenceBytes, payload.evidence[0].content.length);
  assert.strictEqual(created.evidence, undefined);
  assert.strictEqual(created.createdBy, 'Asha Rao <asha@pkfindia.in>', 'records who saved it');

  assert.strictEqual((await (await call('GET', '/api/assessments?q=q3')).json()).length, 1);
  assert.strictEqual((await (await call('GET', '/api/assessments?platform=db')).json()).length, 1);
  assert.strictEqual((await (await call('GET', '/api/assessments?platform=unix')).json()).length, 0);
  assert.strictEqual((await (await call('GET', '/api/assessments?q=100%25')).json()).length, 0, 'LIKE wildcards are escaped');

  const full = await (await call('GET', `/api/assessments/${created.id}`)).json();
  assert.deepStrictEqual(full.evidence, payload.evidence);
  assert.deepStrictEqual(full.remarks, payload.remarks);
  assert.deepStrictEqual(full.stats, payload.stats);
  assert.strictEqual(full.name, 'ORA-PROD');

  const upd = await (await call('PUT', `/api/assessments/${created.id}`, { notes: 'signed off', evidence: [] })).json();
  assert.strictEqual(upd.notes, 'signed off');
  assert.strictEqual(upd.evidenceCount, 0);
  assert.strictEqual(upd.name, 'ORA-PROD');
  const again = await (await call('GET', `/api/assessments/${created.id}`)).json();
  assert.deepStrictEqual(again.remarks, payload.remarks, 'partial update keeps other fields');

  assert.strictEqual((await call('DELETE', `/api/assessments/${created.id}`)).status, 204);
  assert.strictEqual((await call('GET', `/api/assessments/${created.id}`)).status, 404);
  assert.strictEqual((await call('GET', '/api/assessments/not-a-uuid')).status, 404);
});

test('postgres: preferences', async () => {
  assert.strictEqual((await (await call('GET', '/api/preferences')).json()).theme, 'light');
  await call('PUT', '/api/preferences', { theme: 'dark' });
  assert.strictEqual((await (await call('GET', '/api/preferences')).json()).theme, 'dark');
});

test('gzip request bodies are accepted and responses are compressed', async () => {
  const big = 'root:x:0:0::/root:/bin/bash\n'.repeat(60000); // ~1.7 MB of text
  const body = zlib.gzipSync(JSON.stringify({ name: 'BIG', platform: 'unix', evidence: [{ name: 'passwd', content: big }] }));
  assert.ok(body.length < 100 * 1024, 'evidence compresses well');
  const res = await call('POST', '/api/assessments', body, { 'Content-Encoding': 'gzip' });
  assert.strictEqual(res.status, 201);
  const { id, evidenceBytes } = await res.json();
  assert.strictEqual(evidenceBytes, big.length);
  const raw = await new Promise((resolve, reject) => {
    require('http').get(`${base}/api/assessments/${id}`, { headers: { ...auth, 'Accept-Encoding': 'gzip' } }, r => {
      const chunks = []; r.on('data', c => chunks.push(c)); r.on('end', () => resolve({ enc: r.headers['content-encoding'], size: Buffer.concat(chunks).length }));
    }).on('error', reject);
  });
  assert.strictEqual(raw.enc, 'gzip');
  assert.ok(raw.size < 200 * 1024, `compressed response ${raw.size} B`);
});
