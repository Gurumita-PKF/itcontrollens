'use strict';
/* Audit observations API (ITKX), run against both storage backends. */
const { test, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server/app');
const { loadSsoConfig } = require('../server/sso');
const { createFileRepository } = require('../server/repos/file');
const { createPostgresRepository } = require('../server/repos/postgres');
const { riskLevel } = require('../server/observations');

const cleanups = [];
let BASE;
after(() => cleanups.forEach(fn => fn()));

async function start(repo) {
  const server = await new Promise(r => { const s = createApp({ repo, sso: loadSsoConfig({}, {}), serverless: true }).listen(0, '127.0.0.1', () => r(s)); });
  cleanups.push(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}/api/observations`;
  BASE = base;
  return async (method, url, body) => {
    const res = await fetch(base + url, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: res.status === 204 ? null : await res.json() };
  };
}

const ROWS = [
  { date: '2026-07-10', company: 'Tritonvalves', industry: 'Manufacturing', office: 'PKF Bangalore', partner: 'Seethalakshmi M', teamLeader: 'Padma T', process: 'Order to Cash', risk: 'High', observation: 'Six invoices raised to four customers without approval', impact: 'Revenue leakage', recommendation: 'Enforce approval', response: 'Agreed' },
  { date: '2026-07-22', company: 'Tritonvalves', industry: 'Manufacturing', office: 'PKF Bangalore', partner: 'Seethalakshmi M', teamLeader: 'Padma T', process: 'Procure to Pay', risk: 'Critical', observation: 'Vendor prices centrally decided without comparison' },
  { date: '2026-10-03', company: 'Acme Steel', industry: 'Metals & Steel', office: 'PKF Chennai', partner: 'Narasimhan S', teamLeader: 'Balaji M', process: 'Information Technology', risk: 'Moderate', observation: 'TCS iON master data lacked maker-checker approval' },
  { company: 'Acme Steel', industry: 'Metals & Steel', office: 'PKF Chennai', partner: 'Narasimhan S', process: 'Inventory', risk: 'Low', observation: 'Stock count differences not investigated' },
  { company: 'Bad row', observation: '' },
];

async function suite(call) {
  // four observations; the last row has no observation text
  for (const row of ROWS.slice(0, 4)) assert.strictEqual((await call('POST', '', row)).status, 201);
  let r = await call('POST', '', ROWS[4]);
  assert.strictEqual(r.status, 400);
  assert.match(r.body.error, /required/);

  // list: default newest first, paging, filters, search, sort
  r = await call('GET', '?pageSize=10');
  assert.strictEqual(r.body.total, 4);
  assert.ok(r.body.rows[0].no > r.body.rows[3].no);
  assert.strictEqual((await call('GET', '?risk=High')).body.total, 2, 'Critical counts as High');
  assert.strictEqual((await call('GET', '?office=PKF%20Chennai')).body.total, 2);
  assert.strictEqual((await call('GET', '?q=maker-checker')).body.total, 1);
  assert.strictEqual((await call('GET', '?q=VENDOR%20prices')).body.total, 1);
  assert.strictEqual((await call('GET', '?from=2026-07-01&to=2026-07-31')).body.total, 2);
  r = await call('GET', '?sort=date&dir=asc');
  assert.deepStrictEqual(r.body.rows.map(x => x.date), ['2026-07-10', '2026-07-22', '2026-10-03', null], 'undated rows last');
  r = await call('GET', '?sort=risk&dir=desc');
  assert.deepStrictEqual(r.body.rows.map(x => x.riskLevel), ['High', 'High', 'Medium', 'Low']);
  r = await call('GET', '?page=2&pageSize=10');
  assert.strictEqual(r.body.rows.length, 0);

  // facets + stats
  r = await call('GET', '/facets');
  assert.deepStrictEqual(r.body.office, ['PKF Bangalore', 'PKF Chennai']);
  assert.deepStrictEqual(r.body.risk, ['High', 'Medium', 'Low', 'Not Rated']);
  r = await call('GET', '/stats');
  assert.deepStrictEqual([r.body.total, r.body.highRisk, r.body.clients, r.body.partners, r.body.processes], [4, 2, 2, 2, 4]);
  assert.deepStrictEqual(r.body.overTime, [{ month: '2026-07', count: 2 }, { month: '2026-10', count: 1 }]);
  assert.deepStrictEqual(r.body.top.office[0], { label: 'PKF Bangalore', count: 2 });
  assert.strictEqual(r.body.riskProfile.find(x => x.label === 'Low').count, 1);
  assert.strictEqual((await call('GET', '/stats?from=2026-10-01')).body.total, 1);

  // single CRUD
  r = await call('POST', '', { company: 'NewCo', risk: 'major', observation: 'Backups not tested', date: '2026-11-01' });
  assert.strictEqual(r.status, 201);
  const id = r.body.id;
  assert.strictEqual(r.body.riskLevel, 'High');
  r = await call('PUT', '/' + id, { ...r.body, risk: 'Low' });
  assert.strictEqual(r.body.riskLevel, 'Low');
  assert.strictEqual((await call('GET', '/' + id)).body.company, 'NewCo');
  assert.strictEqual((await call('POST', '', { observation: 'x', date: '31-12-2026' })).status, 400);
  assert.strictEqual((await call('DELETE', '/' + id)).status, 204);
  assert.strictEqual((await call('GET', '/' + id)).status, 404);

  assert.strictEqual((await call('POST', '', { ...ROWS[2], observation: 'A brand new finding' })).status, 201);

  // bulk: change risk for selected rows, delete everything matching a filter
  const page = (await call('GET', '?office=PKF%20Bangalore')).body.rows;
  r = await call('POST', '/bulk', { action: 'update', ids: page.map(x => x.id), set: { risk: 'Low', process: 'P2P', company: 'ignored' } });
  assert.strictEqual(r.body.affected, 2);
  r = await call('GET', '?office=PKF%20Bangalore');
  assert.deepStrictEqual(r.body.rows.map(x => [x.risk, x.riskLevel, x.process, x.company]), [['Low', 'Low', 'P2P', 'Tritonvalves'], ['Low', 'Low', 'P2P', 'Tritonvalves']]);
  assert.strictEqual((await call('POST', '/bulk', { action: 'update', ids: [page[0].id], set: { company: 'x' } })).status, 400);
  assert.strictEqual((await call('POST', '/bulk', { action: 'wipe', ids: [page[0].id] })).status, 400);
  r = await call('POST', '/bulk', { action: 'delete', filter: { q: 'brand new' } });
  assert.strictEqual(r.body.affected, 1);
  assert.strictEqual((await call('GET', '')).body.total, 4);

  // attachment: upload, details show it, download, remove
  r = await call('POST', '', { company: 'FileCo', observation: 'With a document' });
  const fid = r.body.id;
  const up = await fetch(BASE + '/' + fid + '/file', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'evidence.pdf', type: 'application/pdf', data: Buffer.from('%PDF-1 test').toString('base64') }) });
  assert.strictEqual(up.status, 200);
  assert.deepStrictEqual((await call('GET', '/' + fid)).body.file, { name: 'evidence.pdf', type: 'application/pdf', size: 11 });
  const dl = await fetch(BASE + '/' + fid + '/file');
  assert.match(dl.headers.get('content-disposition'), /^attachment; filename="evidence.pdf"/);
  assert.strictEqual(Buffer.from(await dl.arrayBuffer()).toString(), '%PDF-1 test');
  assert.strictEqual((await fetch(BASE + '/' + fid + '/file', { method: 'DELETE' })).status, 204);
  assert.strictEqual((await call('GET', '/' + fid)).body.file, null);
  assert.strictEqual((await call('DELETE', '/' + fid)).status, 204);

  assert.strictEqual((await call('GET', '')).body.total, 4);

  // ---- Excel import: chunks share a batch, duplicates and invalid rows are skipped, the batch can be undone
  r = await call('POST', '/import', { label: 'obs.xlsx', mapping: { 'Domin': 'process', 'Finding': 'observation' }, rows: [
    { row: 2, data: { company: 'ImportCo', process: 'Access management', observation: 'Shared admin accounts', date: '2026-08' } },
    { row: 3, data: { company: 'ImportCo', observation: '' } },
    { row: 4, data: ROWS[0] }, // already in the repository
  ] });
  assert.strictEqual(r.status, 201);
  const batch = r.body.batch;
  assert.match(batch, /^[0-9a-f-]{36}$/);
  assert.strictEqual(r.body.added, 1);
  assert.deepStrictEqual(r.body.duplicates, [4]);
  assert.deepStrictEqual(r.body.invalid.map(x => x.row), [3]);
  r = await call('POST', '/import', { batch, label: 'obs.xlsx', rows: [
    { row: 5, data: { company: 'ImportCo', observation: 'Shared admin accounts', date: '2026-08-01' } }, // same as row 2
    { row: 6, data: { company: 'ImportCo', observation: 'No password expiry', extra: { x_root: 'Config' } } },
  ] });
  assert.strictEqual(r.body.batch, batch);
  assert.strictEqual(r.body.added, 1);
  assert.deepStrictEqual(r.body.duplicates, [5]);
  assert.strictEqual((await call('POST', '/import', { batch: '00000000-0000-0000-0000-000000000000', rows: [{ data: { observation: 'x' } }] })).status, 404);
  assert.strictEqual((await call('POST', '/import', { rows: [] })).status, 400);
  r = await call('GET', '/imports');
  assert.strictEqual(r.body.length, 1);
  assert.strictEqual(r.body[0].count, 2);
  assert.strictEqual(r.body[0].label, 'obs.xlsx');
  assert.deepStrictEqual(r.body[0].mapping, { Domin: 'process', Finding: 'observation' });
  r = await call('GET', '?batch=' + batch);
  assert.strictEqual(r.body.total, 2);
  assert.strictEqual(r.body.rows.find(o => o.observation === 'No password expiry').extra.x_root, 'Config');
  assert.strictEqual((await call('GET', '')).body.total, 6);
  r = await call('POST', '/duplicates', { rows: [{ company: 'importco', date: '2026-08', observation: 'Shared  admin accounts' }, { company: 'ImportCo', observation: 'Something new' }] });
  assert.deepStrictEqual(r.body.existing, [0]);
  r = await call('POST', '/import', { batch, skipDuplicates: false, rows: [{ row: 7, data: { company: 'ImportCo', observation: 'Shared admin accounts', date: '2026-08' } }] });
  assert.strictEqual(r.body.added, 1, 'duplicates imported when asked');
  r = await call('DELETE', '/imports/' + batch);
  assert.strictEqual(r.body.removed, 3);
  assert.strictEqual((await call('GET', '')).body.total, 4);
  assert.strictEqual((await call('GET', '/imports')).body.length, 0);
  assert.strictEqual((await call('DELETE', '/imports/' + batch)).status, 404);
}

function pgliteAdapter(db) {
  return {
    async query(text, params = []) {
      if (!params.length && text.trim().split(';').filter(s => s.trim()).length > 1) { await db.exec(text); return { rows: [], rowCount: 0 }; }
      const r = await db.query(text, params);
      return { rows: r.rows, rowCount: r.affectedRows ?? r.rows.length };
    },
  };
}

test('risk levels', () => {
  assert.deepStrictEqual(['Critical', 'HIGH', 'Major', 'Medium', 'moderate', 'Low', 'minor', '', 'n/a'].map(riskLevel),
    ['High', 'High', 'High', 'Medium', 'Medium', 'Low', 'Low', 'Not Rated', 'Not Rated']);
});

test('observations on JSON files', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-obs-'));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  await suite(await start(createFileRepository(dir)));
});

test('observations on Postgres', async () => {
  const { PGlite } = await import('@electric-sql/pglite');
  await suite(await start(createPostgresRepository({ pool: pgliteAdapter(new PGlite()) })));
});
