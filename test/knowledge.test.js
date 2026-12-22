'use strict';
/* Knowledge Repository (ITKX) API, run against both storage backends (JSON files and Postgres via PGlite). */
const { test, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server/app');
const { loadSsoConfig } = require('../server/sso');
const { createFileRepository } = require('../server/repos/file');
const { createPostgresRepository } = require('../server/repos/postgres');

const SSO_OFF = loadSsoConfig({}, {});
const cleanups = [];
after(() => cleanups.forEach(fn => fn()));

async function start(repo) {
  const server = await new Promise(r => { const s = createApp({ repo, sso: SSO_OFF, serverless: true }).listen(0, '127.0.0.1', () => r(s)); });
  cleanups.push(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}/api/knowledge`;
  const call = async (method, url, body) => {
    const res = await fetch(base + url, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
    return { status: res.status, body: res.status === 204 ? null : res.headers.get('content-type').includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer()), headers: res.headers };
  };
  return call;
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

async function suite(call) {
  // case study + linked proposal with an attachment
  let r = await call('POST', '', {
    kind: 'case', title: 'ITGC for a private bank', client: 'Acme Bank', anonymize: true, industry: 'Banking',
    serviceLines: ['ITGC', 'IS Audit'], problem: 'Weak access reviews', solution: 'Tested 120 controls', value: 'Closed 18 risks',
    team: [{ name: 'Asha', role: 'Manager' }, { name: '', role: 'ignored' }], extra: 'dropped',
  });
  assert.strictEqual(r.status, 201);
  const kase = r.body;
  assert.ok(kase.id && kase.createdAt);
  assert.strictEqual(kase.extra, undefined, 'unknown fields are dropped');
  assert.deepStrictEqual(kase.team, [{ name: 'Asha', role: 'Manager' }]);
  assert.strictEqual(kase.anonymize, true);

  const pdf = Buffer.from('%PDF-1.4 test file');
  r = await call('POST', '', { kind: 'proposal', title: 'RFP response', outcome: 'Won', amount: '1500000', currency: 'INR', related: [kase.id], file: { name: 'rfp.pdf', type: 'application/pdf', data: pdf.toString('base64') } });
  assert.strictEqual(r.status, 201);
  const prop = r.body;
  assert.strictEqual(prop.amount, 1500000);
  assert.deepStrictEqual(prop.file, { name: 'rfp.pdf', type: 'application/pdf', size: pdf.length });
  assert.strictEqual(prop.file.data, undefined);

  // list + kind filter, never ships file bytes
  r = await call('GET', '');
  assert.strictEqual(r.body.length, 2);
  assert.ok(!JSON.stringify(r.body).includes(pdf.toString('base64')));
  r = await call('GET', '?kind=case');
  assert.deepStrictEqual(r.body.map(x => x.id), [kase.id]);
  assert.strictEqual((await call('GET', '?kind=nope')).status, 400);

  // attachment download is forced to a file download
  r = await call('GET', `/${prop.id}/file`);
  assert.strictEqual(r.status, 200);
  assert.match(r.headers.get('content-disposition'), /^attachment; filename="rfp.pdf"/);
  assert.ok(pdf.equals(r.body));

  // update keeps the attachment when none is sent, removes it with null
  r = await call('PUT', `/${prop.id}`, { kind: 'proposal', title: 'RFP response v2', outcome: 'Pending', related: [kase.id] });
  assert.strictEqual(r.body.title, 'RFP response v2');
  assert.strictEqual(r.body.file.name, 'rfp.pdf');
  assert.strictEqual(r.body.createdAt, prop.createdAt);
  r = await call('PUT', `/${prop.id}`, { kind: 'proposal', title: 'RFP response v2', file: null });
  assert.strictEqual(r.body.file, null);
  assert.strictEqual((await call('GET', `/${prop.id}/file`)).status, 404);

  // validation
  assert.strictEqual((await call('POST', '', { kind: 'case' })).status, 400);
  assert.strictEqual((await call('POST', '', { kind: 'memo', title: 'x' })).status, 400);
  assert.strictEqual((await call('POST', '', { kind: 'case', title: 'x', related: ['not-an-id'] })).status, 400);
  assert.strictEqual((await call('POST', '', { kind: 'case', title: 'x', file: { name: 'big.bin', data: 'A'.repeat(4.2e6) } })).status, 413);
  assert.strictEqual((await call('PUT', '/00000000-0000-4000-8000-000000000000', { kind: 'case', title: 'x' })).status, 404);

  // your own groups
  assert.strictEqual((await call('POST', '', { kind: 'group', title: 'Access' })).status, 400, 'group needs a section');
  r = await call('POST', '', { kind: 'group', title: 'Access management', section: 'methodology' });
  assert.strictEqual(r.status, 201);
  const grp = r.body;
  assert.strictEqual(grp.section, 'methodology');
  r = await call('POST', '', { kind: 'methodology', title: 'UAR testing', groupId: grp.id });
  assert.strictEqual(r.body.groupId, grp.id);
  assert.strictEqual((await call('POST', '', { kind: 'methodology', title: 'x', groupId: 'nope' })).status, 400);
  assert.strictEqual((await call('DELETE', `/${grp.id}`)).status, 204);
  assert.strictEqual((await call('DELETE', `/${r.body.id}`)).status, 204);

  // delete
  assert.strictEqual((await call('DELETE', `/${kase.id}`)).status, 204);
  assert.strictEqual((await call('GET', `/${kase.id}`)).status, 404);
  assert.strictEqual((await call('DELETE', `/${kase.id}`)).status, 404);
}

async function frameworks(call) {
  const listed = (await call('GET', '')).body.length;
  const fw = { kind: 'framework', title: ' ISO/IEC 27001:2022 ', issuedBy: 'ISO', date: '2022-10-25', applicableTo: ['Banks', 'NBFCs', 'Banks'], link: 'https://www.iso.org/standard/27001', batch: 'x' };
  let r = await call('POST', '', fw);
  assert.strictEqual(r.status, 201);
  const iso = r.body;
  assert.deepStrictEqual([iso.title, iso.issuedBy, iso.date, iso.applicableTo, iso.link, iso.batch], ['ISO/IEC 27001:2022', 'ISO', '2022-10-25', ['Banks', 'NBFCs'], 'https://www.iso.org/standard/27001', undefined]);
  for (const bad of [{ title: ' ' }, { issuedBy: 5 }, { extra: { bad: 'x' } }, { date: '25-10-2022' }, { link: 'javascript:alert(1)' }, { link: 'www.iso.org' }, { applicableTo: 'Banks' }]) {
    assert.strictEqual((await call('POST', '', { ...fw, ...bad })).status, 400, JSON.stringify(bad));
  }

  const ctl = { kind: 'fwcontrol', frameworkId: iso.id, domain: 'Access management', requirement: 'Access rights are reviewed\nat planned intervals.' };
  r = await call('POST', '', ctl);
  assert.strictEqual(r.status, 201);
  const c = r.body;
  assert.deepStrictEqual([c.frameworkId, c.domain, c.requirement], [iso.id, ctl.domain, ctl.requirement]);
  const other = (await call('POST', '', { kind: 'case', title: 'Not a framework' })).body;
  for (const bad of [{ frameworkId: '' }, { frameworkId: other.id }, { frameworkId: '00000000-0000-4000-8000-000000000000' }, { domain: 5 }, { requirement: ' ' }]) {
    assert.strictEqual((await call('POST', '', { ...ctl, ...bad })).status, 400, JSON.stringify(bad));
  }
  assert.strictEqual((await call('PUT', `/${c.id}`, { ...ctl, frameworkId: other.id })).status, 400);
  assert.strictEqual((await call('PUT', `/${c.id}`, { ...ctl, domain: 'Network security' })).body.domain, 'Network security');
  assert.strictEqual((await call('PUT', `/${iso.id}`, { kind: 'case', title: 'x' })).status, 400, 'stays a framework');

  // on their own page only, not in the library
  assert.strictEqual((await call('GET', '')).body.length, listed + 1);
  assert.deepStrictEqual((await call('GET', '?kind=framework')).body.map(x => x.id), [iso.id]);
  assert.deepStrictEqual((await call('GET', '?kind=fwcontrol')).body.map(x => x.id), [c.id]);

  r = await call('DELETE', `/${iso.id}`);
  assert.strictEqual(r.status, 409);
  assert.match(r.body.error, /still has 1 control\. Delete it first/);
  for (const x of [c, iso, other]) assert.strictEqual((await call('DELETE', `/${x.id}`)).status, 204);

  // form fields: rename, hide and add; the name, framework and requirement stay
  r = await call('PUT', '/../docs/frameworkform', { fields: [{ key: 'title', label: 'Standard', hidden: true }, { key: 'issuedBy', label: 'Issuer', hidden: true }, { key: 'x_version', label: 'Version', type: 'text' }] });
  assert.deepStrictEqual(r.body.data.fields.map(f => [f.key, f.label, f.hidden, f.required]), [['title', 'Standard', false, true], ['issuedBy', 'Issuer', true, false], ['x_version', 'Version', false, false]]);
  r = await call('PUT', '/../docs/fwcontrolform', { fields: ['frameworkId', 'domain', 'requirement'].map(key => ({ key, label: key, hidden: true })) });
  assert.deepStrictEqual(r.body.data.fields.map(f => f.hidden), [false, true, false]);
  assert.strictEqual((await call('PUT', '/../docs/fwcontrolform', { fields: [{ key: 'client', label: 'x' }] })).status, 400);
  r = await call('POST', '', { kind: 'framework', title: 'COBIT', extra: { x_version: ' 2019 ' } });
  assert.deepStrictEqual([r.body.issuedBy, r.body.extra], ['', { x_version: '2019' }]);
  assert.strictEqual((await call('DELETE', `/${r.body.id}`)).status, 204);

  r = await call('PUT', '/../docs/sections', { builtins: { frameworks: { label: 'Standards', hidden: true } } });
  assert.deepStrictEqual(r.body.data.builtins.frameworks, { label: 'Standards', desc: '', hidden: true });
  r = await call('PUT', '/../docs/lists', { applicableTo: ['Banks', 'Payment aggregators', 'Banks'], domain: ['Network'], fwDomain: ['Governance'] });
  assert.deepStrictEqual([r.body.data.domain, r.body.data.fwDomain], [['Network'], ['Governance']], 'separate lists');
  assert.deepStrictEqual(r.body.data.applicableTo, ['Banks', 'Payment aggregators']);
}

/** Excel import of case studies and proposals: duplicates are skipped unless asked, a batch can be undone. */
async function imports(call) {
  const base = (await call('GET', '?kind=case')).body.length;
  let r = await call('POST', '/import', { kind: 'case', label: 'cases.xlsx', rows: [
    { row: 2, data: { title: 'ITGC review', client: 'Acme', serviceLines: ['ITGC'], team: [{ name: 'Asha', role: 'Lead' }], start: '2026-01' } },
    { row: 3, data: { title: 'itgc  REVIEW', client: 'acme' } }, // same title and client
    { row: 4, data: { client: 'No title' } },
  ] });
  assert.strictEqual(r.status, 201);
  assert.deepStrictEqual([r.body.added, r.body.duplicates, r.body.invalid.map(x => x.row)], [1, [3], [4]]);
  const batch = r.body.batch;
  r = await call('POST', '/import', { kind: 'case', batch, label: 'cases.xlsx', skipDuplicates: false, rows: [{ row: 5, data: { title: 'ITGC review', client: 'Acme' } }] });
  assert.strictEqual(r.body.added, 1, 'duplicates imported when asked');
  r = await call('POST', '/import', { kind: 'proposal', label: 'props.csv', rows: [{ data: { title: 'SOC 2', client: 'Beta', date: '2026-03-01', amount: 150000, outcome: 'Won' } }, { data: { title: 'SOC 2', client: 'Beta', date: '2026-04-01' } }] });
  assert.strictEqual(r.body.added, 2, 'proposals differ by date');
  assert.strictEqual((await call('POST', '/import', { kind: 'report', rows: [{ data: { title: 'x' } }] })).status, 400);
  r = await call('POST', '/import', { kind: 'deliverable', label: 'reports.xlsx', rows: [
    { row: 2, data: { title: 'ITGC report', client: 'Acme', type: 'Audit report', date: '2026-05-31', summary: 'Final report', serviceLines: ['ITGC'] } },
    { row: 3, data: { title: 'ITGC Report', client: 'acme', date: '2026-05-31' } }, // same title, client and date
  ] });
  assert.deepStrictEqual([r.body.added, r.body.duplicates], [1, [3]]);
  const dl = await call('GET', '/imports?kind=deliverable');
  assert.deepStrictEqual(dl.body.map(b => [b.label, b.count]), [['reports.xlsx', 1]]);
  assert.strictEqual((await call('DELETE', `/imports/${dl.body[0].batch}?kind=deliverable`)).body.removed, 1);
  r = await call('GET', '/imports?kind=case');
  assert.deepStrictEqual(r.body.map(b => [b.batch, b.label, b.count]), [[batch, 'cases.xlsx', 2]]);
  assert.strictEqual((await call('GET', '?kind=case')).body.length, base + 2);
  r = await call('DELETE', `/imports/${batch}?kind=case`);
  assert.strictEqual(r.body.removed, 2);
  assert.strictEqual((await call('GET', '?kind=case')).body.length, base);
  assert.strictEqual((await call('GET', '/imports?kind=case')).body.length, 0);
  const props = await call('GET', '/imports?kind=proposal');
  assert.strictEqual((await call('DELETE', `/imports/${props.body[0].batch}?kind=proposal`)).body.removed, 2);
}

test('knowledge repository on JSON files', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-kx-'));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  const repo = createFileRepository(dir);
  const call = await start(repo);
  await suite(call);
  await frameworks(call);
  await imports(call);
  await repo.flush();
  // persisted across restarts
  assert.strictEqual((await createFileRepository(dir).knowledge.list()).length, 1);
});

test('knowledge repository on Postgres', async () => {
  const { PGlite } = await import('@electric-sql/pglite');
  const repo = createPostgresRepository({ pool: pgliteAdapter(new PGlite()) });
  const call = await start(repo);
  await suite(call);
  await frameworks(call);
  await imports(call);
});
