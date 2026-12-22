'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server/app');
const { loadSsoConfig, sign } = require('../server/sso');
const SSO_OFF = loadSsoConfig({});

let server, base, dataDir;

before(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-test-'));
  const app = createApp({ dataDir, sso: SSO_OFF });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); fs.rmSync(dataDir, { recursive: true, force: true }); });

const GUEST = { Cookie: 'itcl_guest=1' }; // "Continue without sign-in" (SSO not configured)
const json = (method, url, body) => fetch(base + url, {
  method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined,
});

test('serves the client with security headers', async () => {
  const login = await fetch(base + '/login', { redirect: 'manual' });
  assert.strictEqual(login.status, 302, 'no login page without SSO');
  assert.strictEqual(login.headers.get('location'), '/');
  const res = await fetch(base + '/', { headers: GUEST });
  assert.strictEqual(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /connect-src 'self'/);
  const html = await res.text();
  assert.match(html, /IT ControlLens/);
  assert.match(html, /\/js\/fullstack\/persistence\.js/);
  assert.strictEqual((await fetch(base + '/js/vendor/xlsx.full.min.js')).status, 200);
});

test('health and preferences', async () => {
  assert.strictEqual((await (await json('GET', '/api/health')).json()).status, 'ok');
  assert.strictEqual((await (await json('GET', '/api/preferences')).json()).theme, 'light');
  assert.strictEqual((await (await json('PUT', '/api/preferences', { theme: 'dark' })).json()).theme, 'dark');
  assert.strictEqual((await json('PUT', '/api/preferences', { theme: 'pink' })).status, 400);
});

test('assessment CRUD', async () => {
  const payload = {
    name: 'APP-SRV-01', platform: 'unix', notes: 'FY26 audit',
    evidence: [{ name: '/etc/passwd', content: 'root:x:0:0::/root:/bin/bash', origin: 'collector.txt' }],
    remarks: { 'UX-01': 'ok' }, stats: { PASS: 3, FAIL: 1 }, results: [{ id: 'UX-01', status: 'PASS' }],
  };
  const created = await (await json('POST', '/api/assessments', payload)).json();
  assert.ok(created.id);
  assert.strictEqual(created.evidenceCount, 1);
  assert.strictEqual(created.evidence, undefined, 'list/summary must not ship evidence');

  const list = await (await json('GET', '/api/assessments?q=fy26')).json();
  assert.strictEqual(list.length, 1);
  assert.strictEqual((await (await json('GET', '/api/assessments?platform=db')).json()).length, 0);

  const full = await (await json('GET', `/api/assessments/${created.id}`)).json();
  assert.strictEqual(full.evidence[0].content, payload.evidence[0].content);
  assert.deepStrictEqual(full.remarks, payload.remarks);

  const updated = await (await json('PUT', `/api/assessments/${created.id}`, { notes: 'reviewed' })).json();
  assert.strictEqual(updated.notes, 'reviewed');
  assert.strictEqual(updated.name, 'APP-SRV-01');

  // persisted to disk
  const onDisk = JSON.parse(fs.readFileSync(path.join(dataDir, 'assessments.json'), 'utf8'));
  assert.ok(onDisk.items[created.id]);

  assert.strictEqual((await json('DELETE', `/api/assessments/${created.id}`)).status, 204);
  assert.strictEqual((await json('GET', `/api/assessments/${created.id}`)).status, 404);
});

test('validation', async () => {
  assert.strictEqual((await json('POST', '/api/assessments', { name: 'x', platform: 'mainframe', evidence: [] })).status, 400);
  assert.strictEqual((await json('POST', '/api/assessments', { name: '', platform: 'unix', evidence: [] })).status, 400);
  assert.strictEqual((await json('POST', '/api/assessments', { name: 'x', platform: 'unix', evidence: [{ name: 'a' }] })).status, 400);
  const res = await fetch(base + '/api/assessments', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' });
  assert.strictEqual(res.status, 415);
});

test('missing static assets 404 instead of returning the app shell', async () => {
  const res = await fetch(base + '/js/does-not-exist.js');
  assert.strictEqual(res.status, 404);
  const page = await fetch(base + '/some/client/route', { headers: GUEST });
  assert.strictEqual(page.status, 200);
  assert.match(await page.text(), /IT ControlLens/);
  assert.strictEqual((await fetch(base + '/js/fullstack/api.js')).headers.get('cache-control'), 'no-cache');
});

test('malformed JSON gets a clear 400', async () => {
  const res = await fetch(base + '/api/assessments', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{bad' });
  assert.strictEqual(res.status, 400);
  assert.strictEqual((await res.json()).error, 'Request body is not valid JSON.');
});

test('serverless mode refuses to run unsafely', async () => {
  const start = async opts => { const app = createApp(opts); return new Promise(r => { const s = app.listen(0, '127.0.0.1', () => r(s)); }); };
  // no database configured on Vercel -> 503 with guidance (never silently loses data)
  const sso = loadSsoConfig({}, { clientId: 'cid', clientSecret: 'secret' });
  const session = sign({ oid: 'u1', tid: 't', name: 'T', email: 't@pkfindia.in', exp: Math.floor(Date.now() / 1000) + 600 }, sso.sessionKey);
  let srv = await start({ serverless: true, sso, repo: null });
  let url = `http://127.0.0.1:${srv.address().port}`;
  let res = await fetch(url + '/api/assessments', { headers: { Cookie: 'itcl_session=' + session } });
  assert.strictEqual(res.status, 503);
  assert.match((await res.json()).error, /DATABASE_URL/);
  assert.match((await (await fetch(url + '/api/health')).json()).storage, /not configured/);
  srv.close();
  // no Microsoft sign-in on Vercel -> open access, saving works
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-test-'));
  srv = await start({ serverless: true, dataDir: dir, sso: SSO_OFF, repo: require('../server/repos/file').createFileRepository(dir) });
  url = `http://127.0.0.1:${srv.address().port}`;
  res = await fetch(url + '/api/assessments');
  assert.strictEqual(res.status, 200);
  assert.strictEqual((await (await fetch(url + '/api/config')).json()).savingEnabled, true);
  srv.close(); fs.rmSync(dir, { recursive: true, force: true });
});

test('vercel.json security headers match the server', () => {
  const { SECURITY_HEADERS } = require('../server/app');
  const vercel = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vercel.json'), 'utf8'));
  const global = vercel.headers.find(h => h.source === '/(.*)').headers;
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    assert.strictEqual(global.find(h => h.key === k)?.value, v, `vercel.json ${k}`);
  }
  assert.ok(vercel.rewrites.some(r => r.source === '/api/:path*' && r.destination === '/api/index'));
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'api', 'index.js')));
});
