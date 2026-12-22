'use strict';
/* Username / password sign-in (ADMIN_PASSWORD) and custom sections. */
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server/app');
const { loadSsoConfig } = require('../server/sso');
const { loadLocalAuthConfig } = require('../server/local-auth');

let server, base, dir;
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-auth-'));
  const app = createApp({ dataDir: dir, sso: loadSsoConfig({}, {}), local: loadLocalAuthConfig({ ADMIN_PASSWORD: 'Corr3ct-Horse!' }) });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

const login = (username, password, extra = {}) => fetch(base + '/auth/local/login', {
  method: 'POST', headers: { 'Content-Type': 'application/json', ...extra }, body: JSON.stringify({ username, password, returnTo: '/knowledge' }),
});

test('pages and API need a sign-in', async () => {
  const page = await fetch(base + '/assessment', { redirect: 'manual' });
  assert.strictEqual(page.status, 302);
  assert.strictEqual(page.headers.get('location'), '/login?returnTo=%2Fassessment');
  const home = await fetch(base + '/', { redirect: 'manual' });
  assert.strictEqual(home.headers.get('location'), '/login', 'opening the site gives a clean /login address');
  const old = await fetch(base + '/login.html', { redirect: 'manual' });
  assert.strictEqual(old.headers.get('location'), '/login', 'the page is only served at /login');
  const lp = await fetch(base + '/login');
  assert.strictEqual(lp.status, 200);
  assert.match(await lp.text(), /id="lg-login-form"/);
  assert.strictEqual((await fetch(base + '/api/assessments')).status, 401);
  assert.strictEqual((await (await fetch(base + '/api/config')).json()).authMode, 'local');
});

test('admin signs in and out', async () => {
  assert.strictEqual((await login('admin', 'wrong')).status, 401);
  assert.strictEqual((await login('root', 'Corr3ct-Horse!')).status, 401);
  const r = await login(' Admin ', 'Corr3ct-Horse!');
  assert.strictEqual(r.status, 200);
  assert.strictEqual((await r.json()).returnTo, '/knowledge');
  const set = r.headers.get('set-cookie');
  assert.match(set, /itcl_auth=.+; Path=\/; HttpOnly; SameSite=Lax/);
  const Cookie = set.split(';')[0];
  assert.strictEqual((await fetch(base + '/', { headers: { Cookie } })).status, 200);
  const me = await (await fetch(base + '/api/me', { headers: { Cookie } })).json();
  assert.deepStrictEqual([me.user.name, me.user.email, me.user.role], ['Administrator', 'admin', 'admin']);
  // a forged cookie is rejected
  assert.strictEqual((await fetch(base + '/api/me', { headers: { Cookie: Cookie.slice(0, -4) + 'AAAA' } })).status, 401);
  const out = await fetch(base + '/auth/logout', { headers: { Cookie }, redirect: 'manual' });
  assert.strictEqual(out.headers.get('location'), '/login?signedout=1');
  assert.match(out.headers.get('set-cookie'), /itcl_auth=; .*Max-Age=0/);
});

test('custom sections hold their own records and groups', async () => {
  const Cookie = (await login('admin', 'Corr3ct-Horse!')).headers.get('set-cookie').split(';')[0];
  const call = async (method, url, body) => {
    const r = await fetch(base + '/api/knowledge' + url, { method, headers: { Cookie, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };
  assert.strictEqual((await call('POST', '', { kind: 'section', title: '<b>Policies</b>' })).status, 400, 'no markup in section names');
  const sec = (await call('POST', '', { kind: 'section', title: 'Policies', summary: 'IT policy library' })).body;
  const kind = 's:' + sec.id;
  assert.strictEqual((await call('POST', '', { kind: 'group', section: kind, title: 'Access' })).status, 201);
  const rec = await call('POST', '', { kind, title: 'Password policy v3', summary: 'Approved 2025' });
  assert.strictEqual(rec.status, 201);
  assert.deepStrictEqual((await call('GET', '?kind=' + encodeURIComponent(kind))).body.map(x => x.title), ['Password policy v3']);
  assert.strictEqual((await call('POST', '', { kind: 's:not-a-uuid', title: 'x' })).status, 400);
});

test('too many wrong passwords are slowed down', async () => {
  const ip = { 'X-Forwarded-For': '203.0.113.9' };
  for (let i = 0; i < 8; i++) assert.strictEqual((await login('admin', 'nope' + i, ip)).status, 401);
  assert.strictEqual((await login('admin', 'Corr3ct-Horse!', ip)).status, 429);
});

test('controls: requirements and scripts documents', async () => {
  const Cookie = (await login('admin', 'Corr3ct-Horse!')).headers.get('set-cookie').split(';')[0];
  const call = async (method, url, body) => {
    const r = await fetch(base + '/api/docs/' + url, { method, headers: { Cookie, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };
  assert.deepStrictEqual((await call('GET', 'requirements')).body, { data: null });
  let r = await call('PUT', 'requirements', { systems: { 'Oracle EBS': [{ Domain: 'Access', Control: 'User review', Requirement: 'Provide the user list' }] } });
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(r.body.data.systems['Oracle EBS'][0], { 'S.No': 1, Area: 'ITGC', Application: 'Oracle EBS', Domain: 'Access', Control: 'User review', Requirement: 'Provide the user list' });
  assert.strictEqual((await call('PUT', 'requirements', { systems: { '<img src=x>': [] } })).status, 400);
  r = await call('PUT', 'scripts', { custom: [{ id: 'win-1', name: 'Windows', filename: 'collect.ps1', content: 'Get-LocalUser' }], overrides: { linux: { filename: 'linux.sh', content: 'echo hi' } } });
  assert.strictEqual(r.body.data.custom[0].name, 'Windows');
  assert.strictEqual((await call('PUT', 'nope', {})).status, 404);
  assert.strictEqual((await call('DELETE', 'scripts')).status, 204);
  assert.deepStrictEqual((await call('GET', 'scripts')).body, { data: null });
});
