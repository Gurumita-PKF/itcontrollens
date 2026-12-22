'use strict';
/* Role-based access: every API route, for every kind of person, on both storage backends. */
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../server/app');
const { loadSsoConfig, sign } = require('../server/sso');
const { loadLocalAuthConfig } = require('../server/local-auth');
const { createFileRepository } = require('../server/repos/file');
const { createPostgresRepository } = require('../server/repos/postgres');

const PASS = '12345', ADMIN = { username: 'admin', password: 'Corr3ct-Horse!' };
const OFF = loadSsoConfig({}, {});
const LOCAL = loadLocalAuthConfig({ ADMIN_PASSWORD: ADMIN.password, COMMON_PASSWORD: PASS });

async function serve(t, opts) {
  const app = createApp({ sso: OFF, local: LOCAL, initialAdmins: [], ...opts });
  const server = await new Promise(r => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  t.after(() => new Promise(r => { server.close(r); server.closeAllConnections(); }));
  const base = `http://127.0.0.1:${server.address().port}`;
  const signIn = (username, password = PASS) => fetch(base + '/auth/local/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password }) });
  const person = Cookie => {
    const call = async (method, url, body) => {
      const r = await fetch(base + '/api' + url, { method, headers: { Cookie, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
      const text = await r.text();
      return { status: r.status, body: text && /json/.test(r.headers.get('content-type') || '') ? JSON.parse(text) : text };
    };
    call.page = url => fetch(base + url, { headers: { Cookie }, redirect: 'manual' });
    return call;
  };
  const as = async (username, password) => {
    const r = await signIn(username, password);
    assert.strictEqual(r.status, 200, 'sign-in ' + username);
    return person(r.headers.get('set-cookie').split(';')[0]);
  };
  return { app, signIn, as, person };
}
const add = async (admin, email, settings) => assert.strictEqual((await admin('POST', '/users', { emails: [email], ...settings })).status, 201);

function fileRepo(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-access-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return createFileRepository(dir);
}
async function pgRepo(t) {
  const { PGlite } = await import('@electric-sql/pglite');
  const db = new PGlite();
  t.after(() => db.close());
  const pool = { async query(text, params = []) {
    if (!params.length && text.trim().split(';').filter(s => s.trim()).length > 1) { await db.exec(text); return { rows: [], rowCount: 0 }; }
    const r = await db.query(text, params);
    return { rows: r.rows, rowCount: r.affectedRows ?? r.rows.length };
  } };
  return { repo: createPostgresRepository({ pool }), age: id => db.query("UPDATE itcl_knowledge SET created_at = now() - interval '25 hours' WHERE id = $1", [id]) };
}

test('every route refuses people without the right access', async t => {
  const { app, as } = await serve(t, { repo: fileRepo(t) });
  const admin = await as(ADMIN.username, ADMIN.password);
  await add(admin, 'read@pkfindia.in', { repository: 'read' });
  await add(admin, 'contrib@pkfindia.in', { repository: 'contributor' });
  await add(admin, 'engine@pkf.co.in', { engine: true });
  await add(admin, 'gone@pkf.co.in', { repository: 'contributor', engine: true });
  const who = { read: await as('read@pkfindia.in'), contrib: await as('contrib@pkfindia.in'), engine: await as('Engine@PKF.co.in '), gone: await as('gone@pkf.co.in') };
  await admin('PUT', '/users/gone@pkf.co.in', { active: false });

  // Which routes each person may use. Anything not listed must answer 403.
  const READ = ['GET /preferences', 'GET /docs/:name', 'GET /observations', 'GET /observations/facets', 'GET /observations/stats', 'GET /observations/imports', 'POST /observations/duplicates', 'GET /knowledge/imports', 'GET /observations/:id/file', 'GET /observations/:id', 'GET /knowledge', 'GET /knowledge/:id', 'GET /knowledge/:id/file'];
  const allowed = {
    read: new Set(READ),
    contrib: new Set([...READ, 'POST /observations', 'POST /observations/import', 'DELETE /observations/imports/:batch', 'POST /knowledge/import', 'DELETE /knowledge/imports/:batch', 'PUT /observations/:id', 'PUT /observations/:id/file', 'DELETE /observations/:id/file', 'POST /knowledge', 'PUT /knowledge/:id']),
    engine: new Set(['GET /preferences', 'GET /assessments', 'GET /assessments/:id', 'POST /assessments', 'PUT /assessments/:id', 'DELETE /assessments/:id']),
    gone: new Set(),
  };
  const api = app._router.stack.find(l => l.handle.stack && l.regexp.test('/api') && l.regexp.test('/api/knowledge')).handle;
  const routes = api.stack.filter(l => l.route)
    .flatMap(l => Object.keys(l.route.methods).map(m => m.toUpperCase() + ' ' + l.route.path))
    .filter(r => !['GET /health', 'GET /config', 'GET /me'].includes(r));
  assert.ok(routes.length > 28, 'found the routes');
  for (const [name, call] of Object.entries(who)) {
    for (const route of routes) {
      const [method, p] = route.split(' ');
      const r = await call(method, p.replace(':name', 'lists').replace(/:\w+/, '00000000-0000-4000-8000-000000000000'), method === 'GET' ? undefined : {});
      if (allowed[name].has(route)) assert.notStrictEqual(r.status, 403, `${name} should reach ${route}`);
      else assert.strictEqual(r.status, 403, `${name} must not reach ${route}`);
    }
  }
  // pages
  const lands = async (call, url) => { const r = await call.page(url); return r.status === 302 ? r.headers.get('location') : r.status; };
  for (const [name, page, want] of [
    ['read', '/knowledge', 200], ['read', '/assessment', '/'], ['read', '/users', '/'], ['contrib', '/scripts-controls', '/'], ['contrib', '/collector/', 200],
    ['engine', '/assessment', 200], ['engine', '/knowledge', '/'], ['engine', '/KNOWLEDGE', '/'], ['gone', '/', 403]]) {
    assert.strictEqual(await lands(who[name], page), want, `${name} ${page}`);
  }
  assert.strictEqual(await lands(admin, '/users'), 200);
  assert.match(await (await who.gone.page('/')).text(), /gone@pkf\.co\.in/);
});

for (const kind of ['file', 'postgres']) {
  test(`${kind}: contributors edit their own records for 24 hours; engine users see their own assessments`, async t => {
    const pg = kind === 'postgres' ? await pgRepo(t) : null;
    const repo = pg ? pg.repo : fileRepo(t);
    const age = pg ? pg.age : async id => { (await repo.knowledge.get(id)).createdAt = new Date(Date.now() - 25 * 3600e3).toISOString(); };
    const { as } = await serve(t, { repo });
    const admin = await as(ADMIN.username, ADMIN.password);
    for (const e of ['a@pkfindia.in', 'aa@pkfindia.in']) await add(admin, e, { repository: 'contributor', engine: true });
    const a = await as('a@pkfindia.in'), aa = await as('aa@pkfindia.in');
    assert.strictEqual((await a('GET', '/me')).body.access.repository, 'contributor');

    const rec = (await a('POST', '/knowledge', { kind: 'case', title: 'Mine', batch: 'b1' })).body;
    assert.match(rec.createdBy, /<a@pkfindia\.in>$/);
    assert.ok(!rec.batch, 'cannot join an import batch');
    assert.strictEqual((await a('PUT', '/knowledge/' + rec.id, { kind: 'case', title: 'Mine 2' })).status, 200);
    assert.strictEqual((await aa('PUT', '/knowledge/' + rec.id, { kind: 'case', title: 'x' })).status, 403, 'someone else');
    assert.strictEqual((await a('DELETE', '/knowledge/' + rec.id)).status, 403, 'never delete');
    assert.strictEqual((await a('PUT', '/knowledge/' + rec.id, { kind: 'section', title: 'x' })).status, 403);
    assert.strictEqual((await a('POST', '/knowledge', { kind: 'section', title: 'x' })).status, 403);
    await age(rec.id);
    const late = await a('PUT', '/knowledge/' + rec.id, { kind: 'case', title: 'late' });
    assert.strictEqual(late.status, 403);
    assert.match(late.body.error, /24 hours/);
    assert.strictEqual((await admin('PUT', '/knowledge/' + rec.id, { kind: 'case', title: 'fixed' })).status, 200);

    const fw = (await a('POST', '/knowledge', { kind: 'framework', title: 'COBIT 2019', issuedBy: 'ISACA' })).body;
    const ctl = { kind: 'fwcontrol', frameworkId: fw.id, domain: 'Governance', requirement: 'Set objectives' };
    assert.strictEqual((await aa('POST', '/knowledge', ctl)).status, 201, 'a control under a colleague\'s framework');
    assert.strictEqual((await aa('PUT', '/knowledge/' + fw.id, { kind: 'framework', title: 'x', issuedBy: 'x' })).status, 403);
    assert.strictEqual((await a('PUT', '/docs/lists', { applicableTo: ['Banks'] })).status, 403, 'categories are for administrators');

    const o = (await a('POST', '/observations', { observation: 'Shared admin account' })).body;
    const file = { name: 'a.txt', type: 'text/plain', data: Buffer.from('hi').toString('base64') };
    assert.strictEqual((await a('PUT', `/observations/${o.id}/file`, file)).status, 200);
    assert.strictEqual((await aa('PUT', `/observations/${o.id}/file`, file)).status, 403);
    assert.strictEqual((await aa('DELETE', `/observations/${o.id}/file`)).status, 403);
    assert.strictEqual((await aa('PUT', '/observations/' + o.id, { observation: 'x' })).status, 403);
    assert.strictEqual((await a('PUT', '/observations/' + o.id, { observation: 'Shared admin account in SAP' })).status, 200);

    const save = async call => (await call('POST', '/assessments', { name: 'SRV', platform: 'unix', evidence: [{ name: 'p', content: 'root' }] })).body.id;
    const mine = await save(a), theirs = await save(aa);
    assert.deepStrictEqual((await a('GET', '/assessments')).body.map(x => x.id), [mine]);
    assert.deepStrictEqual((await aa('GET', '/assessments')).body.map(x => x.id), [theirs]);
    assert.strictEqual((await admin('GET', '/assessments')).body.length, 2);
    for (const [m, body] of [['GET'], ['PUT', { notes: 'x' }], ['DELETE']]) assert.strictEqual((await a(m, '/assessments/' + theirs, body)).status, 404, m);
    assert.strictEqual((await a('GET', '/assessments/' + mine)).status, 200);
  });

  test(`${kind}: Users & Access`, async t => {
    const repo = kind === 'postgres' ? (await pgRepo(t)).repo : fileRepo(t);
    const { signIn, as } = await serve(t, { repo });
    const admin = await as(ADMIN.username, ADMIN.password);
    assert.strictEqual((await signIn('new@pkfindia.in')).status, 403, 'not added yet');
    assert.strictEqual((await signIn('admin', PASS)).status, 401, 'the common password does not open the built-in admin account');
    const r = await admin('POST', '/users', { emails: ['New@pkfindia.in', 'new@pkfindia.in', 'x@gmail.com', 'nope', 'boss@pkf.co.in'], repository: 'read' });
    assert.deepStrictEqual([r.body.added.map(u => u.email), r.body.invalid], [['new@pkfindia.in', 'boss@pkf.co.in'], ['x@gmail.com', 'nope']]);
    assert.deepStrictEqual((await admin('POST', '/users', { emails: ['new@pkfindia.in'], engine: true })).body.existing, ['new@pkfindia.in']);
    assert.strictEqual((await admin('POST', '/users', { emails: ['z@pkf.co.in'] })).status, 400, 'no access chosen');
    assert.strictEqual((await admin('PUT', '/users/new@pkfindia.in', { repository: 'owner' })).status, 400);
    assert.strictEqual((await signIn('new@pkfindia.in', 'wrong')).status, 401);
    const person = await as('new@pkfindia.in');
    // a change applies to someone already signed in
    assert.strictEqual((await person('POST', '/knowledge', { kind: 'case', title: 'x' })).status, 403);
    await admin('PUT', '/users/new@pkfindia.in', { repository: 'contributor' });
    assert.strictEqual((await person('POST', '/knowledge', { kind: 'case', title: 'x' })).status, 201);
    // an administrator made by another administrator, who cannot remove their own access
    await admin('PUT', '/users/boss@pkf.co.in', { admin: true });
    const boss = await as('boss@pkf.co.in');
    assert.strictEqual((await boss('PUT', '/users/boss@pkf.co.in', { admin: false })).status, 400);
    assert.strictEqual((await boss('PUT', '/users/boss@pkf.co.in', { active: false })).status, 400);
    assert.strictEqual((await boss('DELETE', '/users/boss@pkf.co.in')).status, 400);
    assert.strictEqual((await boss('DELETE', '/users/new@pkfindia.in')).status, 204);
    assert.strictEqual((await person('GET', '/knowledge')).status, 403, 'removed people lose access at once');
    const users = (await admin('GET', '/users')).body.users;
    assert.deepStrictEqual(users.map(u => u.email), ['boss@pkf.co.in']);
    assert.ok(users[0].lastSignIn);
    assert.deepStrictEqual((await admin('GET', '/users/history')).body.map(h => h.change),
      ['Removed', 'Made administrator', 'Repository: Read only → Contributor', 'Added · Repository: Read only', 'Added · Repository: Read only']);
  });
}

for (const kind of ['file', 'postgres']) {
  test(`${kind}: administrators set the contributor rules`, async t => {
    const pg = kind === 'postgres' ? await pgRepo(t) : null;
    const repo = pg ? pg.repo : fileRepo(t);
    const age = pg ? pg.age : async id => { (await repo.knowledge.get(id)).createdAt = new Date(Date.now() - 25 * 3600e3).toISOString(); };
    const { as } = await serve(t, { repo });
    const admin = await as(ADMIN.username, ADMIN.password);
    await add(admin, 'c@pkfindia.in', { repository: 'contributor' });
    await add(admin, 'r@pkfindia.in', { repository: 'read' });
    const c = await as('c@pkfindia.in'), r = await as('r@pkfindia.in');
    const set = body => admin('PUT', '/users/rules', body);
    let r0;
    assert.deepStrictEqual((await admin('GET', '/users')).body.rules, { editHours: 24, deleteOwn: false });
    assert.strictEqual((await c('PUT', '/users/rules', { editHours: -1, deleteOwn: true })).status, 403);
    assert.strictEqual((await c('PUT', '/docs/contributor-rules', { editHours: -1 })).status, 403);
    assert.strictEqual((await admin('PUT', '/docs/contributor-rules', {})).status, 404);
    for (const bad of [{ editHours: 5, deleteOwn: true }, { editHours: 24 }, {}]) assert.strictEqual((await set(bad)).status, 400);
    assert.strictEqual((await c('POST', '/knowledge/import', {})).status, 400, 'contributors can import (an empty import is invalid)');

    const make = async call => (await call('POST', '/knowledge', { kind: 'case', title: 'T' + Math.random() })).body.id;
    const edit = async id => (await c('PUT', '/knowledge/' + id, { kind: 'case', title: 'edited' })).status;
    const mine = await make(c), old = await make(c), theirs = await make(admin);
    await age(old);
    assert.strictEqual(await edit(old), 403, '24 hours by default');
    r0 = await set({ editHours: 48, deleteOwn: false, importExcel: true }); // the old switch is ignored
    assert.deepStrictEqual([r0.status, r0.body], [200, { editHours: 48, deleteOwn: false }]);
    assert.strictEqual(await edit(old), 200, '48 hours');
    assert.strictEqual((await r('PUT', '/knowledge/' + mine, { kind: 'case', title: 'x' })).status, 403, 'readers never edit');
    assert.strictEqual((await c('DELETE', '/knowledge/' + mine)).status, 403);

    await set({ editHours: 24, deleteOwn: true });
    assert.strictEqual((await c('DELETE', '/knowledge/' + old)).status, 403, 'too old');
    assert.strictEqual((await c('DELETE', '/knowledge/' + theirs)).status, 403, 'someone else');
    assert.strictEqual((await c('DELETE', '/knowledge/' + mine)).status, 204);
    const section = (await admin('POST', '/knowledge', { kind: 'section', title: 'Policies' })).body.id;
    assert.strictEqual((await c('DELETE', '/knowledge/' + section)).status, 403);
    const o = (await c('POST', '/observations', { observation: 'mine' })).body.id, o2 = (await admin('POST', '/observations', { observation: 'admin' })).body.id;
    assert.strictEqual((await c('DELETE', '/observations/' + o2)).status, 403);
    assert.strictEqual((await c('DELETE', '/observations/' + o)).status, 204);

    // one person's own rules replace the common ones, for that person only
    await add(admin, 'd@pkfindia.in', { repository: 'contributor' });
    const d = await as('d@pkfindia.in');
    const own = rules => admin('PUT', '/users/c@pkfindia.in', { rules });
    assert.strictEqual((await own({ editHours: 5 })).status, 400);
    assert.deepStrictEqual((await own({ editHours: 168, deleteOwn: false })).body.rules, { editHours: 168, deleteOwn: false });
    assert.strictEqual(await edit(old), 200, 'own 7 days');
    assert.strictEqual((await c('DELETE', '/knowledge/' + old)).status, 403);
    assert.strictEqual(await (async () => { const x = await make(d); await age(x); return (await d('PUT', '/knowledge/' + x, { kind: 'case', title: 'x' })).status; })(), 403, 'others keep the common rules');
    assert.strictEqual((await d('DELETE', '/knowledge/' + await make(d))).status, 204);
    await admin('PUT', '/users/c@pkfindia.in', { repository: 'read' });
    assert.strictEqual(await edit(old), 403, 'own rules only count for contributors');
    await admin('PUT', '/users/c@pkfindia.in', { repository: 'contributor' });
    assert.strictEqual((await own(null)).body.rules, null);
    assert.strictEqual(await edit(old), 403, 'back to the common rules');
    assert.strictEqual((await admin('GET', '/users/history')).body[0].change, 'Back to the common contributor rules');

    await set({ editHours: 0, deleteOwn: true });
    const fresh = await make(c);
    assert.strictEqual(await edit(fresh), 403, 'editing switched off');
    assert.strictEqual((await c('DELETE', '/knowledge/' + fresh)).status, 403);
    await set({ editHours: -1, deleteOwn: false });
    assert.strictEqual(await edit(old), 200, 'no time limit');
    assert.strictEqual((await admin('GET', '/users/history')).body[0].change, 'Edit own records: not at all → no time limit; Delete own records: off');
  });
}

test('the same email keeps its access with Microsoft sign-in, and the password stops working', async t => {
  const repo = fileRepo(t);
  const first = await serve(t, { repo });
  await add(await first.as(ADMIN.username, ADMIN.password), 'read@pkfindia.in', { repository: 'read' });
  const sso = loadSsoConfig({}, { clientId: 'cid', clientSecret: 'secret' });
  const { signIn, person } = await serve(t, { repo, sso, initialAdmins: ['Head@pkfindia.in'] });
  assert.strictEqual((await signIn('read@pkfindia.in')).status, 404);
  const ms = email => person('itcl_session=' + sign({ oid: 'o', tid: 't', name: 'N', email, exp: Math.floor(Date.now() / 1000) + 600 }, sso.sessionKey));
  assert.strictEqual((await ms('read@pkfindia.in')('GET', '/knowledge')).status, 200);
  assert.strictEqual((await ms('read@pkfindia.in')('GET', '/assessments')).status, 403);
  assert.strictEqual((await ms('stranger@pkfindia.in')('GET', '/knowledge')).status, 403, 'a PKF account alone gives no access');
  assert.strictEqual((await ms('stranger@pkfindia.in').page('/')).status, 403);
  assert.strictEqual((await ms('head@pkfindia.in')('GET', '/users')).status, 200, 'INITIAL_ADMINS');
});

test('without COMMON_PASSWORD only the admin account signs in, and earlier sessions end', async t => {
  const repo = fileRepo(t);
  const on = await serve(t, { repo });
  await add(await on.as(ADMIN.username, ADMIN.password), 'read@pkfindia.in', { repository: 'read' });
  const cookie = (await on.signIn('read@pkfindia.in')).headers.get('set-cookie').split(';')[0];
  const off = await serve(t, { repo, local: loadLocalAuthConfig({ ADMIN_PASSWORD: ADMIN.password }) });
  assert.strictEqual((await off.person(cookie)('GET', '/knowledge')).status, 401);
  assert.strictEqual((await off.signIn('read@pkfindia.in')).status, 401);
  assert.strictEqual((await off.signIn('read@pkfindia.in', '')).status, 401);
});
