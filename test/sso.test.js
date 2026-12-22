'use strict';
/*
 * End-to-end tests of Microsoft Entra ID sign-in against a fake Microsoft identity platform:
 * a local server with its own RSA signing keys that publishes JWKS and issues real signed ID tokens,
 * and enforces PKCE like Entra does. Covers the allowed tenants/domains and the attacks around them.
 */
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const jose = require('jose');
const { createApp } = require('../server/app');
const { loadSsoConfig, sign } = require('../server/sso');
const { createFileRepository } = require('../server/repos/file');

const SRIDHAR = 'accf4f9d-3eb8-4ecb-9225-309f325fff53'; // pkfindia.in
const CONSULTING = 'f8eb5472-d9d2-4219-b873-00ddd6f97fa6'; // pkf.co.in
const OTHER = '11111111-2222-3333-4444-555555555555';
const CLIENT_ID = '9a1c2b3d-0000-4000-8000-00000000c1d0';

let idp, idpBase, key, otherKey, app, server, base, dataDir, sso;
const issued = new Map(); // code -> { claims, challenge, signWith, aud, iss }

before(async () => {
  key = await jose.generateKeyPair('RS256');
  otherKey = await jose.generateKeyPair('RS256');
  const jwk = { ...(await jose.exportJWK(key.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };

  idp = http.createServer(async (req, res) => {
    if (req.url.startsWith('/common/discovery/v2.0/keys')) {
      res.setHeader('Content-Type', 'application/json');
      return res.end(JSON.stringify({ keys: [jwk] }));
    }
    if (req.method === 'POST' && req.url === '/organizations/oauth2/v2.0/token') {
      let body = '';
      for await (const c of req) body += c;
      const f = new URLSearchParams(body);
      const grant = issued.get(f.get('code'));
      const fail = (status, error) => { res.statusCode = status; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ error })); };
      if (!grant || f.get('client_id') !== CLIENT_ID || f.get('client_secret') !== 'shh') return fail(400, 'invalid_grant');
      const challenge = crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url');
      if (challenge !== grant.challenge) return fail(400, 'invalid_grant'); // PKCE
      const now = Math.floor(Date.now() / 1000);
      const claims = { aud: grant.aud || CLIENT_ID, iss: grant.iss || `${idpBase}/${grant.claims.tid}/v2.0`, iat: now, nbf: now, exp: now + 3600, ...grant.claims };
      const id_token = await new jose.SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).sign((grant.signWith || key).privateKey);
      res.setHeader('Content-Type', 'application/json');
      return res.end(JSON.stringify({ id_token, token_type: 'Bearer' }));
    }
    res.statusCode = 404; res.end();
  });
  await new Promise(r => idp.listen(0, '127.0.0.1', r));
  idpBase = `http://127.0.0.1:${idp.address().port}`;

  sso = loadSsoConfig({}, { clientId: CLIENT_ID, clientSecret: 'shh', authorityBase: idpBase, issuerBase: idpBase });
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'itcl-sso-'));
  app = createApp({ sso, repo: createFileRepository(dataDir), serverless: true, initialAdmins: ['asha.rao@pkfindia.in', 'ravi@pkf.co.in', 'asha@pkfindia.in'] });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); idp.close(); fs.rmSync(dataDir, { recursive: true, force: true }); });

const cookiesFrom = res => (res.headers.getSetCookie ? res.headers.getSetCookie() : []).map(c => c.split(';')[0]);
const get = (url, cookie) => fetch(base + url, { redirect: 'manual', headers: cookie ? { Cookie: cookie } : {} });

/** Runs the browser side of the flow; `claims` is what "Microsoft" puts in the ID token. */
async function signIn(claims, { returnTo = '/', tamperState = false, dropTxn = false, nonce, aud, iss, signWith } = {}) {
  const login = await get('/auth/login?returnTo=' + encodeURIComponent(returnTo));
  assert.strictEqual(login.status, 302);
  const authorize = new URL(login.headers.get('location'));
  assert.strictEqual(authorize.origin + authorize.pathname, `${idpBase}/organizations/oauth2/v2.0/authorize`);
  const p = authorize.searchParams;
  assert.strictEqual(p.get('client_id'), CLIENT_ID);
  assert.strictEqual(p.get('code_challenge_method'), 'S256');
  assert.match(p.get('scope'), /openid/);
  const txn = cookiesFrom(login).find(c => c.startsWith('itcl_oidc='));
  const code = crypto.randomBytes(8).toString('hex');
  issued.set(code, { claims: { nonce: nonce ?? p.get('nonce'), ...claims }, challenge: p.get('code_challenge'), aud, iss, signWith });
  const state = tamperState ? 'forged' : p.get('state');
  const cb = await get(`/auth/callback?code=${code}&state=${encodeURIComponent(state)}`, dropTxn ? '' : txn);
  const session = cookiesFrom(cb).find(c => c.startsWith('itcl_session=') && c.length > 'itcl_session='.length);
  return { status: cb.status, location: cb.headers.get('location'), session };
}

const user = (email, tid, extra = {}) => ({ tid, oid: crypto.randomUUID(), sub: 'x', name: 'Test User', preferred_username: email, ...extra });

test('pkfindia.in account signs in and gets a working session', async () => {
  const r = await signIn(user('asha.rao@pkfindia.in', SRIDHAR, { name: 'Asha Rao' }), { returnTo: '/?tab=findings' });
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/?tab=findings');
  assert.ok(r.session, 'session cookie issued');

  const me = await (await get('/api/me', r.session)).json();
  assert.deepStrictEqual(me.user, { name: 'Asha Rao', email: 'asha.rao@pkfindia.in', org: 'PKF Sridhar & Santhanam LLP' });

  const res = await fetch(base + '/api/assessments', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: r.session },
    body: JSON.stringify({ name: 'SRV-1', platform: 'unix', evidence: [{ name: 'passwd', content: 'root:x:0:0' }] }),
  });
  assert.strictEqual(res.status, 201);
  assert.strictEqual((await res.json()).createdBy, 'Asha Rao <asha.rao@pkfindia.in>');
  assert.strictEqual((await get('/', r.session)).status, 200, 'app shell served when signed in');
  const cfg = await (await get('/api/config')).json();
  assert.strictEqual(cfg.ssoEnabled, true);
  assert.strictEqual(cfg.savingEnabled, true);
});

test('pkf.co.in account (second tenant) signs in', async () => {
  const r = await signIn(user('ravi@PKF.co.in', CONSULTING));
  assert.strictEqual(r.status, 302);
  assert.ok(r.session);
  assert.strictEqual((await (await get('/api/me', r.session)).json()).user.org, 'PKF Consulting Services LLP');
});

test('other domains are refused, even inside a PKF tenant (guests)', async () => {
  for (const email of ['someone@gmail.com', 'x@pkf.com', 'y@sub.pkf.co.in', 'z@pkf.co.in.evil.com', 'nodomain']) {
    const r = await signIn(user(email, SRIDHAR));
    assert.strictEqual(r.session, undefined, email);
    assert.match(r.location, /^\/login\?error=domain/, email);
  }
});

test('a PKF domain from any other tenant is refused', async () => {
  const r = await signIn(user('ceo@pkf.co.in', OTHER));
  assert.strictEqual(r.session, undefined);
  assert.match(r.location, /error=tenant/);
});

test('forged or replayed sign-ins are refused', async () => {
  const good = user('asha@pkfindia.in', SRIDHAR);
  const cases = {
    'wrong nonce': { nonce: 'replayed' },
    'wrong audience': { aud: 'some-other-app' },
    'wrong issuer': { iss: 'https://evil.example/' + SRIDHAR + '/v2.0' },
    'signed by unknown key': { signWith: otherKey },
  };
  for (const [name, opts] of Object.entries(cases)) {
    const r = await signIn(good, opts);
    assert.strictEqual(r.session, undefined, name);
    assert.match(r.location, /error=failed/, name);
  }
  assert.match((await signIn(good, { tamperState: true })).location, /error=expired/, 'state mismatch (CSRF)');
  assert.match((await signIn(good, { dropTxn: true })).location, /error=expired/, 'missing transaction cookie');
});

test('Microsoft errors are explained (admin consent)', async () => {
  const r = await get('/auth/callback?error=access_denied&error_description=' + encodeURIComponent('AADSTS90094: Admin approval required'));
  assert.match(r.headers.get('location'), /error=consent/);
});

test('returnTo cannot redirect off-site', async () => {
  for (const evil of ['//evil.com', 'https://evil.com', '/\\evil.com']) {
    const r = await signIn(user('asha@pkfindia.in', SRIDHAR), { returnTo: evil });
    assert.strictEqual(r.location, '/', evil);
  }
});

test('whole site requires sign-in; sign-in page stays public', async () => {
  const page = await get('/');
  assert.strictEqual(page.status, 302);
  assert.match(page.headers.get('location'), /^\/login\?returnTo=%2F/);
  assert.strictEqual((await get('/js/app/01-core-unix-windows.js')).status, 401);
  assert.strictEqual((await get('/signin.html')).status, 200);
  assert.strictEqual((await get('/login')).status, 200);
  assert.strictEqual((await get('/auth/guest')).headers.get('location'), '/login', 'no guest access once SSO is on');
  assert.strictEqual((await get('/js/signin.js')).status, 200);
  assert.strictEqual((await get('/css/glass.css')).status, 200);
  const api = await get('/api/assessments');
  assert.strictEqual(api.status, 401);
  assert.strictEqual((await api.json()).code, 'AUTH_REQUIRED');
});

test('tampered and expired sessions are rejected; sign-out clears the cookie', async () => {
  const { session } = await signIn(user('asha@pkfindia.in', SRIDHAR));
  const [name, value] = session.split('=');
  const parts = decodeURIComponent(value).split('.');
  const forgedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(parts[1], 'base64url')), email: 'boss@pkfindia.in' })).toString('base64url');
  assert.strictEqual((await get('/api/me', `${name}=${parts[0]}.${forgedPayload}.${parts[2]}`)).status, 401);
  const expired = sign({ oid: 'o', tid: SRIDHAR, name: 'Old', email: 'old@pkfindia.in', exp: Math.floor(Date.now() / 1000) - 5 }, sso.sessionKey);
  assert.strictEqual((await get('/api/me', 'itcl_session=' + expired)).status, 401);
  const out = await get('/auth/logout', session);
  assert.strictEqual(out.status, 302);
  assert.match(out.headers.get('location'), /signedout=1/);
  assert.ok(out.headers.get('set-cookie').includes('itcl_session=;') && /Max-Age=0/.test(out.headers.get('set-cookie')));
});

test('session cookie is HttpOnly + SameSite=Lax and lasts 8 hours', async () => {
  const login = await get('/auth/login');
  const code = crypto.randomBytes(8).toString('hex');
  const p = new URL(login.headers.get('location')).searchParams;
  issued.set(code, { claims: { nonce: p.get('nonce'), ...user('asha@pkfindia.in', SRIDHAR) }, challenge: p.get('code_challenge') });
  const cb = await get(`/auth/callback?code=${code}&state=${p.get('state')}`, cookiesFrom(login).find(c => c.startsWith('itcl_oidc=')));
  const setCookie = cb.headers.getSetCookie().find(c => c.startsWith('itcl_session=v1.'));
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Lax/);
  assert.match(setCookie, /Max-Age=28800/);
});

test('defaults: only the two PKF tenants and domains', () => {
  const cfg = loadSsoConfig({ ENTRA_CLIENT_ID: 'a', ENTRA_CLIENT_SECRET: 'b' });
  assert.deepStrictEqual([...cfg.allowedTenants].sort(), [CONSULTING, SRIDHAR].sort());
  assert.deepStrictEqual([...cfg.allowedDomains].sort(), ['pkf.co.in', 'pkfindia.in']);
  assert.strictEqual(loadSsoConfig({}).enabled, false);
});
