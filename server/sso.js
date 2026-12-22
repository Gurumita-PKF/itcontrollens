'use strict';
/*
 * Microsoft Entra ID single sign-on (OpenID Connect, authorization code + PKCE, confidential client).
 *
 * The browser never sees Microsoft tokens: Microsoft redirects back to /auth/callback, the server
 * exchanges the code, verifies the ID token (signature, audience, issuer, nonce, expiry), enforces
 * the allowed tenants AND email domains, then issues its own signed, HTTP-only session cookie.
 *
 * Environment:
 *   ENTRA_CLIENT_ID          Application (client) ID of the "IT ControlLens" app registration   (required)
 *   ENTRA_CLIENT_SECRET      Client secret value of that app registration                       (required)
 *   ENTRA_ALLOWED_TENANTS    Comma-separated tenant IDs (default: the two PKF tenants below)
 *   ALLOWED_EMAIL_DOMAINS    Comma-separated email domains (default: pkf.co.in,pkfindia.in)
 *   ENTRA_REDIRECT_URI       Optional; defaults to <this site>/auth/callback
 *   SESSION_SECRET           Optional; by default the cookie key is derived from the client secret
 *   SESSION_HOURS            Optional; default 8
 */
const crypto = require('crypto');
const jose = require('jose');

/** The two PKF directories (looked up from Microsoft's public discovery endpoint). */
const PKF_TENANTS = {
  'accf4f9d-3eb8-4ecb-9225-309f325fff53': 'PKF Sridhar & Santhanam LLP', // pkfindia.in
  'f8eb5472-d9d2-4219-b873-00ddd6f97fa6': 'PKF Consulting Services LLP', // pkf.co.in
};
const DEFAULT_DOMAINS = ['pkf.co.in', 'pkfindia.in'];

const SESSION_COOKIE = 'itcl_session';
const TXN_COOKIE = 'itcl_oidc';
const GUEST_COOKIE = 'itcl_guest';

const b64u = buf => Buffer.from(buf).toString('base64url');
const list = v => String(v || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

/** Cookie signing key: SESSION_SECRET, or derived from the client secret. */
function deriveSessionKey({ sessionSecret, clientSecret }) {
  if (sessionSecret) return Buffer.from(sessionSecret, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', Buffer.from(clientSecret, 'utf8'), Buffer.from('itcl-session-v1'), Buffer.from('cookie'), 32));
}

function loadSsoConfig(env = process.env, overrides = {}) {
  const clientId = overrides.clientId ?? env.ENTRA_CLIENT_ID ?? '';
  const clientSecret = overrides.clientSecret ?? env.ENTRA_CLIENT_SECRET ?? '';
  const enabled = Boolean(clientId && clientSecret);
  const tenants = overrides.allowedTenants ?? (list(env.ENTRA_ALLOWED_TENANTS).length ? list(env.ENTRA_ALLOWED_TENANTS) : Object.keys(PKF_TENANTS));
  const domains = overrides.allowedDomains ?? (list(env.ALLOWED_EMAIL_DOMAINS).length ? list(env.ALLOWED_EMAIL_DOMAINS) : DEFAULT_DOMAINS);
  return {
    enabled,
    clientId,
    clientSecret,
    allowedTenants: new Set(tenants.map(t => t.toLowerCase())),
    allowedDomains: new Set(domains.map(d => d.toLowerCase())),
    tenantNames: { ...PKF_TENANTS, ...(overrides.tenantNames || {}) },
    authorityBase: overrides.authorityBase || 'https://login.microsoftonline.com', // tests point this at a fake
    issuerBase: overrides.issuerBase || 'https://login.microsoftonline.com',
    redirectUri: overrides.redirectUri ?? env.ENTRA_REDIRECT_URI ?? '',
    sessionHours: Number(overrides.sessionHours ?? env.SESSION_HOURS ?? 8) || 8,
    sessionKey: enabled ? deriveSessionKey({ sessionSecret: overrides.sessionSecret ?? env.SESSION_SECRET, clientSecret }) : null,
  };
}

// ---------- signed cookies ----------
function sign(payload, key) {
  const body = 'v1.' + b64u(JSON.stringify(payload));
  return body + '.' + b64u(crypto.createHmac('sha256', key).update(body).digest());
}
function verify(token, key) {
  if (!token || !key) return null;
  const parts = String(token).split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const body = parts[0] + '.' + parts[1];
  const expected = crypto.createHmac('sha256', key).update(body).digest();
  let given;
  try { given = Buffer.from(parts[2], 'base64url'); } catch { return null; }
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  let payload;
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch { return null; }
  if (!payload || typeof payload.exp !== 'number' || payload.exp * 1000 < Date.now()) return null;
  return payload;
}

function parseCookies(header) {
  const out = {};
  String(header || '').split(';').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

function cookie(name, value, { maxAge, path = '/', secure }) {
  return [
    `${name}=${encodeURIComponent(value)}`, `Path=${path}`, 'HttpOnly', 'SameSite=Lax',
    maxAge === 0 ? 'Max-Age=0' : `Max-Age=${maxAge}`, secure ? 'Secure' : '',
  ].filter(Boolean).join('; ');
}

function safeReturnTo(v) {
  const s = String(v || '/');
  return s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/\\') && !/[\r\n]/.test(s) ? s : '/';
}

/** Reads and verifies the session cookie. Returns the user or null. */
function getUser(req, sso) {
  if (!sso || !sso.enabled) return null;
  return verify(parseCookies(req.headers.cookie)[SESSION_COOKIE], sso.sessionKey);
}

// ---------- routes ----------
/** @param {(user: object) => Promise} [onSignIn] called after a successful sign-in (records it) */
function createSsoRouter(express, sso, onSignIn = null) {
  const router = express.Router();
  const jwks = sso.enabled ? jose.createRemoteJWKSet(new URL(`${sso.authorityBase}/common/discovery/v2.0/keys`)) : null;
  const isSecure = req => req.secure || req.get('x-forwarded-proto') === 'https';
  const redirectUri = req => sso.redirectUri || `${isSecure(req) ? 'https' : 'http'}://${req.get('host')}/auth/callback`;
  const fail = (res, code, extra = {}) => {
    const q = new URLSearchParams({ error: code, ...extra });
    res.redirect(302, '/login?' + q);
  };

  router.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

  router.get('/login', (req, res) => {
    if (!sso.enabled) return fail(res, 'not_configured');
    const state = b64u(crypto.randomBytes(24));
    const nonce = b64u(crypto.randomBytes(24));
    const verifier = b64u(crypto.randomBytes(48));
    const challenge = b64u(crypto.createHash('sha256').update(verifier).digest());
    const txn = sign({ state, nonce, verifier, returnTo: safeReturnTo(req.query.returnTo), exp: Math.floor(Date.now() / 1000) + 600 }, sso.sessionKey);
    res.append('Set-Cookie', cookie(TXN_COOKIE, txn, { maxAge: 600, path: '/auth', secure: isSecure(req) }));
    const params = new URLSearchParams({
      client_id: sso.clientId,
      response_type: 'code',
      redirect_uri: redirectUri(req),
      response_mode: 'query',
      scope: 'openid profile email',
      state, nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });
    if (req.query.login_hint) params.set('login_hint', String(req.query.login_hint).slice(0, 200));
    res.redirect(302, `${sso.authorityBase}/organizations/oauth2/v2.0/authorize?${params}`);
  });

  router.get('/callback', async (req, res) => {
    if (!sso.enabled) return fail(res, 'not_configured');
    const txn = verify(parseCookies(req.headers.cookie)[TXN_COOKIE], sso.sessionKey);
    res.append('Set-Cookie', cookie(TXN_COOKIE, '', { maxAge: 0, path: '/auth', secure: isSecure(req) }));
    if (req.query.error) {
      const desc = String(req.query.error_description || '');
      const consent = /AADSTS(65001|90094|90095|650056)|consent|admin approval/i.test(desc);
      return fail(res, consent ? 'consent' : 'microsoft', { detail: desc.split(/\r?\n/)[0].slice(0, 200) });
    }
    if (!txn || !req.query.state || req.query.state !== txn.state || !req.query.code) return fail(res, 'expired');
    try {
      const tokenRes = await fetch(`${sso.authorityBase}/organizations/oauth2/v2.0/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: sso.clientId,
          client_secret: sso.clientSecret,
          grant_type: 'authorization_code',
          code: String(req.query.code),
          redirect_uri: redirectUri(req),
          code_verifier: txn.verifier,
          scope: 'openid profile email',
        }),
      });
      const tokens = await tokenRes.json().catch(() => ({}));
      if (!tokenRes.ok || !tokens.id_token) {
        console.error('Entra token exchange failed', tokenRes.status, tokens.error, (tokens.error_description || '').split('\n')[0]);
        return fail(res, 'failed');
      }
      const { payload } = await jose.jwtVerify(tokens.id_token, jwks, { audience: sso.clientId, clockTolerance: 120 });
      const tid = String(payload.tid || '').toLowerCase();
      if (payload.nonce !== txn.nonce) return fail(res, 'failed');
      if (payload.iss !== `${sso.issuerBase}/${tid}/v2.0`) return fail(res, 'failed');
      const username = String(payload.preferred_username || payload.email || payload.upn || '').toLowerCase();
      if (!sso.allowedTenants.has(tid)) return fail(res, 'tenant', { account: username });
      const domain = username.includes('@') ? username.split('@').pop() : '';
      if (!sso.allowedDomains.has(domain)) return fail(res, 'domain', { account: username });

      const now = Math.floor(Date.now() / 1000);
      const session = {
        oid: payload.oid || payload.sub,
        tid,
        name: String(payload.name || username).replace(/[<>]/g, ' ').trim().slice(0, 120),
        email: username,
        org: sso.tenantNames[tid] || '',
        iat: now,
        exp: now + Math.round(sso.sessionHours * 3600),
      };
      res.append('Set-Cookie', cookie(SESSION_COOKIE, sign(session, sso.sessionKey), { maxAge: Math.round(sso.sessionHours * 3600), secure: isSecure(req) }));
      if (onSignIn) await onSignIn(session).catch(e => console.error('Could not record the sign-in:', e.message));
      res.redirect(302, txn.returnTo || '/');
    } catch (e) {
      console.error('Entra sign-in failed:', e.code || '', e.message);
      fail(res, 'failed');
    }
  });

  // Before Microsoft sign-in is activated, the login page offers "Continue without sign-in".
  router.get('/guest', (req, res) => {
    if (sso.enabled) return res.redirect(302, '/login');
    res.append('Set-Cookie', cookie(GUEST_COOKIE, '1', { maxAge: 12 * 3600, secure: isSecure(req) }));
    res.redirect(302, safeReturnTo(req.query.returnTo));
  });

  router.get('/logout', (req, res) => {
    res.append('Set-Cookie', cookie(SESSION_COOKIE, '', { maxAge: 0, secure: isSecure(req) }));
    res.append('Set-Cookie', cookie('itcl_auth', '', { maxAge: 0, secure: isSecure(req) })); // username / password session
    res.redirect(302, '/login?signedout=1');
  });

  return router;
}

/** Paths reachable without a session (the sign-in page and what it needs). */
function isPublicPath(p) {
  return p === '/login' || p === '/signin.html' || p === '/favicon.svg' || p === '/favicon.ico' || p === '/js/signin.js' || p === '/pkf-logo.png'
    || p.startsWith('/auth/') || p.startsWith('/css/') || p.startsWith('/api/');
}

/** Sign-in gate for pages. On Vercel, "/" is routed to the function so the app page always passes through it. */
function createSiteGate(sso) {
  return (req, res, next) => {
    if (isPublicPath(req.path)) return next();
    const wantsPage = req.method === 'GET' && (req.path === '/' || /\.html?$/.test(req.path) || !/\.[a-z0-9]+$/i.test(req.path));
    if (!sso.enabled) {
      // Not activated yet: the login page opens first; "Continue without sign-in" sets the guest cookie.
      if (!wantsPage || parseCookies(req.headers.cookie)[GUEST_COOKIE]) return next();
      return res.redirect(302, '/login?' + new URLSearchParams({ returnTo: req.originalUrl }));
    }
    if (getUser(req, sso)) return next();
    if (wantsPage) return res.redirect(302, '/login?' + new URLSearchParams({ returnTo: req.originalUrl }));
    res.status(401).type('text/plain').send('Sign in required');
  };
}

module.exports = {
  loadSsoConfig, createSsoRouter, createSiteGate, getUser, isPublicPath,
  sign, verify, deriveSessionKey, parseCookies, safeReturnTo, PKF_TENANTS, SESSION_COOKIE,
};
