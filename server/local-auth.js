'use strict';
/*
 * Username / password sign-in (used while Microsoft sign-in is off).
 *
 *  ADMIN_PASSWORD   turns sign-in on; the admin account's password
 *  ADMIN_USERNAME   admin user name (default "admin")
 *  COMMON_PASSWORD  one password for everyone added on the Users & Access page, who sign in with their PKF
 *                   email ID. A stopgap until Microsoft sign-in: remove it and only the admin account can sign in.
 *  SESSION_SECRET   key for signing session cookies (falls back to one derived from ADMIN_PASSWORD)
 *
 * Sessions are HMAC-signed, HTTP-only cookies (same format as server/sso.js). They only say who the person is;
 * what they may do is looked up on every request (server/access.js). All of this is off once SSO is configured.
 */
const crypto = require('crypto');
const { sign, verify, parseCookies, safeReturnTo } = require('./sso');

const COOKIE = 'itcl_auth';
const ORG = 'PKF Sridhar & Santhanam LLP';

function loadLocalAuthConfig(env = process.env, overrides = {}) {
  const c = {
    adminUsername: String(env.ADMIN_USERNAME || 'admin').trim().toLowerCase(),
    adminPassword: env.ADMIN_PASSWORD || '',
    commonPassword: env.COMMON_PASSWORD || '',
    sessionSecret: env.SESSION_SECRET || '',
    sessionHours: 10,
    ...overrides,
  };
  c.enabled = Boolean(c.adminPassword);
  const seed = c.sessionSecret || (c.enabled ? 'admin:' + c.adminPassword : '');
  c.sessionKey = seed ? crypto.createHash('sha256').update('itcl-local-session:' + seed).digest() : null;
  return c;
}

/** Constant-time comparison of two strings of any length. */
function sameText(a, b) {
  const k = crypto.randomBytes(32);
  const ha = crypto.createHmac('sha256', k).update(String(a)).digest();
  const hb = crypto.createHmac('sha256', k).update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function getLocalUser(req, cfg) {
  if (!cfg || !cfg.enabled) return null;
  const s = verify(parseCookies(req.headers.cookie)[COOKIE], cfg.sessionKey);
  if (!s) return null;
  if (s.role === 'admin') return { name: s.name, email: s.sub, role: 'admin', org: ORG };
  return cfg.commonPassword ? { name: s.name, email: s.sub, org: ORG } : null; // common password switched off: sessions end
}

const isSecure = req => req.secure || req.headers['x-forwarded-proto'] === 'https';
const cookie = (value, maxAge, secure) => [`${COOKIE}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`, secure ? 'Secure' : ''].filter(Boolean).join('; ');

/** "asha.rao@pkfindia.in" -> "Asha Rao", used until a name is entered. */
const nameFromEmail = e => e.split('@')[0].split(/[._-]+/).filter(Boolean).map(s => s[0].toUpperCase() + s.slice(1)).join(' ');

/** @param {object} [people] { find(email), signedIn(email) } from the Users & Access list */
function createLocalAuthRouter(express, cfg, people = null) {
  const router = express.Router();
  // Slow down password guessing: 8 failed attempts per address per 15 minutes.
  const fails = new Map();
  const WINDOW = 15 * 60 * 1000, LIMIT = 8;

  router.post('/login', express.json({ limit: '4kb' }), async (req, res) => { try {
    if (!cfg.enabled) return res.status(404).json({ error: 'Sign-in is not enabled.' });
    if (!req.is('application/json')) return res.status(415).json({ error: 'Content-Type must be application/json.' });
    const ip = req.ip || 'unknown';
    const now = Date.now();
    const f = fails.get(ip);
    if (f && f.until > now && f.count >= LIMIT) {
      return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
    }
    const username = String((req.body && req.body.username) || '').trim().toLowerCase().slice(0, 120);
    const password = String((req.body && req.body.password) || '').slice(0, 200);
    const ok = sameText(username, cfg.adminUsername) & sameText(password, cfg.adminPassword); // no short-circuit
    let person = null, refused = null;
    if (!ok && cfg.commonPassword && sameText(password, cfg.commonPassword) && username.includes('@')) {
      const u = people ? await people.find(username) : null;
      if (u && u.active) person = u;
      else refused = u ? 'Your access is turned off. Ask an administrator to turn it on.' : 'This email ID has not been given access yet. Ask an administrator to add it.';
    }
    if (!ok && !person) {
      const e = f && f.until > now ? f : { count: 0, until: now + WINDOW };
      e.count++;
      fails.set(ip, e);
      await new Promise(r => setTimeout(r, 400));
      return refused ? res.status(403).json({ error: refused, code: 'NO_ACCESS' }) : res.status(401).json({ error: 'Incorrect email ID or password.' });
    }
    fails.delete(ip);
    const exp = Math.floor(now / 1000) + cfg.sessionHours * 3600;
    const session = person ? { sub: person.email, name: person.name || nameFromEmail(person.email), role: 'user', exp } : { sub: cfg.adminUsername, name: 'Administrator', role: 'admin', exp };
    if (person) await people.signedIn(person.email);
    res.append('Set-Cookie', cookie(sign(session, cfg.sessionKey), cfg.sessionHours * 3600, isSecure(req)));
    res.set('Cache-Control', 'no-store').json({ ok: true, returnTo: safeReturnTo(req.body && req.body.returnTo) });
  } catch (e) { console.error('Sign-in failed:', e.message); res.status(503).json({ error: 'Sign-in is unavailable at the moment. Please try again.' }); } });

  router.get('/logout', (req, res) => {
    res.append('Set-Cookie', cookie('', 0, isSecure(req)));
    res.redirect(302, '/login?signedout=1');
  });
  return router;
}

/** Pages need a session; the login page and its assets do not. The API has its own check. */
function createLocalGate(cfg) {
  const open = p => p === '/login' || p === '/js/login.js' || p === '/favicon.svg' || p === '/favicon.ico' || p === '/pkf-logo.png'
    || p.startsWith('/auth/') || p.startsWith('/css/') || p.startsWith('/api/');
  return (req, res, next) => {
    if (open(req.path) || getLocalUser(req, cfg)) return next();
    const wantsPage = req.method === 'GET' && (req.path === '/' || /\.html?$/.test(req.path) || !/\.[a-z0-9]+$/i.test(req.path));
    // Home is where sign-in leads anyway, so it needs no returnTo in the address.
    if (wantsPage) return res.redirect(302, req.originalUrl === '/' ? '/login' : '/login?' + new URLSearchParams({ returnTo: req.originalUrl }));
    res.status(401).type('text/plain').send('Sign in required');
  };
}

module.exports = { loadLocalAuthConfig, createLocalAuthRouter, createLocalGate, getLocalUser, COOKIE };
