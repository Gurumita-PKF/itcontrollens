'use strict';
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const compression = require('compression');
const { createRepository } = require('./repos');
const { createAuthMiddleware } = require('./auth');
const { loadSsoConfig, createSsoRouter, createSiteGate, getUser } = require('./sso');
const { loadLocalAuthConfig, createLocalAuthRouter, createLocalGate, getLocalUser } = require('./local-auth');
const obs = require('./observations');
const { createAccess, guard, assertCanEdit, ownerFilter, ownsAssessment, canOpenPage, hasAny, validEmail, validateSettings, describe, changeText, normEmail, FULL, validateRules, rulesChangeText } = require('./access');
const { DOC_NAMES, validateDoc } = require('./docs');
const { HttpError, validateAssessment, validatePreferences, validateKnowledge, isKnowledgeKind, SEPARATE_KINDS, IMPORT_KINDS, knowledgeDupKey } = require('./validate');

const CLIENT_DIR = path.resolve(__dirname, '..', 'client');
// The app page lives outside the public folder so it is only ever served after the sign-in check below.
// Audit engines and built-in requirements: signed-in people only, so not in the public folder either (Vercel's CDN
// serves client/ to anyone). Requests reach this through the sign-in gate; on Vercel through a rewrite in vercel.json.
const PRIVATE_DIR = path.resolve(__dirname, 'private');
const APP_HTML = path.resolve(__dirname, 'views', 'app.html');
const NO_ACCESS_HTML = path.resolve(__dirname, 'views', 'no-access.html');

const CSP = [
  "default-src 'none'",
  "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'", // the legacy markup uses inline onclick handlers
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

/** Also applied to static files on Vercel through vercel.json (kept in sync by a test). */
const SECURITY_HEADERS = {
  'Content-Security-Policy': CSP,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

/** Who performed a change, recorded on saved assessments (null on an open local server). */
const actor = req => (req.user ? `${req.user.name} <${req.user.email}>` : null);

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/**
 * @param {object} [opts]
 * @param {string} [opts.dataDir]      JSON-file storage folder (local use)
 * @param {string} [opts.databaseUrl]  Postgres connection string (Vercel / multi-instance)
 * @param {object} [opts.sso]          Microsoft Entra ID config (server/sso.js loadSsoConfig); defaults to env
 * @param {boolean} [opts.serverless]  running on Vercel: saved data requires a database and SSO
 * @param {object} [opts.repo]         inject a repository (tests)
 * @param {string[]} [opts.initialAdmins]  emails that are always administrators (INITIAL_ADMINS)
 */
function createApp({ dataDir, databaseUrl, sso = loadSsoConfig(), local = loadLocalAuthConfig(), serverless = false, repo, initialAdmins = String(process.env.INITIAL_ADMINS || '').split(',') } = {}) {
  if (sso.enabled) local = { ...local, enabled: false }; // Microsoft sign-in takes precedence
  const store = repo !== undefined ? repo : createRepository({ databaseUrl, dataDir, serverless });
  const { accessFor, isInitialAdmin, getRules, setRules } = createAccess({ store, initialAdmins });
  const signInOn = sso.enabled || local.enabled; // off = open local server, full access
  const people = store && store.users ? { find: email => store.users.get(normEmail(email)), signedIn: (email, name) => store.users.signedIn(normEmail(email), name) } : null;
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', true);
  app.use((_req, res, next) => { res.set(SECURITY_HEADERS); next(); });
  app.use('/auth/local', createLocalAuthRouter(express, local, people));
  app.use('/auth', createSsoRouter(express, sso, people && (s => people.signedIn(s.email, s.name))));

  const api = express.Router();
  // Large saves/loads: responses are gzipped, and the browser gzips big request bodies
  // (express.json inflates them). This matters on Vercel, whose functions cap bodies at 4.5 MB.
  api.use(compression({ threshold: 1024 }));
  api.use((_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
  // Evidence can be large (the engines allow up to 100 MB of text per assessment) and JSON escaping
  // of newlines/quotes inflates it further, so leave generous headroom.
  api.use(express.json({ limit: '250mb' }));
  api.use(createAuthMiddleware({ sso, local, required: false }));
  // What this person may do. Checked on every request, so a change by an administrator applies at once.
  api.use(wrap(async (req, _res, next) => { req.access = signInOn ? await accessFor(req.user) : FULL; next(); }));
  // Requiring a JSON body on POST/PUT forces a CORS preflight for cross-site requests, so plain
  // HTML forms on other sites cannot write here. DELETE is never a "simple" request, so it is preflighted anyway.
  api.use((req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS', 'DELETE'].includes(req.method)) return next();
    if (!req.is('application/json')) return next(new HttpError(415, 'Content-Type must be application/json.'));
    next();
  });

  api.get('/health', wrap(async (_req, res) => {
    let storage = store ? store.kind : 'not configured';
    if (store) { try { await store.ready(); } catch { storage += ' (unreachable)'; } }
    res.json({ status: 'ok', storage, time: new Date().toISOString() });
  }));
  api.get('/config', (_req, res) => res.json({
    ssoEnabled: sso.enabled,
    authMode: sso.enabled ? 'sso' : local.enabled ? 'local' : 'none',
    allowedDomains: [...sso.allowedDomains],
    savingEnabled: Boolean(store),
  }));
  // Signed-in user (401 without a session when SSO is on; null on an open local server).
  api.get('/me', (req, res) => res.json({ user: req.user ? { name: req.user.name, email: req.user.email, org: req.user.org, ...(req.user.role ? { role: req.user.role } : {}) } : null, access: req.access }));

  // Everything below needs storage.
  api.use((_req, _res, next) => {
    if (!store) return next(new HttpError(503, 'Storage is not configured: connect a Postgres database (DATABASE_URL) in the Vercel project.'));
    next();
  });
  // ... and some access; each route says which (guard.*).
  api.use(guard.any);

  api.get('/preferences', wrap(async (_req, res) => res.json({ theme: 'light', ...(await store.preferences.get()) })));
  api.put('/preferences', guard.admin, wrap(async (req, res) => {
    const next = { ...(await store.preferences.get()), ...validatePreferences(req.body) };
    res.json(await store.preferences.set(next));
  }));

  api.get('/assessments', guard.engine, wrap(async (req, res) => {
    res.json(await store.assessments.list({ q: String(req.query.q || ''), platform: String(req.query.platform || ''), owner: ownerFilter(req) }));
  }));

  api.get('/assessments/:id', guard.engine, wrap(async (req, res) => {
    const a = await store.assessments.get(req.params.id);
    if (!a || !ownsAssessment(req, a)) throw new HttpError(404, 'Assessment not found.');
    res.json(a);
  }));

  api.post('/assessments', guard.engine, wrap(async (req, res) => {
    res.status(201).json(await store.assessments.create(validateAssessment(req.body), actor(req)));
  }));

  // Someone else's assessment looks the same as one that does not exist.
  const mustOwn = async req => {
    const a = await store.assessments.get(req.params.id);
    if (!a || !ownsAssessment(req, a)) throw new HttpError(404, 'Assessment not found.');
  };
  api.put('/assessments/:id', guard.engine, wrap(async (req, res) => {
    await mustOwn(req);
    const updated = await store.assessments.update(req.params.id, validateAssessment(req.body, { partial: true }), actor(req));
    if (!updated) throw new HttpError(404, 'Assessment not found.');
    res.json(updated);
  }));

  api.delete('/assessments/:id', guard.engine, wrap(async (req, res) => {
    await mustOwn(req);
    if (!(await store.assessments.remove(req.params.id))) throw new HttpError(404, 'Assessment not found.');
    res.status(204).end();
  }));

  // ---------- Users & Access (administrators) ----------
  const isSelf = (req, email) => Boolean(req.user) && normEmail(req.user.email) === email;
  api.get('/users', guard.admin, wrap(async (_req, res) => {
    const users = await store.users.list();
    res.json({
      users: users.map(u => ({ ...u, always: isInitialAdmin(u.email) })), rules: await getRules(), allowedDomains: [...sso.allowedDomains],
      signIn: sso.enabled ? 'sso' : local.enabled ? (local.commonPassword ? 'common' : 'admin-only') : 'open',
    });
  }));
  api.get('/users/history', guard.admin, wrap(async (_req, res) => res.json(await store.users.history(200))));
  api.post('/users', guard.admin, wrap(async (req, res) => {
    const list = req.body && Array.isArray(req.body.emails) ? req.body.emails : null;
    if (!list || !list.length || list.length > 300 || list.some(e => typeof e !== 'string')) throw new HttpError(400, 'Enter between 1 and 300 email IDs.');
    const settings = validateSettings(req.body);
    if (!hasAny(settings)) throw new HttpError(400, 'Choose at least one kind of access.');
    const added = [], existing = [], invalid = [];
    for (const raw of new Set(list.map(normEmail).filter(Boolean))) {
      const email = validEmail(raw, sso.allowedDomains);
      if (!email) { invalid.push(raw.slice(0, 200)); continue; }
      const u = await store.users.create({ email, ...settings, name: list.length === 1 ? settings.name : '' }, actor(req));
      if (!u) { existing.push(email); continue; }
      await store.users.log(email, 'Added · ' + describe(u), actor(req));
      added.push(u);
    }
    res.status(201).json({ added, existing, invalid });
  }));
  api.put('/users/rules', guard.admin, wrap(async (req, res) => {
    const next = validateRules(req.body), before = await getRules();
    await setRules(next, actor(req));
    const change = rulesChangeText(before, next);
    if (change) await store.users.log('All contributors', change, actor(req));
    res.json(next);
  }));
  api.put('/users/:email', guard.admin, wrap(async (req, res) => {
    const email = normEmail(req.params.email);
    const patch = validateSettings(req.body, { partial: true });
    const before = await store.users.get(email);
    if (!before) throw new HttpError(404, 'This person is not on the list.');
    if (isSelf(req, email) && (patch.admin === false || patch.active === false)) throw new HttpError(400, 'You cannot remove your own administrator access. Ask another administrator.');
    const after = await store.users.update(email, patch, actor(req));
    if (!after) throw new HttpError(404, 'This person is not on the list.');
    const change = changeText(before, after);
    if (change) await store.users.log(email, change, actor(req));
    res.json(after);
  }));
  api.delete('/users/:email', guard.admin, wrap(async (req, res) => {
    const email = normEmail(req.params.email);
    if (isSelf(req, email)) throw new HttpError(400, 'You cannot remove yourself. Ask another administrator.');
    if (!(await store.users.remove(email))) throw new HttpError(404, 'This person is not on the list.');
    await store.users.log(email, 'Removed', actor(req));
    res.status(204).end();
  }));

  // ---------- Shared editable documents (Controls menus) ----------
  const docName = req => { if (!DOC_NAMES.includes(req.params.name)) throw new HttpError(404, 'Unknown document.'); return req.params.name; };
  api.get('/docs/:name', guard.read, wrap(async (req, res) => res.json(await store.docs.get(docName(req)) || { data: null })));
  api.put('/docs/:name', guard.admin, wrap(async (req, res) => { const n = docName(req); res.json(await store.docs.set(n, validateDoc(n, req.body), actor(req))); }));
  api.delete('/docs/:name', guard.admin, wrap(async (req, res) => { await store.docs.remove(docName(req)); res.status(204).end(); }));

  // ---------- Audit observations (ITKX) ----------
  api.get('/observations', guard.read, wrap(async (req, res) => res.json(await store.observations.query(obs.parseQuery(req.query)))));
  api.get('/observations/facets', guard.read, wrap(async (_req, res) => res.json(await store.observations.facets())));
  api.get('/observations/stats', guard.read, wrap(async (req, res) => {
    const p = obs.parseQuery(req.query);
    res.json(await store.observations.stats({ from: p.from, to: p.to }));
  }));
  api.post('/observations/bulk', guard.admin, wrap(async (req, res) => {
    const b = obs.validateBulk(req.body);
    const affected = await store.observations.bulk({ ids: b.ids, filter: b.filter }, b.action, b.set, actor(req));
    res.json({ affected });
  }));
  // Excel / CSV import: the browser matches the columns and sends the rows in chunks with one batch id
  api.get('/observations/imports', guard.read, wrap(async (_req, res) => res.json(await store.observations.imports(50))));
  api.post('/observations/import', guard.add, wrap(async (req, res) => {
    const v = obs.validateImport(req.body);
    let batch = v.batch;
    if (batch) {
      const b = await store.observations.batchOwner(batch);
      if (!b) throw new HttpError(404, 'This import was undone or no longer exists.');
      if ((b.importedBy || null) !== (actor(req) || null)) throw new HttpError(403, 'This import was started by someone else.');
    } else batch = crypto.randomUUID();
    // also with no valid rows: the batch is recorded so later chunks can join it
    const r = await store.observations.importRows({ batch, label: v.label, mapping: v.mapping, skipDuplicates: v.skipDuplicates }, v.valid, actor(req));
    res.status(201).json({ batch, added: r.added, duplicates: r.duplicates, invalid: v.invalid });
  }));
  api.post('/observations/duplicates', guard.read, wrap(async (req, res) => res.json({ existing: await store.observations.existing(obs.validateDupCheck(req.body)) })));
  api.delete('/observations/imports/:batch', guard.add, wrap(async (req, res) => {
    const b = obs.BATCH_RE.test(req.params.batch) ? await store.observations.getImport(req.params.batch) : null;
    if (!b) throw new HttpError(404, 'Import not found.');
    assertCanEdit(req, { createdBy: b.importedBy, createdAt: b.importedAt }, 'undo');
    res.json({ removed: await store.observations.removeImport(b.batch) });
  }));
  // attachment ("Upload document (any format)")
  api.get('/observations/:id/file', guard.read, wrap(async (req, res) => {
    const f = await store.observations.getFile(req.params.id);
    if (!f) throw new HttpError(404, 'Attachment not found.');
    res.set({ 'Content-Type': f.type || 'application/octet-stream', 'Content-Disposition': `attachment; filename="${f.name.replace(/[^\w.\- ()]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(f.name)}` }).send(f.data);
  }));
  // The record, if this person may edit it.
  const editableObs = async (req, verb) => {
    const o = await store.observations.get(req.params.id);
    if (!o) throw new HttpError(404, 'Observation not found.');
    assertCanEdit(req, o, verb);
  };
  api.put('/observations/:id/file', guard.add, wrap(async (req, res) => {
    await editableObs(req);
    if (!(await store.observations.setFile(req.params.id, obs.validateFile(req.body)))) throw new HttpError(404, 'Observation not found.');
    res.json(await store.observations.get(req.params.id));
  }));
  api.delete('/observations/:id/file', guard.add, wrap(async (req, res) => {
    await editableObs(req);
    if (!(await store.observations.setFile(req.params.id, null))) throw new HttpError(404, 'Observation not found.');
    res.status(204).end();
  }));
  api.get('/observations/:id', guard.read, wrap(async (req, res) => {
    const o = await store.observations.get(req.params.id);
    if (!o) throw new HttpError(404, 'Observation not found.');
    res.json(o);
  }));
  api.post('/observations', guard.add, wrap(async (req, res) => {
    res.status(201).json(await store.observations.create(obs.validateObservation(req.body), actor(req)));
  }));
  api.put('/observations/:id', guard.add, wrap(async (req, res) => {
    await editableObs(req);
    const o = await store.observations.update(req.params.id, obs.validateObservation(req.body), actor(req));
    if (!o) throw new HttpError(404, 'Observation not found.');
    res.json(o);
  }));
  api.delete('/observations/:id', guard.remove, wrap(async (req, res) => {
    await editableObs(req, 'delete');
    if (!(await store.observations.remove(req.params.id))) throw new HttpError(404, 'Observation not found.');
    res.status(204).end();
  }));

  // ---------- Knowledge Repository (ITKX) ----------
  api.get('/knowledge', guard.read, wrap(async (req, res) => {
    const kind = String(req.query.kind || '');
    if (kind && !isKnowledgeKind(kind)) throw new HttpError(400, 'Unknown kind.');
    res.json(await store.knowledge.list({ kind }));
  }));
  // Excel / CSV import of case studies, proposals and reports / deliverables: each record carries batch + batchLabel, so an import can be undone.
  const importKind = k => { if (!IMPORT_KINDS.includes(k)) throw new HttpError(400, 'Only case studies, proposals and reports / deliverables can be imported.'); return k; };
  const knowledgeBatches = async kind => {
    const by = new Map();
    for (const it of await store.knowledge.list({ kind })) {
      if (!it.batch) continue;
      const b = by.get(it.batch) || by.set(it.batch, { batch: it.batch, kind, label: it.batchLabel || 'Earlier import', importedBy: it.createdBy || null, importedAt: it.createdAt, count: 0, ids: [] }).get(it.batch);
      b.count++;
      b.ids.push(it.id);
      if (it.createdAt < b.importedAt) b.importedAt = it.createdAt;
    }
    return [...by.values()].sort((x, y) => y.importedAt.localeCompare(x.importedAt));
  };
  api.get('/knowledge/imports', guard.read, wrap(async (req, res) => {
    const list = await knowledgeBatches(importKind(String(req.query.kind || '')));
    res.json(list.slice(0, 50).map(({ ids, ...b }) => b));
  }));
  api.post('/knowledge/import', guard.add, wrap(async (req, res) => {
    const body = req.body || {};
    const kind = importKind(body.kind);
    if (!Array.isArray(body.rows) || !body.rows.length || body.rows.length > 100) throw new HttpError(400, 'Send between 1 and 100 rows at a time.');
    if (body.batch != null && (typeof body.batch !== 'string' || !obs.BATCH_RE.test(body.batch))) throw new HttpError(400, 'batch is invalid.');
    const batch = body.batch || crypto.randomUUID();
    const label = String(body.label || '').trim().slice(0, 200) || 'Excel import';
    const skip = body.skipDuplicates !== false;
    const seen = new Set((await store.knowledge.list({ kind })).map(knowledgeDupKey));
    const duplicates = [], invalid = [];
    let added = 0;
    for (const [i, r] of body.rows.entries()) {
      const row = r && Number.isInteger(r.row) ? r.row : i + 1;
      let v;
      try {
        const data = r && r.data && typeof r.data === 'object' && !Array.isArray(r.data) ? r.data : {};
        v = validateKnowledge({ ...data, kind, file: undefined, related: undefined, groupId: undefined });
      } catch (e) { if (!(e instanceof HttpError)) throw e; invalid.push({ row, error: e.message }); continue; }
      const key = knowledgeDupKey(v.item);
      if (skip && seen.has(key)) { duplicates.push(row); continue; }
      seen.add(key);
      v.item.batch = batch;
      v.item.batchLabel = label;
      await store.knowledge.save(null, v, actor(req));
      added++;
    }
    res.status(201).json({ batch, added, duplicates, invalid });
  }));
  api.delete('/knowledge/imports/:batch', guard.add, wrap(async (req, res) => {
    const kind = importKind(String(req.query.kind || ''));
    const b = (await knowledgeBatches(kind)).find(x => x.batch === req.params.batch);
    if (!b) throw new HttpError(404, 'Import not found.');
    assertCanEdit(req, { createdBy: b.importedBy, createdAt: b.importedAt }, 'undo');
    for (const id of b.ids) await store.knowledge.remove(id);
    res.json({ removed: b.ids.length });
  }));
  api.get('/knowledge/:id', guard.read, wrap(async (req, res) => {
    const item = await store.knowledge.get(req.params.id);
    if (!item) throw new HttpError(404, 'Item not found.');
    res.json(item);
  }));
  api.get('/knowledge/:id/file', guard.read, wrap(async (req, res) => {
    const f = await store.knowledge.file(req.params.id);
    if (!f) throw new HttpError(404, 'Attachment not found.');
    const ascii = f.name.replace(/[^\w.\- ()]/g, '_');
    res.set({
      'Content-Type': f.type || 'application/octet-stream',
      // Always a download, never rendered in the app's origin.
      'Content-Disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(f.name)}`,
    }).send(f.data);
  }));
  // Sections and groups are the repository's structure, not records: administrators only.
  const recordOnly = (req, kind) => { if (!req.access.admin && (kind === 'section' || kind === 'group')) throw new HttpError(403, 'Only an administrator can change sections and groups.'); };
  // A control always belongs to a framework on the list.
  const checkFramework = async item => {
    if (item.kind !== 'fwcontrol') return;
    const fw = await store.knowledge.get(item.frameworkId);
    if (!fw || fw.kind !== 'framework') throw new HttpError(400, 'This framework is no longer on the list. Choose another one.');
  };
  api.post('/knowledge', guard.add, wrap(async (req, res) => {
    const v = validateKnowledge(req.body);
    recordOnly(req, v.item.kind);
    await checkFramework(v.item);
    res.status(201).json(await store.knowledge.save(null, v, actor(req)));
  }));
  api.put('/knowledge/:id', guard.add, wrap(async (req, res) => {
    const v = validateKnowledge(req.body);
    // records imported from Excel before import was removed keep their import label
    const existing = await store.knowledge.get(req.params.id);
    if (!existing) throw new HttpError(404, 'Item not found.');
    assertCanEdit(req, existing);
    recordOnly(req, existing.kind);
    recordOnly(req, v.item.kind);
    if (existing.kind !== v.item.kind && [existing.kind, v.item.kind].some(k => SEPARATE_KINDS.includes(k))) throw new HttpError(400, 'A record cannot be moved between these sections.');
    await checkFramework(v.item);
    if (existing.batch && !v.item.batch) { v.item.batch = existing.batch; v.item.batchLabel = existing.batchLabel || ''; }
    const saved = await store.knowledge.save(req.params.id, v, actor(req));
    if (!saved) throw new HttpError(404, 'Item not found.');
    res.json(saved);
  }));
  api.delete('/knowledge/:id', guard.remove, wrap(async (req, res) => {
    const item = await store.knowledge.get(req.params.id);
    if (!item) throw new HttpError(404, 'Item not found.');
    recordOnly(req, item.kind);
    assertCanEdit(req, item, 'delete');
    if (item.kind === 'framework') {
      const n = (await store.knowledge.list({ kind: 'fwcontrol' })).filter(c => c.frameworkId === item.id).length;
      if (n) throw new HttpError(409, `This framework still has ${n} control${n === 1 ? '' : 's'}. Delete ${n === 1 ? 'it' : 'them'} first.`);
    }
    if (!(await store.knowledge.remove(req.params.id))) throw new HttpError(404, 'Item not found.');
    res.status(204).end();
  }));

  api.use((_req, _res, next) => next(new HttpError(404, 'Not found')));
  api.use((err, _req, res, _next) => {
    const status = err.status || err.statusCode || 500;
    if (status >= 500 && status !== 503) console.error(err);
    const message = status === 413
      ? (serverless
        ? 'Assessment is too large to save on this hosting plan (4.5 MB compressed request limit). Remove unneeded evidence blocks and try again.'
        : 'Assessment is too large to save (server limit 250 MB). Remove unneeded evidence blocks and try again.')
      : err.type === 'entity.parse.failed' ? 'Request body is not valid JSON.'
      : status >= 500 && status !== 503 ? 'Internal server error' : err.message;
    res.status(status).json(err.code ? { error: message, code: err.code } : { error: message });
  });

  app.use('/api', api);
  // Sign-in check for pages (and, locally, assets). On Vercel the app page is served by this function too.
  // Without Microsoft sign-in the app is open: no login page.
  const sendLogin = res => res.set('Cache-Control', 'no-cache').sendFile(path.join(__dirname, 'views', 'login.html'));
  app.get('/login.html', (_req, res) => res.redirect(302, '/login')); // the page's only address is /login
  if (sso.enabled) {
    app.use(createSiteGate(sso));
    app.get('/login', (_req, res) => res.set('Cache-Control', 'no-cache').sendFile(path.join(CLIENT_DIR, 'signin.html')));
  } else if (local.enabled) {
    app.use(createLocalGate(local));
    app.get('/login', (_req, res) => sendLogin(res));
    app.get('/signin.html', (_req, res) => res.redirect(302, '/login'));
  } else {
    // /login?preview=1 shows the page for design checks while sign-in is off.
    app.get(['/login', '/signin.html'], (req, res) => (req.path === '/login' && req.query.preview === '1' ? sendLogin(res) : res.redirect(302, '/')));
  }
  app.get('/favicon.ico', (_req, res) => res.type('image/svg+xml').sendFile(path.join(CLIENT_DIR, 'favicon.svg')));
  // Assets are revalidated on every load (cheap 304s via ETag), so after an update the browser never
  // mixes the new index.html with cached old scripts/styles.
  // Script / stylesheet links get ?v=<deploy version> so a new deploy is always picked up by browsers.
  const ASSET_VERSION = (process.env.VERCEL_DEPLOYMENT_ID || process.env.VERCEL_URL || crypto.randomBytes(6).toString('hex')).replace(/[^\w-]/g, '').slice(-16);
  let appHtml = null;
  const escHtml = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  // The signed-in user's chip and the sign-out button are part of the page itself, so they show at once.
  const pageUser = req => (sso.enabled ? getUser(req, sso) : local.enabled ? getLocalUser(req, local) : null);
  const accessLabel = a => (a.admin ? 'Administrator' : [{ read: 'Repository (read only)', contributor: 'Repository (contributor)' }[a.repository], a.engine ? 'Assessment Engine' : ''].filter(Boolean).join(' · '));
  const userBlock = (u, access) => {
    if (!u) return '';
    const name = u.name || u.email || 'User';
    const initials = String(name).split(/[\s.@_-]+/).filter(Boolean).slice(0, 2).map(s => s[0].toUpperCase()).join('') || '?';
    return `<div class="ux-user" id="ux-user"><button type="button" class="ux-user-btn" aria-haspopup="true" aria-expanded="false" title="${escHtml(u.email)}"><span class="ux-avatar">${escHtml(initials)}</span><span class="ux-user-name">${escHtml(String(name).split(' ')[0])}</span></button>`
      + `<div class="ux-user-menu hidden" role="menu"><strong>${escHtml(name)}</strong><div class="ux-user-email">${escHtml(u.email)}</div><div class="ux-user-org">${escHtml(u.org || '')}</div><div class="ux-user-access">${escHtml(accessLabel(access))}</div>`
      + (access.admin ? '<a class="btn btn-outline ux-user-manage" role="menuitem" href="/users">Users &amp; Access</a>' : '')
      + `<button type="button" class="btn btn-outline" role="menuitem" id="ux-signout">Sign out</button></div></div>`;
  };
  const signOutBlock = u => u
    ? '<a id="hd-signout" class="hd-signout" href="/auth/logout" title="Sign out"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3"/><path d="M10 17l-5-5 5-5M5 12h11"/></svg><span>Sign out</span></a>'
    : '';
  const page = fn => (req, res) => fn(req, res).catch(e => {
    console.error(e);
    if (!res.headersSent) res.status(503).type('text/plain').send('IT ControlLens is unavailable at the moment. Please try again in a minute.');
  });
  // Tells the page which buttons to show. Hiding is a convenience only: every API route checks access itself.
  const htmlTag = (u, a) => `<html class="${['itcl', a.admin && 'ac-admin', a.engine && 'ac-engine', a.repository !== 'none' && 'ac-repo', a.repository === 'contributor' && 'ac-add'].filter(Boolean).join(' ')}" data-access="${escHtml(JSON.stringify({ email: u ? normEmail(u.email) : '', ...a }))}" `;
  const sendApp = page(async (req, res) => {
    const user = pageUser(req);
    const access = signInOn ? await accessFor(user) : FULL;
    if (!hasAny(access)) {
      const html = fs.readFileSync(NO_ACCESS_HTML, 'utf8').replace(/\{\{EMAIL\}\}/g, () => escHtml(user ? user.email : ''));
      return res.status(403).set('Cache-Control', 'no-store').type('html').send(html);
    }
    if (!canOpenPage(access, req.path)) return res.redirect(302, '/');
    appHtml ||= fs.readFileSync(APP_HTML, 'utf8').replace(/(href|src)="(\/(?:css|js)\/[^"?]+)"/g, (_m, attr, url) => `${attr}="${url}?v=${ASSET_VERSION}"`);
    const html = appHtml.replace('<html ', () => htmlTag(user, access)).replace('<!--ITCL_USER-->', () => userBlock(user, access)).replace('<!--ITCL_SIGNOUT-->', () => signOutBlock(user));
    res.set('Cache-Control', 'no-store').type('html').send(html);
  });
  app.get('/', sendApp);
  app.use(compression({ threshold: 1024, filter: (req, res) => req.path.startsWith('/js/app/') && compression.filter(req, res) }));
  app.use(express.static(PRIVATE_DIR, { index: false, setHeaders(res) { res.set('Cache-Control', 'private, no-cache'); } }));
  app.use(express.static(CLIENT_DIR, { index: false, etag: true, lastModified: true, setHeaders(res) {
    res.set('Cache-Control', 'no-cache');
  } }));
  // Page routes fall back to the app shell; a missing asset (anything with a file extension) is a real 404.
  app.get('*', (req, res) => {
    if (path.extname(req.path)) return res.status(404).type('text/plain').send('Not found');
    return sendApp(req, res);
  });

  app.locals.store = store;
  app.locals.sso = sso;
  app.locals.local = local;
  return app;
}

module.exports = { createApp, SECURITY_HEADERS };
