'use strict';
/*
 * Who may do what. Access belongs to a PKF email ID, so it is the same whichever way the person signs in
 * (common password now, Microsoft sign-in later).
 *
 *   repository  none | read | contributor   Knowledge Repository and IT Controls Hub
 *                 read         view and download
 *                 contributor  also add records, and edit their own for a time; never the Controls menus.
 *                              Administrators set the time, and whether contributors may delete their own
 *                              records ("Contributor rules" on the Users & Access page).
 *                              One person can have their own rules instead of the common ones (user.rules)
 *   engine      true | false                Assessment Engine (own saved assessments only)
 *   admin       true | false                everything, including this page's settings
 *
 * Settings: INITIAL_ADMINS (optional, comma-separated emails) are always administrators, so nobody is locked out
 * when Microsoft sign-in replaces the built-in admin account.
 */
const { HttpError } = require('./validate');

const REPOSITORY = ['none', 'read', 'contributor'];
/** Hours a contributor may edit their own records: 0 = never, -1 = no limit. */
const EDIT_CHOICES = { 0: 'not at all', 24: '24 hours', 48: '48 hours', 72: '3 days', 168: '7 days', 720: '30 days', '-1': 'no time limit' };
const DEFAULT_RULES = Object.freeze({ editHours: 24, deleteOwn: false });
const RULES_DOC = 'contributor-rules'; // kept with the shared documents, but not reachable through /api/docs
const NONE = Object.freeze({ admin: false, repository: 'none', engine: false });
const FULL = Object.freeze({ admin: true, repository: 'contributor', engine: true, rules: { editHours: -1, deleteOwn: true } });

const pickRules = r => ({ editHours: r.editHours ?? DEFAULT_RULES.editHours, deleteOwn: r.deleteOwn ?? DEFAULT_RULES.deleteOwn });
const hasAny = a => a.admin || a.engine || a.repository !== 'none';
const normEmail = v => String(v || '').trim().toLowerCase();
const cleanName = v => String(v || '').replace(/[<>\r\n\t]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);

/** Email of the person recorded as "Name <email>". */
const emailOf = by => { const m = /<([^<>]+)>$/.exec(String(by || '')); return m ? m[1].toLowerCase() : ''; };

function createAccess({ store, initialAdmins = [] }) {
  const always = new Set(initialAdmins.map(normEmail).filter(Boolean));
  /** Looked up on every request, so a change applies at once. */
  async function accessFor(user) {
    if (!user) return NONE;
    if (user.role === 'admin') return FULL; // built-in admin account
    const email = normEmail(user.email);
    if (always.has(email)) return FULL;
    const u = store && store.users ? await store.users.get(email) : null;
    if (!u || !u.active) return NONE;
    if (u.admin) return FULL;
    const access = { admin: false, repository: REPOSITORY.includes(u.repository) ? u.repository : 'none', engine: Boolean(u.engine) };
    if (access.repository === 'contributor') access.rules = u.rules ? pickRules(u.rules) : await getRules();
    return access;
  }
  async function getRules() {
    const d = await store.docs.get(RULES_DOC);
    return pickRules((d && d.data) || {});
  }
  const setRules = (rules, by) => store.docs.set(RULES_DOC, rules, by);
  return { accessFor, getRules, setRules, isInitialAdmin: email => always.has(normEmail(email)) };
}

// ---------- route guards (req.access is set by the API before any of these run) ----------
const deny = message => { const e = new HttpError(403, message); e.code = 'NO_ACCESS'; return e; };
const need = (test, message) => (req, _res, next) => next(req.access && test(req.access) ? undefined : deny(message));

const guard = {
  any: need(hasAny, 'You do not have access yet. Ask an administrator to add your email ID.'),
  read: need(a => a.repository !== 'none', 'You do not have access to the repository.'),
  add: need(a => a.repository === 'contributor', 'You have read-only access to the repository.'),
  remove: need(a => a.repository === 'contributor' && a.rules.deleteOwn, 'Only an administrator can delete records.'),
  engine: need(a => a.engine, 'You do not have access to the Assessment Engine.'),
  admin: need(a => a.admin, 'Only an administrator can do this.'),
};

/** Contributors: own records, for the time administrators allow. Administrators: any record. Also used for deleting. */
function assertCanEdit(req, record, verb = 'edit') {
  if (req.access.admin) return;
  const mine = record.createdBy && req.user && emailOf(record.createdBy) === normEmail(req.user.email);
  if (!mine) throw deny(`You can only ${verb} records that you added.`);
  const hours = req.access.rules.editHours;
  if (hours === 0) throw deny(`Only an administrator can ${verb} records.`);
  if (hours > 0 && Date.now() - Date.parse(record.createdAt) > hours * 3600 * 1000) {
    throw deny(`You can ${verb} your records for ${EDIT_CHOICES[hours]} after adding them. Ask an administrator about this one.`);
  }
}

/** Saved assessments: null = every assessment (administrators, open local server), otherwise the owner's email. */
const ownerFilter = req => (req.access.admin ? null : normEmail(req.user.email));
const ownsAssessment = (req, a) => { const o = ownerFilter(req); return o === null || emailOf(a.createdBy) === o; };

/** Which pages need what; anything else is open to everyone who has some access. */
const PAGE_RULES = {
  '/assessment': a => a.engine,
  '/knowledge': a => a.repository !== 'none',
  '/collector': a => a.repository !== 'none',
  '/testing-repository': a => a.repository !== 'none',
  '/requirements-controls': a => a.admin,
  '/scripts-controls': a => a.admin,
  '/users': a => a.admin,
};
const canOpenPage = (access, path) => { const r = PAGE_RULES[path.toLowerCase().replace(/\/+$/, '')]; return !r || r(access); };

// ---------- Users & Access input ----------
const EMAIL = /^[a-z0-9][a-z0-9._%+'-]{0,63}@[a-z0-9.-]+\.[a-z]{2,}$/;
function validEmail(v, domains) {
  const email = normEmail(v);
  return EMAIL.test(email) && domains.has(email.split('@')[1]) ? email : null;
}
function validateSettings(b, { partial = false } = {}) {
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw new HttpError(400, 'Invalid request.');
  const out = {};
  if (b.name !== undefined) { if (typeof b.name !== 'string') throw new HttpError(400, 'name must be text.'); out.name = cleanName(b.name); }
  if (b.repository !== undefined) { if (!REPOSITORY.includes(b.repository)) throw new HttpError(400, 'repository must be none, read or contributor.'); out.repository = b.repository; }
  for (const k of ['engine', 'admin', 'active']) if (b[k] !== undefined) { if (typeof b[k] !== 'boolean') throw new HttpError(400, `${k} must be true or false.`); out[k] = b[k]; }
  if (b.rules !== undefined) out.rules = b.rules === null ? null : validateRules(b.rules); // null = the common contributor rules
  return partial ? out : { rules: null, name: '', repository: 'none', engine: false, admin: false, active: true, ...out };
}
function validateRules(b) {
  if (!b || typeof b !== 'object' || !Object.hasOwn(EDIT_CHOICES, String(b.editHours)) || typeof b.editHours !== 'number') throw new HttpError(400, 'Choose one of the listed edit times.');
  if (typeof b.deleteOwn !== 'boolean') throw new HttpError(400, 'deleteOwn must be true or false.');
  return { editHours: b.editHours, deleteOwn: b.deleteOwn };
}
const rulesText = r => [`edit ${EDIT_CHOICES[r.editHours]}`, `delete ${r.deleteOwn ? 'on' : 'off'}`].join(', ');
function rulesChangeText(a, b) {
  const out = [];
  if (a.editHours !== b.editHours) out.push(`Edit own records: ${EDIT_CHOICES[a.editHours]} → ${EDIT_CHOICES[b.editHours]}`);
  if (a.deleteOwn !== b.deleteOwn) out.push(`Delete own records: ${b.deleteOwn ? 'on' : 'off'}`);
  return out.join('; ');
}
const REPO_LABEL = { none: 'No access', read: 'Read only', contributor: 'Contributor' };
const describe = u => (u.admin ? 'Administrator' : [u.repository !== 'none' ? 'Repository: ' + REPO_LABEL[u.repository] : '', u.engine ? 'Assessment Engine' : ''].filter(Boolean).join(', ') || 'No access');
/** Plain-language list of what changed, for the history. */
function changeText(before, after) {
  const out = [];
  if (before.admin !== after.admin) out.push(after.admin ? 'Made administrator' : 'Administrator access removed');
  if (before.repository !== after.repository) out.push(`Repository: ${REPO_LABEL[before.repository]} → ${REPO_LABEL[after.repository]}`);
  if (before.engine !== after.engine) out.push(`Assessment Engine: ${after.engine ? 'on' : 'off'}`);
  if (before.active !== after.active) out.push(after.active ? 'Sign-in turned on' : 'Sign-in turned off');
  if (after.rules && !before.rules) out.push(`Own contributor rules: ${rulesText(after.rules)}`);
  else if (before.rules && !after.rules) out.push('Back to the common contributor rules');
  else if (before.rules && after.rules) { const t = rulesChangeText(before.rules, after.rules); if (t) out.push('Own contributor rules · ' + t); }
  if (before.name !== after.name) out.push('Name changed');
  return out.join('; ');
}

module.exports = { createAccess, guard, assertCanEdit, ownerFilter, ownsAssessment, canOpenPage, hasAny, validEmail, validateSettings, describe, changeText, normEmail, cleanName, emailOf, NONE, FULL, validateRules, rulesChangeText };
