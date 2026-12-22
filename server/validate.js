'use strict';

const PLATFORMS = /^(unix|windows:(server|domain)|db:(mssql|oracle|hana)|sap:(abap|java))$/;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const str = (v, max) => typeof v === 'string' && v.length <= max;

/** Validates and normalises an assessment payload sent by the browser. */
function validateAssessment(body, { partial = false } = {}) {
  if (!isObj(body)) throw new HttpError(400, 'Body must be a JSON object.');
  const out = {};

  if (!partial || 'name' in body) {
    if (!str(body.name, 255) || !body.name.trim()) throw new HttpError(400, 'name is required (max 255 chars).');
    out.name = body.name.trim();
  }
  if (!partial || 'platform' in body) {
    if (typeof body.platform !== 'string' || !PLATFORMS.test(body.platform)) throw new HttpError(400, 'platform is invalid.');
    out.platform = body.platform;
  }
  if ('notes' in body) {
    if (!str(body.notes, 10000)) throw new HttpError(400, 'notes must be a string (max 10000 chars).');
    out.notes = body.notes;
  }
  if (!partial || 'evidence' in body) {
    if (!Array.isArray(body.evidence) || body.evidence.length > 5000) throw new HttpError(400, 'evidence must be an array (max 5000 blocks).');
    out.evidence = body.evidence.map((f, i) => {
      if (!isObj(f) || !str(f.name, 1024) || typeof f.content !== 'string') throw new HttpError(400, `evidence[${i}] needs name and content.`);
      const block = { name: f.name, content: f.content };
      for (const k of ['origin', 'host', 'command', 'manualOverride']) if (typeof f[k] === 'string') block[k] = f[k].slice(0, 100000);
      return block;
    });
  }
  for (const k of ['policy', 'remarks', 'na', 'stats', 'os']) {
    if (k in body && body[k] != null) {
      if (!isObj(body[k])) throw new HttpError(400, `${k} must be an object.`);
      out[k] = body[k];
    }
  }
  if ('results' in body && body.results != null) {
    if (!Array.isArray(body.results)) throw new HttpError(400, 'results must be an array.');
    out.results = body.results;
  }
  return out;
}

function validatePreferences(body) {
  if (!isObj(body)) throw new HttpError(400, 'Body must be a JSON object.');
  const out = {};
  if ('theme' in body) {
    if (!['dark', 'light'].includes(body.theme)) throw new HttpError(400, 'theme must be "dark" or "light".');
    out.theme = body.theme;
  }
  return out;
}

// ---------- Knowledge Repository (ITKX) ----------
const CONTENT_KINDS = ['case', 'proposal', 'deliverable', 'report', 'methodology'];
/** 'group' records are user-defined groups for one section (section = a content kind). */
const KNOWLEDGE_KINDS = [...CONTENT_KINDS, 'group', 'section', 'framework', 'fwcontrol'];
/** Frameworks and their controls have their own page: they are listed by kind only, never with the library. */
const SEPARATE_KINDS = ['framework', 'fwcontrol'];
/** Records of a user-defined section have kind "s:<section id>". */
const CUSTOM_KIND = /^s:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isContentKind = k => CONTENT_KINDS.includes(k) || CUSTOM_KIND.test(k);
const isKnowledgeKind = k => KNOWLEDGE_KINDS.includes(k) || CUSTOM_KIND.test(k);
const UNSAFE_NAME = /[<>"'`]/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Attachments are stored in the database; 3 MB keeps a save under Vercel's 4.5 MB request cap. */
const MAX_FILE_BYTES = 3 * 1024 * 1024;
const SHORT = ['client', 'industry', 'currency', 'outcome', 'status', 'location', 'type', 'area', 'version', 'start', 'end', 'date']; // batch, batchLabel: set by the old Excel import only, kept on edit
const LONG = ['summary', 'problem', 'solution', 'value', 'metrics', 'deliverablesText', 'steps'];
const LISTS = { serviceLines: [20, 120], tags: [30, 60], insights: [100, 2000] };

function strList(v, key, [maxItems, maxLen]) {
  if (!Array.isArray(v) || v.length > maxItems) throw new HttpError(400, `${key} must be a list (max ${maxItems}).`);
  return v.map(s => {
    if (typeof s !== 'string' || s.length > maxLen) throw new HttpError(400, `${key} entries must be text (max ${maxLen} chars).`);
    return s.trim();
  }).filter(Boolean);
}

/** Values of fields the admin added to a form (Controls → form fields). */
function validateExtra(extra) {
  if (!isObj(extra)) return null;
  const keys = Object.keys(extra), out = {};
  if (keys.length > 50 || !keys.every(k => /^x_[a-z0-9_]{1,40}$/.test(k))) throw new HttpError(400, 'Custom fields are invalid.');
  for (const k of keys) {
    const v = extra[k] == null ? '' : String(extra[k]);
    if (v.length > 5000) throw new HttpError(400, 'A custom field is too long (max 5000 characters).');
    if (v.trim()) out[k] = v.trim();
  }
  return out;
}

/** 'framework': a standard, framework or regulation. 'fwcontrol': one requirement of a framework (frameworkId). */
function validateFrameworkItem(body) {
  const need = (k, label, max) => {
    if (!str(body[k], max) || !body[k].trim()) throw new HttpError(400, `${label} is required (max ${max} characters).`);
    return body[k].trim();
  };
  // Issued by and Domain can be made optional or hidden in Controls, so the form decides whether they are needed.
  const optional = (k, label) => {
    if (body[k] != null && !str(body[k], 255)) throw new HttpError(400, `${label} must be text (max 255 characters).`);
    return (body[k] || '').trim();
  };
  const extra = validateExtra(body.extra) || {};
  if (body.kind === 'fwcontrol') {
    if (typeof body.frameworkId !== 'string' || !UUID_RE.test(body.frameworkId)) throw new HttpError(400, 'Choose a framework from the list.');
    const requirement = need('requirement', 'Requirement', 20000);
    return { kind: 'fwcontrol', title: requirement.replace(/\s+/g, ' ').slice(0, 200), frameworkId: body.frameworkId, domain: optional('domain', 'Domain'), requirement, extra };
  }
  const item = { kind: 'framework', title: need('title', 'Name', 255), issuedBy: optional('issuedBy', 'Issued by'), applicableTo: [], date: '', link: '', extra };
  if (body.applicableTo != null) item.applicableTo = [...new Set(strList(body.applicableTo, 'Applicable to', [200, 120]))];
  if (body.date) {
    if (typeof body.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(body.date) || Number.isNaN(Date.parse(body.date))) throw new HttpError(400, 'Issued on must be a date.');
    item.date = body.date;
  }
  if (body.link) {
    let url = null;
    if (str(body.link, 2000)) try { url = new URL(body.link.trim()); } catch (e) { /* refused below */ }
    if (!url || !['http:', 'https:'].includes(url.protocol)) throw new HttpError(400, 'The link must be a web address starting with https:// or http://');
    item.link = url.href;
  }
  return item;
}

/**
 * Validates a knowledge item. Returns { item, file } where file is undefined (keep the current
 * attachment), null (remove it) or { name, type, data } (base64, replace it).
 */
function validateKnowledge(body) {
  if (!isObj(body)) throw new HttpError(400, 'Body must be a JSON object.');
  if (!isKnowledgeKind(body.kind)) throw new HttpError(400, 'kind must be one of: ' + KNOWLEDGE_KINDS.join(', ') + ' (or a custom section).');
  if (SEPARATE_KINDS.includes(body.kind)) return { item: validateFrameworkItem(body), file: undefined };
  if (!str(body.title, 255) || !body.title.trim()) throw new HttpError(400, 'Title is required (max 255 chars).');
  const item = { kind: body.kind, title: body.title.trim() };
  for (const k of SHORT) if (k in body && body[k] != null) {
    if (!str(body[k], 255)) throw new HttpError(400, `${k} must be text (max 255 chars).`);
    item[k] = body[k].trim();
  }
  if (item.kind === 'group') {
    if (!isContentKind(body.section)) throw new HttpError(400, 'A group needs a section: ' + CONTENT_KINDS.join(', ') + ' or a custom section.');
    item.section = body.section;
  }
  if (item.kind === 'section') { // shown in the sidebar and menus
    if (UNSAFE_NAME.test(item.title) || item.title.length > 60) throw new HttpError(400, 'Section names can be up to 60 characters, without < > " \' or `.');
    if (body.summary != null && (typeof body.summary !== 'string' || body.summary.length > 200 || UNSAFE_NAME.test(body.summary))) throw new HttpError(400, 'Section descriptions can be up to 200 characters, without < > " \' or `.');
  }
  if (body.groupId != null && body.groupId !== '') {
    if (typeof body.groupId !== 'string' || !UUID_RE.test(body.groupId)) throw new HttpError(400, 'groupId must be a group id.');
    item.groupId = body.groupId;
  }
  for (const k of LONG) if (k in body && body[k] != null) {
    if (!str(body[k], 20000)) throw new HttpError(400, `${k} must be text (max 20000 chars).`);
    item[k] = body[k];
  }
  for (const [k, lim] of Object.entries(LISTS)) if (k in body && body[k] != null) item[k] = strList(body[k], k, lim);
  if ('anonymize' in body) item.anonymize = body.anonymize === true;
  const extra = validateExtra(body.extra);
  if (extra) item.extra = extra;
  if ('amount' in body && body.amount != null && body.amount !== '') {
    const n = Number(body.amount);
    if (!Number.isFinite(n) || n < 0 || n > 1e13) throw new HttpError(400, 'amount must be a positive number.');
    item.amount = n;
  }
  if ('team' in body && body.team != null) {
    if (!Array.isArray(body.team) || body.team.length > 50) throw new HttpError(400, 'team must be a list (max 50).');
    item.team = body.team.map(m => {
      if (!isObj(m) || !str(m.name || '', 120) || !str(m.role || '', 120)) throw new HttpError(400, 'team members need a name and role (max 120 chars).');
      return { name: (m.name || '').trim(), role: (m.role || '').trim() };
    }).filter(m => m.name);
  }
  if ('related' in body && body.related != null) {
    if (!Array.isArray(body.related) || body.related.length > 200 || !body.related.every(id => typeof id === 'string' && UUID_RE.test(id))) {
      throw new HttpError(400, 'related must be a list of item ids.');
    }
    item.related = [...new Set(body.related)];
  }
  let file;
  if (body.file === null) file = null;
  else if (isObj(body.file) && typeof body.file.data === 'string') {
    const f = body.file;
    if (!str(f.name, 255) || !f.name.trim()) throw new HttpError(400, 'Attachment needs a file name.');
    if (f.data.length > Math.ceil(MAX_FILE_BYTES / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(f.data)) {
      throw new HttpError(413, 'Attachment is too large (max 3 MB) or not valid. Link larger files from SharePoint in the summary instead.');
    }
    file = { name: f.name.trim(), type: str(f.type, 100) && /^[\w.+-]+\/[\w.+-]+$/.test(f.type) ? f.type : 'application/octet-stream', data: f.data };
  }
  return { item, file };
}

/** Kinds that can be imported from Excel, and when two records count as the same. */
const IMPORT_KINDS = ['case', 'proposal', 'deliverable'];
const normText = v => String(v || '').toLowerCase().replace(/\s+/g, ' ').trim();
const knowledgeDupKey = it => (it.kind === 'case' ? [it.title, it.client] : [it.title, it.client, it.date]).map(normText).join('|');

module.exports = { IMPORT_KINDS, knowledgeDupKey, HttpError, validateAssessment, validatePreferences, validateKnowledge, isKnowledgeKind, KNOWLEDGE_KINDS, SEPARATE_KINDS, PLATFORMS };
