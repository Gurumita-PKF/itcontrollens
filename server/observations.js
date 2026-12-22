'use strict';
/*
 * Audit observations (ITKX): validation, query parsing and an in-memory query engine.
 * The JSON-file store uses the in-memory engine; Postgres runs the same queries in SQL.
 */
const crypto = require('crypto');
const { HttpError } = require('./validate');

const RISK_LEVELS = ['High', 'Medium', 'Low', 'Not Rated'];
// process = Domain; teamLeader = Eng. Leader (column names follow the firm's observation template)
const SHORT = ['company', 'industry', 'office', 'partner', 'teamLeader', 'process', 'risk', 'system', 'controlType'];
const LONG = ['observation', 'impact', 'recommendation', 'response', 'controlArea', 'mitigation'];
const FACETS = ['industry', 'office', 'partner', 'teamLeader', 'process', 'controlType'];
const SORTS = ['no', 'date', 'company', 'industry', 'office', 'partner', 'process', 'risk'];
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** Critical / High / Major count as high risk (as in the firm's rating scales). */
function riskLevel(raw) {
  const s = String(raw || '').toLowerCase();
  if (/crit|high|major|significant|severe/.test(s)) return 'High';
  if (/med|moderate/.test(s)) return 'Medium';
  if (/low|minor/.test(s)) return 'Low';
  return 'Not Rated';
}

const validDate = d => DATE_RE.test(d) && !isNaN(new Date(d + 'T00:00:00Z'));

/** Returns a normalised observation or throws HttpError(400). */
function validateObservation(body) {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'Observation must be an object.');
  const out = {};
  for (const k of SHORT) {
    const v = body[k] == null ? '' : String(body[k]).trim();
    if (v.length > 255) throw new HttpError(400, `${k} is too long (max 255 chars).`);
    out[k] = v;
  }
  for (const k of LONG) {
    const v = body[k] == null ? '' : String(body[k]).trim();
    if (v.length > 20000) throw new HttpError(400, `${k} is too long (max 20000 chars).`);
    out[k] = v;
  }
  if (!out.observation) throw new HttpError(400, 'The observation text is required.');
  let d = body.date == null ? '' : String(body.date).trim();
  if (/^\d{4}-\d{2}$/.test(d)) d += '-01'; // Month/Year
  if (d && !validDate(d)) throw new HttpError(400, 'date must be YYYY-MM-DD.');
  out.date = d || null;
  out.riskLevel = riskLevel(out.risk);
  out.extra = {};
  if (body.extra && typeof body.extra === 'object' && !Array.isArray(body.extra)) {
    const keys = Object.keys(body.extra);
    if (keys.length > 50) throw new HttpError(400, 'Too many custom fields (max 50).');
    for (const k of keys) {
      if (!/^x_[a-z0-9_]{1,40}$/.test(k)) throw new HttpError(400, 'Custom field names are invalid.');
      const v = body.extra[k] == null ? '' : String(body.extra[k]);
      if (v.length > 5000) throw new HttpError(400, 'A custom field is too long (max 5000 characters).');
      if (v.trim()) out.extra[k] = v.trim();
    }
  }
  return out;
}

/** Same company + date + observation text (ignoring case and spacing) = the same observation. */
const norm = v => String(v || '').toLowerCase().replace(/\s+/g, ' ').trim();
function fingerprint(o) {
  return crypto.createHash('md5').update([norm(o.company), o.date || '', norm(o.observation)].join('|')).digest('hex');
}

/** Fields that can be changed for many observations at once (company is part of the duplicate key). */
const BULK_FIELDS = ['risk', 'process', 'office', 'partner', 'teamLeader', 'industry', 'controlType'];

function validateBulk(body) {
  if (!body || typeof body !== 'object') throw new HttpError(400, 'Body must be an object.');
  if (!['delete', 'update'].includes(body.action)) throw new HttpError(400, 'action must be "delete" or "update".');
  const out = { action: body.action };
  if (Array.isArray(body.ids)) {
    if (!body.ids.length || body.ids.length > 10000) throw new HttpError(400, 'Select between 1 and 10000 observations.');
    if (!body.ids.every(id => typeof id === 'string' && /^[0-9a-f-]{36}$/i.test(id))) throw new HttpError(400, 'ids are invalid.');
    out.ids = [...new Set(body.ids)];
  } else if (body.filter && typeof body.filter === 'object') {
    out.filter = parseQuery(body.filter); // "all observations matching these filters"
  } else throw new HttpError(400, 'Send ids or a filter.');
  if (out.action === 'update') {
    const set = body.set || {};
    const keys = Object.keys(set).filter(k => BULK_FIELDS.includes(k));
    if (!keys.length) throw new HttpError(400, 'Choose a field to change: ' + BULK_FIELDS.join(', ') + '.');
    out.set = {};
    for (const k of keys) {
      const v = set[k] == null ? '' : String(set[k]).trim();
      if (v.length > 255) throw new HttpError(400, `${k} is too long (max 255 chars).`);
      out.set[k] = v;
    }
    if ('risk' in out.set) out.set.riskLevel = riskLevel(out.set.risk);
  }
  return out;
}

/*
 * Excel/CSV import. The browser reads the file, matches its columns to the form fields and sends the rows
 * in chunks of up to IMPORT_CHUNK; every chunk of one import carries the same batch id, so the whole
 * import can be undone. `mapping` (file header → field key) is kept so the next import can reuse it.
 */
const IMPORT_CHUNK = 250;
const BATCH_RE = /^[A-Za-z0-9-]{1,64}$/; // UUIDs; imports made by the earlier version use "imp-…"
function validateImport(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'Body must be an object.');
  if (!Array.isArray(body.rows) || !body.rows.length || body.rows.length > IMPORT_CHUNK) throw new HttpError(400, `Send between 1 and ${IMPORT_CHUNK} rows at a time.`);
  if (body.batch != null && (typeof body.batch !== 'string' || !BATCH_RE.test(body.batch))) throw new HttpError(400, 'batch is invalid.');
  const label = String(body.label || '').trim().slice(0, 200) || 'Excel import';
  const mapping = {};
  if (body.mapping && typeof body.mapping === 'object' && !Array.isArray(body.mapping)) {
    for (const [h, k] of Object.entries(body.mapping).slice(0, 100)) {
      if (typeof k === 'string' && /^(x_)?[a-zA-Z0-9_]{1,42}$/.test(k) && h.trim()) mapping[h.trim().slice(0, 120)] = k;
    }
  }
  const valid = [], invalid = [];
  body.rows.forEach((r, i) => {
    const row = r && Number.isInteger(r.row) ? r.row : i + 1; // the spreadsheet row, for messages
    try { valid.push({ row, rec: validateObservation(r && r.data) }); }
    catch (e) { if (!(e instanceof HttpError)) throw e; invalid.push({ row, error: e.message }); }
  });
  return { batch: body.batch || null, label, mapping, valid, invalid, skipDuplicates: body.skipDuplicates !== false };
}

/** Which of these rows ({ company, date, observation }) are already stored: fingerprints to look up. */
function validateDupCheck(body) {
  const rows = body && Array.isArray(body.rows) ? body.rows : null;
  if (!rows || !rows.length || rows.length > 1000) throw new HttpError(400, 'Send between 1 and 1000 rows.');
  return rows.map(r => {
    const o = r && typeof r === 'object' ? r : {};
    let d = typeof o.date === 'string' ? o.date.trim() : '';
    if (/^\d{4}-\d{2}$/.test(d)) d += '-01';
    return fingerprint({ company: String(o.company || '').slice(0, 255), date: validDate(d) ? d : null, observation: String(o.observation || '').slice(0, 20000) });
  });
}

/** Parses list filters from a query string into a safe object. */
function parseQuery(q = {}) {
  const s = k => (typeof q[k] === 'string' ? q[k].trim().slice(0, 255) : '');
  const out = { q: s('q') };
  for (const k of FACETS) out[k] = s(k);
  out.risk = RISK_LEVELS.includes(s('risk')) ? s('risk') : '';
  out.from = validDate(s('from')) ? s('from') : '';
  out.to = validDate(s('to')) ? s('to') : '';
  out.sort = SORTS.includes(s('sort')) ? s('sort') : 'no';
  out.dir = s('dir') === 'asc' ? 'asc' : 'desc';
  out.page = Math.max(1, Math.min(100000, parseInt(q.page, 10) || 1));
  out.pageSize = Math.max(10, Math.min(200, parseInt(q.pageSize, 10) || 50));
  out.batch = s('batch');
  return out;
}

// ---------------- in-memory engine (JSON-file store) ----------------
function inRange(o, { from, to }) {
  if (!from && !to) return true;
  if (!o.date) return false;
  return (!from || o.date >= from) && (!to || o.date <= to);
}

function memMatch(all, p) {
  const words = p.q.toLowerCase().split(/\s+/).filter(Boolean);
  return all.filter(o => inRange(o, p)
    && FACETS.every(k => !p[k] || o[k] === p[k])
    && (!p.risk || o.riskLevel === p.risk)
    && (!p.batch || o.batch === p.batch)
    && (!words.length || words.every(w => [o.observation, o.impact, o.recommendation, o.response, o.company, o.process, o.controlArea, o.system, o.mitigation].join(' ').toLowerCase().includes(w))));
}

function memQuery(all, p) {
  let rows = memMatch(all, p);
  const key = { date: 'date', risk: 'riskLevel' }[p.sort] || p.sort;
  const rank = v => (p.sort === 'risk' ? RISK_LEVELS.indexOf(v) * -1 : v);
  rows = rows.slice().sort((a, b) => {
    const x = rank(a[key]), y = rank(b[key]);
    if (x == null || x === '') return 1; // blanks last, either direction
    if (y == null || y === '') return -1;
    const c = typeof x === 'number' ? x - y : String(x).localeCompare(String(y));
    return (p.dir === 'asc' ? c : -c) || b.no - a.no;
  });
  const start = (p.page - 1) * p.pageSize;
  return { total: rows.length, rows: rows.slice(start, start + p.pageSize) };
}

function memFacets(all) {
  const out = {};
  for (const k of FACETS) out[k] = [...new Set(all.map(o => o[k]).filter(Boolean))].sort((a, b) => a.localeCompare(b));
  out.risk = RISK_LEVELS;
  return out;
}

function memStats(all, range) {
  const rows = all.filter(o => inRange(o, range));
  const distinct = k => new Set(rows.map(o => o[k]).filter(Boolean)).size;
  const top = (k, n = 8) => {
    const m = new Map();
    rows.forEach(o => { if (o[k]) m.set(o[k], (m.get(o[k]) || 0) + 1); });
    return [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n).map(([label, count]) => ({ label, count }));
  };
  const months = new Map();
  rows.forEach(o => { if (o.date) { const m = o.date.slice(0, 7); months.set(m, (months.get(m) || 0) + 1); } });
  return {
    total: rows.length,
    highRisk: rows.filter(o => o.riskLevel === 'High').length,
    clients: distinct('company'), industries: distinct('industry'), partners: distinct('partner'), processes: distinct('process'),
    riskProfile: RISK_LEVELS.map(level => ({ label: level, count: rows.filter(o => o.riskLevel === level).length })),
    overTime: [...months].sort((a, b) => a[0].localeCompare(b[0])).map(([month, count]) => ({ month, count })),
    top: { industry: top('industry'), process: top('process'), office: top('office'), partner: top('partner'), teamLeader: top('teamLeader') },
  };
}

/** Attachment of an observation ("Upload document (any format)", up to 3 MB, base64 in JSON). */
const MAX_FILE_BYTES = 3 * 1024 * 1024;
function validateFile(body) {
  if (!body || typeof body !== 'object' || typeof body.data !== 'string') throw new HttpError(400, 'Send a file.');
  const name = String(body.name || '').trim();
  if (!name || name.length > 255) throw new HttpError(400, 'The file needs a name (max 255 characters).');
  if (body.data.length > Math.ceil(MAX_FILE_BYTES / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(body.data)) throw new HttpError(413, 'The file is too large (max 3 MB) or not valid.');
  const type = typeof body.type === 'string' && /^[\w.+-]+\/[\w.+-]+$/.test(body.type) && body.type.length <= 100 ? body.type : 'application/octet-stream';
  return { name, type, data: Buffer.from(body.data, 'base64') };
}

module.exports = { validateFile, validateImport, validateDupCheck, IMPORT_CHUNK, BATCH_RE, RISK_LEVELS, FACETS, SORTS, BULK_FIELDS, riskLevel, fingerprint, validateObservation, validateBulk, parseQuery, memMatch, memQuery, memFacets, memStats };
