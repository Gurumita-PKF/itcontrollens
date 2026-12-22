'use strict';
/*
 * Postgres backend (Vercel / any multi-instance deployment).
 * Works with any Postgres (Neon via Vercel Marketplace, Supabase, RDS, local Docker).
 * Tables are created on first use, so no separate migration step is needed.
 * List queries read only summary columns; evidence lives in the JSONB "data" column.
 */
const crypto = require('crypto');
const { SEPARATE_KINDS } = require('../validate');
const { Pool } = require('pg');
const { RISK_LEVELS, FACETS, fingerprint } = require('../observations');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS itcl_assessments (
  id              uuid PRIMARY KEY,
  name            text        NOT NULL,
  platform        text        NOT NULL,
  notes           text        NOT NULL DEFAULT '',
  evidence_count  integer     NOT NULL DEFAULT 0,
  evidence_bytes  bigint      NOT NULL DEFAULT 0,
  stats           jsonb,
  data            jsonb       NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE itcl_assessments ADD COLUMN IF NOT EXISTS created_by text;
ALTER TABLE itcl_assessments ADD COLUMN IF NOT EXISTS updated_by text;
CREATE INDEX IF NOT EXISTS itcl_assessments_updated_idx ON itcl_assessments (updated_at DESC);
CREATE TABLE IF NOT EXISTS itcl_knowledge (
  id          uuid PRIMARY KEY,
  kind        text        NOT NULL,
  title       text        NOT NULL,
  data        jsonb       NOT NULL,
  file_name   text,
  file_type   text,
  file_size   integer,
  file_data   bytea,
  created_by  text,
  updated_by  text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS itcl_knowledge_kind_idx ON itcl_knowledge (kind, updated_at DESC);
CREATE TABLE IF NOT EXISTS itcl_observations (
  id              uuid PRIMARY KEY,
  no              bigserial,
  obs_date        date,
  company         text NOT NULL DEFAULT '',
  industry        text NOT NULL DEFAULT '',
  office          text NOT NULL DEFAULT '',
  partner         text NOT NULL DEFAULT '',
  team_leader     text NOT NULL DEFAULT '',
  process         text NOT NULL DEFAULT '',
  risk            text NOT NULL DEFAULT '',
  risk_level      text NOT NULL DEFAULT 'Not Rated',
  observation     text NOT NULL,
  impact          text NOT NULL DEFAULT '',
  recommendation  text NOT NULL DEFAULT '',
  response        text NOT NULL DEFAULT '',
  batch           text,
  created_by      text,
  updated_by      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS itcl_observations_date_idx ON itcl_observations (obs_date);
CREATE INDEX IF NOT EXISTS itcl_observations_batch_idx ON itcl_observations (batch);
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS fingerprint text;
CREATE INDEX IF NOT EXISTS itcl_observations_fp_idx ON itcl_observations (fingerprint);
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS system_name text NOT NULL DEFAULT '';
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS control_type text NOT NULL DEFAULT '';
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS control_area text NOT NULL DEFAULT '';
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS mitigation text NOT NULL DEFAULT '';
ALTER TABLE itcl_observations ADD COLUMN IF NOT EXISTS extra jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS itcl_obs_files (
  obs_id      uuid PRIMARY KEY,
  name        text NOT NULL,
  type        text NOT NULL,
  size        integer NOT NULL,
  data        bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS itcl_observation_batches (
  batch        text PRIMARY KEY,
  label        text NOT NULL DEFAULT '',
  imported_by  text,
  imported_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE itcl_observation_batches ADD COLUMN IF NOT EXISTS mapping jsonb NOT NULL DEFAULT '{}';
CREATE TABLE IF NOT EXISTS itcl_docs (
  name        text PRIMARY KEY,
  data        jsonb NOT NULL,
  updated_by  text,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS itcl_users (
  email         text PRIMARY KEY,
  name          text        NOT NULL DEFAULT '',
  repository    text        NOT NULL DEFAULT 'none',
  engine        boolean     NOT NULL DEFAULT false,
  admin         boolean     NOT NULL DEFAULT false,
  active        boolean     NOT NULL DEFAULT true,
  rules         jsonb,
  last_sign_in  timestamptz,
  created_by    text,
  updated_by    text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS itcl_access_log (
  id      bigserial PRIMARY KEY,
  at      timestamptz NOT NULL DEFAULT now(),
  by_who  text,
  email   text NOT NULL,
  change  text NOT NULL
);
CREATE TABLE IF NOT EXISTS itcl_preferences (
  key   text PRIMARY KEY,
  value jsonb NOT NULL
);`;

// Fields stored in dedicated columns; everything else of the payload goes into "data".
const COLUMNS = ['name', 'platform', 'notes', 'stats'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function split(record) {
  const data = { ...record };
  for (const k of [...COLUMNS, 'id', 'createdAt', 'updatedAt', 'createdBy', 'updatedBy']) delete data[k];
  const evidence = data.evidence || [];
  return {
    data,
    evidenceCount: evidence.length,
    evidenceBytes: evidence.reduce((n, f) => n + f.content.length, 0),
  };
}

const summaryRow = r => ({
  id: r.id,
  name: r.name,
  platform: r.platform,
  notes: r.notes,
  evidenceCount: r.evidence_count,
  evidenceBytes: Number(r.evidence_bytes),
  stats: r.stats,
  createdBy: r.created_by || null,
  updatedBy: r.updated_by || r.created_by || null,
  createdAt: r.created_at.toISOString(),
  updatedAt: r.updated_at.toISOString(),
});

const K_COLS = 'id, kind, title, data, file_name, file_type, file_size, created_by, updated_by, created_at, updated_at';
const knowledgeRow = r => ({
  ...r.data,
  id: r.id,
  kind: r.kind,
  title: r.title,
  file: r.file_name ? { name: r.file_name, type: r.file_type, size: r.file_size } : null,
  createdBy: r.created_by || null,
  updatedBy: r.updated_by || r.created_by || null,
  createdAt: r.created_at.toISOString(),
  updatedAt: r.updated_at.toISOString(),
});
const knowledgeData = item => { const d = { ...item }; delete d.kind; delete d.title; return JSON.stringify(d); };

// ---------- observations ----------
const OBS_COLS = { company: 'company', industry: 'industry', office: 'office', partner: 'partner', teamLeader: 'team_leader', process: 'process', risk: 'risk', controlType: 'control_type' };
const OBS_FIELDS = ['company', 'industry', 'office', 'partner', 'teamLeader', 'process', 'risk', 'riskLevel', 'observation', 'impact', 'recommendation', 'response', 'system', 'controlType', 'controlArea', 'mitigation', 'extra'];
const OBS_SQL = ['company', 'industry', 'office', 'partner', 'team_leader', 'process', 'risk', 'risk_level', 'observation', 'impact', 'recommendation', 'response', 'system_name', 'control_type', 'control_area', 'mitigation', 'extra'];
/** Column value for a field (custom fields are stored as JSON). */
const obsVal = (rec, f) => (f === 'extra' ? JSON.stringify(rec.extra || {}) : rec[f]);
const isoDate = d => (d == null ? null : d instanceof Date ? d.toISOString().slice(0, 10) : String(d).slice(0, 10));
const obsRow = r => ({
  id: r.id, no: Number(r.no), date: isoDate(r.obs_date),
  company: r.company, industry: r.industry, office: r.office, partner: r.partner, teamLeader: r.team_leader, process: r.process,
  risk: r.risk, riskLevel: r.risk_level, observation: r.observation, impact: r.impact, recommendation: r.recommendation, response: r.response,
  system: r.system_name || '', controlType: r.control_type || '', controlArea: r.control_area || '', mitigation: r.mitigation || '', extra: r.extra || {},
  batch: r.batch || null, createdBy: r.created_by || null, updatedBy: r.updated_by || r.created_by || null,
  createdAt: r.created_at.toISOString(), updatedAt: r.updated_at.toISOString(),
});
const BATCH_SQL = `SELECT o.batch, COALESCE(b.label, '') AS label, COALESCE(b.mapping, '{}'::jsonb) AS mapping,
  COALESCE(b.imported_by, min(o.created_by)) AS imported_by, COALESCE(b.imported_at, min(o.created_at)) AS imported_at, count(*)::int AS n
  FROM itcl_observations o LEFT JOIN itcl_observation_batches b ON b.batch = o.batch`;
const batchRow = r => ({ batch: r.batch, label: r.label || 'Earlier import', mapping: r.mapping || {}, importedBy: r.imported_by || null, importedAt: r.imported_at.toISOString(), count: r.n });
/** WHERE clause for list/stat filters; params are appended to `params`. */
function obsWhere(p, params) {
  const w = [];
  const add = v => { params.push(v); return '$' + params.length; };
  if (p.from) w.push(`obs_date >= ${add(p.from)}::date`);
  if (p.to) w.push(`obs_date <= ${add(p.to)}::date`);
  for (const k of FACETS) if (p[k]) w.push(`${OBS_COLS[k]} = ${add(p[k])}`);
  if (p.risk) w.push(`risk_level = ${add(p.risk)}`);
  if (p.batch) w.push(`batch = ${add(p.batch)}`);
  for (const word of String(p.q || '').split(/\s+/).filter(Boolean)) {
    const v = add('%' + word.replace(/[\\%_]/g, m => '\\' + m) + '%');
    w.push(`(observation ILIKE ${v} OR impact ILIKE ${v} OR recommendation ILIKE ${v} OR response ILIKE ${v} OR company ILIKE ${v} OR process ILIKE ${v} OR control_area ILIKE ${v} OR system_name ILIKE ${v} OR mitigation ILIKE ${v})`);
  }
  return w.length ? 'WHERE ' + w.join(' AND ') : '';
}
const OBS_ORDER = {
  no: 'no', date: 'obs_date', company: "NULLIF(company, '')", industry: "NULLIF(industry, '')", office: "NULLIF(office, '')",
  partner: "NULLIF(partner, '')", process: "NULLIF(process, '')",
  risk: `CASE risk_level ${RISK_LEVELS.map((l, i) => `WHEN '${l}' THEN ${i}`).join(' ')} END`,
};

const USER_COLS = { name: 'name', repository: 'repository', engine: 'engine', admin: 'admin', active: 'active', rules: 'rules' };
const userVal = (u, k) => (k === 'rules' && u.rules ? JSON.stringify(u.rules) : u[k]);
const userRow = r => ({
  email: r.email, name: r.name, repository: r.repository, engine: r.engine, admin: r.admin, active: r.active, rules: r.rules || null,
  lastSignIn: r.last_sign_in ? r.last_sign_in.toISOString() : null,
  createdBy: r.created_by || null, updatedBy: r.updated_by || null, createdAt: r.created_at.toISOString(), updatedAt: r.updated_at.toISOString(),
});

const fullRow = r => ({ ...r.data, ...summaryRow(r), stats: r.stats });

/**
 * @param {object} opts
 * @param {string} [opts.connectionString]
 * @param {{query: Function, connect?: Function}} [opts.pool] inject a pool (tests)
 */
function createPostgresRepository({ connectionString, pool } = {}) {
  const db = pool || new Pool({
    connectionString,
    max: 5,
    idleTimeoutMillis: 10000,
    connectionTimeoutMillis: 10000,
    // Hosted Postgres (Neon, Supabase…) requires TLS; local Docker usually does not.
    ssl: /sslmode=disable|localhost|127\.0\.0\.1/.test(connectionString || '') ? false : { rejectUnauthorized: false },
  });
  let ready = null;
  // Schema, then fingerprints for rows saved before duplicate detection existed.
  const ensure = () => (ready ||= db.query(SCHEMA).then(backfill).catch(e => { ready = null; throw e; }));
  async function backfill() {
    const { rows } = await db.query('SELECT id, company, obs_date, observation FROM itcl_observations WHERE fingerprint IS NULL LIMIT 20000');
    for (const r of rows) {
      await db.query('UPDATE itcl_observations SET fingerprint = $2 WHERE id = $1', [r.id, fingerprint({ company: r.company, date: isoDate(r.obs_date), observation: r.observation })]);
    }
  }
  const BULK_COLS = { risk: 'risk', riskLevel: 'risk_level', process: 'process', office: 'office', partner: 'partner', teamLeader: 'team_leader', industry: 'industry', controlType: 'control_type' };

  return {
    kind: 'postgres',
    ready: ensure,
    assessments: {
      async list({ q = '', platform = '', owner = null } = {}) {
        await ensure();
        const where = [], params = [];
        if (q) { params.push('%' + q.replace(/[\\%_]/g, m => '\\' + m) + '%'); where.push(`(name ILIKE $${params.length} OR notes ILIKE $${params.length})`); }
        if (platform) { params.push(platform, platform + ':%'); where.push(`(platform = $${params.length - 1} OR platform LIKE $${params.length})`); }
        if (owner) { params.push('<' + owner + '>'); where.push(`right(lower(created_by), length($${params.length})) = $${params.length}`); }
        const { rows } = await db.query(
          `SELECT id, name, platform, notes, evidence_count, evidence_bytes, stats, created_by, updated_by, created_at, updated_at
             FROM itcl_assessments ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
            ORDER BY updated_at DESC LIMIT 500`, params);
        return rows.map(summaryRow);
      },
      async get(id) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query('SELECT * FROM itcl_assessments WHERE id = $1', [id]);
        return rows[0] ? fullRow(rows[0]) : null;
      },
      async create(record, actor = null) {
        await ensure();
        const { data, evidenceCount, evidenceBytes } = split(record);
        const { rows } = await db.query(
          `INSERT INTO itcl_assessments (id, name, platform, notes, evidence_count, evidence_bytes, stats, data, created_by, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9) RETURNING *`,
          [crypto.randomUUID(), record.name, record.platform, record.notes || '', evidenceCount, evidenceBytes,
            record.stats ? JSON.stringify(record.stats) : null, JSON.stringify(data), actor]);
        return summaryRow(rows[0]);
      },
      async update(id, patch, actor = null) {
        if (!UUID.test(id)) return null;
        await ensure();
        const client = db.connect ? await db.connect() : db;
        try {
          await client.query('BEGIN');
          const { rows } = await client.query('SELECT * FROM itcl_assessments WHERE id = $1 FOR UPDATE', [id]);
          if (!rows[0]) { await client.query('ROLLBACK'); return null; }
          const merged = { ...fullRow(rows[0]), ...patch };
          const { data, evidenceCount, evidenceBytes } = split(merged);
          const res = await client.query(
            `UPDATE itcl_assessments SET name = $2, platform = $3, notes = $4, evidence_count = $5, evidence_bytes = $6,
                    stats = $7, data = $8, updated_by = COALESCE($9, updated_by), updated_at = now() WHERE id = $1 RETURNING *`,
            [id, merged.name, merged.platform, merged.notes || '', evidenceCount, evidenceBytes,
              merged.stats ? JSON.stringify(merged.stats) : null, JSON.stringify(data), actor]);
          await client.query('COMMIT');
          return summaryRow(res.rows[0]);
        } catch (e) {
          await client.query('ROLLBACK').catch(() => {});
          throw e;
        } finally {
          if (client.release) client.release();
        }
      },
      async remove(id) {
        if (!UUID.test(id)) return false;
        await ensure();
        const { rowCount } = await db.query('DELETE FROM itcl_assessments WHERE id = $1', [id]);
        return rowCount > 0;
      },
    },
    knowledge: {
      async list({ kind = '' } = {}) {
        await ensure();
        const { rows } = await db.query(
          `SELECT ${K_COLS} FROM itcl_knowledge WHERE ${kind ? 'kind = $1' : 'NOT (kind = ANY($1))'} ORDER BY updated_at DESC LIMIT ${SEPARATE_KINDS.includes(kind) ? 20000 : 2000}`, [kind || SEPARATE_KINDS]);
        return rows.map(knowledgeRow);
      },
      async get(id) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query(`SELECT ${K_COLS} FROM itcl_knowledge WHERE id = $1`, [id]);
        return rows[0] ? knowledgeRow(rows[0]) : null;
      },
      async save(id, { item, file }, actor = null) {
        if (id && !UUID.test(id)) return null;
        await ensure();
        const bytes = file ? Buffer.from(file.data, 'base64') : null;
        if (!id) {
          const { rows } = await db.query(
            `INSERT INTO itcl_knowledge (id, kind, title, data, file_name, file_type, file_size, file_data, created_by, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9) RETURNING ${K_COLS}`,
            [crypto.randomUUID(), item.kind, item.title, knowledgeData(item),
              file ? file.name : null, file ? file.type : null, bytes ? bytes.length : null, bytes, actor]);
          return knowledgeRow(rows[0]);
        }
        // file === undefined keeps the stored attachment; null removes it; an object replaces it.
        const keep = file === undefined;
        const { rows } = await db.query(
          `UPDATE itcl_knowledge SET kind = $2, title = $3, data = $4,
                  file_name = CASE WHEN $5 THEN file_name ELSE $6 END, file_type = CASE WHEN $5 THEN file_type ELSE $7 END,
                  file_size = CASE WHEN $5 THEN file_size ELSE $8 END, file_data = CASE WHEN $5 THEN file_data ELSE $9 END,
                  updated_by = COALESCE($10, updated_by), updated_at = now()
            WHERE id = $1 RETURNING ${K_COLS}`,
          [id, item.kind, item.title, knowledgeData(item), keep,
            file ? file.name : null, file ? file.type : null, bytes ? bytes.length : null, bytes, actor]);
        return rows[0] ? knowledgeRow(rows[0]) : null;
      },
      async remove(id) {
        if (!UUID.test(id)) return false;
        await ensure();
        const { rowCount } = await db.query('DELETE FROM itcl_knowledge WHERE id = $1', [id]);
        return rowCount > 0;
      },
      async file(id) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query('SELECT file_name, file_type, file_data FROM itcl_knowledge WHERE id = $1 AND file_data IS NOT NULL', [id]);
        return rows[0] ? { name: rows[0].file_name, type: rows[0].file_type, data: Buffer.from(rows[0].file_data) } : null;
      },
    },
    observations: {
      async query(p) {
        await ensure();
        const params = [];
        const where = obsWhere(p, params);
        // risk: rank 0 = High, so "desc" (most severe first) is ascending rank
        const dir = p.sort === 'risk' ? (p.dir === 'desc' ? 'ASC' : 'DESC') : p.dir.toUpperCase();
        const { rows: [{ n }] } = await db.query(`SELECT count(*)::int AS n FROM itcl_observations ${where}`, params);
        const { rows } = await db.query(
          `SELECT * FROM itcl_observations ${where} ORDER BY ${OBS_ORDER[p.sort]} ${dir} NULLS LAST, no DESC
            LIMIT ${p.pageSize} OFFSET ${(p.page - 1) * p.pageSize}`, params);
        return { total: n, rows: rows.map(obsRow) };
      },
      async facets() {
        await ensure();
        const out = {};
        for (const k of FACETS) {
          const { rows } = await db.query(`SELECT DISTINCT ${OBS_COLS[k]} AS v FROM itcl_observations WHERE ${OBS_COLS[k]} <> '' ORDER BY 1`);
          out[k] = rows.map(r => r.v);
        }
        out.risk = RISK_LEVELS;
        return out;
      },
      async stats(range) {
        await ensure();
        const params = [];
        const where = obsWhere({ from: range.from, to: range.to }, params);
        const and = where ? where + ' AND' : 'WHERE';
        const { rows: [k] } = await db.query(
          `SELECT count(*)::int AS total, count(*) FILTER (WHERE risk_level = 'High')::int AS high,
                  count(DISTINCT NULLIF(company, ''))::int AS clients, count(DISTINCT NULLIF(industry, ''))::int AS industries,
                  count(DISTINCT NULLIF(partner, ''))::int AS partners, count(DISTINCT NULLIF(process, ''))::int AS processes
             FROM itcl_observations ${where}`, params);
        const { rows: risk } = await db.query(`SELECT risk_level AS l, count(*)::int AS n FROM itcl_observations ${where} GROUP BY 1`, params);
        const { rows: months } = await db.query(
          `SELECT to_char(obs_date, 'YYYY-MM') AS m, count(*)::int AS n FROM itcl_observations ${and} obs_date IS NOT NULL GROUP BY 1 ORDER BY 1`, params);
        const top = {};
        for (const key of ['industry', 'process', 'office', 'partner', 'teamLeader']) {
          const col = OBS_COLS[key];
          const { rows } = await db.query(
            `SELECT ${col} AS v, count(*)::int AS n FROM itcl_observations ${and} ${col} <> '' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 8`, params);
          top[key] = rows.map(r => ({ label: r.v, count: r.n }));
        }
        return {
          total: k.total, highRisk: k.high, clients: k.clients, industries: k.industries, partners: k.partners, processes: k.processes,
          riskProfile: RISK_LEVELS.map(l => ({ label: l, count: (risk.find(r => r.l === l) || { n: 0 }).n })),
          overTime: months.map(r => ({ month: r.m, count: r.n })),
          top,
        };
      },
      async get(id) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query('SELECT o.*, f.name AS f_name, f.type AS f_type, f.size AS f_size FROM itcl_observations o LEFT JOIN itcl_obs_files f ON f.obs_id = o.id WHERE o.id = $1', [id]);
        return rows[0] ? { ...obsRow(rows[0]), file: rows[0].f_name ? { name: rows[0].f_name, type: rows[0].f_type, size: rows[0].f_size } : null } : null;
      },
      async create(rec, actor = null) {
        await ensure();
        const { rows } = await db.query(
          `INSERT INTO itcl_observations (id, obs_date, ${OBS_SQL.join(', ')}, created_by, updated_by, fingerprint)
           VALUES ($1, $2, ${OBS_SQL.map((_, i) => '$' + (i + 3)).join(', ')}, $${OBS_SQL.length + 3}, $${OBS_SQL.length + 3}, $${OBS_SQL.length + 4}) RETURNING *`,
          [crypto.randomUUID(), rec.date, ...OBS_FIELDS.map(f => obsVal(rec, f)), actor, fingerprint(rec)]);
        return obsRow(rows[0]);
      },
      async update(id, rec, actor = null) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query(
          `UPDATE itcl_observations SET obs_date = $2, ${OBS_SQL.map((c, i) => `${c} = $${i + 3}`).join(', ')},
                  updated_by = COALESCE($${OBS_SQL.length + 3}, updated_by), updated_at = now(), fingerprint = $${OBS_SQL.length + 4} WHERE id = $1 RETURNING *`,
          [id, rec.date, ...OBS_FIELDS.map(f => obsVal(rec, f)), actor, fingerprint(rec)]);
        return rows[0] ? obsRow(rows[0]) : null;
      },
      async remove(id) {
        if (!UUID.test(id)) return false;
        await ensure();
        const { rowCount } = await db.query('DELETE FROM itcl_observations WHERE id = $1', [id]);
        await db.query('DELETE FROM itcl_obs_files WHERE obs_id = $1', [id]);
        return rowCount > 0;
      },
      async setFile(id, file) {
        if (!UUID.test(id)) return false;
        await ensure();
        if (!file) { await db.query('DELETE FROM itcl_obs_files WHERE obs_id = $1', [id]); return true; }
        await db.query(`INSERT INTO itcl_obs_files (obs_id, name, type, size, data) VALUES ($1, $2, $3, $4, $5)
          ON CONFLICT (obs_id) DO UPDATE SET name = EXCLUDED.name, type = EXCLUDED.type, size = EXCLUDED.size, data = EXCLUDED.data, created_at = now()`, [id, file.name, file.type, file.data.length, file.data]);
        return true;
      },
      async getFile(id) {
        if (!UUID.test(id)) return null;
        await ensure();
        const { rows } = await db.query('SELECT name, type, data FROM itcl_obs_files WHERE obs_id = $1', [id]);
        return rows[0] ? { name: rows[0].name, type: rows[0].type, data: Buffer.from(rows[0].data) } : null;
      },
      // ---- Excel imports
      async importRows({ batch, label, mapping, skipDuplicates = true }, rows, actor = null) {
        await ensure();
        await db.query(`INSERT INTO itcl_observation_batches (batch, label, mapping, imported_by) VALUES ($1, $2, $3, $4) ON CONFLICT (batch) DO NOTHING`,
          [batch, label, JSON.stringify(mapping || {}), actor]);
        const fps = rows.map(r => fingerprint(r.rec));
        const { rows: hit } = await db.query('SELECT DISTINCT fingerprint FROM itcl_observations WHERE fingerprint = ANY($1::text[])', [fps]);
        const seen = new Set(hit.map(h => h.fingerprint));
        const duplicates = [], fresh = [];
        rows.forEach((r, i) => { if (skipDuplicates && seen.has(fps[i])) duplicates.push(r.row); else { seen.add(fps[i]); fresh.push([r.rec, fps[i]]); } });
        if (fresh.length) {
          const params = [], tuples = [];
          const add = v => { params.push(v); return '$' + params.length; };
          for (const [rec, fp] of fresh) {
            tuples.push(`(${[crypto.randomUUID(), rec.date, ...OBS_FIELDS.map(f => obsVal(rec, f)), actor, actor, fp, batch].map(add).join(', ')})`);
          }
          await db.query(`INSERT INTO itcl_observations (id, obs_date, ${OBS_SQL.join(', ')}, created_by, updated_by, fingerprint, batch) VALUES ${tuples.join(', ')}`, params);
        }
        return { added: fresh.length, duplicates };
      },
      async existing(fps) {
        await ensure();
        const { rows } = await db.query('SELECT DISTINCT fingerprint FROM itcl_observations WHERE fingerprint = ANY($1::text[])', [fps]);
        const have = new Set(rows.map(r => r.fingerprint));
        return fps.map((fp, i) => (have.has(fp) ? i : -1)).filter(i => i >= 0);
      },
      async batchOwner(batch) {
        await ensure();
        const { rows } = await db.query('SELECT imported_by FROM itcl_observation_batches WHERE batch = $1', [batch]);
        return rows[0] ? { importedBy: rows[0].imported_by || null } : null;
      },
      // Imports are listed from the observations themselves, so ones made by the earlier version are included.
      async getImport(batch) {
        await ensure();
        const { rows } = await db.query(`${BATCH_SQL} WHERE o.batch = $1 GROUP BY o.batch, b.batch`, [batch]);
        return rows[0] ? batchRow(rows[0]) : null;
      },
      async imports(limit = 50) {
        await ensure();
        const { rows } = await db.query(`${BATCH_SQL} WHERE o.batch IS NOT NULL GROUP BY o.batch, b.batch ORDER BY 5 DESC LIMIT ${Number(limit) || 50}`);
        return rows.map(batchRow);
      },
      async removeImport(batch) {
        await ensure();
        const { rowCount } = await db.query('DELETE FROM itcl_observations WHERE batch = $1', [batch]);
        await db.query('DELETE FROM itcl_obs_files WHERE obs_id NOT IN (SELECT id FROM itcl_observations)');
        await db.query('DELETE FROM itcl_observation_batches WHERE batch = $1', [batch]);
        return rowCount;
      },
      async bulk({ ids, filter }, action, set, actor = null) {
        await ensure();
        const params = [];
        let where;
        if (ids) { params.push(ids); where = 'WHERE id = ANY($1::uuid[])'; }
        else where = obsWhere(filter, params);
        if (action === 'delete') {
          const { rowCount } = await db.query(`DELETE FROM itcl_observations ${where}`, params);
          await db.query('DELETE FROM itcl_obs_files WHERE obs_id NOT IN (SELECT id FROM itcl_observations)');
          return rowCount;
        }
        const sets = Object.entries(set).map(([k, v]) => { params.push(v); return `${BULK_COLS[k]} = $${params.length}`; });
        params.push(actor);
        const { rowCount } = await db.query(
          `UPDATE itcl_observations SET ${sets.join(', ')}, updated_by = COALESCE($${params.length}, updated_by), updated_at = now() ${where}`, params);
        return rowCount;
      },
    },
    docs: {
      async get(name) {
        await ensure();
        const { rows } = await db.query('SELECT data, updated_by, updated_at FROM itcl_docs WHERE name = $1', [name]);
        return rows[0] ? { data: rows[0].data, updatedBy: rows[0].updated_by, updatedAt: rows[0].updated_at.toISOString() } : null;
      },
      async set(name, data, actor = null) {
        await ensure();
        await db.query(`INSERT INTO itcl_docs (name, data, updated_by) VALUES ($1, $2, $3)
          ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_by = EXCLUDED.updated_by, updated_at = now()`, [name, JSON.stringify(data), actor]);
        return this.get(name);
      },
      async remove(name) {
        await ensure();
        const { rowCount } = await db.query('DELETE FROM itcl_docs WHERE name = $1', [name]);
        return rowCount > 0;
      },
    },
    users: {
      async list() { await ensure(); return (await db.query('SELECT * FROM itcl_users ORDER BY email')).rows.map(userRow); },
      async get(email) {
        await ensure();
        const { rows } = await db.query('SELECT * FROM itcl_users WHERE email = $1', [email]);
        return rows[0] ? userRow(rows[0]) : null;
      },
      async create(u, actor = null) {
        await ensure();
        const { rows } = await db.query(
          `INSERT INTO itcl_users (email, name, repository, engine, admin, active, rules, created_by, updated_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
           ON CONFLICT (email) DO NOTHING RETURNING *`, [u.email, u.name, u.repository, u.engine, u.admin, u.active, userVal(u, 'rules') || null, actor]);
        return rows[0] ? userRow(rows[0]) : null;
      },
      async update(email, patch, actor = null) {
        await ensure();
        const params = [email, actor];
        const sets = Object.keys(USER_COLS).filter(k => patch[k] !== undefined).map(k => { params.push(userVal(patch, k)); return `${USER_COLS[k]} = $${params.length}`; });
        const { rows } = await db.query(`UPDATE itcl_users SET ${[...sets, 'updated_by = $2', 'updated_at = now()'].join(', ')} WHERE email = $1 RETURNING *`, params);
        return rows[0] ? userRow(rows[0]) : null;
      },
      async remove(email) { await ensure(); return (await db.query('DELETE FROM itcl_users WHERE email = $1', [email])).rowCount > 0; },
      /** Records the sign-in; fills in the name if none was entered. */
      async signedIn(email, name = '') {
        await ensure();
        await db.query("UPDATE itcl_users SET last_sign_in = now(), name = CASE WHEN name = '' THEN $2 ELSE name END WHERE email = $1", [email, name]);
      },
      async log(email, change, actor = null) { await ensure(); await db.query('INSERT INTO itcl_access_log (by_who, email, change) VALUES ($1, $2, $3)', [actor, email, change]); },
      async history(limit = 100) {
        await ensure();
        const { rows } = await db.query('SELECT at, by_who, email, change FROM itcl_access_log ORDER BY id DESC LIMIT $1', [limit]);
        return rows.map(r => ({ at: r.at.toISOString(), by: r.by_who || null, email: r.email, change: r.change }));
      },
    },
    preferences: {
      async get() {
        await ensure();
        const { rows } = await db.query("SELECT value FROM itcl_preferences WHERE key = 'global'");
        return rows[0] ? rows[0].value : {};
      },
      async set(doc) {
        await ensure();
        await db.query(
          `INSERT INTO itcl_preferences (key, value) VALUES ('global', $1)
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [JSON.stringify(doc)]);
        return doc;
      },
    },
    async flush() {},
    async close() { if (!pool) await db.end(); },
  };
}

module.exports = { createPostgresRepository };
