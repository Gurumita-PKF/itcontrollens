'use strict';
/*
 * JSON-file backend (local / single-server use).
 * One JSON file per collection; writes are serialised and committed atomically (tmp + rename).
 * Not for serverless hosts such as Vercel: their filesystem is read-only / ephemeral.
 */
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { SEPARATE_KINDS } = require('../validate');
const { summarize, matches } = require('./shared');
const { emailOf } = require('../access');
const { memMatch, memQuery, memFacets, memStats, fingerprint } = require('../observations');

class Collection {
  constructor(file) {
    this.file = file;
    this.queue = Promise.resolve();
    this.data = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : { items: {}, doc: {} };
    this.data.items ||= {};
    this.data.doc ||= {};
  }
  persist() {
    const snapshot = JSON.stringify(this.data);
    this.queue = this.queue.then(async () => {
      const tmp = `${this.file}.${process.pid}.tmp`;
      await fsp.writeFile(tmp, snapshot);
      await fsp.rename(tmp, this.file);
    });
    return this.queue;
  }
}

function createFileRepository(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const a = new Collection(path.join(dataDir, 'assessments.json'));
  const p = new Collection(path.join(dataDir, 'preferences.json'));
  const k = new Collection(path.join(dataDir, 'knowledge.json'));
  const kf = new Collection(path.join(dataDir, 'knowledge-files.json'));
  const ob = new Collection(path.join(dataDir, 'observations.json'));
  const of = new Collection(path.join(dataDir, 'observation-files.json'));
  const dc = new Collection(path.join(dataDir, 'docs.json'));
  const us = new Collection(path.join(dataDir, 'users.json'));
  ob.data.doc.seq ||= 0;
  const obs = () => Object.values(ob.data.items);

  return {
    kind: 'file',
    async ready() {},
    assessments: {
      async list(filter) {
        return Object.values(a.data.items)
          .filter(x => matches(x, filter) && (!filter || !filter.owner || emailOf(x.createdBy) === filter.owner))
          .sort((x, y) => y.updatedAt.localeCompare(x.updatedAt))
          .map(summarize);
      },
      async get(id) { return a.data.items[id] || null; },
      async create(record, actor = null) {
        const now = new Date().toISOString();
        const item = { ...record, id: crypto.randomUUID(), createdAt: now, updatedAt: now, createdBy: actor, updatedBy: actor };
        a.data.items[item.id] = item;
        await a.persist();
        return summarize(item);
      },
      async update(id, patch, actor = null) {
        const existing = a.data.items[id];
        if (!existing) return null;
        const item = { ...existing, ...patch, id, createdAt: existing.createdAt, createdBy: existing.createdBy || null, updatedAt: new Date().toISOString(), updatedBy: actor || existing.updatedBy || null };
        a.data.items[id] = item;
        await a.persist();
        return summarize(item);
      },
      async remove(id) {
        if (!a.data.items[id]) return false;
        delete a.data.items[id];
        await a.persist();
        return true;
      },
    },
    preferences: {
      async get() { return p.data.doc; },
      async set(doc) { p.data.doc = doc; await p.persist(); return doc; },
    },
    knowledge: {
      async list({ kind = '' } = {}) {
        return Object.values(k.data.items)
          .filter(x => (kind ? x.kind === kind : !SEPARATE_KINDS.includes(x.kind)))
          .sort((x, y) => y.updatedAt.localeCompare(x.updatedAt));
      },
      async get(id) { return k.data.items[id] || null; },
      async save(id, { item, file }, actor = null) {
        const existing = id ? k.data.items[id] : null;
        if (id && !existing) return null;
        const now = new Date().toISOString();
        const newId = id || crypto.randomUUID();
        let meta = existing ? existing.file || null : null;
        if (file === null) { meta = null; delete kf.data.items[newId]; }
        else if (file) {
          kf.data.items[newId] = file;
          meta = { name: file.name, type: file.type, size: Buffer.byteLength(file.data, 'base64') };
        }
        const rec = { ...item, id: newId, file: meta, createdAt: existing ? existing.createdAt : now, updatedAt: now,
          createdBy: existing ? existing.createdBy || null : actor, updatedBy: actor || (existing && existing.updatedBy) || null };
        k.data.items[newId] = rec;
        await Promise.all([k.persist(), file !== undefined ? kf.persist() : null]);
        return rec;
      },
      async remove(id) {
        if (!k.data.items[id]) return false;
        delete k.data.items[id];
        delete kf.data.items[id];
        await Promise.all([k.persist(), kf.persist()]);
        return true;
      },
      async file(id) {
        const meta = k.data.items[id] && k.data.items[id].file;
        const f = kf.data.items[id];
        return meta && f ? { name: f.name, type: f.type, data: Buffer.from(f.data, 'base64') } : null;
      },
    },
    observations: {
      async query(params) { return memQuery(obs(), params); },
      async facets() { return memFacets(obs()); },
      async stats(range) { return memStats(obs(), range); },
      async get(id) {
        const o = ob.data.items[id];
        if (!o) return null;
        const f = of.data.items[id];
        return { ...o, file: f ? { name: f.name, type: f.type, size: Buffer.byteLength(f.data, 'base64') } : null };
      },
      async setFile(id, file) {
        if (!ob.data.items[id]) return false;
        if (file) of.data.items[id] = { name: file.name, type: file.type, data: file.data.toString('base64') }; else delete of.data.items[id];
        await of.persist();
        return true;
      },
      async getFile(id) { const f = of.data.items[id]; return f && ob.data.items[id] ? { name: f.name, type: f.type, data: Buffer.from(f.data, 'base64') } : null; },
      async create(rec, actor = null, batch = null) {
        const now = new Date().toISOString();
        const item = { ...rec, id: crypto.randomUUID(), no: ++ob.data.doc.seq, batch, createdAt: now, updatedAt: now, createdBy: actor, updatedBy: actor };
        ob.data.items[item.id] = item;
        await ob.persist();
        return item;
      },
      async update(id, rec, actor = null) {
        const e = ob.data.items[id];
        if (!e) return null;
        const item = { ...e, ...rec, id, no: e.no, batch: e.batch, createdAt: e.createdAt, createdBy: e.createdBy, updatedAt: new Date().toISOString(), updatedBy: actor || e.updatedBy };
        ob.data.items[id] = item;
        await ob.persist();
        return item;
      },
      async remove(id) {
        if (!ob.data.items[id]) return false;
        delete ob.data.items[id];
        if (of.data.items[id]) { delete of.data.items[id]; await of.persist(); }
        await ob.persist();
        return true;
      },
      // ---- Excel imports: batches live in the observations file's doc
      async importRows({ batch, label, mapping, skipDuplicates = true }, rows, actor = null) {
        const batches = (ob.data.doc.batches ||= {});
        if (!batches[batch]) batches[batch] = { batch, label, mapping, importedBy: actor, importedAt: new Date().toISOString() };
        const seen = new Set(obs().map(fingerprint));
        const now = new Date().toISOString();
        const duplicates = [];
        let added = 0;
        for (const { row, rec } of rows) {
          const fp = fingerprint(rec);
          if (skipDuplicates && seen.has(fp)) { duplicates.push(row); continue; }
          seen.add(fp);
          const item = { ...rec, id: crypto.randomUUID(), no: ++ob.data.doc.seq, batch, createdAt: now, updatedAt: now, createdBy: actor, updatedBy: actor };
          ob.data.items[item.id] = item;
          added++;
        }
        await ob.persist();
        return { added, duplicates };
      },
      async existing(fps) { const have = new Set(obs().map(fingerprint)); return fps.map((fp, i) => (have.has(fp) ? i : -1)).filter(i => i >= 0); },
      async batchOwner(batch) { const b = (ob.data.doc.batches || {})[batch]; return b ? { importedBy: b.importedBy || null } : null; },
      // Imports are listed from the observations themselves, so ones made by the earlier version are included.
      async getImport(batch) { return (await this.imports(Infinity)).find(b => b.batch === batch) || null; },
      async imports(limit = 50) {
        const meta = ob.data.doc.batches || {}, by = new Map();
        for (const o of obs()) {
          if (!o.batch) continue;
          const b = by.get(o.batch) || by.set(o.batch, { batch: o.batch, label: 'Earlier import', mapping: {}, importedBy: o.createdBy || null, importedAt: o.createdAt, count: 0, ...meta[o.batch] }).get(o.batch);
          b.count++;
          if (!meta[o.batch] && o.createdAt < b.importedAt) b.importedAt = o.createdAt;
        }
        return [...by.values()].sort((x, y) => y.importedAt.localeCompare(x.importedAt)).slice(0, limit).map(b => ({ ...b }));
      },
      async removeImport(batch) {
        let n = 0;
        for (const o of obs()) if (o.batch === batch) { delete ob.data.items[o.id]; if (of.data.items[o.id]) delete of.data.items[o.id]; n++; }
        if (ob.data.doc.batches) delete ob.data.doc.batches[batch];
        await ob.persist();
        await of.persist();
        return n;
      },
      async bulk({ ids, filter }, action, set, actor = null) {
        const targets = ids ? ids.map(id => ob.data.items[id]).filter(Boolean) : memMatch(obs(), filter);
        const now = new Date().toISOString();
        for (const o of targets) {
          if (action === 'delete') delete ob.data.items[o.id];
          else ob.data.items[o.id] = { ...o, ...set, updatedAt: now, updatedBy: actor || o.updatedBy };
        }
        await ob.persist();
        return targets.length;
      },
    },
    docs: {
      async get(name) { return dc.data.items[name] || null; },
      async set(name, data, actor = null) { dc.data.items[name] = { data, updatedAt: new Date().toISOString(), updatedBy: actor }; await dc.persist(); return dc.data.items[name]; },
      async remove(name) { const had = Boolean(dc.data.items[name]); delete dc.data.items[name]; await dc.persist(); return had; },
    },
    // Users & Access: one row per PKF email ID, plus a history of changes
    users: {
      async list() { return Object.values(us.data.items).sort((x, y) => x.email.localeCompare(y.email)); },
      async get(email) { return Object.hasOwn(us.data.items, email) ? us.data.items[email] : null; },
      async create(u, actor = null) {
        if (Object.hasOwn(us.data.items, u.email)) return null;
        const now = new Date().toISOString();
        us.data.items[u.email] = { ...u, lastSignIn: null, createdAt: now, createdBy: actor, updatedAt: now, updatedBy: actor };
        await us.persist();
        return us.data.items[u.email];
      },
      async update(email, patch, actor = null) {
        if (!Object.hasOwn(us.data.items, email)) return null;
        us.data.items[email] = { ...us.data.items[email], ...patch, email, updatedAt: new Date().toISOString(), updatedBy: actor };
        await us.persist();
        return us.data.items[email];
      },
      async remove(email) {
        if (!Object.hasOwn(us.data.items, email)) return false;
        delete us.data.items[email];
        await us.persist();
        return true;
      },
      /** Records the sign-in; fills in the name if none was entered. */
      async signedIn(email, name = '') {
        const u = Object.hasOwn(us.data.items, email) ? us.data.items[email] : null;
        if (!u) return;
        us.data.items[email] = { ...u, name: u.name || name, lastSignIn: new Date().toISOString() };
        await us.persist();
      },
      async log(email, change, actor = null) {
        const h = (us.data.doc.history ||= []);
        h.unshift({ at: new Date().toISOString(), by: actor, email, change });
        h.length = Math.min(h.length, 1000);
        await us.persist();
      },
      async history(limit = 100) { return (us.data.doc.history || []).slice(0, limit); },
    },
    async flush() { await Promise.all([a.queue, p.queue, k.queue, kf.queue, ob.queue, of.queue, dc.queue, us.queue]); },
  };
}

module.exports = { createFileRepository };
