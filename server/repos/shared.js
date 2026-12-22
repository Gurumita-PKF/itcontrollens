'use strict';
/** Helpers shared by every storage backend. */

/** Summary row for list views: never ships evidence content. */
function summarize(a) {
  const evidence = a.evidence || [];
  return {
    id: a.id,
    name: a.name,
    platform: a.platform,
    notes: a.notes || '',
    evidenceCount: a.evidenceCount ?? evidence.length,
    evidenceBytes: a.evidenceBytes ?? evidence.reduce((n, f) => n + f.content.length, 0),
    stats: a.stats || null,
    createdBy: a.createdBy || null,
    updatedBy: a.updatedBy || a.createdBy || null,
    createdAt: a.createdAt,
    updatedAt: a.updatedAt,
  };
}

/** Case-insensitive name/notes search + platform family filter ("db" matches "db:oracle"). */
function matches(a, { q = '', platform = '' } = {}) {
  const needle = q.toLowerCase();
  if (needle && !a.name.toLowerCase().includes(needle) && !(a.notes || '').toLowerCase().includes(needle)) return false;
  if (platform && a.platform !== platform && !a.platform.startsWith(platform + ':')) return false;
  return true;
}

module.exports = { summarize, matches };
