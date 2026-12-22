'use strict';
/*
 * Shared editable documents (one JSON document per name), edited from the "Controls" menus:
 *  - requirements: the ITGC Requirements Assistant catalogue  { systems: { "<system>": [ { Domain, Control, Requirement, Area, Application } ] } }
 *  - scripts:      evidence collection scripts               { overrides: { linux|unix: { filename, content } }, custom: [ { id, name, desc, filename, command, notes, content } ] }
 * Names and labels are shown in the page, so markup characters are rejected.
 */
const { HttpError } = require('./validate');

const DOC_NAMES = ['requirements', 'scripts', 'sections', 'lists', 'obsform', 'caseform', 'proposalform', 'deliverableform', 'frameworkform', 'fwcontrolform'];
/** Fields that can be renamed but never hidden or made optional (every other form: its title). */
const LOCKED_FIELDS = { obsform: ['observation'], fwcontrolform: ['frameworkId', 'requirement'] };
const FRAMEWORK_BUILTIN_FIELDS = ['title', 'issuedBy', 'date', 'applicableTo', 'link'];
const FWCONTROL_BUILTIN_FIELDS = ['frameworkId', 'domain', 'requirement'];
const PROPOSAL_BUILTIN_FIELDS = ['title', 'client', 'industry', 'serviceLines', 'date', 'amount', 'currency', 'outcome', 'summary', 'tags', 'file'];
const CASE_BUILTIN_FIELDS = ['title', 'client', 'anonymize', 'industry', 'serviceLines', 'start', 'end', 'status', 'location', 'problem', 'solution', 'value', 'team', 'deliverablesText', 'metrics', 'tags', 'file'];
/** Fields of the IT observation form (built-in ones can be renamed / hidden; custom ones added). */
const OBS_BUILTIN_FIELDS = ['date', 'company', 'industry', 'office', 'partner', 'teamLeader', 'process', 'controlArea', 'system', 'observation', 'risk', 'recommendation', 'controlType', 'mitigation', 'file'];
const DELIVERABLE_BUILTIN_FIELDS = ['title', 'client', 'industry', 'serviceLines', 'type', 'date', 'summary', 'tags', 'file'];
const FIELD_TYPES = ['text', 'long', 'select', 'month'];
/** Dropdown lists used by IT observations (edited in ITKX → Controls). */
const LIST_KEYS = ['industry', 'office', 'domain', 'controlType', 'location', 'serviceLines', 'deliverableType', 'applicableTo', 'fwDomain'];
/** Platforms on the Evidence Collection Scripts page that can get a script from Controls. */
const SCRIPT_SLOTS = ['windows', 'mssql', 'oracle-db', 'mysql', 'postgresql', 'sap-hana', 'sap-ecc', 'sap-s4'];
const BUILTIN_SECTIONS = ['observations', 'case', 'proposal', 'deliverable', 'report', 'frameworks'];
const NO_MARKUP = /[<>"'`]/;
const MB = 1024 * 1024;

function text(v, max, label, { markup = true, required = false } = {}) {
  const s = v == null ? '' : String(v);
  if (s.length > max) throw new HttpError(400, `${label} is too long (max ${max} characters).`);
  if (!markup && NO_MARKUP.test(s)) throw new HttpError(400, `${label} cannot contain < > " ' or \`.`);
  if (required && !s.trim()) throw new HttpError(400, `${label} is required.`);
  return s;
}

function validateDoc(name, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'Body must be an object.');
  if (name === 'requirements') {
    const systems = body.systems;
    if (!systems || typeof systems !== 'object' || Array.isArray(systems)) throw new HttpError(400, 'systems must be an object.');
    const names = Object.keys(systems);
    if (names.length > 150) throw new HttpError(400, 'Too many systems (max 150).');
    const out = {};
    for (const n of names) {
      const sys = text(n, 80, 'System name', { markup: false, required: true }).trim();
      const rows = systems[n];
      if (!Array.isArray(rows) || rows.length > 500) throw new HttpError(400, `"${sys}" must be a list of up to 500 requirements.`);
      out[sys] = rows.map((r, i) => ({
        'S.No': i + 1,
        Area: text(r && r.Area, 60, 'Area', { markup: false }) || 'ITGC',
        Application: text(r && r.Application, 120, 'Application', { markup: false }) || sys,
        Domain: text(r && r.Domain, 120, 'Domain', { markup: false }),
        Control: text(r && r.Control, 200, 'Control', { markup: false }),
        Requirement: text(r && r.Requirement, 5000, 'Requirement', { required: true }),
      }));
    }
    return { systems: out };
  }
  if (name === 'scripts') {
    const overrides = {};
    for (const k of ['linux', 'unix']) {
      const o = body.overrides && body.overrides[k];
      if (!o) continue;
      overrides[k] = { filename: text(o.filename, 100, 'File name', { markup: false, required: true }), content: text(o.content, MB, 'Script', { required: true }) };
    }
    const custom = Array.isArray(body.custom) ? body.custom : [];
    if (custom.length > 50) throw new HttpError(400, 'Too many scripts (max 50).');
    const ids = new Set(), slots = new Set();
    return {
      overrides,
      custom: custom.map(c => {
        const id = String(c && c.id || '');
        if (!/^[a-z0-9-]{1,40}$/.test(id) || ids.has(id)) throw new HttpError(400, 'Each script needs a unique id.');
        ids.add(id);
        const platform = c.platform ? String(c.platform) : '';
        if (platform && (!SCRIPT_SLOTS.includes(platform) || slots.has(platform))) throw new HttpError(400, 'Each platform can have one script.');
        if (platform) slots.add(platform);
        return {
          id,
          platform,
          name: text(c.name, 80, 'Script name', { markup: false, required: true }),
          desc: text(c.desc, 300, 'Description', { markup: false }),
          filename: text(c.filename, 100, 'File name', { markup: false, required: true }),
          command: text(c.command, 300, 'Execution command'),
          notes: text(c.notes, 2000, 'Notes'),
          content: text(c.content, MB, 'Script', { required: true }),
        };
      }),
    };
  }
  if (name.endsWith('form')) {
    const OBS_BUILTIN = { caseform: CASE_BUILTIN_FIELDS, proposalform: PROPOSAL_BUILTIN_FIELDS, deliverableform: DELIVERABLE_BUILTIN_FIELDS, frameworkform: FRAMEWORK_BUILTIN_FIELDS, fwcontrolform: FWCONTROL_BUILTIN_FIELDS }[name] || OBS_BUILTIN_FIELDS, LOCKED = LOCKED_FIELDS[name] || ['title'];
    if (!Array.isArray(body.fields) || body.fields.length > 70) throw new HttpError(400, 'fields must be a list (max 70).');
    const seen = new Set();
    const fields = body.fields.map(f => {
      const key = String(f && f.key || '');
      const builtin = OBS_BUILTIN.includes(key);
      if ((!builtin && !/^x_[a-z0-9_]{1,40}$/.test(key)) || seen.has(key)) throw new HttpError(400, 'Each field needs a unique name.');
      seen.add(key);
      const out = { key, builtin, label: text(f.label, 60, 'Field name', { markup: false, required: true }).trim(), hidden: !LOCKED.includes(key) && f.hidden === true, required: LOCKED.includes(key) || f.required === true };
      if (!builtin) {
        out.type = FIELD_TYPES.includes(f.type) ? f.type : 'text';
        if (out.type === 'select') {
          if (!Array.isArray(f.options) || f.options.length > 200) throw new HttpError(400, 'A dropdown can have up to 200 options.');
          out.options = [...new Set(f.options.map(o => text(o, 120, 'Option', { markup: false, required: true }).trim()))];
        }
      }
      return out;
    });
    if (fields.filter(f => !f.builtin).length > 50) throw new HttpError(400, 'Up to 50 custom fields.');
    return { fields };
  }
  if (name === 'lists') {
    const out = {};
    for (const k of LIST_KEYS) {
      if (!Array.isArray(body[k])) continue;
      if (body[k].length > 200) throw new HttpError(400, 'A list can have up to 200 values.');
      out[k] = [...new Set(body[k].map(v => text(v, 120, 'List value', { markup: false, required: true }).trim()))];
    }
    return out;
  }
  if (name === 'sections') {
    const builtins = {};
    for (const k of BUILTIN_SECTIONS) {
      const b = body.builtins && body.builtins[k];
      if (!b) continue;
      builtins[k] = { label: text(b.label, 60, 'Section name', { markup: false }).trim(), desc: text(b.desc, 200, 'Description', { markup: false }).trim(), hidden: b.hidden === true };
    }
    return { builtins };
  }
  throw new HttpError(404, 'Unknown document.');
}

module.exports = { DOC_NAMES, validateDoc };
