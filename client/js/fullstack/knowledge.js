/*
 * IT ControlLens - Knowledge Repository (ITKX).
 * Proposals, client case studies, deliverables, reports & insights and methodology, linked to each
 * other and stored on the server (/api/knowledge). Renders into #kx-root on the /knowledge page.
 */
(function () {
  'use strict';
  const api = window.ITCLApi;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const toast = (m, t) => (window.ITCLToast ? window.ITCLToast(m, t) : console.log(m));
  const svg = (d, cls = '') => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;

  // ---------------------------------------------------------------- reference data
  const INDUSTRIES = ['Banking', 'NBFC', 'Insurance', 'Capital Markets', 'Manufacturing', 'IT/ITES', 'Healthcare', 'Retail', 'Government/PSU', 'Other'];
  const SERVICE_LINES = ['ITGC', 'SOX/ICoFR', 'SOC 2', 'IS Audit', 'TPRM', 'Software Asset Management', 'Regulatory Assurance (RBI/IRDAI/SEBI)', 'AI Governance', 'DPDP Compliance', 'GRC Advisory', 'Other'];
  const CURRENCIES = ['INR', 'USD', 'EUR', 'GBP', 'AED', 'SGD'];
  const SYMBOL = { INR: '₹', USD: '$', EUR: '€', GBP: '£', AED: 'AED ', SGD: 'S$' };
  const OUTCOMES = ['Pending', 'Won', 'Lost', 'Withdrawn'];
  const STATUSES = ['Completed', 'Ongoing'];
  const DELIVERABLE_TYPES = ['Audit report', 'Management letter', 'Control matrix', 'Presentation', 'Policy / procedure', 'Dashboard', 'Other'];
  const AREAS = ['Access management', 'Change management', 'IT operations', 'Security configuration', 'Backup & recovery', 'IT governance', 'Other'];
  const MAX_FILE = 3 * 1024 * 1024;

  const ICONS = {
    case: '<rect x="3.5" y="7" width="17" height="12.5" rx="2"/><path d="M9 7V5.5A1.5 1.5 0 0110.5 4h3A1.5 1.5 0 0115 5.5V7M3.5 12.5h17"/>',
    proposal: '<path d="M7 3.5h7l4.5 4.5v12.5h-11.5z"/><path d="M14 3.5V8h4.5M9.5 13h5M9.5 16.5h5"/>',
    deliverable: '<path d="M3.5 7.5L12 3.5l8.5 4-8.5 4z"/><path d="M3.5 7.5v9l8.5 4 8.5-4v-9M12 11.5v9"/>',
    report: '<path d="M9 18h6M10 21h4"/><path d="M12 3a6 6 0 00-3.8 10.6c.6.6.8 1.3.8 2.4h6c0-1.1.2-1.8.8-2.4A6 6 0 0012 3z"/>',
    methodology: '<path d="M12 3.5l8.5 4.5-8.5 4.5-8.5-4.5z"/><path d="M3.5 12.5l8.5 4.5 8.5-4.5M3.5 16.5l8.5 4.5 8.5-4.5"/>',
    overview: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
    clip: '<path d="M20 11.5l-8 8a5 5 0 01-7-7l8.5-8.5a3.3 3.3 0 014.7 4.7L9.7 17.2a1.7 1.7 0 01-2.4-2.4L15 7.2"/>',
    link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.6v.1"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    observation: '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V2.8h6V4M8.5 10.5h7M8.5 14h7M8.5 17.5h4"/>',
    framework: '<path d="M12 3.5v17M7.500 20.500h9M5 6.500h14"/><path d="M5 6.500l-2.500 7a2.800 2.800 0 005 0zM19 6.500l-2.500 7a2.800 2.800 0 005 0z"/>',
    upload: '<path d="M12 15V4M7.5 8.5L12 4l4.5 4.5"/><path d="M4 15v3a2 2 0 002 2h12a2 2 0 002-2v-3"/>',
    folder: '<path d="M3.5 7a2 2 0 012-2h4l2 2.5h7a2 2 0 012 2V17a2 2 0 01-2 2h-13a2 2 0 01-2-2z"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
  };

  const KINDS = {
    case: { label: 'Case Studies', one: 'Case study', desc: 'Client credentials: problem, solution, value, team and deliverables.' },
    proposal: { label: 'Proposals', one: 'Proposal', desc: 'Proposals and RFP responses with value and outcome.' },
    deliverable: { label: 'Reports & Deliverables', one: 'Report / deliverable', desc: 'Reports, matrices and other outputs handed to clients.' },
    report: { label: 'Reports & Insights', one: 'Report', desc: 'Reports together with the key insights drawn from them.' },
    methodology: { label: 'IT Audit Methodologies, Standards & Templates', one: 'Testing procedure', desc: 'How each IT control is tested: approach, test steps and templates.' },
  };
  const KIND_ORDER = ['case', 'proposal', 'deliverable', 'report', 'methodology'];
  /** Sections shown in ITKX; the IT Audit Methodologies, Standards & Templates (methodology) lives on the IT Controls Hub. */
  const LIB_KINDS = ['case', 'proposal', 'deliverable']; // Reports & Insights was removed (old records stay in the database)

  /** Form fields. type: text | area | select | chips | check | month | date | number | team | lines | tags | file | related */
  /** Dropdown values edited in ITKX → Controls (loaded by observations.js); built-in lists until then. */
  const listOr = (k, d) => (window.ITKXObs && window.ITKXObs.list && window.ITKXObs.list(k)) || d;
  const FIELDS = {
    title: { label: 'Title', type: 'text', required: true, placeholder: 'e.g. ITGC review for a private sector bank' },
    client: { label: 'Client', type: 'text' },
    anonymize: { label: 'Hide the client name when this is shared ("A leading … client")', type: 'check' },
    industry: { label: 'Industry', type: 'select', get options() { return listOr('industry', INDUSTRIES); } },
    serviceLines: { label: 'Service lines', type: 'chips', get options() { return listOr('serviceLines', SERVICE_LINES); } },
    start: { label: 'Start month', type: 'month' },
    end: { label: 'End month', type: 'month' },
    status: { label: 'Status', type: 'select', options: STATUSES },
    location: { label: 'Location', type: 'select', get options() { return (window.ITKXObs && window.ITKXObs.list && window.ITKXObs.list('location')) || ['Chennai', 'Mumbai', 'Delhi', 'Bengaluru', 'Hyderabad', 'Pune', 'Kolkata', 'Ahmedabad', 'Coimbatore', 'Kochi', 'Overseas']; } },
    problem: { label: 'Problem', type: 'area', hint: 'What challenge or requirement did the client have?' },
    solution: { label: 'Solution', type: 'area', hint: 'Our approach, methodology and tools.' },
    value: { label: 'Value delivered', type: 'area', hint: 'Outcomes and benefits for the client.' },
    metrics: { label: 'Key metrics', type: 'area', rows: 3, hint: 'One per line, e.g. "Controls tested: 120".' },
    team: { label: 'Team', type: 'team', hint: 'One per line: Name - Role' },
    deliverablesText: { label: 'Deliverables', type: 'area', rows: 4, hint: 'What was handed over to the client.' },
    date: { label: 'Date', type: 'date' },
    amount: { label: 'Value', type: 'number' },
    currency: { label: 'Currency', type: 'select', options: CURRENCIES, blank: false },
    outcome: { label: 'Outcome', type: 'select', options: OUTCOMES, blank: false },
    summary: { label: 'Summary', type: 'area' },
    insights: { label: 'Key insights', type: 'lines', hint: 'One insight per line.' },
    type: { label: 'Type', type: 'select', get options() { return listOr('deliverableType', DELIVERABLE_TYPES); } },
    area: { label: 'Control area', type: 'select', options: AREAS },
    version: { label: 'Version', type: 'text', placeholder: 'e.g. 2.1' },
    steps: { label: 'Procedure', type: 'area', rows: 6, hint: 'Test steps, one per line.' },
    tags: { label: 'Tags', type: 'tags', hint: 'Comma separated.' },
    file: { label: 'Attachment', type: 'file' },
    related: { label: 'Linked records', type: 'related' },
    groupId: { label: 'Group', type: 'group' },
  };
  const FORMS = {
    case: [['title'], ['client', 'industry'], ['anonymize'], ['serviceLines'], ['start', 'end', 'status', 'location'], ['problem'], ['solution'], ['value'], ['team', 'deliverablesText'], ['metrics'], ['tags'], ['file:Upload document (any format)']],
    proposal: [['title', 'groupId'], ['client', 'industry'], ['serviceLines'], ['date', 'amount', 'currency', 'outcome'], ['summary:Scope of work'], ['tags'], ['file'], ['related']],
    deliverable: [['title', 'groupId'], ['client', 'industry'], ['serviceLines'], ['type', 'date'], ['summary:Description'], ['tags'], ['file'], ['related']],
    report: [['title', 'groupId'], ['client', 'industry'], ['serviceLines'], ['date'], ['summary'], ['insights'], ['tags'], ['file'], ['related']],
    methodology: [['title', 'groupId'], ['serviceLines'], ['version'], ['summary:Overview'], ['steps:Test steps'], ['tags'], ['file:Template or attachment'], ['related']],
  };
  /** Which records each kind is usually linked to (offered first in the link picker). */
  const LINKS = { case: ['proposal', 'deliverable', 'report', 'methodology'], proposal: ['case'], deliverable: ['case', 'report'], report: ['case', 'methodology'], methodology: ['report'] };

  const GROUPS = {
    custom: 'My groups', none: 'No grouping', serviceLine: 'Service line', industry: 'Industry', client: 'Client', year: 'Year',
    outcome: 'Outcome', type: 'Type', area: 'Control area', status: 'Status',
  };
  const GROUPS_FOR = {
    case: ['none', 'serviceLine', 'industry', 'client', 'year', 'status'],
    proposal: ['none', 'outcome', 'serviceLine', 'industry', 'client', 'year'],
    deliverable: ['none', 'type', 'serviceLine', 'client', 'year'],
    report: ['custom', 'none', 'serviceLine', 'industry', 'client', 'year'],
    methodology: ['custom', 'none', 'serviceLine'],
  };

  // ---------------------------------------------------------------- state
  // ---- Configurable forms (case study, proposal): built-in fields can be renamed / reordered / hidden / required;
  //      the admin can add fields (ITKX → Controls). Their values are stored in item.extra.
  const FTYPE = { text: 'text', number: 'text', select: 'select', month: 'month', date: 'month', area: 'long', lines: 'long', team: 'long', chips: 'chips', check: 'check', tags: 'text', file: 'file' };
  const FORM_SPECS = {
    case: { doc: 'caseform', what: 'case study', keys: ['title', 'client', 'industry', 'location', 'anonymize', 'serviceLines', 'start', 'end', 'status', 'problem', 'solution', 'value', 'team', 'deliverablesText', 'metrics', 'tags', 'file'],
      labels: { file: 'Upload document (any format)', anonymize: 'Hide client name when shared' },
      notes: { industry: 'Its values are the Industry dropdown list (shared with IT observations).', location: 'Its values are the Location dropdown list.', serviceLines: 'Its values are the Service lines list.' } },
    proposal: { doc: 'proposalform', what: 'proposal', keys: ['title', 'client', 'industry', 'serviceLines', 'date', 'amount', 'currency', 'outcome', 'summary', 'tags', 'file'],
      labels: { summary: 'Scope of work', file: 'Upload document (any format)', date: 'Date submitted' },
      notes: { industry: 'Its values are the Industry dropdown list (shared).', serviceLines: 'Its values are the Service lines list (shared).' } },
    deliverable: { doc: 'deliverableform', what: 'report / deliverable', keys: ['title', 'client', 'industry', 'serviceLines', 'type', 'date', 'summary', 'tags', 'file'],
      labels: { summary: 'Description', file: 'Upload document (any format)' },
      notes: { type: 'Its values are the Report / deliverable type list.', industry: 'Its values are the Industry dropdown list (shared).', serviceLines: 'Its values are the Service lines list (shared).' } },
  };
  const FCFG = {};
  Object.entries(FORM_SPECS).forEach(([kind, sp]) => {
    const defaults = sp.keys.map(key => ({ key, label: sp.labels[key] || FIELDS[key].label, builtin: true, hidden: false, required: key === 'title', type: FTYPE[FIELDS[key].type] || 'text' }));
    FCFG[kind] = { ...sp, kind, defaults, fields: JSON.parse(JSON.stringify(defaults)) };
  });
  function mergeForm(kind, saved) {
    const D = FCFG[kind].defaults;
    const out = saved.filter(f => !f.builtin || D.some(d => d.key === f.key)).map(f => {
      if (!f.builtin) return f;
      const d = D.find(x => x.key === f.key);
      return { ...d, label: f.label || d.label, hidden: d.key === 'title' ? false : Boolean(f.hidden), required: d.key === 'title' || Boolean(f.required) };
    });
    D.forEach(d => { if (!out.some(f => f.key === d.key)) out.push({ ...d }); });
    return out;
  }
  const cfgField = (kind, k) => FCFG[kind].fields.find(f => f.key === k);
  const formLabel = (kind, k, d) => (cfgField(kind, k) || {}).label || d;
  const formShown = (kind, k) => !(cfgField(kind, k) || {}).hidden;
  const caseLabel = (k, d) => formLabel('case', k, d);
  const caseShown = k => formShown('case', k);
  /** Register this form's own fields and rebuild its layout: short fields side by side (up to 3), long ones on their own row. */
  function applyForm(kind) {
    const F = FCFG[kind].fields;
    Object.keys(FIELDS).filter(k => /^x_/.test(k)).forEach(k => delete FIELDS[k]);
    F.filter(f => !f.builtin).forEach(f => { FIELDS[f.key] = { label: f.label, type: { text: 'text', long: 'area', select: 'select', month: 'month' }[f.type] || 'text', options: f.options || [], custom: true, rows: 3 }; });
    const rows = [];
    let row = [];
    const flush = () => { if (row.length) rows.push(row); row = []; };
    F.filter(f => !f.hidden).forEach(f => {
      const spec = f.key + ':' + f.label + (f.required && f.key !== 'title' ? ' *' : '');
      if (['text', 'select', 'month'].includes(f.type) && f.key !== 'title') { row.push(spec); if (row.length === 3) flush(); }
      else { flush(); rows.push([spec]); }
    });
    flush();
    FORMS[kind] = rows;
  }
  const formModel = kind => ({
    what: FCFG[kind].what, locked: 'title', defaults: FCFG[kind].defaults,
    fields: () => FCFG[kind].fields,
    listNote: k => FCFG[kind].notes[k] || '',
    async save(next) { const r = await api.saveDoc(FCFG[kind].doc, { fields: next }); FCFG[kind].fields = mergeForm(kind, r.data.fields); applyForm(kind); },
  });
  /** Values of the admin's own fields shown in a record's details. */
  const customOf = it => (FCFG[it.kind] ? FCFG[it.kind].fields.filter(f => !f.builtin && !f.hidden && (it.extra || {})[f.key]) : []);

  // ---- Your own sections (kind "s:<section id>"): registered from the "section" records on load.
  const BASE_LIB = LIB_KINDS.slice(), BASE_ORDER = KIND_ORDER.slice();
  const CUSTOM_FORM = [['title', 'groupId'], ['client', 'industry'], ['serviceLines'], ['date'], ['summary:Description'], ['tags'], ['file'], ['related']];
  const isCustom = k => /^s:/.test(k || '');
  const oneOf = k => (isCustom(k) ? 'record' : KINDS[k].one.toLowerCase());
  const BUILTIN_DEFAULTS = Object.fromEntries(BASE_LIB.map(k => [k, { label: KINDS[k].label, desc: KINDS[k].desc }]));
  BUILTIN_DEFAULTS.observations = { label: 'IT Observations', desc: 'IT audit observations from every engagement: search, filter and analyse.' };
  BUILTIN_DEFAULTS.frameworks = { label: 'Relevant IT Governance Frameworks', desc: 'Standards and regulations as issued by various bodies along with its applicability and requirements.' };
  const bi = k => (S.builtins && S.builtins[k]) || {};
  const obsLabel = () => bi('observations').label || BUILTIN_DEFAULTS.observations.label;
  const obsHidden = () => bi('observations').hidden === true;
  const fwHidden = () => bi('frameworks').hidden === true;
  /** Built-in sections with their own page: name and icon. */
  const ownPage = k => (k === 'observations' ? [obsLabel(), ICONS.observation] : k === 'frameworks' ? [HEADS.frameworks[0], ICONS.framework] : null);
  function applySections() {
    BASE_LIB.forEach(k => { KINDS[k].label = bi(k).label || BUILTIN_DEFAULTS[k].label; KINDS[k].desc = bi(k).desc || BUILTIN_DEFAULTS[k].desc; });
    HEADS.frameworks = [bi('frameworks').label || BUILTIN_DEFAULTS.frameworks.label, bi('frameworks').desc || BUILTIN_DEFAULTS.frameworks.desc];
    HEADS.observations = [obsLabel(), bi('observations').desc || BUILTIN_DEFAULTS.observations.desc];
    Object.keys(KINDS).filter(isCustom).forEach(k => { delete KINDS[k]; delete FORMS[k]; delete LINKS[k]; delete GROUPS_FOR[k]; delete ICONS[k]; });
    const keys = S.sections.slice().sort((a, b) => a.createdAt.localeCompare(b.createdAt)).map(sec => {
      const k = 's:' + sec.id;
      KINDS[k] = { label: sec.title, one: sec.title, desc: sec.summary || 'Your own section of the repository.', section: sec };
      FORMS[k] = CUSTOM_FORM;
      LINKS[k] = ['case', 'proposal', 'deliverable', 'report'];
      GROUPS_FOR[k] = ['custom', 'none', 'serviceLine', 'industry', 'client', 'year'];
      ICONS[k] = ICONS.folder;
      return k;
    });
    LIB_KINDS.splice(0, LIB_KINDS.length, ...BASE_LIB.filter(k => !bi(k).hidden), ...keys);
    KIND_ORDER.splice(0, KIND_ORDER.length, ...BASE_ORDER, ...keys);
  }

  const S = { items: [], groups: [], sections: [], loaded: false, loading: null, tab: 'overview', q: '', industry: '', serviceLine: '', group: {}, sel: new Set() };
  const byId = id => S.items.find(x => x.id === id);
  const groupsOf = kind => S.groups.filter(g => g.section === kind).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const groupName = it => { const g = it.groupId && S.groups.find(x => x.id === it.groupId); return g ? g.title : ''; };

  // ---------------------------------------------------------------- helpers
  function money(amount, currency) {
    if (amount == null || amount === '') return '';
    const sym = SYMBOL[currency] || '';
    if (currency === 'INR' || !currency) {
      if (amount >= 1e7) return `₹${(amount / 1e7).toFixed(2)} Cr`;
      if (amount >= 1e5) return `₹${(amount / 1e5).toFixed(2)} L`;
      return '₹' + Number(amount).toLocaleString('en-IN');
    }
    return sym + Number(amount).toLocaleString('en-US');
  }
  const clientName = it => (it.anonymize ? `A leading ${it.industry || 'enterprise'} client` : it.client || '');
  const monthLabel = m => { if (!m) return ''; const d = new Date(m.length === 7 ? m + '-01' : m); return isNaN(d) ? m : d.toLocaleDateString('en-GB', m.length === 7 ? { month: 'short', year: 'numeric' } : { day: 'numeric', month: 'short', year: 'numeric' }); };
  const period = it => [monthLabel(it.start), it.end ? monthLabel(it.end) : it.status === 'Ongoing' ? 'present' : ''].filter(Boolean).join(' – ');
  const dateOf = it => it.date || it.start || it.createdAt || '';
  const yearOf = it => (dateOf(it) || '').slice(0, 4) || 'Undated';
  const lines = s => String(s || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const person = s => String(s || '').split(' <')[0];
  function relTime(iso) {
    const s = (Date.now() - new Date(iso)) / 1000;
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    if (s < 86400 * 7) return Math.floor(s / 86400) + ' d ago';
    return new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  }
  const fmtSize = n => (n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB');
  const kindBadge = k => `<span class="kx-kind kx-kind-${k}">${svg(ICONS[k])}${esc(KINDS[k].one)}</span>`;

  /** Records linked to an item in either direction. */
  function linksOf(it) {
    const ids = new Set(it.related || []);
    S.items.forEach(o => { if (o.id !== it.id && (o.related || []).includes(it.id)) ids.add(o.id); });
    return [...ids].map(byId).filter(Boolean);
  }

  function haystack(it) {
    return [it.title, groupName(it), it.client, it.industry, (it.serviceLines || []).join(' '), (it.tags || []).join(' '), it.summary, it.problem, it.solution,
      it.value, it.type, it.area, it.outcome, (it.insights || []).join(' '), (it.team || []).map(m => m.name + ' ' + m.role).join(' ')].join(' ').toLowerCase();
  }
  function filtered(kind) {
    const q = S.q.trim().toLowerCase();
    return S.items.filter(it => (!kind || it.kind === kind)
      && (!S.industry || it.industry === S.industry)
      && (!S.serviceLine || (it.serviceLines || []).includes(S.serviceLine))
      && (!q || q.split(/\s+/).every(w => haystack(it).includes(w))));
  }

  // ---------------------------------------------------------------- data
  async function load(force) {
    if (S.loading) return S.loading;
    if (S.loaded && !force) return;
    S.loading = Promise.all([api.listKnowledge({}, { interactive: false }), api.getDoc('sections').catch(() => null), api.getDoc('caseform').catch(() => null), api.getDoc('proposalform').catch(() => null), api.getDoc('deliverableform').catch(() => null)])
      .then(([rows, doc, cf, pf, df]) => {
        [['case', cf], ['proposal', pf], ['deliverable', df]].forEach(([k, d]) => { FCFG[k].fields = d && d.data && Array.isArray(d.data.fields) ? mergeForm(k, d.data.fields) : JSON.parse(JSON.stringify(FCFG[k].defaults)); applyForm(k); });
        S.builtins = (doc && doc.data && doc.data.builtins) || {};
        S.items = rows.filter(r => r.kind !== 'group' && r.kind !== 'section');
        S.groups = rows.filter(r => r.kind === 'group');
        S.sections = rows.filter(r => r.kind === 'section');
        applySections();
        S.loaded = true; S.error = null;
      })
      .catch(e => { S.error = e; })
      .finally(() => { S.loading = null; render(); });
    return S.loading;
  }

  // ---------------------------------------------------------------- shell
  function mount() {
    const root = $('kx-root');
    if (!root || root.dataset.ready) return;
    root.dataset.ready = '1';
    setTimeout(() => {
      // sidebar groups open and close; the choice is remembered on this device
      let shut = {};
      try { shut = JSON.parse(localStorage.getItem('kx-nav-shut') || '{}'); } catch (e) { shut = {}; }
      const apply = (btn) => { const closed = !!shut[btn.dataset.grp]; btn.setAttribute('aria-expanded', String(!closed)); document.getElementById(btn.dataset.grp).classList.toggle('kx-shut', closed); };
      const shell = root.querySelector('.kx-shell'), railBtn = $('kx-rail-btn');
      const setRail = (on) => {
        shell.classList.toggle('kx-rail', on);
        railBtn.setAttribute('aria-expanded', String(!on));
        railBtn.title = on ? 'Expand sidebar' : 'Collapse sidebar';
        railBtn.querySelector('.sr-only').textContent = railBtn.title;
      };
      let rail = false;
      try { rail = localStorage.getItem('kx-rail') === '1'; } catch (e) {}
      setRail(rail);
      railBtn.addEventListener('click', () => { rail = !rail; try { localStorage.setItem('kx-rail', rail ? '1' : '0'); } catch (e) {} setRail(rail); });
      root.querySelectorAll('.kx-nav-toggle').forEach(btn => {
        apply(btn);
        btn.addEventListener('click', () => { shut[btn.dataset.grp] = !shut[btn.dataset.grp]; try { localStorage.setItem('kx-nav-shut', JSON.stringify(shut)); } catch (e) {} apply(btn); });
      });
    });
    root.innerHTML = `
      <div class="kx-shell">
        <aside class="kx-nav" aria-label="Knowledge Repository sections">
          <button type="button" class="kx-rail-btn" id="kx-rail-btn" aria-expanded="true" title="Collapse sidebar"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M11 17l-5-5 5-5M18 17l-5-5 5-5"/></svg><span class="sr-only">Collapse sidebar</span></button>
          <div class="kx-nav-brand"><span class="kx-kicker">ITKX</span><strong>Knowledge Repository</strong></div>
          <button type="button" class="kx-nav-label kx-nav-toggle" data-grp="kx-nav-dash" aria-expanded="true" aria-controls="kx-nav-dash"><span>Dashboard</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button><div class="kx-nav-grp" id="kx-nav-dash"></div>
          <button type="button" class="kx-nav-label kx-nav-toggle" data-grp="kx-nav-repo" aria-expanded="true" aria-controls="kx-nav-repo"><span>Repository</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button><div class="kx-nav-grp" id="kx-nav-repo"></div>
          <button type="button" class="kx-nav-label kx-nav-toggle" data-grp="kx-nav-manage" aria-expanded="true" aria-controls="kx-nav-manage"><span>Manage</span><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button><div class="kx-nav-grp" id="kx-nav-manage"></div>
        </aside>
        <div class="kx-main">
          <header class="kx-head">
            <div class="kx-head-text"><span class="kx-head-icon" id="kx-head-icon" aria-hidden="true"></span><div><p class="kx-crumb" id="kx-crumb">Knowledge Repository</p><h2 id="kx-title">Dashboard</h2><p id="kx-sub"></p></div></div>
            <div class="kx-head-actions" id="kx-head-actions">
              <label class="kx-search">${svg(ICONS.search)}<input id="kx-q" type="search" placeholder="Search the library…" aria-label="Search the knowledge library"></label>
              <div class="kx-new">
                <button type="button" class="btn btn-primary" id="kx-new-btn" aria-haspopup="true" aria-expanded="false">${svg(ICONS.plus)}New</button>
                <div class="kx-menu hidden" id="kx-new-menu" role="menu">
                  <button type="button" role="menuitem" data-new="observation"><span class="kx-menu-icon kx-tone-observation">${svg(ICONS.observation)}</span><span><strong>IT observation</strong><small>An IT audit observation with risk, impact and recommendation.</small></span></button>
                  ${LIB_KINDS.map(k => `<button type="button" role="menuitem" data-new="${k}"><span class="kx-menu-icon kx-tone-${k}">${svg(ICONS[k])}</span><span><strong>${esc(KINDS[k].one)}</strong><small>${esc(KINDS[k].desc)}</small></span></button>`).join('')}
                </div>
              </div>
            </div>
          </header>
          <div id="kx-body" class="kx-body"></div>
          ${flowButton()}
        </div>
      </div>`;

    const btn = $('kx-new-btn'), menu = $('kx-new-menu');
    const closeMenu = () => { menu.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
    btn.addEventListener('click', e => { e.stopPropagation(); const open = menu.classList.toggle('hidden'); btn.setAttribute('aria-expanded', String(!open)); });
    document.addEventListener('click', e => { if (!e.target.closest('.kx-new')) closeMenu(); });
    menu.addEventListener('click', e => {
      const b = e.target.closest('[data-new]');
      if (!b) return;
      closeMenu();
      if (b.dataset.new === 'observation') { if (window.ITKXObs) window.ITKXObs.openEditor({}); } else openEditor({ kind: b.dataset.new });
    });

    let t;
    $('kx-q').addEventListener('input', e => { clearTimeout(t); t = setTimeout(() => { S.q = e.target.value; if (S.q && S.tab === 'overview') S.tab = 'all'; render(); }, 150); });
    root.addEventListener('click', onBodyClick);
    root.addEventListener('change', onBodyChange);
  }

  function onBodyClick(e) {
    const t = e.target;
    const open = t.closest('[data-open]');
    const tick = t.closest('[data-kx-sel]');
    if (tick) { if (tick.checked) S.sel.add(tick.dataset.kxSel); else S.sel.delete(tick.dataset.kxSel); syncSelection(); return; }
    if (t.closest('.kx-card-check')) return; // the click on the label reaches the box itself next
    if (t.closest('[data-kx-sel-all]')) { filtered(S.tab).forEach(it => S.sel.add(it.id)); syncSelection(true); return; }
    if (t.closest('[data-kx-sel-clear]')) { S.sel.clear(); syncSelection(true); return; }
    if (open && !t.closest('a')) { openDetail(open.dataset.open); return; }
    const tab = t.closest('[data-tab]');
    if (tab) { goTo(tab.dataset.tab); return; }
    if (t.closest('[data-flow]')) { openFlow(); return; }
    const go = t.closest('[data-go]');
    if (go) { goTo(go.dataset.go); return; }
    const exAs = t.closest('[data-kx-export-as]');
    if (exAs) { t.closest('.ob-export').querySelector('.ob-export-menu').classList.add('hidden'); exportKind(S.tab, exAs.dataset.kxExportAs); return; }
    const ex = t.closest('[data-kx-export]');
    if (ex) { const menu = ex.parentNode.querySelector('.ob-export-menu'); menu.classList.toggle('hidden'); ex.setAttribute('aria-expanded', String(!menu.classList.contains('hidden'))); return; }
    if (t.closest('[data-csv-template]')) { window.ITKXImport.downloadCsvTemplate('proposal'); return; }
    const imp = t.closest('[data-import]');
    if (imp) { window.ITKXImport.open(imp.dataset.import); return; }
    const add = t.closest('[data-add]');
    if (add) { openEditor({ kind: add.dataset.add, groupId: add.dataset.group || '' }); return; }
    if (t.closest('[data-manage-groups]')) { openGroups(S.tab); return; }
    if (t.closest('[data-add-section]')) { openSection(); return; }
    const gf = t.closest('[data-groups-for]');
    if (gf) { openGroups(gf.dataset.groupsFor); return; }
    const se = t.closest('[data-section-edit]');
    if (se) { openSection(S.sections.find(x => x.id === se.dataset.sectionEdit)); return; }
    const be = t.closest('[data-builtin-edit]');
    if (be) { openBuiltin(be.dataset.builtinEdit); return; }
    const bd = t.closest('[data-builtin-delete]');
    if (bd) { deleteBuiltin(bd.dataset.builtinDelete); return; }
    const br = t.closest('[data-builtin-restore]');
    if (br) { saveBuiltin(br.dataset.builtinRestore, { hidden: false }, 'Section restored.'); return; }
    const sd = t.closest('[data-section-delete]');
    if (sd) { deleteSection(S.sections.find(x => x.id === sd.dataset.sectionDelete)); return; }
    if (t.closest('[data-new-obs]')) { if (window.ITKXObs) window.ITKXObs.openEditor({}); return; }
    if (t.closest('[data-section-settings]')) { openSection(KINDS[S.tab] && KINDS[S.tab].section); return; }
    if (t.closest('[data-clear]')) { S.q = ''; S.industry = ''; S.serviceLine = ''; $('kx-q').value = ''; render(); return; }
    if (t.closest('[data-retry]')) { load(true); }
  }
  function onBodyChange(e) {
    const f = e.target.dataset.filter;
    if (!f) return;
    if (f === 'group') S.group[S.tab] = e.target.value; else S[f] = e.target.value;
    render();
  }

  function goTo(tab) {
    if (tab === 'methodology') { // lives on the IT Controls Hub
      navigateTo('tcr');
      return;
    }
    if (S.tab !== tab) S.sel.clear(); // ticks belong to one section
    S.tab = tab;
    render();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  const HEADS = {
    overview: ['Dashboard', 'Firm-wide view of the ITKX knowledge base.'],
    controls: ['Controls', 'Add, update or delete any section of the Knowledge Repository.'],
    observations: ['IT Observations', 'IT audit observations from every engagement: search, filter and analyse.'],
    frameworks: ['Relevant IT Governance Frameworks', 'Standards and regulations as issued by various bodies along with its applicability and requirements.'],
  };

  // ---- The IT Audit Methodologies, Standards & Templates section renders on the IT Controls Hub with its own filters.
  const TCR = { tab: 'methodology', q: '', industry: '', serviceLine: '', group: {} };
  const VIEW_KEYS = ['tab', 'q', 'industry', 'serviceLine', 'group'];
  let swapped = false, renderPending = false;
  function inTcr(fn) {
    const saved = {};
    VIEW_KEYS.forEach(k => { saved[k] = S[k]; S[k] = TCR[k]; });
    swapped = true;
    try { return fn(); } finally {
      VIEW_KEYS.forEach(k => { TCR[k] = S[k]; S[k] = saved[k]; });
      TCR.tab = 'methodology';
      swapped = false;
      if (renderPending) { renderPending = false; render(); }
    }
  }
  function renderTcr() {
    const host = $('kx-tcr');
    if (!host) return;
    if (!S.loaded) { host.innerHTML = S.error ? errorState(S.error) : '<div class="ux-skel ob-skel-table"></div>'; return; }
    inTcr(() => { host.innerHTML = listView('methodology'); });
  }

  function render() {
    if (swapped) { renderPending = true; return; }
    renderMain();
    renderTcr();
  }

  function renderMain() {
    if (!$('kx-nav-dash')) return; // shell not mounted yet
    const O = window.ITKXObs, FW = window.ITKXFrameworks;
    const counts = Object.fromEntries(KIND_ORDER.map(k => [k, S.items.filter(i => i.kind === k).length]));
    const item = (id, label, icon, count) => `<button type="button" class="kx-nav-item${S.tab === id ? ' active' : ''}" data-tab="${id}" title="${esc(label)}"${S.tab === id ? ' aria-current="page"' : ''}>${svg(icon)}<span>${esc(label)}</span>${count != null ? `<em>${esc(count)}</em>` : ''}</button>`;
    $('kx-nav-dash').innerHTML = item('overview', 'Dashboard', ICONS.overview);
    const obsCount = O && O.count() != null ? O.count().toLocaleString('en-IN') : null;
    $('kx-nav-repo').innerHTML = (obsHidden() ? '' : item('observations', obsLabel(), ICONS.observation, obsCount))
      + LIB_KINDS.map(k => item(k, KINDS[k].label, ICONS[k], S.loaded ? counts[k] : null)).join('')
      + (FW && !fwHidden() ? item('frameworks', bi('frameworks').label || 'IT Governance Frameworks', ICONS.framework, FW.count()) : '')
      + (S.tab === 'all' ? item('all', 'Search results', ICONS.search) : '')
;
    const menu = $('kx-new-menu');
    if (menu) {
      const first = menu.querySelector('[data-new="observation"]');
      if (first) first.querySelector('strong').textContent = obsLabel();
      menu.innerHTML = (first && !obsHidden() ? first.outerHTML : '') + LIB_KINDS.map(k => `<button type="button" role="menuitem" data-new="${esc(k)}"><span class="kx-menu-icon kx-tone-${esc(k)}">${svg(ICONS[k])}</span><span><strong>${esc(KINDS[k].one)}</strong><small>${esc(KINDS[k].desc)}</small></span></button>`).join('');
    }
    if ((!HEADS[S.tab] && S.tab !== 'all' && !KINDS[S.tab]) || (S.tab === 'observations' && obsHidden()) || (S.tab === 'frameworks' && fwHidden()) || (BASE_LIB.includes(S.tab) && bi(S.tab).hidden)) S.tab = 'overview';
    const [title, sub] = HEADS[S.tab] || (S.tab === 'all' ? ['Search results', `Library records matching "${S.q}"`] : [KINDS[S.tab].label, KINDS[S.tab].desc]);
    $('kx-title').textContent = title;
    const tone = S.tab === 'observations' ? 'observation' : S.tab === 'frameworks' ? 'framework' : S.tab === 'overview' || S.tab === 'controls' || S.tab === 'all' ? 'case' : S.tab;
    const headIcon = S.tab === 'overview' ? ICONS.overview : S.tab === 'controls' ? ICONS.settings : S.tab === 'all' ? ICONS.search : S.tab === 'observations' ? ICONS.observation : S.tab === 'frameworks' ? ICONS.framework : ICONS[S.tab] || ICONS.folder;
    $('kx-head-icon').className = 'kx-head-icon kx-tone-' + tone;
    $('kx-head-icon').innerHTML = svg(headIcon);
    $('kx-crumb').textContent = S.tab === 'overview' ? 'Knowledge Repository · ITKX' : 'Knowledge Repository › ' + title;
    $('kx-sub').textContent = sub;
    $('kx-head-actions').classList.toggle('hidden', S.tab === 'observations' || S.tab === 'frameworks');

    $('kx-info-btn').classList.toggle('hidden', S.tab === 'controls'); // an admin page, not a repository section

    const body = $('kx-body');
    if (S.tab === 'observations') {
      // The observations module owns this view; don't redraw it (keeps filters and focus) when library data changes.
      if (O && !$('kx-obs-list')) O.renderList(body);
      return;
    }
    $('kx-nav-manage').innerHTML = item('controls', 'Controls', ICONS.settings);
    if (S.tab === 'frameworks') { // drawn by frameworks.js, which keeps its own filters
      if (FW && !$('fw-root')) FW.render(body);
      return;
    }
    if (S.tab === 'controls') {
      body.innerHTML = S.loaded ? controlsView(counts) : `<div class="ux-skel ob-skel-table"></div>`;
      if (S.loaded && O && $('kx-lists')) O.renderLists($('kx-lists'), ['industry', 'office', 'domain', 'controlType']);
      if (S.loaded && O && $('kx-case-lists')) O.renderLists($('kx-case-lists'), ['industry', 'location', 'serviceLines']);
      if (S.loaded && window.ITKXFields && $('kx-case-form')) window.ITKXFields.renderEditor($('kx-case-form'), formModel('case'));
      if (S.loaded && window.ITKXFields && $('kx-del-form')) window.ITKXFields.renderEditor($('kx-del-form'), formModel('deliverable'));
      if (S.loaded && O && $('kx-del-lists')) O.renderLists($('kx-del-lists'), ['deliverableType', 'industry', 'serviceLines']);
      if (S.loaded && window.ITKXFields && $('kx-prop-form')) window.ITKXFields.renderEditor($('kx-prop-form'), formModel('proposal'));
      if (S.loaded && O && $('kx-prop-lists')) O.renderLists($('kx-prop-lists'), ['industry', 'serviceLines']);
      if (S.loaded && FW && window.ITKXFields) [['kx-fw-form', 'framework'], ['kx-fwc-form', 'fwcontrol']].forEach(([id, k]) => { if ($(id)) window.ITKXFields.renderEditor($(id), FW.formModel(k)); });
      if (S.loaded && O && $('kx-fw-lists')) O.renderLists($('kx-fw-lists'), ['applicableTo', 'fwDomain']);
      if (S.loaded && O && $('kx-form-fields')) O.renderForm($('kx-form-fields'));
      body.querySelectorAll('details[data-ctl]').forEach(d => d.addEventListener('toggle', () => { CTL_OPEN[d.dataset.ctl] = d.open; }));
      return;
    }
    if (S.tab === 'overview') {
      if (!$('kx-obs-dash')) {
        body.innerHTML = '<div id="kx-obs-dash"></div><h3 class="kx-section-title">Knowledge library</h3><div id="kx-lib"></div>';
        if (O && !obsHidden()) O.renderDashboard($('kx-obs-dash'));
      }
      $('kx-lib').innerHTML = !S.loaded ? (S.error ? errorState(S.error) : `<div class="kx-tiles">${'<div class="ux-skel kx-skel"></div>'.repeat(4)}</div>`) : overview(counts);
      return;
    }
    if (!S.loaded) {
      body.innerHTML = S.error ? errorState(S.error) : `<div class="kx-tiles">${'<div class="ux-skel kx-skel"></div>'.repeat(4)}</div>`;
      return;
    }
    body.innerHTML = listView(S.tab === 'all' ? null : S.tab);
  }

  function errorState(e) {
    const msg = e.unavailable || e.status === 503 ? 'The repository needs the server database. ' + (e.message || '') : e.message || 'The server could not be reached.';
    return `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svg('<path d="M12 8v5M12 16.5v.5"/><circle cx="12" cy="12" r="9"/>')}</div><h3>Repository unavailable</h3><p>${esc(msg)}</p><button type="button" class="btn btn-outline" data-retry>Try again</button></div>`;
  }

  // ---------------------------------------------------------------- overview
  function overview(counts) {
    const total = S.items.length;
    const tiles = LIB_KINDS.map(k => `<button type="button" class="premium-card kx-tile kx-tone-${k}" data-go="${k}">
        <span class="kx-tile-icon">${svg(ICONS[k])}</span>
        <span class="kx-tile-num">${counts[k]}</span>
        <span class="kx-tile-label">${esc(KINDS[k].label)}</span>
        <span class="kx-tile-desc">${esc(KINDS[k].desc)}</span>
      </button>`).join('');

    if (!total) {
      return `<div class="kx-tiles">${tiles}</div>
        <div class="ux-empty ux-empty-wide kx-welcome"><div class="ux-empty-icon">${svg(ICONS.methodology)}</div>
          <h3>Start building the firm's knowledge</h3>
          <p>Add a client case study first, then link the proposal, deliverables, reports and methodology behind it.</p>
          <div class="kx-welcome-actions"><button type="button" class="btn btn-primary" data-add="case">Add a case study</button><button type="button" class="btn btn-outline" data-add="proposal">Add a proposal</button></div>
        </div>`;
    }

    const props = S.items.filter(i => i.kind === 'proposal');
    const oc = Object.fromEntries(OUTCOMES.map(o => [o, props.filter(p => (p.outcome || 'Pending') === o).length]));
    const decided = oc.Won + oc.Lost;
    const rate = decided ? Math.round(oc.Won / decided * 100) : null;
    const wonValue = {};
    props.filter(p => p.outcome === 'Won' && p.amount).forEach(p => { const c = p.currency || 'INR'; wonValue[c] = (wonValue[c] || 0) + p.amount; });
    const pipeline = `<section class="premium-card kx-panel">
        <div class="kx-panel-head"><h3>Proposal pipeline</h3><button type="button" class="kx-linkbtn" data-go="proposal">View all</button></div>
        ${props.length ? `<div class="kx-rate"><div class="kx-rate-num">${rate == null ? '–' : rate + '%'}</div><div><strong>Win rate</strong><span>${decided ? `${oc.Won} won of ${decided} decided` : 'No decided proposals yet'}</span></div></div>
        <div class="kx-bar">${OUTCOMES.filter(o => oc[o]).map(o => `<span class="kx-o-${o.toLowerCase()}" style="width:${oc[o] / props.length * 100}%" title="${o}: ${oc[o]}"></span>`).join('')}</div>
        <ul class="kx-legend">${OUTCOMES.map(o => `<li><i class="kx-o-${o.toLowerCase()}"></i>${o}<b>${oc[o]}</b></li>`).join('')}</ul>
        ${Object.keys(wonValue).length ? `<p class="kx-won">Value won: <strong>${Object.entries(wonValue).map(([c, v]) => esc(money(v, c))).join(' · ')}</strong></p>` : ''}`
        : `<p class="kx-muted">No proposals yet.</p><button type="button" class="btn btn-outline" data-add="proposal">Add a proposal</button>`}
      </section>`;

    const recent = S.items.slice().sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 8);
    const recentHtml = `<section class="premium-card kx-panel kx-recent">
        <div class="kx-panel-head"><h3>Recently updated</h3></div>
        <ul>${recent.map(it => `<li><button type="button" data-open="${esc(it.id)}">${kindBadge(it.kind)}<span class="kx-recent-title">${esc(it.title)}${clientName(it) ? `<small>${esc(clientName(it))}</small>` : ''}</span><span class="kx-when">${relTime(it.updatedAt)}${it.updatedBy ? ' · ' + esc(person(it.updatedBy)) : ''}</span></button></li>`).join('')}</ul>
      </section>`;

    // Coverage by service line across every record
    const cover = [...new Set([...listOr('serviceLines', SERVICE_LINES), ...S.items.flatMap(i => i.serviceLines || [])])].map(sl => [sl, S.items.filter(i => (i.serviceLines || []).includes(sl)).length]).filter(([, n]) => n).sort((a, b) => b[1] - a[1]);
    const max = cover.length ? cover[0][1] : 1;
    const coverage = `<section class="premium-card kx-panel">
        <div class="kx-panel-head"><h3>Coverage by service line</h3></div>
        ${cover.length ? `<ul class="kx-cover">${cover.map(([sl, n]) => `<li><span>${esc(sl)}</span><i><b style="width:${n / max * 100}%"></b></i><em>${n}</em></li>`).join('')}</ul>` : '<p class="kx-muted">Tag records with service lines to see coverage.</p>'}
      </section>`;

    return `<div class="kx-tiles">${tiles}</div>
      <div class="kx-overview">${recentHtml}<div class="kx-side">${pipeline}${coverage}</div></div>`;
  }

  /** Round info button at the bottom right of the dashboard and every repository section; opens "How the repository connects". */
  const flowButton = () => `<button type="button" class="kx-info-btn" id="kx-info-btn" data-flow aria-haspopup="dialog" aria-label="How the repository connects" title="How the repository connects">${svg(ICONS.info)}</button>`;
  function openFlow() {
    const n = k => `<button type="button" class="kx-flow-node kx-tone-${k}" data-go="${k}">${svg(ICONS[k])}${KINDS[k].one}</button>`;
    const a = `<span class="kx-flow-arrow">${svg(ICONS.arrow)}</span>`;
    const m = modal(`<header class="kx-modal-head"><h3 id="kx-flow-title">How the repository connects</h3>
      <button type="button" class="ux-toast-close" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body">
      <div class="kx-flow-rows">
        <div class="kx-flow-row">${n('proposal')}${a}${n('case')}<span class="kx-flow-note">A won proposal becomes a client case study</span></div>
        <div class="kx-flow-row">${n('deliverable')}${a}${n('case')}<span class="kx-flow-note">Deliverables are evidence of the work</span></div>
        <div class="kx-flow-row">${n('methodology')}${a}${n('deliverable')}<span class="kx-flow-note">Reports follow the IT Audit Methodologies, Standards &amp; Templates (on the IT Controls Hub)</span></div>
      </div>
      <p class="kx-muted kx-flow-case">Each case study follows one template: <b>Problem</b>, <b>Solution</b>, <b>Value</b> | <b>Team</b>, <b>Deliverables</b>.</p>
      </div>`, 'kx-flow-modal');
    m.querySelector('.kx-modal-card').setAttribute('aria-labelledby', 'kx-flow-title');
    m.addEventListener('click', e => {
      const go = e.target.closest('[data-go]');
      if (go || e.target.closest('[data-act="close"]')) closeModal();
      if (go) goTo(go.dataset.go);
    });
  }

  // ---------------------------------------------------------------- lists
  function groupKeys(it, g) {
    switch (g) {
      case 'custom': return [groupName(it) || 'Ungrouped'];
      case 'serviceLine': return (it.serviceLines || []).length ? it.serviceLines : ['No service line'];
      case 'industry': return [it.industry || 'No industry'];
      case 'client': return [clientName(it) || 'No client'];
      case 'year': return [yearOf(it)];
      case 'outcome': return [it.outcome || 'Pending'];
      case 'type': return [it.type || 'Other'];
      case 'area': return [it.area || 'No control area'];
      case 'status': return [it.status || 'No status'];
      default: return [''];
    }
  }
  const ORDER_HINT = { serviceLine: SERVICE_LINES, outcome: OUTCOMES, type: DELIVERABLE_TYPES, area: AREAS, industry: INDUSTRIES, status: STATUSES };

  function listView(kind) {
    const rows = filtered(kind).sort((a, b) => (dateOf(b) || '').localeCompare(dateOf(a) || '') || b.updatedAt.localeCompare(a.updatedAt));
    const groupOpts = kind ? GROUPS_FOR[kind] : ['none'];
    const g = S.group[S.tab] || groupOpts[0];
    const sel = (f, label, opts, val) => `<label class="kx-filter"><span>${label}</span><select class="form-input" data-filter="${f}">${opts.map(([v, l]) => `<option value="${esc(v)}"${v === val ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>`;
    S.sel.forEach(id => { if (!byId(id)) S.sel.delete(id); }); // deleted meanwhile
    const toolbar = `<div class="kx-toolbar">
        <div class="kx-tb-filters">
        ${kind !== 'methodology' ? sel('industry', 'Industry', [['', 'All industries']].concat(listOr('industry', INDUSTRIES).map(x => [x, x])), S.industry) : ''}
        ${sel('serviceLine', 'Service line', [['', 'All service lines']].concat(listOr('serviceLines', SERVICE_LINES).map(x => [x, x])), S.serviceLine)}
        ${kind ? sel('group', 'Group by', groupOpts.map(x => [x, GROUPS[x]]), g) : ''}
        ${kind && !['case', 'proposal', 'deliverable'].includes(kind) ? `<button type="button" class="btn btn-outline kx-manage" data-manage-groups>${svg(ICONS.overview)}Manage groups${groupsOf(kind).length ? ` <em>${groupsOf(kind).length}</em>` : ''}</button>` : ''}
        </div><div class="kx-tb-actions">
        <span class="kx-count">${rows.length} ${rows.length === 1 ? 'record' : 'records'}</span>
        ${isCustom(kind) ? `<button type="button" class="btn btn-outline kx-add" data-section-settings>${svg(ICONS.settings)}Section settings</button>` : ''}
        ${kind ? `<div class="ob-export"><button type="button" class="btn btn-outline kx-add" data-kx-export aria-haspopup="true" aria-expanded="false" title="Export the ticked records, or else all shown with the current search and filters">${svg(ICONS.upload, 'oi-down')}<span class="kx-export-label">${exportLabel()}</span> ▾</button>
          <div class="ob-export-menu hidden" role="menu"><button type="button" role="menuitem" data-kx-export-as="xlsx">Excel (.xlsx)</button><button type="button" role="menuitem" data-kx-export-as="csv">CSV (.csv)</button></div></div>` : ''}
        ${['case', 'deliverable'].includes(kind) && window.ITKXImport && window.ITCLAccess && window.ITCLAccess.canAdd ? `<button type="button" class="btn btn-outline kx-add" data-import="${kind}">${svg(ICONS.upload)}Import from Excel</button>` : ''}
        ${kind === 'proposal' && window.ITKXImport && window.ITCLAccess && window.ITCLAccess.canAdd ? `<button type="button" class="btn btn-outline kx-add" data-csv-template title="Download a CSV with the right column headings">${svg(ICONS.download || ICONS.upload)}CSV template</button><button type="button" class="btn btn-outline kx-add" data-import="proposal">${svg(ICONS.upload)}Bulk import (CSV / Excel)</button>` : ''}
        ${kind ? `<button type="button" class="btn btn-primary kx-add" data-add="${kind}">${svg(ICONS.plus)}Add ${esc(oneOf(kind))}</button>` : ''}
        </div>
        ${kind ? `<div class="kx-selbar${S.sel.size ? '' : ' hidden'}" id="kx-selbar">${selbarHtml(rows.length)}</div>` : ''}
      </div>`;

    const custom = kind && g === 'custom';
    if (!rows.length && !(custom && groupsOf(kind).length && !(S.q || S.industry || S.serviceLine))) {
      const filteredOut = S.q || S.industry || S.serviceLine;
      return toolbar + `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svg(ICONS[kind || 'search'])}</div>
        <h3>${filteredOut ? 'Nothing matches these filters' : `No ${kind === 'methodology' ? 'testing procedures' : isCustom(kind) ? 'records in ' + esc(KINDS[kind].label) : kind ? KINDS[kind].label.toLowerCase() : 'records'} yet`}</h3>
        <p>${filteredOut ? 'Try a different search or clear the filters.' : esc(kind ? KINDS[kind].desc : '')}</p>
        ${filteredOut ? '<button type="button" class="btn btn-outline" data-clear>Clear filters</button>' : kind ? `<div class="kx-welcome-actions"><button type="button" class="btn btn-primary" data-add="${kind}">Add ${esc(oneOf(kind))}</button>${custom ? '<button type="button" class="btn btn-outline" data-manage-groups>Create groups</button>' : ''}</div>` : ''}</div>`;
    }

    if (custom) {
      // Your own groups, in the order you created them; empty groups stay visible so you can fill them.
      const filtering = S.q || S.industry || S.serviceLine;
      const sections = groupsOf(kind).map(gr => [gr, rows.filter(it => it.groupId === gr.id)]);
      const known = new Set(groupsOf(kind).map(gr => gr.id));
      const loose = rows.filter(it => !it.groupId || !known.has(it.groupId));
      const head = (name, n, gid) => `<h3 class="kx-group-head"><span>${esc(name)}</span><em>${n}</em>${gid !== undefined ? `<button type="button" class="kx-linkbtn kx-group-add" data-add="${kind}" data-group="${esc(gid)}">${svg(ICONS.plus)}Add</button>` : ''}</h3>`;
      return toolbar + sections.filter(([, list]) => list.length || !filtering).map(([gr, list]) => `<section class="kx-group">${head(gr.title, list.length, gr.id)}${list.length ? `<div class="kx-grid">${list.map(card).join('')}</div>` : `<button type="button" class="kx-group-empty" data-add="${kind}" data-group="${esc(gr.id)}">${svg(ICONS.plus)}No records in this group yet. Add one.</button>`}</section>`).join('')
        + (loose.length ? `<section class="kx-group">${head(groupsOf(kind).length ? 'Ungrouped' : 'All records', loose.length)}<div class="kx-grid">${loose.map(card).join('')}</div></section>` : '')
        + (!groupsOf(kind).length ? `<p class="kx-muted kx-group-tip">Tip: use <b>Manage groups</b> to create your own groups for ${esc(KINDS[kind].label.toLowerCase())}.</p>` : '');
    }

    if (g === 'none') return toolbar + `<div class="kx-grid">${rows.map(card).join('')}</div>`;
    const groups = new Map();
    rows.forEach(it => groupKeys(it, g).forEach(key => { if (!groups.has(key)) groups.set(key, []); groups.get(key).push(it); }));
    const hint = ORDER_HINT[g];
    const keys = [...groups.keys()].sort((a, b) => {
      if (g === 'year') return b.localeCompare(a);
      const ia = hint ? hint.indexOf(a) : -1, ib = hint ? hint.indexOf(b) : -1;
      if (ia !== ib && (ia === -1 || ib === -1)) return ia === -1 ? 1 : -1;
      return ia !== ib ? ia - ib : a.localeCompare(b);
    });
    return toolbar + keys.map(key => `<section class="kx-group"><h3 class="kx-group-head"><span>${esc(key)}</span><em>${groups.get(key).length}</em></h3><div class="kx-grid">${groups.get(key).map(card).join('')}</div></section>`).join('');
  }

  function card(it) {
    let badge = '', meta = '', text = it.summary;
    switch (it.kind) {
      case 'case': badge = it.status ? `<span class="kx-pill kx-s-${it.status.toLowerCase()}">${esc(it.status)}</span>` : ''; meta = period(it); text = it.problem || it.value; break;
      case 'proposal': badge = `<span class="kx-pill kx-o-${(it.outcome || 'Pending').toLowerCase()}">${esc(it.outcome || 'Pending')}</span>`; meta = [money(it.amount, it.currency), monthLabel(it.date)].filter(Boolean).join(' · '); break;
      case 'deliverable': badge = it.type ? `<span class="kx-pill">${esc(it.type)}</span>` : ''; meta = monthLabel(it.date); break;
      case 'report': badge = (it.insights || []).length ? `<span class="kx-pill kx-pill-insight">${it.insights.length} insight${it.insights.length === 1 ? '' : 's'}</span>` : ''; meta = monthLabel(it.date); break;
      case 'methodology': meta = it.version ? 'v' + it.version : ''; break;
      default: meta = monthLabel(it.date); break;
    }
    const links = linksOf(it).length;
    const sl = it.serviceLines || [];
    return `<article class="premium-card interactive kx-card${S.sel.has(it.id) ? ' kx-selected' : ''}" data-open="${esc(it.id)}" tabindex="0" role="button" aria-label="${esc(KINDS[it.kind].one + ': ' + it.title)}">
      <div class="kx-card-top">${selectable() ? `<label class="kx-card-check" title="Select for export"><input type="checkbox" data-kx-sel="${esc(it.id)}"${S.sel.has(it.id) ? ' checked' : ''} aria-label="Select ${esc(it.title)}"></label>` : ''}<span class="kx-card-badges">${S.tab === 'all' ? kindBadge(it.kind) : badge}${groupName(it) && (S.tab === 'all' || (S.group[S.tab] || GROUPS_FOR[S.tab][0]) !== 'custom') ? `<span class="kx-pill kx-pill-group">${esc(groupName(it))}</span>` : ''}</span><span class="kx-when">${esc(meta)}</span></div>
      <h3>${esc(it.title)}</h3>
      ${clientName(it) ? `<p class="kx-client">${esc(clientName(it))}${it.industry ? ` · ${esc(it.industry)}` : ''}</p>` : it.industry ? `<p class="kx-client">${esc(it.industry)}</p>` : ''}
      ${text ? `<p class="kx-snippet">${esc(text)}</p>` : ''}
      ${sl.length ? `<div class="kx-chips">${sl.slice(0, 3).map(s => `<span>${esc(s)}</span>`).join('')}${sl.length > 3 ? `<span>+${sl.length - 3}</span>` : ''}</div>` : ''}
      <div class="kx-card-foot">
        <span class="kx-foot-icons">${it.file ? `<span title="${esc(it.file.name)}">${svg(ICONS.clip)}1</span>` : ''}${links ? `<span title="Linked records">${svg(ICONS.link)}${links}</span>` : ''}</span>
        <span class="kx-when" title="${esc(new Date(it.updatedAt).toLocaleString())}">Updated ${relTime(it.updatedAt)}${it.updatedBy ? ' by ' + esc(person(it.updatedBy)) : ''}</span>
      </div>
    </article>`;
  }

  // ---------------------------------------------------------------- modal
  let lastFocus = null;
  function modal(html, cls = '') {
    closeModal();
    lastFocus = document.activeElement;
    const m = document.createElement('div');
    m.className = 'kx-modal';
    m.id = 'kx-modal';
    m.innerHTML = `<div class="kx-modal-card ${cls}" role="dialog" aria-modal="true">${html}</div>`;
    m.addEventListener('mousedown', e => { if (e.target === m) closeModal(); });
    document.body.appendChild(m);
    document.body.classList.add('kx-modal-open');
    const f = m.querySelector('[autofocus], input, button');
    if (f) f.focus();
    return m;
  }
  function closeModal() {
    const m = $('kx-modal');
    if (!m) return;
    m.remove();
    document.body.classList.remove('kx-modal-open', 'kx-printing');
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && $('kx-modal')) { e.preventDefault(); closeModal(); }
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('.kx-card[data-open]')) { e.preventDefault(); openDetail(e.target.dataset.open); }
  });

  // ---------------------------------------------------------------- detail
  const block = (title, html, cls = '') => (html ? `<section class="kx-block ${cls}"><h4>${esc(title)}</h4>${html}</section>` : '');
  const para = s => (s ? lines(s).map(l => `<p>${esc(l)}</p>`).join('') : '');
  const facts = arr => {
    const f = arr.filter(([, v]) => v);
    return f.length ? `<dl class="kx-facts">${f.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>` : '';
  };
  const chips = arr => (arr && arr.length ? `<div class="kx-chips">${arr.map(s => `<span>${esc(s)}</span>`).join('')}</div>` : '');

  function openDetail(id) {
    const it = byId(id);
    if (!it) return;
    const links = linksOf(it);
    const linked = KIND_ORDER.filter(k => links.some(l => l.kind === k)).map(k => `<div class="kx-linked-group"><h5>${svg(ICONS[k])}${esc(KINDS[k].label)}</h5>${links.filter(l => l.kind === k).map(l => `<button type="button" class="kx-linked" data-open="${esc(l.id)}"><span>${esc(l.title)}</span><small>${esc([clientName(l), l.kind === 'proposal' ? l.outcome : l.kind === 'deliverable' ? l.type : ''].filter(Boolean).join(' · '))}</small></button>`).join('')}</div>`).join('');
    const file = it.file ? `<a class="kx-file" href="${api.knowledgeFileUrl(it.id)}" download>${svg(ICONS.clip)}<span><strong>${esc(it.file.name)}</strong><small>${fmtSize(it.file.size)} · Download</small></span></a>` : '';
    let main = '';
    switch (it.kind) {
      case 'case': {
        const metrics = lines(it.metrics).map(l => { const i = l.indexOf(':'); return i > 0 ? `<div class="kx-metric"><b>${esc(l.slice(i + 1).trim())}</b><span>${esc(l.slice(0, i).trim())}</span></div>` : `<div class="kx-metric"><b>${esc(l)}</b></div>`; }).join('');
        const team = (it.team || []).length ? `<ul class="kx-team">${it.team.map(m => `<li><span class="kx-avatar">${esc((m.name.match(/\b\w/g) || ['?']).slice(0, 2).join('').toUpperCase())}</span><span><strong>${esc(m.name)}</strong><small>${esc(m.role)}</small></span></li>`).join('')}</ul>` : '';
        const dels = links.filter(l => l.kind === 'deliverable');
        const delHtml = para(it.deliverablesText) + (dels.length ? `<ul class="kx-dels">${dels.map(d => `<li><button type="button" data-open="${esc(d.id)}">${svg(ICONS.deliverable)}${esc(d.title)}</button></li>`).join('')}</ul>` : '');
        const cf = (k, d, v) => [caseLabel(k, d), caseShown(k) ? v : ''];
        const custom = customOf(it);
        main = facts([cf('client', 'Client', esc(clientName(it))), cf('industry', 'Industry', esc(it.industry)), ['Period', caseShown('start') || caseShown('end') ? esc(period(it)) : ''], cf('status', 'Status', esc(it.status)), cf('location', 'Location', esc(it.location))]
          .concat(custom.filter(f => f.type !== 'long').map(f => [f.label, esc(f.type === 'month' ? monthLabel(it.extra[f.key]) : it.extra[f.key])])))
          + (metrics && caseShown('metrics') ? `<div class="kx-metrics">${metrics}</div>` : '')
          + `<div class="kx-case">
              <div class="kx-case-col">${block(caseLabel('problem', 'Problem'), caseShown('problem') ? para(it.problem) : '', 'kx-b-problem')}${block(caseLabel('solution', 'Solution'), caseShown('solution') ? para(it.solution) : '', 'kx-b-solution')}${block(caseLabel('value', 'Value'), caseShown('value') ? para(it.value) : '', 'kx-b-value')}${custom.filter(f => f.type === 'long').map(f => block(f.label, para(it.extra[f.key]))).join('')}</div>
              <div class="kx-case-col kx-case-side">${block(caseLabel('team', 'Team'), caseShown('team') ? team : '')}${block(caseLabel('deliverablesText', 'Deliverables'), caseShown('deliverablesText') ? delHtml : '')}</div>
            </div>`;
        break;
      }
      case 'proposal':
      {
        const pf = (k, d, v) => [formLabel('proposal', k, d), formShown('proposal', k) ? v : ''];
        const custom = customOf(it);
        main = facts([pf('outcome', 'Outcome', `<span class="kx-pill kx-o-${(it.outcome || 'Pending').toLowerCase()}">${esc(it.outcome || 'Pending')}</span>`), pf('amount', 'Value', esc(money(it.amount, it.currency))), pf('date', 'Submitted', esc(monthLabel(it.date))), pf('client', 'Client', esc(clientName(it))), pf('industry', 'Industry', esc(it.industry))]
          .concat(custom.filter(f => f.type !== 'long').map(f => [f.label, esc(f.type === 'month' ? monthLabel(it.extra[f.key]) : it.extra[f.key])])))
          + block(formLabel('proposal', 'summary', 'Scope of work'), formShown('proposal', 'summary') ? para(it.summary) : '')
          + custom.filter(f => f.type === 'long').map(f => block(f.label, para(it.extra[f.key]))).join('');
      }
        break;
      case 'deliverable':
      {
        const df = (k, d, v) => [formLabel('deliverable', k, d), formShown('deliverable', k) ? v : ''];
        const custom = customOf(it);
        main = facts([df('type', 'Type', esc(it.type)), df('date', 'Date', esc(monthLabel(it.date))), df('client', 'Client', esc(clientName(it))), df('industry', 'Industry', esc(it.industry))]
          .concat(custom.filter(f => f.type !== 'long').map(f => [f.label, esc(f.type === 'month' ? monthLabel(it.extra[f.key]) : it.extra[f.key])])))
          + block(formLabel('deliverable', 'summary', 'Description'), formShown('deliverable', 'summary') ? para(it.summary) : '')
          + custom.filter(f => f.type === 'long').map(f => block(f.label, para(it.extra[f.key]))).join('');
      }
        break;
      case 'report':
        main = facts([['Date', esc(monthLabel(it.date))], ['Client', esc(clientName(it))], ['Industry', esc(it.industry)]]) + block('Summary', para(it.summary))
          + block('Key insights', (it.insights || []).length ? `<ol class="kx-insights">${it.insights.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : '');
        break;
      case 'methodology':
        main = facts([['Version', esc(it.version)], ['Control area', esc(it.area)]]) + block('Overview', para(it.summary))
          + block('Procedure', lines(it.steps).length ? `<ol class="kx-steps">${lines(it.steps).map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : '');
        break;
      default: // your own sections
        main = facts([['Client', esc(clientName(it))], ['Industry', esc(it.industry)], ['Date', esc(monthLabel(it.date))]]) + block('Description', para(it.summary));
        break;
    }

    const m = modal(`
      <header class="kx-modal-head">
        <div>${kindBadge(it.kind)}${groupName(it) ? `<span class="kx-pill kx-pill-group kx-detail-group">${esc(groupName(it))}</span>` : ''}<h3 id="kx-detail-title">${esc(it.title)}</h3>${chips(it.serviceLines)}</div>
        <div class="kx-modal-actions">
          ${window.ITCLAccess.canEdit(it) ? '<button type="button" class="btn btn-outline" data-act="edit">Edit</button>' : ''}
          <button type="button" class="btn btn-outline" data-act="print">Print / PDF</button>
          ${window.ITCLAccess.canDelete(it) ? '<button type="button" class="btn btn-danger" data-act="delete">Delete</button>' : ''}
          <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button>
        </div>
      </header>
      <div class="kx-modal-body">
        ${main}
        ${file ? block('Attachment', file) : ''}
        ${(it.tags || []).length ? block('Tags', chips(it.tags)) : ''}
        ${linked && !['case', 'proposal', 'deliverable'].includes(it.kind) ? block('Linked records', `<div class="kx-linked-wrap">${linked}</div>`, 'kx-no-print') : ''}
        <p class="kx-audit">Created ${esc(new Date(it.createdAt).toLocaleString())}${it.createdBy ? ' by ' + esc(person(it.createdBy)) : ''} · Updated ${esc(relTime(it.updatedAt))}${it.updatedBy ? ' by ' + esc(person(it.updatedBy)) : ''}${esc(window.ITCLAccess.editNote(it))}</p>
      </div>`, 'kx-detail kx-detail-' + it.kind);
    m.querySelector('.kx-modal-card').setAttribute('aria-labelledby', 'kx-detail-title');
    m.addEventListener('click', async e => {
      const o = e.target.closest('[data-open]');
      if (o) { openDetail(o.dataset.open); return; }
      const act = e.target.closest('[data-act]');
      if (!act) return;
      const a = act.dataset.act;
      if (a === 'close') closeModal();
      else if (a === 'edit') openEditor(it);
      else if (a === 'print') { document.body.classList.add('kx-printing'); window.print(); setTimeout(() => document.body.classList.remove('kx-printing'), 500); }
      else if (a === 'delete') {
        if (!confirm(`Delete "${it.title}"? This cannot be undone.`)) return;
        act.disabled = true;
        try { await api.deleteKnowledge(it.id); S.items = S.items.filter(x => x.id !== it.id); closeModal(); render(); toast(`${KINDS[it.kind].one} deleted.`, 'success'); }
        catch (err) { act.disabled = false; toast(err.message, 'error'); }
      }
    });
  }

  // ---------------------------------------------------------------- editor
  function fieldHtml(key, label, it) {
    const f = FIELDS[key];
    const v = it[key];
    const id = 'kx-f-' + key;
    const lab = esc(label || f.label);
    const hint = f.hint ? `<small class="kx-hint">${esc(f.hint)}</small>` : '';
    const opt = (o, sel) => `<option value="${esc(o)}"${o === sel ? ' selected' : ''}>${esc(o)}</option>`;
    switch (f.type) {
      case 'text': return `<label class="kx-field" for="${id}"><span>${lab}${f.required ? ' <i>*</i>' : ''}</span><input class="form-input" id="${id}" name="${key}" maxlength="255" value="${esc(v || '')}"${f.required ? ' required' : ''}${f.placeholder ? ` placeholder="${esc(f.placeholder)}"` : ''}></label>`;
      case 'number': return `<label class="kx-field" for="${id}"><span>${lab}</span><input class="form-input" id="${id}" name="${key}" type="number" min="0" step="any" value="${v == null ? '' : esc(v)}"></label>`;
      case 'month': case 'date': return `<label class="kx-field" for="${id}"><span>${lab}</span><input class="form-input" id="${id}" name="${key}" type="${f.type}" value="${esc(v || '')}"></label>`;
      case 'area': return `<label class="kx-field" for="${id}"><span>${lab}</span><textarea class="form-input" id="${id}" name="${key}" rows="${f.rows || 4}" maxlength="20000">${esc(v || '')}</textarea>${hint}</label>`;
      case 'lines': return `<label class="kx-field" for="${id}"><span>${lab}</span><textarea class="form-input" id="${id}" name="${key}" rows="5">${esc((v || []).join('\n'))}</textarea>${hint}</label>`;
      case 'team': return `<label class="kx-field" for="${id}"><span>${lab}</span><textarea class="form-input" id="${id}" name="${key}" rows="4" placeholder="Asha Rao - Engagement manager">${esc((v || []).map(m => m.role ? `${m.name} - ${m.role}` : m.name).join('\n'))}</textarea>${hint}</label>`;
      case 'tags': return `<label class="kx-field" for="${id}"><span>${lab}</span><input class="form-input" id="${id}" name="${key}" value="${esc((v || []).join(', '))}" placeholder="e.g. RBI, cloud, access review">${hint}</label>`;
      case 'select': {
        const value = v || (f.blank === false ? f.options[0] : '');
        if (f.blank === false || !['industry', 'location', 'type'].includes(key)) return `<label class="kx-field" for="${id}"><span>${lab}</span><select class="form-input" id="${id}" name="${key}">${f.blank === false ? '' : '<option value="">Select…</option>'}${f.options.map(o => opt(o, value)).join('')}</select></label>`;
        // last option "Other": choosing it asks the user to specify
        const opts = f.options.filter(o => !/^others?$/i.test(o));
        const typed = value && !opts.includes(value);
        return `<div class="kx-field"><span>${lab}</span><select class="form-input" id="${id}" name="${key}" data-other-for="${key}"><option value="">Select…</option>${opts.map(o => opt(o, value)).join('')}<option value="__other"${typed ? ' selected' : ''}>Other (please specify)</option></select>
          <input class="form-input kx-other${typed ? '' : ' hidden'}" name="${key}__other" maxlength="255" placeholder="Please specify" value="${typed && !/^others?$/i.test(value) ? esc(value) : ''}"></div>`;
      }
      case 'check': return `<label class="kx-check"><input type="checkbox" name="${key}"${v ? ' checked' : ''}><span>${lab}</span></label>`;
      case 'chips': {
        // "Other": ticking it asks the user to specify (values typed earlier show in the box)
        const opts = f.options.filter(o => !/^others?$/i.test(o));
        const typed = (v || []).filter(x => !opts.includes(x) && !/^others?$/i.test(x));
        const otherOn = typed.length > 0 || (v || []).some(x => /^others?$/i.test(x));
        return `<fieldset class="kx-field"><legend>${lab}</legend><div class="kx-chipset">${opts.map(o => `<label><input type="checkbox" name="${key}" value="${esc(o)}"${(v || []).includes(o) ? ' checked' : ''}><span>${esc(o)}</span></label>`).join('')}<label><input type="checkbox" name="${key}" value="__other" data-other-chip="${key}"${otherOn ? ' checked' : ''}><span>Other</span></label></div>
          <input class="form-input kx-other${otherOn ? '' : ' hidden'}" name="${key}__other" maxlength="255" placeholder="Please specify (separate several with commas)" value="${esc(typed.join(', '))}"></fieldset>`;
      }
      case 'file': return `<div class="kx-field"><span>${lab}</span><div class="kx-upload" id="kx-upload">
          <div class="kx-upload-current" id="kx-file-current">${it.file ? `${svg(ICONS.clip)}<span>${esc(it.file.name)} <small>${fmtSize(it.file.size)}</small></span><button type="button" class="kx-linkbtn" data-file-remove>Remove</button>` : '<span class="kx-muted">No file attached</span>'}</div>
          <label class="btn btn-outline kx-upload-btn">${svg(ICONS.upload)}Upload file<input type="file" id="kx-file" hidden></label>
        </div><small class="kx-hint">Any file type, up to 3 MB. For larger files, put the SharePoint link in the description.</small></div>`;
      case 'group': {
        const list = groupsOf(it.kind);
        return `<div class="kx-field"><span>${lab}</span><div class="kx-group-pick"><select class="form-input" id="${id}" name="${key}"><option value="">No group</option>${list.map(g => `<option value="${esc(g.id)}"${g.id === v ? ' selected' : ''}>${esc(g.title)}</option>`).join('')}${window.ITCLAccess.admin ? '<option value="__new">+ New group…</option>' : ''}</select>
          <input class="form-input hidden" id="kx-new-group" maxlength="120" placeholder="New group name"></div></div>`;
      }
      case 'related': return `<div class="kx-field kx-related-field"><span>${lab}</span><small class="kx-hint">Connect this record to case studies, proposals, deliverables, reports or methodology.</small>
          <input class="form-input" id="kx-rel-q" type="search" placeholder="Search records to link…"><div class="kx-related" id="kx-related"></div></div>`;
    }
    return '';
  }

  function openEditor(src) {
    const it = { currency: 'INR', ...src };
    if (FCFG[it.kind]) { applyForm(it.kind); Object.assign(it, it.extra || {}); } // your own fields
    const kind = it.kind;
    const isNew = !it.id;
    const linked = new Set(it.id ? linksOf(it).map(l => l.id) : []);
    const reverse = new Set(it.id ? S.items.filter(o => (o.related || []).includes(it.id)).map(o => o.id) : []);
    let fileChange; // undefined = keep, null = remove, {name,type,data} = replace

    const form = FORMS[kind].map(row => `<div class="kx-row kx-row-${row.length}">${row.map(spec => { const c = spec.indexOf(':'); return fieldHtml(c < 0 ? spec : spec.slice(0, c), c < 0 ? undefined : spec.slice(c + 1), it); }).join('')}</div>`).join('');
    const m = modal(`
      <form id="kx-form" novalidate>
        <header class="kx-modal-head">
          <div>${kindBadge(kind)}<h3>${isNew ? 'New ' + esc(oneOf(kind)) : 'Edit ' + esc(oneOf(kind))}</h3>${kind === 'case' ? '<p class="kx-muted">Problem, Solution, Value on the left; Team and Deliverables on the right, as in the case study template.</p>' : ''}</div>
          <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button>
        </header>
        <div class="kx-modal-body kx-form">${form}</div>
        <footer class="kx-modal-foot">
          <span class="kx-muted" id="kx-form-msg"></span>
          <button type="button" class="btn btn-outline" data-act="close">Cancel</button>
          <button type="submit" class="btn btn-primary" id="kx-save">${isNew ? 'Create' : 'Save changes'}</button>
        </footer>
      </form>`, 'kx-editor');

    // Linked-records picker
    const order = LINKS[kind].concat(KIND_ORDER.filter(k => !LINKS[kind].includes(k)));
    const relBox = m.querySelector('#kx-related');
    function drawRelated() {
      const q = (m.querySelector('#kx-rel-q').value || '').toLowerCase();
      const cands = S.items.filter(o => o.id !== it.id && (!q || haystack(o).includes(q)))
        .sort((a, b) => (linked.has(b.id) - linked.has(a.id)) || order.indexOf(a.kind) - order.indexOf(b.kind) || a.title.localeCompare(b.title));
      relBox.innerHTML = cands.length ? cands.slice(0, 60).map(o => `<label class="kx-rel${linked.has(o.id) ? ' on' : ''}"><input type="checkbox" value="${esc(o.id)}"${linked.has(o.id) ? ' checked' : ''}>${kindBadge(o.kind)}<span>${esc(o.title)}${clientName(o) ? `<small>${esc(clientName(o))}</small>` : ''}</span></label>`).join('')
        : `<p class="kx-muted">${S.items.length > (it.id ? 1 : 0) ? 'No records match.' : 'Nothing to link yet. Records you add appear here.'}</p>`;
    }
    if (relBox) {
      drawRelated();
      m.querySelector('#kx-rel-q').addEventListener('input', drawRelated);
      relBox.addEventListener('change', e => { if (e.target.checked) linked.add(e.target.value); else linked.delete(e.target.value); e.target.closest('.kx-rel').classList.toggle('on', e.target.checked); });
    }

    // Attachment
    const fileInput = m.querySelector('#kx-file');
    const showFile = html => { m.querySelector('#kx-file-current').innerHTML = html; };
    if (fileInput) {
      fileInput.addEventListener('change', () => {
        const f = fileInput.files[0];
        if (!f) return;
        if (f.size > MAX_FILE) { toast(`"${f.name}" is ${fmtSize(f.size)}. Attachments are limited to 3 MB.`, 'warning'); fileInput.value = ''; return; }
        const r = new FileReader();
        r.onload = () => {
          fileChange = { name: f.name, type: f.type || 'application/octet-stream', data: String(r.result).split(',')[1] || '' };
          showFile(`${svg(ICONS.clip)}<span>${esc(f.name)} <small>${fmtSize(f.size)} · new</small></span><button type="button" class="kx-linkbtn" data-file-remove>Remove</button>`);
        };
        r.readAsDataURL(f);
      });
      m.querySelector('#kx-upload').addEventListener('click', e => {
        if (!e.target.closest('[data-file-remove]')) return;
        fileChange = it.file ? null : undefined;
        fileInput.value = '';
        showFile('<span class="kx-muted">No file attached</span>');
      });
    }

    const groupSel = m.querySelector('#kx-f-groupId'), newGroup = m.querySelector('#kx-new-group');
    if (groupSel) groupSel.addEventListener('change', () => { const on = groupSel.value === '__new'; newGroup.classList.toggle('hidden', !on); if (on) newGroup.focus(); });

    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
    m.addEventListener('change', e => {
      const chip = e.target.closest('[data-other-chip]');
      if (chip) {
        const box = m.querySelector(`[name="${chip.dataset.otherChip}__other"]`);
        box.classList.toggle('hidden', !chip.checked);
        if (chip.checked) box.focus();
        return;
      }
      const sel = e.target.closest('[data-other-for]');
      if (!sel) return;
      const box = m.querySelector(`[name="${sel.dataset.otherFor}__other"]`);
      box.classList.toggle('hidden', sel.value !== '__other');
      if (sel.value === '__other') box.focus();
    });
    m.querySelector('#kx-form').addEventListener('submit', async e => {
      e.preventDefault();
      const fd = new FormData(e.target);
      let otherMissing = null;
      const out = { kind };
      for (const row of FORMS[kind]) for (const spec of row) {
        const key = spec.split(':')[0], f = FIELDS[key];
        switch (f.type) {
          case 'chips': {
            const vals = fd.getAll(key);
            if (!vals.includes('__other')) { out[key] = vals; break; }
            const typed = String(fd.get(key + '__other') || '').split(',').map(x => x.trim()).filter(Boolean);
            if (!typed.length) otherMissing = key;
            out[key] = [...new Set(vals.filter(x => x !== '__other').concat(typed))];
            break;
          }
          case 'check': out[key] = fd.has(key); break;
          case 'lines': out[key] = lines(fd.get(key)); break;
          case 'tags': out[key] = String(fd.get(key) || '').split(',').map(s => s.trim()).filter(Boolean); break;
          case 'team': out[key] = lines(fd.get(key)).map(l => { const p = l.split(/\s+[-–—|]\s+|\t/); return { name: p[0].trim(), role: (p.slice(1).join(' - ') || '').trim() }; }); break;
          case 'number': { const n = fd.get(key); if (n !== '' && n != null) out[key] = Number(n); break; }
          case 'file': case 'related': break;
          case 'group': out[key] = fd.get(key) === '__new' ? '__new' : String(fd.get(key) || ''); break;
          case 'select': {
            const val = String(fd.get(key) || '').trim();
            if (val !== '__other') { out[key] = val; break; }
            const typed = String(fd.get(key + '__other') || '').trim();
            if (!typed) { otherMissing = key; break; }
            out[key] = typed;
            break;
          }
          default: out[key] = String(fd.get(key) || '').trim();
        }
      }
      if (out.groupId === '__new' && !newGroup.value.trim()) { newGroup.focus(); newGroup.classList.add('kx-invalid'); m.querySelector('#kx-form-msg').textContent = 'Enter a name for the new group.'; return; }
      if (FCFG[kind]) {
        const FF = FCFG[kind].fields;
        out.extra = { ...(it.extra || {}) };
        FF.forEach(f => {
          if (!f.builtin) { if (f.hidden) return; const v = String(out[f.key] || '').trim(); if (v) out.extra[f.key] = v; else delete out.extra[f.key]; delete out[f.key]; return; }
          if (f.hidden && f.key !== 'file' && it[f.key] !== undefined) out[f.key] = it[f.key]; // hidden fields keep their values
        });
        const miss = FF.find(f => !f.hidden && f.required && f.key !== 'title' && f.key !== 'file' && f.key !== 'anonymize' && f.key !== 'currency' && !(f.builtin ? (Array.isArray(out[f.key]) ? out[f.key].length : out[f.key]) : out.extra[f.key]));
        if (miss && !otherMissing) { m.querySelector('#kx-form-msg').textContent = `"${miss.label}" is required.`; const el = m.querySelector(`[name="${miss.key}"]`); if (el) el.focus(); return; }
      }
      if (otherMissing) { const b = m.querySelector(`[name="${otherMissing}__other"]`); b.focus(); b.classList.add('kx-invalid'); m.querySelector('#kx-form-msg').textContent = 'Please specify the "Other" value.'; return; }
      if (!out.title) { const t = m.querySelector('#kx-f-title'); t.focus(); t.classList.add('kx-invalid'); m.querySelector('#kx-form-msg').textContent = 'A title is required.'; return; }
      // Links this record owns; reverse links that were unticked are removed from the other record.
      out.related = [...linked].filter(id => !reverse.has(id) || (it.related || []).includes(id));
      if (fileChange !== undefined) out.file = fileChange;
      const save = m.querySelector('#kx-save');
      save.disabled = true;
      save.textContent = 'Saving…';
      try {
        if (out.groupId === '__new') {
          const gr = await createGroup(kind, newGroup.value.trim());
          out.groupId = gr.id;
        }
        const saved = isNew ? await api.createKnowledge(out) : await api.updateKnowledge(it.id, out);
        const drop = [...reverse].filter(id => !linked.has(id));
        for (const oid of drop) {
          const o = byId(oid);
          if (!o) continue;
          const patch = { ...o, related: (o.related || []).filter(x => x !== it.id) };
          delete patch.file;
          const upd = await api.updateKnowledge(oid, patch);
          S.items = S.items.map(x => (x.id === oid ? upd : x));
        }
        S.items = isNew ? [saved].concat(S.items) : S.items.map(x => (x.id === saved.id ? saved : x));
        if (S.tab !== 'overview' && S.tab !== 'all' && S.tab !== kind && kind !== 'methodology') S.tab = kind;
        render();
        toast(`${isCustom(kind) ? 'Record' : KINDS[kind].one} ${isNew ? 'created' : 'saved'}.`, 'success');
        openDetail(saved.id);
      } catch (err) {
        save.disabled = false;
        save.textContent = isNew ? 'Create' : 'Save changes';
        m.querySelector('#kx-form-msg').textContent = err.message;
        toast(err.message, 'error');
      }
    });
  }

  // ---------------------------------------------------------------- your own groups
  async function createGroup(section, title) {
    const existing = groupsOf(section).find(g => g.title.toLowerCase() === title.toLowerCase());
    if (existing) return existing;
    const gr = await api.createKnowledge({ kind: 'group', section, title });
    S.groups.push(gr);
    return gr;
  }

  function openGroups(section) {
    if (!KINDS[section]) return;
    const m = modal(`
      <header class="kx-modal-head">
        <div>${kindBadge(section)}<h3>Groups for ${esc(KINDS[section].label.toLowerCase())}</h3><p class="kx-muted">Create as many groups as you need. Rename or delete them any time; deleting a group keeps its records (they become ungrouped).</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button>
      </header>
      <div class="kx-modal-body">
        <form class="kx-group-new" id="kx-group-new"><input class="form-input" id="kx-group-name" maxlength="120" placeholder="New group name, e.g. Access management" autofocus><button type="submit" class="btn btn-primary">${svg(ICONS.plus)}Create group</button></form>
        <ul class="kx-group-list" id="kx-group-list"></ul>
      </div>`, 'kx-groups-modal');
    const list = m.querySelector('#kx-group-list');
    const draw = () => {
      const gs = groupsOf(section);
      list.innerHTML = gs.length ? gs.map(g => {
        const n = S.items.filter(i => i.groupId === g.id).length;
        return `<li data-gid="${esc(g.id)}"><input class="form-input" value="${esc(g.title)}" maxlength="120" aria-label="Group name"><span class="kx-muted">${n} record${n === 1 ? '' : 's'}</span><button type="button" class="btn btn-outline" data-g="save">Rename</button><button type="button" class="btn btn-danger" data-g="delete">Delete</button></li>`;
      }).join('') : '<li class="kx-muted kx-group-none">No groups yet. Create your first one above.</li>';
    };
    draw();
    m.querySelector('#kx-group-new').addEventListener('submit', async e => {
      e.preventDefault();
      const input = m.querySelector('#kx-group-name');
      const name = input.value.trim();
      if (!name) { input.focus(); return; }
      if (groupsOf(section).some(g => g.title.toLowerCase() === name.toLowerCase())) { toast(`A group called "${name}" already exists.`, 'warning'); return; }
      try { await createGroup(section, name); input.value = ''; draw(); render(); toast(`Group "${name}" created.`, 'success'); input.focus(); }
      catch (err) { toast(err.message, 'error'); }
    });
    list.addEventListener('click', async e => {
      const b = e.target.closest('[data-g]');
      if (!b) return;
      const li = b.closest('li'), g = S.groups.find(x => x.id === li.dataset.gid);
      if (!g) return;
      if (b.dataset.g === 'save') {
        const name = li.querySelector('input').value.trim();
        if (!name || name === g.title) return;
        try { const upd = await api.updateKnowledge(g.id, { kind: 'group', section, title: name }); Object.assign(g, upd); draw(); render(); toast('Group renamed.', 'success'); }
        catch (err) { toast(err.message, 'error'); }
      } else {
        const n = S.items.filter(i => i.groupId === g.id).length;
        if (!confirm(`Delete the group "${g.title}"?${n ? ` Its ${n} record${n === 1 ? '' : 's'} will be kept as ungrouped.` : ''}`)) return;
        try { await api.deleteKnowledge(g.id); S.groups = S.groups.filter(x => x.id !== g.id); draw(); render(); toast('Group deleted.', 'success'); }
        catch (err) { toast(err.message, 'error'); }
      }
    });
    list.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches('input')) { e.preventDefault(); e.target.closest('li').querySelector('[data-g="save"]').click(); } });
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
  }

  // ---------------------------------------------------------------- Controls tab: every section in one place
  /** open / closed state of the collapsible panels on the Controls tab */
  const CTL_OPEN = { obs: false, form: false, lists: false, cases: false, caseForm: false, caseLists: false, props: false, propForm: false, propLists: false, dels: false, delForm: false, delLists: false, fws: false, fwForm: false, fwcForm: false, fwLists: false };
  function controlsView(counts) {
    const O = window.ITKXObs, FW = window.ITKXFrameworks;
    const rows = (obsHidden() ? [] : [{ k: 'observations', label: obsLabel(), desc: HEADS.observations[1], count: O ? O.count() : null, builtin: true, icon: ICONS.observation, tone: 'observation' }])
      .concat(LIB_KINDS.map(k => ({ k, label: KINDS[k].label, desc: KINDS[k].desc, count: counts[k], sec: KINDS[k].section, builtin: !isCustom(k), icon: ICONS[k], tone: k })));
    if (FW && !fwHidden()) rows.splice(rows.filter(r => r.builtin).length, 0, { k: 'frameworks', label: HEADS.frameworks[0], desc: HEADS.frameworks[1], count: FW.count(), builtin: true, icon: ICONS.framework, tone: 'framework' });
    const deleted = ['observations', 'frameworks'].concat(BASE_LIB).filter(k => bi(k).hidden);
    const btn = (attrs, ic, text, cls = 'btn-outline') => `<button type="button" class="btn ${cls} kx-ctl-btn" ${attrs}>${svg(ic)}${text}</button>`;
    return `<h3 class="kx-section-title kx-ctl-heading kx-ctl-first">Sections<small>Add, rename or delete the sections of the Knowledge Repository</small></h3><div class="kx-ctl-top"><p class="kx-muted">${rows.length} sections. Add a section, or update and delete any section.</p>${btn('data-add-section', ICONS.plus, 'Add section', 'btn-primary')}</div>
      <div class="kx-ctl-list">${rows.map(r => `<article class="premium-card kx-ctl-row">
        <span class="kx-menu-icon kx-tone-${esc(r.tone)}">${svg(r.icon)}</span>
        <div class="kx-ctl-info"><strong>${esc(r.label)}</strong><small>${esc(r.desc)}</small></div>
        <div class="kx-ctl-meta"><b>${r.count == null ? '–' : Number(r.count).toLocaleString('en-IN')}</b><span>records</span></div>
        <span class="kx-pill ${r.builtin ? '' : 'kx-pill-group'}">${r.builtin ? 'Built-in' : 'Your section'}</span>
        <div class="kx-ctl-actions">
          ${r.builtin ? btn(`data-builtin-edit="${esc(r.k)}"`, ICONS.settings, 'Update') : btn(`data-section-edit="${esc(r.sec.id)}"`, ICONS.settings, 'Update')}
          ${r.builtin ? btn(`data-builtin-delete="${esc(r.k)}"`, ICONS.plus.replace('M12 5v14', ''), 'Delete', 'btn-danger') : btn(`data-section-delete="${esc(r.sec.id)}"`, ICONS.plus.replace('M12 5v14', ''), 'Delete', 'btn-danger')}
        </div></article>`).join('')}</div>
      ${deleted.length ? `<h3 class="kx-section-title">Deleted built-in sections</h3><div class="kx-ctl-list">${deleted.map(k => `<article class="premium-card kx-ctl-row kx-ctl-deleted">
        <span class="kx-menu-icon">${svg((ownPage(k) || [])[1] || ICONS[k])}</span>
        <div class="kx-ctl-info"><strong>${esc((ownPage(k) || [])[0] || KINDS[k].label)}</strong><small>Deleted. Restore it to bring the section back (empty).</small></div>
        <span></span><span></span><div class="kx-ctl-actions">${btn(`data-builtin-restore="${esc(k)}"`, ICONS.plus, 'Restore')}</div></article>`).join('')}</div>` : ''}
      <h3 class="kx-section-title kx-ctl-heading">Forms &amp; dropdown lists<small>Fields and dropdown values of each section&#39;s form</small></h3>
      <details class="kx-acc" data-ctl="obs"${CTL_OPEN.obs ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-observation">${svg(ICONS.observation)}</span><span class="kx-acc-title"><strong>${esc(obsLabel())}</strong><small>Form fields and dropdown lists of the observation form</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body">
          <details class="kx-acc kx-acc-sub" data-ctl="form"${CTL_OPEN.form ? ' open' : ''}>
            <summary><span class="kx-acc-title"><strong>Form fields</strong><small>Add, rename, reorder, require or remove fields</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
            <div class="kx-acc-body" id="kx-form-fields"></div>
          </details>
          <details class="kx-acc kx-acc-sub" data-ctl="lists"${CTL_OPEN.lists ? ' open' : ''}>
            <summary><span class="kx-acc-title"><strong>Dropdown lists</strong><small>Industry, Office, Domain and Control type values</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
            <div class="kx-acc-body" id="kx-lists"></div>
          </details>
        </div>
      </details>
      <details class="kx-acc" data-ctl="cases"${CTL_OPEN.cases ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-case">${svg(ICONS.case)}</span><span class="kx-acc-title"><strong>${esc(KINDS.case.label)}</strong><small>Form fields and dropdown lists of the case study form</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body"><details class="kx-acc kx-acc-sub" data-ctl="caseForm"${CTL_OPEN.caseForm ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Form fields</strong><small>Add, rename, reorder, require or remove fields</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-case-form"></div></details>
          <details class="kx-acc kx-acc-sub" data-ctl="caseLists"${CTL_OPEN.caseLists ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Dropdown lists</strong><small>Industry, Location and Service lines values</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-case-lists"></div></details></div>
      </details>
      <details class="kx-acc" data-ctl="props"${CTL_OPEN.props ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-proposal">${svg(ICONS.proposal)}</span><span class="kx-acc-title"><strong>${esc(KINDS.proposal.label)}</strong><small>Form fields and dropdown lists of the proposal form</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body"><details class="kx-acc kx-acc-sub" data-ctl="propForm"${CTL_OPEN.propForm ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Form fields</strong><small>Add, rename, reorder, require or remove fields</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-prop-form"></div></details>
          <details class="kx-acc kx-acc-sub" data-ctl="propLists"${CTL_OPEN.propLists ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Dropdown lists</strong><small>Industry and Service lines values (shared)</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-prop-lists"></div></details></div>
      </details>
      <details class="kx-acc" data-ctl="dels"${CTL_OPEN.dels ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-deliverable">${svg(ICONS.deliverable)}</span><span class="kx-acc-title"><strong>${esc(KINDS.deliverable.label)}</strong><small>Form fields and dropdown lists of the report / deliverable form</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body"><details class="kx-acc kx-acc-sub" data-ctl="delForm"${CTL_OPEN.delForm ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Form fields</strong><small>Add, rename, reorder, require or remove fields</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-del-form"></div></details>
          <details class="kx-acc kx-acc-sub" data-ctl="delLists"${CTL_OPEN.delLists ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>Dropdown lists</strong><small>Type, Industry and Service lines values</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="kx-del-lists"></div></details></div>
      </details>
      ${fwHidden() ? '' : `<details class="kx-acc" data-ctl="fws"${CTL_OPEN.fws ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-framework">${svg(ICONS.framework)}</span><span class="kx-acc-title"><strong>${esc(HEADS.frameworks[0])}</strong><small>Form fields and dropdown lists of the framework and control forms</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body">${[['fwForm', 'kx-fw-form', 'Form fields: frameworks & guidelines', 'Add, rename, reorder, require or remove fields and columns'], ['fwcForm', 'kx-fwc-form', 'Form fields: controls / checklists', 'Add, rename, reorder, require or remove fields and columns'], ['fwLists', 'kx-fw-lists', 'Dropdown lists', 'Applicable to and Domain values']].map(([c, id, t, d]) => `<details class="kx-acc kx-acc-sub" data-ctl="${c}"${CTL_OPEN[c] ? ' open' : ''}>
          <summary><span class="kx-acc-title"><strong>${esc(t)}</strong><small>${d}</small></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
          <div class="kx-acc-body" id="${id}"></div></details>`).join('')}</div>
      </details>`}`;
  }

  // ---- built-in sections: update (name, description) and delete (records removed, section hidden)
  async function saveBuiltin(k, patch, msg) {
    const builtins = JSON.parse(JSON.stringify(S.builtins || {}));
    builtins[k] = { ...(builtins[k] || {}), ...patch };
    try { await api.saveDoc('sections', { builtins }); toast(msg, 'success'); await load(true); }
    catch (err) { toast(err.message, 'error'); throw err; }
  }
  function openBuiltin(k) {
    const cur = ownPage(k) ? { label: ownPage(k)[0], desc: HEADS[k][1] } : { label: KINDS[k].label, desc: KINDS[k].desc };
    const m = modal(`<form id="kx-bi-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-section">${svg(ICONS.folder)}Built-in section</span><h3>Update section</h3><p class="kx-muted">Change the name and description shown in the sidebar and menus.</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <label class="kx-field"><span>Section name</span><input class="form-input" name="label" maxlength="60" value="${esc(cur.label)}"></label>
        <label class="kx-field"><span>Description</span><input class="form-input" name="desc" maxlength="200" value="${esc(cur.desc)}"></label>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="kx-bi-msg"></span><button type="button" class="btn btn-outline" data-act="reset">Original name</button><button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">Save</button></footer></form>`, 'kx-sec-modal');
    const f = m.querySelector('#kx-bi-form');
    m.addEventListener('click', e => {
      const a = e.target.closest('[data-act]');
      if (!a) return;
      if (a.dataset.act === 'close') closeModal();
      if (a.dataset.act === 'reset') { f.label.value = BUILTIN_DEFAULTS[k].label; f.desc.value = BUILTIN_DEFAULTS[k].desc; }
    });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const label = f.label.value.trim(), desc = f.desc.value.trim();
      if (!label || !/^[^<>"'`]{1,60}$/.test(label) || !/^[^<>"'`]{0,200}$/.test(desc)) { m.querySelector('#kx-bi-msg').textContent = 'Enter a name; name and description cannot contain < > " \' or `.'; return; }
      try { await saveBuiltin(k, { label: label === BUILTIN_DEFAULTS[k].label ? '' : label, desc: desc === BUILTIN_DEFAULTS[k].desc ? '' : desc }, 'Section updated.'); closeModal(); } catch (err) { m.querySelector('#kx-bi-msg').textContent = err.message; }
    });
  }
  async function deleteBuiltin(k) {
    const O = window.ITKXObs;
    const FW = window.ITKXFrameworks;
    const label = ownPage(k) ? ownPage(k)[0] : KINDS[k].label;
    let n = k === 'observations' ? (O && O.count()) || 0 : S.items.filter(i => i.kind === k).length, what = `${n} record${n === 1 ? '' : 's'}`;
    if (k === 'frameworks') {
      try { const t = await FW.totals(); n = t.frameworks + t.controls; what = `${t.frameworks} framework${t.frameworks === 1 ? '' : 's'} and ${t.controls} control${t.controls === 1 ? '' : 's'}`; }
      catch (err) { toast(err.message, 'error'); return; }
    }
    if (!confirm(`Delete the section "${label}"${n ? ` and its ${what}` : ''}? The records cannot be recovered. You can restore the empty section later.`)) return;
    try {
      if (k === 'observations') { if (n) await api.bulkObservations({ action: 'delete', filter: {} }); }
      else if (k === 'frameworks') await FW.removeAll();
      else {
        for (const it of S.items.filter(i => i.kind === k)) await api.deleteKnowledge(it.id);
        for (const g of S.groups.filter(x => x.section === k)) await api.deleteKnowledge(g.id);
      }
      await saveBuiltin(k, { hidden: true }, `Section "${label}" deleted.`);
    } catch (err) { toast(err.message, 'error'); }
  }
  async function deleteSection(sec) {
    if (!sec) return;
    const kind = 's:' + sec.id, n = S.items.filter(i => i.kind === kind).length;
    if (!confirm(`Delete the section "${sec.title}"${n ? ` and its ${n} record${n === 1 ? '' : 's'}` : ''}? This cannot be undone.`)) return;
    try {
      for (const it of S.items.filter(i => i.kind === kind)) await api.deleteKnowledge(it.id);
      for (const g of S.groups.filter(x => x.section === kind)) await api.deleteKnowledge(g.id);
      await api.deleteKnowledge(sec.id);
      toast(`Section "${sec.title}" deleted.`, 'success');
      await load(true);
    } catch (err) { toast(err.message, 'error'); }
  }

  // ---------------------------------------------------------------- your own sections
  const SAFE_NAME = /^[^<>"'`]{1,60}$/;
  function openSection(sec) {
    const isNew = !sec;
    const count = sec ? S.items.filter(i => i.kind === 's:' + sec.id).length : 0;
    const m = modal(`<form id="kx-sec-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-section">${svg(ICONS.folder)}Section</span><h3>${isNew ? 'Add a section' : 'Section settings'}</h3>
        <p class="kx-muted">${isNew ? 'Sections appear in the sidebar under Repository, each with its own records, groups and search.' : `${count} record${count === 1 ? '' : 's'} in this section.`}</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <label class="kx-field"><span>Section name <i>*</i></span><input class="form-input" name="title" maxlength="60" value="${esc(sec ? sec.title : '')}" placeholder="e.g. IT Policies, Audit Programs, Templates" autofocus></label>
        <label class="kx-field"><span>Short description</span><input class="form-input" name="summary" maxlength="200" value="${esc(sec ? sec.summary || '' : '')}" placeholder="What goes in this section"></label>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="kx-sec-msg"></span>
        ${isNew ? '' : '<button type="button" class="btn btn-danger" data-act="delete">Delete section</button>'}
        <button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add section' : 'Save'}</button></footer>
    </form>`, 'kx-sec-modal');
    const form = m.querySelector('#kx-sec-form'), msg = m.querySelector('#kx-sec-msg');
    m.addEventListener('click', async e => {
      const a = e.target.closest('[data-act]');
      if (!a) return;
      if (a.dataset.act === 'close') { closeModal(); return; }
      if (a.dataset.act === 'delete') {
        if (!confirm(`Delete the section "${sec.title}"${count ? ` and its ${count} record${count === 1 ? '' : 's'}` : ''}? This cannot be undone.`)) return;
        a.disabled = true;
        try {
          const kind = 's:' + sec.id;
          for (const it of S.items.filter(i => i.kind === kind)) await api.deleteKnowledge(it.id);
          for (const g of S.groups.filter(x => x.section === kind)) await api.deleteKnowledge(g.id);
          await api.deleteKnowledge(sec.id);
          closeModal();
          S.tab = 'overview';
          toast(`Section "${sec.title}" deleted.`, 'success');
          load(true);
        } catch (err) { a.disabled = false; msg.textContent = err.message; }
      }
    });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const title = form.title.value.trim(), summary = form.summary.value.trim();
      if (!SAFE_NAME.test(title)) { msg.textContent = 'Enter a name (up to 60 characters, without < > " \' or `).'; form.title.focus(); return; }
      if (summary && !/^[^<>"'`]{0,200}$/.test(summary)) { msg.textContent = 'The description cannot contain < > " \' or `.'; return; }
      if (S.sections.some(x => x.title.toLowerCase() === title.toLowerCase() && (!sec || x.id !== sec.id)) || LIB_KINDS.some(k => !isCustom(k) && KINDS[k].label.toLowerCase() === title.toLowerCase())) { msg.textContent = 'A section with this name already exists.'; return; }
      form.querySelector('[type="submit"]').disabled = true;
      try {
        const saved = isNew ? await api.createKnowledge({ kind: 'section', title, summary }) : await api.updateKnowledge(sec.id, { kind: 'section', title, summary });
        closeModal();
        toast(isNew ? `Section "${title}" added.` : 'Section saved.', 'success');
        await load(true);
        if (S.tab !== 'controls') goTo('s:' + saved.id);
      } catch (err) { form.querySelector('[type="submit"]').disabled = false; msg.textContent = err.message; }
    });
  }

  // ---- ticking cards (for export)
  const selectable = () => Boolean(S.tab && KINDS[S.tab] && S.tab !== 'all' && S.tab !== 'overview');
  const exportLabel = () => (S.sel.size ? `Export ${S.sel.size} selected` : 'Export');
  function selbarHtml(shown) {
    return `<span><b>${S.sel.size}</b> selected</span>${S.sel.size < shown ? `<button type="button" class="kx-linkbtn" data-kx-sel-all>Select all ${shown} shown</button>` : ''}<button type="button" class="kx-linkbtn" data-kx-sel-clear>Clear</button>`;
  }
  /** Updates ticks, the selection bar and the Export label without redrawing the page. */
  function syncSelection(redrawCards) {
    document.querySelectorAll('[data-kx-sel]').forEach(cb => { const on = S.sel.has(cb.dataset.kxSel); if (redrawCards) cb.checked = on; const c = cb.closest('.kx-card'); if (c) c.classList.toggle('kx-selected', on); });
    const bar = document.getElementById('kx-selbar');
    if (bar) { bar.classList.toggle('hidden', !S.sel.size); bar.innerHTML = selbarHtml(filtered(S.tab).length); }
    document.querySelectorAll('.kx-export-label').forEach(l => { l.textContent = exportLabel(); });
  }

  /** Columns of an export: the section's form, in order (attachments, links and groups left out). */
  function exportFields(kind) {
    if (FCFG[kind]) return importFields(kind);
    const out = [];
    for (const row of FORMS[kind] || []) for (const spec of row) {
      const c = spec.indexOf(':'), key = c < 0 ? spec : spec.slice(0, c), d = FIELDS[key] || {};
      if (['file', 'related', 'group'].includes(d.type) || key === 'groupId') continue;
      out.push({ key, label: (c < 0 ? d.label : spec.slice(c + 1)).replace(/\s*\*$/, '') || key, builtin: !d.custom, type: d.type || 'text' });
    }
    return out;
  }

  /** The records shown in a section (search and filters applied, newest first) as .xlsx or .csv, in a form the import reads back. */
  function exportKind(kind, format) {
    const fields = exportFields(kind);
    if (!fields.length) return;
    const picked = S.sel.size ? S.items.filter(it => it.kind === kind && S.sel.has(it.id)) : null;
    const rows = (picked || filtered(kind)).sort((a, b) => (dateOf(b) || '').localeCompare(dateOf(a) || '') || b.updatedAt.localeCompare(a.updatedAt));
    if (!rows.length) { toast('There are no records to export.', 'warning'); return; }
    const xl = format === 'xlsx';
    const header = fields.map(f => f.label);
    const asDate = (v, monthOnly) => {
      const m = /^(\d{4})-(\d{2})(?:-(\d{2}))?/.exec(v || '');
      if (!m) return v || '';
      if (xl) return new Date(+m[1], +m[2] - 1, +(m[3] || 1), 12);
      return monthOnly ? new Date(+m[1], +m[2] - 1, 1).toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }).replace(' ', '-') : m[0];
    };
    const value = (it, f) => {
      const v = f.builtin ? it[f.key] : (it.extra || {})[f.key];
      if (v == null) return '';
      if (f.type === 'check') return v ? 'Yes' : '';
      if (f.type === 'team') return (v || []).map(p => [p.name, p.role].filter(Boolean).join(' - ')).join('; ');
      if (Array.isArray(v)) return v.join('; ');
      if (f.type === 'month') return asDate(v, true);
      if (f.type === 'date') return asDate(v, false);
      return v;
    };
    const aoa = [header, ...rows.map(it => fields.map(f => value(it, f)))];
    const base = `${KINDS[kind].label.replace(/\s*[\\/?*[\]:&]+\s*/g, ' and ').trim().replace(/\s+/g, '-')}${picked ? '-selected' : ''}-${new Date().toISOString().slice(0, 10)}`;
    if (xl) {
      if (!window.XLSX) { toast('The Excel writer did not load. Refresh the page and try again.', 'error'); return; }
      const ws = XLSX.utils.aoa_to_sheet(aoa, { cellDates: true });
      fields.forEach((f, c) => {
        if (f.type !== 'month' && f.type !== 'date') return;
        for (let r = 1; r < aoa.length; r++) { const cell = ws[XLSX.utils.encode_cell({ r, c })]; if (cell && cell.t === 'd' || cell && cell.t === 'n') cell.z = f.type === 'month' ? 'mmm-yyyy' : 'dd-mmm-yyyy'; }
      });
      ws['!cols'] = header.map((h, i) => ({ wch: fields[i] && (fields[i].type === 'area' || fields[i].type === 'long') ? 50 : Math.max(14, h.length + 2) }));
      ws['!autofilter'] = { ref: XLSX.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: rows.length, c: header.length - 1 } }) };
      const wb = XLSX.utils.book_new();
      XLSX.utils.book_append_sheet(wb, ws, KINDS[kind].label.replace(/[\\/?*[\]:]/g, '-').slice(0, 31));
      XLSX.writeFile(wb, base + '.xlsx');
    } else {
      const q = v => { const t = String(v == null ? '' : v); return /[",\r\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t; };
      const csv = aoa.map(cols => cols.map(q).join(',')).join('\r\n') + '\r\n';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' }));
      a.download = base + '.csv';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }
    toast(`${rows.length} record${rows.length === 1 ? '' : 's'} exported.`, 'success');
  }

  /** The visible fields of the case study / proposal form, for the Excel import (obs-import.js). */
  function importFields(kind) {
    if (!FCFG[kind]) return null;
    return FCFG[kind].fields.filter(f => !f.hidden && !['file', 'anonymize'].includes(f.key)).map(f => {
      const d = f.builtin ? FIELDS[f.key] || {} : {};
      const type = f.builtin ? d.type : ({ long: 'area', select: 'select', month: 'month' }[f.type] || 'text');
      const options = type === 'select' || type === 'chips' ? (f.builtin ? d.options : f.options) || [] : null;
      return { key: f.key, label: f.label, builtin: Boolean(f.builtin), required: f.key === 'title' || Boolean(f.required), type, options,
        defaultLabel: f.builtin ? FORM_SPECS[kind].labels[f.key] || d.label || '' : '' };
    });
  }
  window.ITKX = { importFields, openSection, sections: () => S.sections, esc, svg, ICONS, modal, closeModal, toast, relTime, render, goTo, SERVICE_LINES, items: () => S.items, reload: () => load(true) };

  // ---------------------------------------------------------------- boot
  function boot() {
    const page = $('view-knowledge-repo');
    if (!page || !api) return;
    mount();
    render();
    const onShow = () => { if (!page.classList.contains('hidden')) load(); };
    new MutationObserver(onShow).observe(page, { attributes: true, attributeFilter: ['class'] });
    onShow();
    // IT Audit Methodologies, Standards & Templates on the IT Controls Hub
    const tcr = $('kx-tcr'), hub = $('view-tcr');
    if (tcr && hub) {
      tcr.addEventListener('click', e => inTcr(() => onBodyClick(e)));
      tcr.addEventListener('change', e => inTcr(() => onBodyChange(e)));
      const onHub = () => { if (!hub.classList.contains('hidden')) load(); };
      new MutationObserver(onHub).observe(hub, { attributes: true, attributeFilter: ['class'] });
      onHub();
      renderTcr();
    }
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
