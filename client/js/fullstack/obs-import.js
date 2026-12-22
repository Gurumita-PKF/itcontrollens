/*
 * IT ControlLens - import IT observations, case studies and proposals from Excel / CSV.
 *  - "Download template": an .xlsx whose headers are the current form fields, with a Guide and a Lists sheet.
 *  - Column matching, strongest first: the mapping used in an earlier import, the field's name or key,
 *    other common names (aliases), then close spellings ("Domin" → Domain), which are shown for checking.
 *  - Values of dropdown fields are matched the same way ("Hgh" → High); unknown values are kept as typed.
 *  - Duplicates are found before importing: rows repeated within the file and rows already in the repository.
 *  - Rows go to the server in chunks with one batch id, so a whole import can be undone.
 * Reads files with SheetJS (window.XLSX). Uses window.ITKX (helpers, case/proposal forms) and window.ITKXObs.
 */
(function () {
  'use strict';
  const api = window.ITCLApi;
  const K = window.ITKX;
  if (!api || !K) return;
  const { esc, svg, ICONS, modal, closeModal, toast } = K;
  const fmt = n => Number(n || 0).toLocaleString('en-IN');
  const MAX_ROWS = 5000, MAX_BYTES = 15 * 1024 * 1024;
  const SKIP_SHEETS = /^(guide|lists|instructions?|read ?me)$/i;

  // ------------------------------------------------------------ matching
  /** Lower case, letters and digits only: "Client Name *" and "client_name" both become "clientname". */
  const norm = s => String(s == null ? '' : s).normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '');
  /** For duplicate keys: case and spacing ignored (the server uses the same rule). */
  const normText = v => String(v || '').toLowerCase().replace(/\s+/g, ' ').trim();

  /** Other names people use for each built-in field (already normalised), per kind of record. */
  const ALIASES = {
    observation: {
      date: ['month', 'monthyear', 'date', 'period', 'dateofobservation', 'observationdate', 'auditperiod', 'reportdate', 'monthofaudit', 'auditmonth'],
      company: ['client', 'clientname', 'company', 'companyname', 'entity', 'entityname', 'auditee', 'customer', 'organisation', 'organization', 'nameoftheclient'],
      industry: ['industry', 'sector', 'segment', 'industrysector', 'clientindustry'],
      office: ['office', 'location', 'branch', 'pkfoffice', 'city', 'officelocation'],
      partner: ['partner', 'engagementpartner', 'partnerincharge', 'signingpartner', 'auditpartner'],
      teamLeader: ['engleader', 'engagementleader', 'teamleader', 'teamlead', 'manager', 'engagementmanager', 'auditmanager', 'leader'],
      process: ['domain', 'process', 'itdomain', 'auditarea', 'category', 'processarea', 'area'],
      controlArea: ['controlarea', 'subprocess', 'subarea', 'controlobjective', 'subdomain'],
      system: ['system', 'application', 'applicationsystem', 'applicationname', 'systemname', 'tool', 'platform', 'erp'],
      observation: ['observation', 'observations', 'finding', 'findings', 'issue', 'issues', 'observationdetails', 'description', 'gap', 'condition', 'detailedobservation'],
      risk: ['risk', 'riskrating', 'rating', 'severity', 'priority', 'risklevel', 'criticality', 'riskcategory'],
      recommendation: ['recommendation', 'recommendations', 'suggestion', 'suggestions', 'remediation', 'correctiveaction', 'recommendedaction'],
      controlType: ['controltype', 'typeofcontrol', 'controlcategory', 'controlnature'],
      mitigation: ['mitigation', 'mitigationifanyperformed', 'mitigationperformed', 'compensatingcontrol', 'compensatingcontrols', 'managementaction', 'actiontaken'],
      impact: ['impact', 'implication', 'implications', 'riskimpact', 'effect', 'businessimpact'],
      response: ['managementresponse', 'response', 'managementcomments', 'auditeeresponse', 'deptresponse', 'departmentresponse', 'managementcomment', 'clientresponse'],
    },
    case: {
      title: ['title', 'engagement', 'engagementname', 'engagementtitle', 'project', 'projectname', 'casestudy', 'casestudytitle', 'assignment', 'name'],
      client: ['client', 'clientname', 'company', 'companyname', 'customer', 'organisation', 'organization', 'entity'],
      industry: ['industry', 'sector', 'segment'],
      serviceLines: ['servicelines', 'serviceline', 'service', 'services', 'offering', 'offerings', 'practice', 'engagementtype'],
      start: ['start', 'startmonth', 'startdate', 'from', 'periodfrom', 'commenced', 'commencement'],
      end: ['end', 'endmonth', 'enddate', 'to', 'periodto', 'completed', 'completion', 'completiondate'],
      status: ['status', 'state', 'engagementstatus'],
      location: ['location', 'city', 'country', 'place', 'office'],
      problem: ['problem', 'challenge', 'challenges', 'background', 'requirement', 'requirements', 'situation', 'clientneed'],
      solution: ['solution', 'approach', 'methodology', 'whatwedid', 'scope', 'scopeofwork', 'ourapproach'],
      value: ['valuedelivered', 'value', 'benefits', 'benefit', 'outcome', 'outcomes', 'impact', 'results'],
      metrics: ['keymetrics', 'metrics', 'kpis', 'kpi', 'numbers', 'statistics'],
      team: ['team', 'teammembers', 'staff', 'consultants', 'engagementteam'],
      deliverablesText: ['deliverables', 'deliverable', 'outputs', 'output'],
      tags: ['tags', 'tag', 'keywords', 'labels'],
    },
    deliverable: {
      title: ['title', 'name', 'reportname', 'reporttitle', 'deliverable', 'deliverablename', 'document', 'documentname', 'filename', 'report'],
      client: ['client', 'clientname', 'company', 'customer', 'organisation', 'organization', 'entity'],
      industry: ['industry', 'sector', 'segment'],
      serviceLines: ['servicelines', 'serviceline', 'service', 'services', 'offering', 'practice', 'engagementtype'],
      type: ['type', 'reporttype', 'deliverabletype', 'documenttype', 'category', 'kind', 'format'],
      date: ['date', 'reportdate', 'issuedate', 'issuedon', 'dateissued', 'deliverydate', 'deliveredon', 'datesubmitted', 'month'],
      summary: ['description', 'summary', 'details', 'overview', 'scope', 'contents', 'abstract'],
      tags: ['tags', 'tag', 'keywords', 'labels'],
    },
    proposal: {
      title: ['title', 'proposal', 'proposaltitle', 'proposalname', 'rfp', 'rfptitle', 'subject', 'opportunity', 'name'],
      client: ['client', 'clientname', 'company', 'customer', 'prospect', 'organisation', 'organization', 'entity'],
      industry: ['industry', 'sector', 'segment'],
      serviceLines: ['servicelines', 'serviceline', 'service', 'services', 'offering', 'practice'],
      date: ['datesubmitted', 'date', 'submitted', 'submissiondate', 'submittedon', 'month'],
      amount: ['value', 'amount', 'fee', 'fees', 'price', 'budget', 'proposalvalue', 'contractvalue', 'feeamount'],
      currency: ['currency', 'ccy', 'curr'],
      outcome: ['outcome', 'result', 'status', 'wonlost', 'winloss'],
      summary: ['scopeofwork', 'scope', 'summary', 'description', 'workscope'],
      tags: ['tags', 'tag', 'keywords', 'labels'],
    },
  };
  /** Words that mean a dropdown value (normalised → value). */
  const VALUE_ALIASES = {
    outcome: { won: 'Won', win: 'Won', awarded: 'Won', success: 'Won', successful: 'Won', lost: 'Lost', loss: 'Lost', rejected: 'Lost', unsuccessful: 'Lost', withdrawn: 'Withdrawn', dropped: 'Withdrawn', cancelled: 'Withdrawn', canceled: 'Withdrawn', pending: 'Pending', submitted: 'Pending', open: 'Pending', awaited: 'Pending' },
    status: { ongoing: 'Ongoing', inprogress: 'Ongoing', wip: 'Ongoing', active: 'Ongoing', current: 'Ongoing', open: 'Ongoing', completed: 'Completed', complete: 'Completed', closed: 'Completed', done: 'Completed', finished: 'Completed' },
    currency: { rs: 'INR', rupees: 'INR', rupee: 'INR', inr: 'INR', usd: 'USD', dollar: 'USD', dollars: 'USD', us: 'USD', euro: 'EUR', euros: 'EUR', pound: 'GBP', pounds: 'GBP', dirham: 'AED' },
  };

  /** Edit distance that counts a swap of two letters as one edit ("doamin" → "domain" = 1). */
  function dist(a, b) {
    const m = a.length, n = b.length;
    if (!m || !n) return m || n;
    const d = Array.from({ length: m + 1 }, (_, i) => { const r = new Array(n + 1).fill(0); r[0] = i; return r; });
    for (let j = 0; j <= n; j++) d[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const c = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      }
    }
    return d[m][n];
  }
  /** Similarity 0..1 when two normalised names are close enough to suggest, else 0. */
  function close(a, b) {
    if (!a || !b) return 0;
    if (Math.abs(a.length - b.length) > 4) return 0;
    const e = dist(a, b), s = 1 - e / Math.max(a.length, b.length);
    return s >= 0.75 || (e <= 2 && Math.min(a.length, b.length) >= 5) ? s : 0;
  }

  /** How well a file header fits a field: { score, kind } or null. */
  function scoreHeader(n, f, learned, aliases) {
    if (!n) return null;
    if (learned.get(n) === f.key) return { score: 1.01, kind: 'learned' };
    const exact = [norm(f.label), norm(f.key)];
    if (exact.includes(n)) return { score: 1, kind: 'exact' };
    const alias = [norm(f.defaultLabel), ...(aliases[f.key] || [])].filter(Boolean);
    if (alias.includes(n)) return { score: 0.95, kind: 'alias' };
    let best = 0;
    for (const c of exact.concat(alias)) {
      const s = close(n, c);
      if (s) best = Math.max(best, 0.6 + 0.3 * s);
      else if (c.length >= 5 && n.includes(c)) best = Math.max(best, 0.6); // "Client name (as per LOE)"
    }
    return best ? { score: best, kind: 'fuzzy' } : null;
  }

  /** Best one-to-one pairing of columns and fields, strongest matches first. */
  function autoMap(headers, fields, learned, aliases = ALIASES.observation) {
    const pairs = [];
    headers.forEach((h, col) => {
      const n = norm(h);
      fields.forEach(f => { const s = scoreHeader(n, f, learned, aliases); if (s) pairs.push({ col, key: f.key, ...s }); });
    });
    pairs.sort((a, b) => b.score - a.score || a.col - b.col);
    const map = headers.map(() => ({ key: '', kind: 'none' })), used = new Set();
    for (const p of pairs) {
      if (map[p.col].key || used.has(p.key)) continue;
      map[p.col] = { key: p.key, kind: p.kind, confirmed: p.kind !== 'fuzzy' };
      used.add(p.key);
    }
    return map;
  }

  /** Matches a value to a dropdown option: { value, kind: 'exact' | 'fuzzy' } or null. */
  function matchOption(v, options, words) {
    const n = norm(v);
    if (!n || !options || !options.length) return null;
    const hit = options.find(o => norm(o) === n);
    if (hit) return { value: hit, kind: 'exact' };
    if (words && words[n] && options.includes(words[n])) return { value: words[n], kind: 'exact' };
    let best = null, bs = 0;
    for (const o of options) { const s = close(n, norm(o)); if (s > bs) { bs = s; best = o; } }
    return best ? { value: best, kind: 'fuzzy' } : null; // shown for checking before import
  }

  // ------------------------------------------------------------ cell values
  const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
  const pad = n => String(n).padStart(2, '0');
  /** { y, m, d } from an Excel date, serial number or text such as "Jul-2026", "07/2026", "10/07/2026"; '' when empty, null when unreadable. */
  function dateParts(v) {
    if (v == null || v === '') return '';
    const ok = (y, m, d = 0) => {
      y = +y; m = +m; d = +d;
      if (y < 100) y += 2000;
      if (!(y >= 1990 && y <= 2100 && m >= 1 && m <= 12)) return null;
      if (d && new Date(Date.UTC(y, m - 1, d)).getUTCMonth() !== m - 1) return null;
      return { y, m, d };
    };
    if (v instanceof Date) return isNaN(v) ? null : ok(v.getFullYear(), v.getMonth() + 1, v.getDate());
    if (typeof v === 'number') {
      if (v > 20000 && v < 80000 && window.XLSX && XLSX.SSF) { const p = XLSX.SSF.parse_date_code(v); return p ? ok(p.y, p.m, p.d) : null; }
      return null;
    }
    const s = String(v).trim().toLowerCase();
    let m;
    if ((m = /^(\d{4})[-/.](\d{1,2})(?:[-/.](\d{1,2}))?(?:[ t].*)?$/.exec(s))) return ok(m[1], m[2], m[3] || 0);
    if ((m = /^(\d{1,2})[-/.](\d{1,2})[-/.](\d{2}|\d{4})$/.exec(s))) return +m[2] > 12 && +m[1] <= 12 ? ok(m[3], m[1], m[2]) : ok(m[3], m[2], m[1]); // dd/mm/yyyy (mm/dd if it must be)
    if ((m = /^(\d{1,2})[-/.](\d{4})$/.exec(s))) return ok(m[2], m[1]);
    const mon = MONTHS.findIndex(x => new RegExp('(^|[^a-z])' + x).test(s));
    const yr = /(?:^|[^\d])(\d{4})(?!\d)/.exec(s) || /['’\- ](\d{2})$/.exec(s);
    if (mon >= 0 && yr) { const day = /^(\d{1,2})[\s\-/.]/.exec(s); return ok(yr[1], mon + 1, day ? day[1] : 0); }
    return null;
  }
  const toMonth = v => { const p = dateParts(v); return p ? `${p.y}-${pad(p.m)}` : p; };
  const toDate = v => { const p = dateParts(v); return p ? `${p.y}-${pad(p.m)}-${pad(p.d || 1)}` : p; };
  const text = v => (v == null ? '' : v instanceof Date ? (isNaN(v) ? '' : v.toLocaleDateString('en-GB')) : String(v).trim());
  const splitList = v => text(v).split(/[\n,;|]+/).map(x => x.trim()).filter(Boolean);
  function parseTeam(v) {
    let parts = text(v).split(/\n|;/).map(x => x.trim()).filter(Boolean);
    if (parts.length === 1 && parts[0].includes(',')) parts = parts[0].split(',').map(x => x.trim()).filter(Boolean);
    return parts.slice(0, 50).map(p => { const m = p.match(/^(.*?)\s*(?:\(([^)]*)\)|\s[-–—:|]\s(.*))$/); return m ? { name: m[1].slice(0, 120), role: (m[2] || m[3] || '').slice(0, 120) } : { name: p.slice(0, 120), role: '' }; });
  }

  // ------------------------------------------------------------ what can be imported
  const knowledgeTarget = (kind, noun, nouns, dupRule, dupFields) => ({
    kind, noun, nouns, dupRule, chunk: 100, aliases: ALIASES[kind],
    fields: () => K.importFields(kind) || [],
    dupKey: d => dupFields.map(k => normText(d[k])).join('|'),
    async existing(recs) { // case studies and proposals are already loaded in the browser
      const have = new Set((K.items ? K.items() : []).filter(x => x.kind === kind).map(x => dupFields.map(k => normText(x[k])).join('|')));
      return new Set(recs.map((r, i) => (have.has(this.dupKey(r.data)) ? i : -1)).filter(i => i >= 0));
    },
    send: body => api.importKnowledge({ ...body, kind }),
    imports: () => api.knowledgeImports(kind, { interactive: false }),
    undo: batch => api.undoKnowledgeImport(kind, batch),
    after: () => { if (K.reload) K.reload(); },
  });
  const TARGETS = {
    observation: {
      kind: 'observation', noun: 'IT observation', nouns: 'IT observations', dupRule: 'same client, month and observation text', chunk: 250, aliases: ALIASES.observation,
      fields: () => window.ITKXObs.importContext().fields.map(f => ({ ...f, type: f.key === 'date' ? 'month' : f.type })),
      dupKey: d => [d.company, (d.date || '').slice(0, 7), d.observation].map(normText).join('|'),
      async existing(recs) { // checked on the server, which holds every observation
        const out = new Set();
        for (let i = 0; i < recs.length; i += 1000) {
          const r = await api.observationDuplicates({ rows: recs.slice(i, i + 1000).map(x => ({ company: x.data.company || '', date: x.data.date || '', observation: x.data.observation || '' })) });
          r.existing.forEach(j => out.add(i + j));
        }
        return out;
      },
      send: body => api.importObservations(body),
      imports: () => api.observationImports({ interactive: false }),
      undo: batch => api.undoObservationImport(batch),
      after: () => window.ITKXObs.importContext().invalidate(),
    },
    case: knowledgeTarget('case', 'case study', 'case studies', 'same title and client', ['title', 'client']),
    proposal: knowledgeTarget('proposal', 'proposal', 'proposals', 'same title, client and date', ['title', 'client', 'date']),
    deliverable: knowledgeTarget('deliverable', 'report / deliverable', 'reports / deliverables', 'same title, client and date', ['title', 'client', 'date']),
  };
  /** Excel sheet and file names cannot hold / \\ ? * [ ] : */
  const safeName = s => s.replace(/\s*[\\/?*[\]:]+\s*/g, ' and ').replace(/\s+/g, ' ').trim();
  const plural = (n, T) => (n === 1 ? T.noun : T.nouns);

  // ------------------------------------------------------------ reading files and folders
  const SHEET_FILE = /\.(xlsx|xlsm|xls|csv)$/i;
  const MAX_FILES = 50, MAX_TOTAL = 60 * 1024 * 1024;
  async function readBook(file) {
    if (!window.XLSX) throw new Error('The Excel reader did not load. Refresh the page and try again.');
    return XLSX.read(await file.arrayBuffer(), { type: 'array', cellDates: true, dense: false });
  }
  /** Files dropped on the page, including everything inside dropped folders. Entries are taken before any await. */
  async function filesFromDrop(dt) {
    const entries = [...(dt.items || [])].map(i => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
    if (!entries.length) return [...dt.files].map(f => ({ file: f, path: f.name }));
    const out = [];
    const walk = async (entry, dir) => {
      if (entry.isFile) { const f = await new Promise((res, rej) => entry.file(res, rej)); out.push({ file: f, path: dir + f.name }); return; }
      if (!entry.isDirectory) return;
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        if (!batch.length) break;
        for (const e of batch) await walk(e, dir + entry.name + '/');
      }
    };
    for (const e of entries) await walk(e, '');
    return out;
  }
  /** Rows of a sheet as arrays (blank rows dropped, each row keeps its spreadsheet row number). */
  function sheetRows(wb, name) {
    const ws = wb.Sheets[name];
    if (!ws || !ws['!ref']) return [];
    const start = XLSX.utils.decode_range(ws['!ref']).s.r;
    const raw = XLSX.utils.sheet_to_json(ws, { header: 1, defval: '', raw: true, blankrows: true });
    return raw.map((cells, i) => ({ n: start + i + 1, cells })).filter(r => r.cells.some(c => text(c) !== ''));
  }
  /** The header is the row (within the first 15) whose cells match the most fields. */
  function findHeader(rows) {
    let best = { idx: 0, hits: -1 };
    rows.slice(0, 15).forEach((r, idx) => {
      const hits = new Set(r.cells.map(c => S.fields.find(f => scoreHeader(norm(c), f, S.learned, S.T.aliases)) || null).filter(Boolean).map(f => f.key)).size;
      if (hits > best.hits) best = { idx, hits };
    });
    return best;
  }
  function pickSheet(wb) {
    let best = null;
    wb.SheetNames.forEach(name => {
      if (SKIP_SHEETS.test(name.trim()) && wb.SheetNames.length > 1) return;
      const rows = sheetRows(wb, name);
      if (!rows.length) return;
      const h = findHeader(rows);
      if (!best || h.hits > best.hits) best = { name, hits: h.hits };
    });
    return best ? best.name : wb.SheetNames[0];
  }

  // ------------------------------------------------------------ state
  // S.sources: one per file { id, name, wb, sheet, rows, headerIdx, headers, map, skip }
  // S.edits: "src:row:col" → text typed in the preview; S.removed: "src:row" of rows taken out
  let S = null;

  function loadSheet(src, name) {
    src.sheet = name;
    src.rows = sheetRows(src.wb, name);
    setHeaderRow(src, findHeader(src.rows).idx);
  }
  function setHeaderRow(src, idx) {
    src.headerIdx = idx;
    src.headers = (src.rows[idx] ? src.rows[idx].cells : []).map(c => text(c));
    src.map = autoMap(src.headers, S.fields, S.learned, S.T.aliases);
  }
  const fieldOf = key => S.fields.find(f => f.key === key);
  const dataRows = src => src.rows.slice(src.headerIdx + 1);
  const active = () => S.sources.filter(s => !s.skip);
  const cur = () => S.sources[S.cur];
  const multi = () => S.sources.length > 1;
  const cellOf = (src, r, col) => { const k = `${src.id}:${r.n}:${col}`; return S.edits.has(k) ? S.edits.get(k) : r.cells[col]; };
  const hasOptions = f => (f.type === 'select' || f.type === 'chips') && f.options && f.options.length;
  const filled = v => (Array.isArray(v) ? v.length > 0 : v !== '' && v != null);
  const rowLabel = it => (multi() ? `${it.src.name} row ${it.n}` : `Row ${it.n}`);
  const colsOf = src => src.map.map((m, col) => ({ col, f: m.key ? fieldOf(m.key) : null })).filter(x => x.f);

  /** Every row of every file that is used: converted, checked and matched. */
  function build() {
    const out = { items: [], records: [], errors: [], values: new Map(), blank: 0, removed: 0 };
    const valueOf = (f, raw) => {
      const id = f.key + '\u0000' + raw;
      const e = out.values.get(id);
      return e && e.match && (e.match.kind === 'exact' || S.valueUse.get(id) !== false) ? e.match.value : raw;
    };
    const live = src => dataRows(src).filter(r => !S.removed.has(`${src.id}:${r.n}`));
    // values of dropdown / multiple-choice fields: each distinct value once, across all files
    for (const src of active()) {
      for (const { col, f } of colsOf(src)) {
        if (!hasOptions(f)) continue;
        for (const r of live(src)) {
          const cell = cellOf(src, r, col);
          for (const v of f.type === 'chips' ? splitList(cell) : [text(cell)]) {
            if (!v) continue;
            const id = f.key + '\u0000' + v;
            const e = out.values.get(id) || { key: f.key, label: f.label, raw: v, n: 0, match: matchOption(v, f.options, VALUE_ALIASES[f.key]) };
            e.n++;
            out.values.set(id, e);
          }
        }
      }
    }
    const required = S.fields.filter(f => f.required);
    for (const src of active()) {
      const cols = colsOf(src);
      out.removed += dataRows(src).length - live(src).length;
      for (const r of live(src)) {
        const data = { extra: {} };
        let any = false, problem = '';
        for (const { col, f } of cols) {
          const cell = cellOf(src, r, col);
          let v;
          if (f.type === 'month' || f.type === 'date') {
            v = f.type === 'month' ? toMonth(cell) : toDate(cell);
            if (v === null) { problem = problem || `${f.label} "${text(cell)}" is not a date`; any = true; continue; }
          } else if (f.type === 'number') {
            const t = text(cell), n = Number(t.replace(/[^0-9.]/g, ''));
            if (t && (!/\d/.test(t) || !Number.isFinite(n))) { problem = problem || `${f.label} "${t}" is not a number`; any = true; continue; }
            v = t ? n : '';
          } else if (f.type === 'chips') v = [...new Set(splitList(cell).map(x => (hasOptions(f) ? valueOf(f, x) : x)))].slice(0, 20);
          else if (f.type === 'tags') v = splitList(cell).slice(0, 30).map(x => x.slice(0, 60));
          else if (f.type === 'team') v = parseTeam(cell);
          else { v = text(cell); if (v && hasOptions(f)) v = valueOf(f, v); }
          if (filled(v)) any = true;
          if (!f.builtin) { if (filled(v)) data.extra[f.key] = String(v); } else if (filled(v)) data[f.key] = v;
        }
        if (!any) { out.blank++; continue; }
        if (!problem) {
          const miss = required.find(f => !filled(f.builtin ? data[f.key] : data.extra[f.key]));
          if (miss) problem = `"${miss.label}" is empty`;
        }
        const edited = cols.some(({ col }) => S.edits.has(`${src.id}:${r.n}:${col}`));
        const it = { key: `${src.id}:${r.n}`, src, n: r.n, row: r, data, error: problem, rec: -1, edited };
        if (problem) out.errors.push(it); else { it.rec = out.records.length; out.records.push(it); }
        out.items.push(it);
      }
    }
    out.tooMany = out.records.length > MAX_ROWS;
    // repeated across the files: the first one counts, later ones are duplicates
    const first = new Map();
    out.records.forEach(it => {
      const k = S.T.dupKey(it.data);
      if (first.has(k)) it.sameAs = first.get(k); else first.set(k, it);
    });
    out.sig = out.records.map(it => S.T.dupKey(it.data)).join('\n');
    return out;
  }

  /** Checks which rows are already in the repository; redraws when the answer arrives. */
  function checkExisting(b) {
    if (S.dup && S.dup.sig === b.sig) return;
    const dup = S.dup = { sig: b.sig, state: 'checking', set: new Set() };
    if (!b.records.length) { dup.state = 'done'; return; }
    S.T.existing(b.records).then(set => { dup.set = set; dup.state = 'done'; }, e => { dup.state = 'error'; dup.error = e.message; })
      .then(() => { if (S.dup === dup && document.getElementById('oi-dup')) renderMap(); });
  }
  /** 'stored' | 'file' | '' for a valid row. */
  const dupOf = it => (it.rec < 0 ? '' : S.dup && S.dup.state === 'done' && S.dup.set.has(it.rec) ? 'stored' : it.sameAs ? 'file' : '');

  // ------------------------------------------------------------ template
  function downloadTemplate(kind) {
    if (!window.XLSX) { toast('The Excel writer did not load. Refresh the page and try again.', 'error'); return; }
    const T = TARGETS[kind];
    const fields = T.fields().filter(f => !f.legacy);
    const wb = XLSX.utils.book_new();
    const main = XLSX.utils.aoa_to_sheet([fields.map(f => f.label + (f.required ? ' *' : ''))]);
    main['!cols'] = fields.map(f => ({ wch: f.type === 'long' || f.type === 'area' ? 48 : Math.max(16, f.label.length + 4) }));
    XLSX.utils.book_append_sheet(wb, main, safeName(T.nouns).replace(/^./, c => c.toUpperCase()).slice(0, 31));
    const what = f => {
      if (f.type === 'month') return 'Month and year, e.g. Jul-2026, 2026-07 or an Excel date';
      if (f.type === 'date') return 'A date, e.g. 15-07-2026, 2026-07-15 or an Excel date';
      if (f.type === 'number') return 'A number, e.g. 1500000';
      if (f.type === 'chips') return 'One or more values from the Lists sheet, separated by commas';
      if (f.type === 'tags') return 'Keywords separated by commas';
      if (f.type === 'team') return 'One person per line (or separated by ;) as Name - Role';
      if (hasOptions(f) && f.options.length <= 8) return 'One of: ' + f.options.join(', ');
      if (hasOptions(f)) return 'One of the values in the Lists sheet. Other values are kept as typed.';
      if (f.type === 'long' || f.type === 'area') return 'Free text';
      return 'Text';
    };
    const g = XLSX.utils.aoa_to_sheet([['Column', 'Required', 'What to enter'], ...fields.map(f => [f.label, f.required ? 'Yes' : '', what(f)]),
      [], [`One ${T.noun} per row. Keep the headers in row 1; columns can be in any order and unused columns can be deleted.`],
      [`Duplicates (${T.dupRule}) are found before importing and skipped unless you choose otherwise.`]]);
    g['!cols'] = [{ wch: 30 }, { wch: 10 }, { wch: 80 }];
    XLSX.utils.book_append_sheet(wb, g, 'Guide');
    const lists = fields.filter(f => hasOptions(f) && f.options.length > 8 || f.type === 'chips' && hasOptions(f));
    if (lists.length) {
      const depth = Math.max(...lists.map(f => f.options.length));
      const aoa = [lists.map(f => f.label)];
      for (let i = 0; i < depth; i++) aoa.push(lists.map(f => f.options[i] || ''));
      const l = XLSX.utils.aoa_to_sheet(aoa);
      l['!cols'] = lists.map(() => ({ wch: 36 }));
      XLSX.utils.book_append_sheet(wb, l, 'Lists');
    }
    XLSX.writeFile(wb, `${safeName(T.nouns).replace(/\s+/g, '-')}-import-template.xlsx`);
  }

  /** A CSV with the current form's headings and one example row (the Proposals page's "CSV template" button). */
  const CSV_EXAMPLE = {
    proposal: { title: 'ITGC review FY26', client: 'Example Bank Ltd', industry: 'Banking', serviceLines: 'ITGC; SOX/ICoFR', date: '2026-03-15', amount: '1500000', currency: 'INR', outcome: 'Pending', summary: 'Design and operating effectiveness testing of ITGCs', tags: 'banking; itgc' },
  };
  function downloadCsvTemplate(kind) {
    const T = TARGETS[kind];
    if (!T) return;
    const fields = T.fields().filter(f => !f.legacy);
    const ex = CSV_EXAMPLE[kind] || {};
    const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const csv = fields.map(f => q(f.label)).join(',') + '\r\n' + fields.map(f => q(ex[f.key] || '')).join(',') + '\r\n';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob(['\ufeff' + csv], { type: 'text/csv' }));
    a.download = `${safeName(T.nouns).replace(/\s+/g, '-')}-template.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ------------------------------------------------------------ dialog
  const ICON_CHECK = '<path d="M5 12.5l4.5 4.5L19 7.5"/>';
  const ICON_WARN = '<path d="M12 4l9 16H3z"/><path d="M12 10v4.5M12 17.5v.01"/>';
  const ICON_OK = '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/>';
  const ICON_FOLDER = '<path d="M3.5 7.5a2 2 0 012-2h4l2 2h7a2 2 0 012 2v8a2 2 0 01-2 2h-13a2 2 0 01-2-2z"/>';
  const ICON_FILES = '<path d="M8 3.5h6l4.5 4.5v10a2 2 0 01-2 2H8a2 2 0 01-2-2v-12.5a2 2 0 012-2z"/><path d="M14 3.5V8h4.5"/>';
  const head = (title, sub) => `<header class="kx-modal-head"><div><span class="kx-kind kx-kind-${esc(S.T.kind)}">${svg(ICONS.upload)}Import</span><h3>${title}</h3>${sub ? `<p class="kx-muted">${sub}</p>` : ''}</div>
    <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>`;
  const who = by => esc(String(by || '').split(' <')[0] || 'someone');
  const canUndo = b => window.ITCLAccess && window.ITCLAccess.canEdit({ createdBy: b.importedBy, createdAt: b.importedAt });
  const labelList = labels => esc(labels.slice(0, 25).join(', ')) + (labels.length > 25 ? ` and ${fmt(labels.length - 25)} more` : '');
  const PAGE = 20;

  async function open(kind = 'observation') {
    const T = TARGETS[kind];
    if (!T) return;
    S = { T, fields: T.fields(), imports: null, learned: new Map(), skipDup: true, dup: null, sources: [], cur: 0, notes: null,
      edits: new Map(), removed: new Set(), valueUse: new Map(), editing: null, view: { filter: 'all', page: 1 } };
    renderPick();
    try {
      S.imports = await T.imports();
      // newest last, so the latest choice for a header wins
      S.imports.slice().reverse().forEach(b => Object.entries(b.mapping || {}).forEach(([h, k]) => { if (S.fields.some(f => f.key === k)) S.learned.set(norm(h), k); }));
    } catch (e) { S.imports = []; }
    const box = document.getElementById('oi-history');
    if (box) box.innerHTML = historyHtml();
  }

  function historyHtml() {
    if (!S.imports) return '<p class="kx-muted">Loading…</p>';
    if (!S.imports.length) return '<p class="kx-muted">No imports yet.</p>';
    return `<ul class="oi-hist">${S.imports.map(b => `<li><span><strong>${esc(b.label)}</strong><small>${fmt(b.count)} ${plural(b.count, S.T)} · ${esc(new Date(b.importedAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }))} · ${who(b.importedBy)}</small></span>
      ${canUndo(b) ? `<button type="button" class="btn btn-outline" data-undo="${esc(b.batch)}">Undo</button>` : ''}</li>`).join('')}</ul>`;
  }

  function renderPick() {
    const T = S.T;
    const m = modal(`${head(`Import ${T.nouns} from Excel`, `Upload .xlsx, .xls or .csv files with one ${T.noun} per row: one file, several files or whole folders. Columns are matched automatically and you can adjust them before importing.`)}
      <div class="kx-modal-body">
        <div class="oi-template"><div><strong>Start from the template</strong><p class="kx-muted">Headers match the current ${esc(T.noun)} form, with a guide and the dropdown values.</p></div>
          <button type="button" class="btn btn-outline" data-act="template">${svg(ICONS.upload, 'oi-down')}Download template</button></div>
        <div class="oi-drop" id="oi-drop" tabindex="0" role="button" aria-label="Choose files or drop files and folders here">
          <input type="file" id="oi-files" accept=".xlsx,.xls,.xlsm,.csv" multiple hidden>
          <input type="file" id="oi-folder" webkitdirectory directory multiple hidden>
          <span class="oi-drop-icon">${svg(ICONS.upload)}</span><strong id="oi-drop-title">Drop files or folders here</strong>
          <small class="kx-muted">Excel (.xlsx, .xls) or CSV. Folders are searched, including subfolders; other files are left out.</small>
          <span class="oi-drop-btns"><button type="button" class="btn btn-outline" data-act="files">${svg(ICON_FILES)}Choose files</button><button type="button" class="btn btn-outline" data-act="folder">${svg(ICON_FOLDER)}Choose a folder</button></span>
        </div>
        <h4 class="oi-h">Previous imports</h4><div id="oi-history">${historyHtml()}</div>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted"></span><button type="button" class="btn btn-outline" data-act="close">Close</button></footer>`, 'oi-modal');
    const drop = m.querySelector('#oi-drop'), files = m.querySelector('#oi-files'), folder = m.querySelector('#oi-folder');
    const pick = input => { const list = [...input.files].map(f => ({ file: f, path: f.webkitRelativePath || f.name })); input.value = ''; if (list.length) takeFiles(list); };
    files.addEventListener('change', () => pick(files));
    folder.addEventListener('change', () => pick(folder));
    drop.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target === drop) { e.preventDefault(); files.click(); } });
    ['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('oi-over'); }));
    ['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('oi-over'); }));
    drop.addEventListener('drop', async e => {
      const p = filesFromDrop(e.dataTransfer); // reads the dropped entries before anything else runs
      try { takeFiles(await p); } catch (err) { toast('Could not read the dropped items: ' + err.message, 'error'); }
    });
    m.addEventListener('click', e => {
      if (e.target.closest('[data-act="close"]')) closeModal();
      else if (e.target.closest('[data-act="template"]')) downloadTemplate(T.kind);
      else if (e.target.closest('[data-act="files"]')) files.click();
      else if (e.target.closest('[data-act="folder"]')) folder.click();
      const u = e.target.closest('[data-undo]');
      if (u) undo(u.dataset.undo, u);
    });
  }

  async function undo(batch, btn) {
    const T = S.T;
    const b = (S.imports || []).find(x => x.batch === batch) || { label: 'this import', count: 0 };
    if (!confirm(`Undo "${b.label}"? This deletes the ${fmt(b.count)} ${plural(b.count, T)} it added, including any later edits to them.`)) return false;
    if (btn) btn.disabled = true;
    try {
      const r = await T.undo(batch);
      toast(`Import undone: ${fmt(r.removed)} ${plural(r.removed, T)} removed.`, 'success');
      S.imports = (S.imports || []).filter(x => x.batch !== batch);
      const box = document.getElementById('oi-history');
      if (box) box.innerHTML = historyHtml();
      T.after();
      return true;
    } catch (e) { toast(e.message, 'error'); if (btn) btn.disabled = false; return false; }
  }

  /** Reads every spreadsheet among the chosen files; everything else is listed as left out. */
  async function takeFiles(list) {
    const sheets = list.filter(x => SHEET_FILE.test(x.file.name) && !/^(~\$|\.)/.test(x.file.name));
    const others = list.filter(x => !sheets.includes(x));
    if (!sheets.length) { toast(others.length ? `No Excel or CSV files found among the ${fmt(others.length)} chosen.` : 'No files were chosen.', 'warning'); return; }
    if (sheets.length > MAX_FILES) { toast(`At most ${MAX_FILES} spreadsheets at a time; ${fmt(sheets.length)} were found. Choose fewer files or a smaller folder.`, 'warning'); return; }
    if (sheets.reduce((n, x) => n + x.file.size, 0) > MAX_TOTAL) { toast('These files are larger than 60 MB together. Import them in smaller groups.', 'warning'); return; }
    const title = document.getElementById('oi-drop-title');
    const sources = [], empty = [], failed = [];
    sheets.sort((a, b) => a.path.localeCompare(b.path, undefined, { numeric: true }));
    for (const [i, x] of sheets.entries()) {
      if (title) title.textContent = `Reading ${i + 1} of ${sheets.length}: ${x.path}`;
      try {
        const src = { id: i + 1, name: x.path, wb: await readBook(x.file), skip: false };
        loadSheet(src, pickSheet(src.wb));
        if (src.rows.length > src.headerIdx + 1) sources.push(src); else empty.push(x.path);
      } catch (e) { failed.push({ name: x.path, error: e.message }); }
    }
    if (!sources.length) {
      if (title) title.textContent = 'Drop files or folders here';
      toast(failed.length ? `Could not read ${failed[0].name}: ${failed[0].error}` : 'These files have no rows to import.', 'warning');
      return;
    }
    const folders = [...new Set(sheets.map(x => (x.path.includes('/') ? x.path.split('/')[0] : '')).filter(Boolean))];
    Object.assign(S, { sources, cur: 0, dup: null, edits: new Map(), removed: new Set(), valueUse: new Map(), editing: null, view: { filter: 'all', page: 1 },
      notes: { others: others.map(x => x.path), empty, failed }, folder: folders.length === 1 ? folders[0] : '' });
    renderMap();
  }

  // ---- step 2: columns per file, values, duplicates and an editable preview
  const STATUS = {
    learned: ['ok', 'Matched (as last import)'], exact: ['ok', 'Matched'], alias: ['ok', 'Matched (other name)'],
    manual: ['ok', 'Set by you'], fuzzy: ['warn', 'Similar name: check'], none: ['off', 'Not imported'],
  };
  function sample(src, col) {
    for (const r of dataRows(src)) { const v = text(cellOf(src, r, col)); if (v) return v.length > 60 ? v.slice(0, 60) + '…' : v; }
    return '';
  }
  const shownValue = v => (Array.isArray(v) ? v.map(x => (x && typeof x === 'object' ? [x.name, x.role].filter(Boolean).join(' - ') : x)).join(', ') : String(v == null ? '' : v));
  /** What still stops a file from being imported: missing required columns, columns to confirm. */
  function fileIssues(src) {
    const used = new Set(src.map.map(m => m.key).filter(Boolean));
    return { missing: S.fields.filter(f => f.required && !used.has(f.key)), unconfirmed: src.map.filter(m => m.key && !m.confirmed).length };
  }
  /** A column chosen or confirmed in one file is applied to the same header in the other files. */
  function spread(src, col) {
    const h = norm(src.headers[col]), m = src.map[col];
    if (!h) return;
    for (const o of S.sources) {
      if (o === src) continue;
      o.headers.forEach((oh, oc) => {
        if (norm(oh) !== h) return;
        if (m.key && o.map.some((x, i) => i !== oc && x.key === m.key)) return; // that field is taken by another column there
        o.map[oc] = { ...m };
      });
    }
  }

  /** Redraws the screen after a change, keeping the scroll position and the focused control. */
  function renderMap() {
    const old = document.getElementById('kx-modal');
    const scroll = old ? [old.scrollTop, (old.querySelector('.kx-modal-card') || {}).scrollTop || 0] : null;
    const a = document.activeElement;
    const focusSel = a && a.closest && a.closest('#kx-modal') ? (a.dataset.col !== undefined ? `[data-col="${a.dataset.col}"]` : a.id ? '#' + a.id : null) : null;
    drawMap();
    const m = document.getElementById('kx-modal');
    if (m && scroll) { m.scrollTop = scroll[0]; const c = m.querySelector('.kx-modal-card'); if (c) c.scrollTop = scroll[1]; }
    if (m && focusSel) { const f = m.querySelector(focusSel); if (f) f.focus({ preventScroll: true }); }
    const ed = m && m.querySelector('.oi-editing input');
    if (ed && !focusSel) ed.focus({ preventScroll: true });
  }

  function notesHtml() {
    const n = S.notes || {};
    const parts = [];
    if (n.others && n.others.length) {
      const ext = {};
      n.others.forEach(p => { const e = (/\.([a-z0-9]{1,6})$/i.exec(p) || [, 'other'])[1].toUpperCase(); ext[e] = (ext[e] || 0) + 1; });
      parts.push(`${fmt(n.others.length)} other file${n.others.length === 1 ? ' was' : 's were'} left out (${esc(Object.entries(ext).map(([e, c]) => `${c} ${e}`).join(', '))}): only Excel and CSV files are imported.`);
    }
    if (n.empty && n.empty.length) parts.push(`No rows in: ${labelList(n.empty)}.`);
    if (n.failed && n.failed.length) parts.push(`Could not read: ${esc(n.failed.map(f => f.name + ' (' + f.error + ')').slice(0, 5).join('; '))}.`);
    return parts.length ? `<div class="oi-notes">${parts.map(p => `<p>${p}</p>`).join('')}</div>` : '';
  }

  function filesHtml() {
    if (!multi()) return '';
    return `<div class="oi-files" role="tablist" aria-label="Files">${S.sources.map((s, i) => {
      const iss = fileIssues(s);
      const tone = s.skip ? 'off' : iss.missing.length ? 'bad' : iss.unconfirmed ? 'warn' : 'ok';
      const note = s.skip ? 'left out' : iss.missing.length ? 'columns missing' : iss.unconfirmed ? 'check columns' : 'ready';
      const tip = iss.missing.length && !s.skip ? ` title="No column for ${esc(iss.missing.map(f => f.label).join(', '))}. If this file holds something other than ${esc(S.T.nouns)}, remove it with ×."` : '';
      return `<div class="oi-file oi-file-${tone}${i === S.cur ? ' active' : ''}"><button type="button" role="tab" class="oi-file-pick" data-src="${i}" aria-selected="${i === S.cur}"${tip}><strong>${esc(s.name)}</strong><small>${fmt(dataRows(s).length)} rows · ${note}</small></button>
        <button type="button" class="oi-file-x" data-src-remove="${i}" aria-label="Remove ${esc(s.name)} from this import" title="Remove this file">&times;</button></div>`;
    }).join('')}</div>`;
  }

  function columnsHtml(src) {
    const used = new Set(src.map.map(m => m.key).filter(Boolean));
    const opts = c => `<option value="">Don't import</option>${S.fields.map(f => `<option value="${esc(f.key)}"${f.key === c ? ' selected' : ''}${f.key !== c && used.has(f.key) ? ' disabled' : ''}>${esc(f.label)}${f.required ? ' *' : ''}${f.legacy ? ' (older field)' : ''}${f.key !== c && used.has(f.key) ? ' — already used' : ''}</option>`).join('')}`;
    const rows = src.headers.map((h, col) => {
      if (!h && !sample(src, col)) return '';
      const m = src.map[col];
      const [tone, label] = STATUS[m.key ? (m.confirmed && m.kind === 'fuzzy' ? 'manual' : m.kind) : 'none'];
      const f = m.key ? fieldOf(m.key) : null;
      return `<tr class="oi-${tone}"><td><strong>${esc(h || '(no header)')}</strong></td><td class="oi-sample">${esc(sample(src, col)) || '<span class="kx-muted">empty</span>'}</td>
        <td><select class="form-input" data-col="${col}" aria-label="Field for column ${esc(h)}">${opts(m.key)}</select></td>
        <td><span class="oi-status oi-status-${tone}">${esc(label)}</span>${m.key && !m.confirmed ? `<div class="oi-fuzzy">"${esc(h)}" → ${esc(f.label)}? <button type="button" class="kx-linkbtn" data-confirm="${col}">${svg(ICON_CHECK)}Yes</button></div>` : ''}</td></tr>`;
    }).join('');
    const sheets = src.wb.SheetNames.length > 1 ? `<label class="oi-inline"><span>Sheet</span><select class="form-input" id="oi-sheet">${src.wb.SheetNames.map(n => `<option${n === src.sheet ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></label>` : '';
    const headerPick = `<label class="oi-inline"><span>Header row</span><select class="form-input" id="oi-headrow">${src.rows.slice(0, 15).map((r, i) => `<option value="${i}"${i === src.headerIdx ? ' selected' : ''}>Row ${r.n}: ${esc(r.cells.map(text).filter(Boolean).slice(0, 3).join(' | ').slice(0, 50))}</option>`).join('')}</select></label>`;
    const leaveOut = multi() ? `<label class="kx-check oi-inline"><input type="checkbox" id="oi-skipfile"${src.skip ? ' checked' : ''}><span>Leave this file out</span></label>` : '';
    return `<div class="oi-bar">${sheets}${headerPick}${leaveOut}</div>
      ${src.skip ? '<p class="kx-muted">This file is left out of the import.</p>' : `<div class="oi-scroll"><table class="oi-table"><thead><tr><th>Column in ${multi() ? esc(src.name) : 'your file'}</th><th>First value</th><th>Imports into</th><th>Match</th></tr></thead><tbody>${rows}</tbody></table></div>`}`;
  }

  /** The duplicates box: rows already in the repository and rows repeated across the file(s). */
  function dupHtml(b) {
    const T = S.T, d = S.dup;
    if (!b.records.length) return '';
    if (d.state === 'checking') return `<div class="oi-dup"><p class="kx-muted">Checking for ${T.nouns} that are already in the repository…</p></div>`;
    const stored = b.records.filter(it => dupOf(it) === 'stored'), inFile = b.records.filter(it => dupOf(it) === 'file');
    const n = stored.length + inFile.length;
    const err = d.state === 'error' ? `<p class="kx-muted">Could not check the repository (${esc(d.error)}). Duplicates are still skipped during the import.</p>` : '';
    const where = multi() ? 'these files' : 'this file';
    if (!n) return `<div class="oi-dup oi-dup-ok">${svg(ICON_OK)}<div><strong>No duplicates found</strong><p>No row repeats another row in ${where}${d.state === 'error' ? '' : `, and none of these ${T.nouns} are in the repository yet`}.</p>${err}</div></div>`;
    return `<div class="oi-dup oi-dup-warn">${svg(ICON_WARN)}<div>
      <strong>${fmt(n)} possible duplicate${n === 1 ? '' : 's'} found</strong>
      <p class="kx-muted">${esc(T.dupRule.replace(/^./, c => c.toUpperCase()))}. They are marked in the preview below, where you can edit or remove them.</p>
      ${stored.length ? `<p><b>${fmt(stored.length)} already in the repository:</b> ${labelList(stored.map(rowLabel))}</p>` : ''}
      ${inFile.length ? `<p><b>${fmt(inFile.length)} repeated within ${where}:</b> ${labelList(inFile.map(it => `${rowLabel(it)} (same as ${rowLabel(it.sameAs).replace(/^Row/, 'row')})`))}</p>` : ''}
      ${err}
      <label class="kx-check"><input type="checkbox" id="oi-skipdup"${S.skipDup ? ' checked' : ''}><span>Skip duplicates (recommended)</span></label></div></div>`;
  }

  function valuesHtml(b) {
    const vals = [...b.values.values()].filter(v => !v.match || v.match.kind === 'fuzzy');
    if (!vals.length) return '';
    const fixes = vals.filter(v => v.match), unknown = vals.filter(v => !v.match);
    return `<section class="oi-sec"><h4 class="oi-h">Values in dropdown fields</h4>
      ${fixes.length ? `<p class="kx-muted">Close spellings of list values. Untick to keep the value as typed.</p><ul class="oi-vals">${fixes.slice(0, 40).map(v => { const id = v.key + '\u0000' + v.raw; return `<li><label class="kx-check"><input type="checkbox" data-val="${esc(id)}"${S.valueUse.get(id) !== false ? ' checked' : ''}><span><b>${esc(v.label)}:</b> "${esc(v.raw)}" → <b>${esc(v.match.value)}</b> <small class="kx-muted">${fmt(v.n)} row${v.n === 1 ? '' : 's'}</small></span></label></li>`; }).join('')}</ul>` : ''}
      ${unknown.length ? `<p class="kx-muted">Not in the list, kept as typed:</p><ul class="oi-vals oi-unknown">${unknown.slice(0, 40).map(v => `<li><b>${esc(v.label)}:</b> "${esc(v.raw)}" <small class="kx-muted">${fmt(v.n)} row${v.n === 1 ? '' : 's'}</small></li>`).join('')}${unknown.length > 40 ? `<li class="kx-muted">…and ${fmt(unknown.length - 40)} more</li>` : ''}</ul>` : ''}</section>`;
  }

  /** Every row, with its status and Edit / Remove; rows with errors can be fixed here. */
  function previewHtml(b) {
    const fields = S.fields.filter(f => active().some(s => s.map.some(m => m.key === f.key)));
    if (!fields.length) return '';
    const counts = { all: b.items.length, ready: b.records.filter(it => !dupOf(it)).length, dup: b.records.filter(it => dupOf(it)).length, error: b.errors.length };
    const filt = { all: () => true, ready: it => !it.error && !dupOf(it), dup: it => !!dupOf(it), error: it => !!it.error }[S.view.filter] || (() => true);
    const list = b.items.filter(filt);
    const pages = Math.max(1, Math.ceil(list.length / PAGE));
    S.view.page = Math.min(S.view.page, pages);
    const shown = list.slice((S.view.page - 1) * PAGE, S.view.page * PAGE);
    const tab = (k, l) => `<button type="button" class="oi-tab${S.view.filter === k ? ' active' : ''}" data-filter="${k}"${!counts[k] && k !== 'all' ? ' disabled' : ''}>${l} <em>${fmt(counts[k])}</em></button>`;
    const status = it => {
      if (it.error) return `<span class="oi-status oi-status-bad" title="${esc(it.error)}">Error: ${esc(it.error)}</span>`;
      const d = dupOf(it);
      if (d === 'stored') return '<span class="oi-status oi-status-warn">Already in repository</span>';
      if (d === 'file') return `<span class="oi-status oi-status-warn">Same as ${esc(rowLabel(it.sameAs).replace(/^Row/, 'row'))}</span>`;
      return '<span class="oi-status oi-status-ok">Ready</span>';
    };
    const cell = (it, f) => {
      const col = it.src.map.findIndex(m => m.key === f.key);
      if (S.editing === it.key) {
        if (col < 0) return '<td class="kx-muted">—</td>';
        const v = text(cellOf(it.src, it.row, col));
        const long = f.type === 'long' || f.type === 'area' || v.length > 60;
        const list = hasOptions(f) && f.type !== 'chips' ? ` list="oi-dl-${esc(f.key)}"` : '';
        return `<td>${long ? `<textarea class="form-input oi-cell" data-ecol="${col}" rows="2">${esc(v)}</textarea>` : `<input class="form-input oi-cell" data-ecol="${col}" value="${esc(v)}"${list}${f.type === 'month' ? ' placeholder="e.g. Jul-2026"' : f.type === 'date' ? ' placeholder="e.g. 15-07-2026"' : ''}>`}</td>`;
      }
      const v = f.builtin ? it.data[f.key] : it.data.extra[f.key];
      return `<td>${esc(shownValue(v).slice(0, 80))}</td>`;
    };
    const rowsHtml = shown.map(it => `<tr class="${S.editing === it.key ? 'oi-editing' : it.error ? 'oi-row-bad' : dupOf(it) ? 'oi-row-dup' : ''}" data-item="${esc(it.key)}">
        <td class="oi-rowno">${multi() ? `<small>${esc(it.src.name)}</small>` : ''}${it.n}${it.edited ? ' <small class="oi-edited">edited</small>' : ''}</td>
        <td class="oi-acts">${S.editing === it.key ? `<button type="button" class="btn btn-primary oi-mini" data-row-save>Save</button><button type="button" class="btn btn-outline oi-mini" data-row-cancel>Cancel</button>`
          : `<button type="button" class="btn btn-outline oi-mini" data-row-edit>Edit</button><button type="button" class="btn btn-outline oi-mini oi-danger" data-row-remove>Remove</button>`}</td>
        <td>${status(it)}</td>${fields.map(f => cell(it, f)).join('')}</tr>`).join('');
    const datalists = S.editing ? fields.filter(f => hasOptions(f) && f.type !== 'chips').map(f => `<datalist id="oi-dl-${esc(f.key)}">${f.options.map(o => `<option value="${esc(o)}">`).join('')}</datalist>`).join('') : '';
    const pager = pages > 1 ? `<div class="oi-pager"><button type="button" class="btn btn-outline oi-mini" data-page="${S.view.page - 1}"${S.view.page <= 1 ? ' disabled' : ''}>‹ Previous</button><span class="kx-muted">Page ${S.view.page} of ${pages}</span><button type="button" class="btn btn-outline oi-mini" data-page="${S.view.page + 1}"${S.view.page >= pages ? ' disabled' : ''}>Next ›</button></div>` : '';
    return `<section class="oi-sec"><h4 class="oi-h">Preview: ${fmt(b.items.length)} row${b.items.length === 1 ? '' : 's'}</h4>
      <div class="oi-tabs">${tab('all', 'All')}${tab('ready', 'Ready')}${tab('dup', 'Duplicates')}${tab('error', 'Errors')}
        ${b.removed ? `<span class="oi-removed">${fmt(b.removed)} removed · <button type="button" class="kx-linkbtn" data-restore>Restore</button></span>` : ''}</div>
      ${shown.length ? `<div class="oi-scroll"><table class="oi-table oi-preview"><thead><tr><th>Row</th><th></th><th>Status</th>${fields.map(f => `<th>${esc(f.label)}</th>`).join('')}</tr></thead><tbody>${rowsHtml}</tbody></table></div>${datalists}${pager}`
        : '<p class="kx-muted">No rows here.</p>'}</section>`;
  }

  function drawMap() {
    const T = S.T, src = cur();
    const b = build();
    checkExisting(b);
    const issues = active().map(s => ({ s, ...fileIssues(s) }));
    const missing = issues.find(x => x.missing.length), unconfirmed = issues.filter(x => x.unconfirmed);
    const dups = b.records.filter(it => dupOf(it)).length;
    const count = b.records.length - (S.skipDup ? dups : 0);
    const inFile = s => (multi() ? ` in ${s.name}` : '');
    let block = '';
    if (!active().length) block = 'Every file is left out.';
    else if (missing) block = `Choose a column for ${missing.missing.map(f => '"' + f.label + '"').join(', ')}${inFile(missing.s)}.`;
    else if (unconfirmed.length) { const u = unconfirmed.reduce((n, x) => n + x.unconfirmed, 0); block = `Confirm the ${u} column${u === 1 ? '' : 's'} marked "check"${unconfirmed.length === 1 ? inFile(unconfirmed[0].s) : ' in ' + unconfirmed.length + ' files'}, or change ${u === 1 ? 'it' : 'them'}.`; }
    else if (S.editing) block = 'Save or cancel the row you are editing.';
    else if (b.tooMany) block = `At most ${fmt(MAX_ROWS)} ${T.nouns} per import. Leave out some files or rows.`;
    else if (!b.records.length) block = 'No rows can be imported.';
    else if (S.dup && S.dup.state === 'checking') block = 'Checking for duplicates…';
    else if (!count) block = 'Every row is a duplicate. Untick "Skip duplicates" to import them anyway.';
    const rowsTotal = active().reduce((n, s) => n + dataRows(s).length, 0);
    const sub = multi() ? `${fmt(S.sources.length)} files${S.folder ? ' from <b>' + esc(S.folder) + '</b>' : ''} · ${fmt(rowsTotal)} rows` : `<b>${esc(src.name)}</b> · ${fmt(rowsTotal)} rows`;
    const m = modal(`${head('Check the columns', sub)}
      <div class="kx-modal-body">
        ${notesHtml()}${filesHtml()}${columnsHtml(src)}
        ${missing || unconfirmed.length ? '' : `<div id="oi-dup">${dupHtml(b)}</div>`}
        ${valuesHtml(b)}${previewHtml(b)}
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted">${esc(block)}</span><button type="button" class="btn btn-outline" data-act="back">Choose other files</button>
        <button type="button" class="btn btn-primary" data-act="import"${block ? ' disabled' : ''}>Import ${fmt(count)} ${plural(count, T)}</button></footer>`, 'oi-modal oi-wide');

    m.addEventListener('change', e => {
      const t = e.target;
      if (t.closest('.oi-editing')) return; // typing in a row being edited
      if (t.dataset.col !== undefined) { const col = +t.dataset.col; src.map[col] = t.value ? { key: t.value, kind: 'manual', confirmed: true } : { key: '', kind: 'none' }; spread(src, col); renderMap(); }
      else if (t.dataset.val !== undefined) { S.valueUse.set(t.dataset.val, t.checked); renderMap(); }
      else if (t.id === 'oi-skipdup') { S.skipDup = t.checked; renderMap(); }
      else if (t.id === 'oi-skipfile') { src.skip = t.checked; renderMap(); }
      else if (t.id === 'oi-sheet') { loadSheet(src, t.value); renderMap(); }
      else if (t.id === 'oi-headrow') { setHeaderRow(src, +t.value); renderMap(); }
    });
    m.addEventListener('keydown', e => {
      if (!e.target.closest('.oi-editing')) return;
      if (e.key === 'Enter' && e.target.tagName === 'INPUT') { e.preventDefault(); saveRow(m); }
      if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); S.editing = null; renderMap(); }
    }, true);
    m.addEventListener('click', e => {
      const t = e.target;
      if (t.closest('[data-act="close"]')) { closeModal(); return; }
      if (t.closest('[data-act="back"]')) { renderPick(); return; }
      if (t.closest('[data-act="import"]')) { run(b); return; }
      const c = t.closest('[data-confirm]');
      if (c) { src.map[+c.dataset.confirm].confirmed = true; spread(src, +c.dataset.confirm); renderMap(); return; }
      const x = t.closest('[data-src-remove]');
      if (x) { removeFile(+x.dataset.srcRemove); return; }
      const f = t.closest('[data-src]');
      if (f) { S.cur = +f.dataset.src; renderMap(); return; }
      const tab = t.closest('[data-filter]');
      if (tab) { S.view = { filter: tab.dataset.filter, page: 1 }; S.editing = null; renderMap(); return; }
      const pg = t.closest('[data-page]');
      if (pg) { S.view.page = +pg.dataset.page; S.editing = null; renderMap(); return; }
      if (t.closest('[data-restore]')) { S.removed.clear(); renderMap(); return; }
      const tr = t.closest('[data-item]');
      if (!tr) return;
      if (t.closest('[data-row-edit]')) { S.editing = tr.dataset.item; renderMap(); }
      else if (t.closest('[data-row-cancel]')) { S.editing = null; renderMap(); }
      else if (t.closest('[data-row-save]')) saveRow(m);
      else if (t.closest('[data-row-remove]')) { S.removed.add(tr.dataset.item); if (S.editing === tr.dataset.item) S.editing = null; renderMap(); }
    });
  }

  /** Takes a file out of this import (with its edits and removed rows); with none left, back to choosing files. */
  function removeFile(i) {
    const src = S.sources[i];
    if (!src) return;
    S.sources.splice(i, 1);
    const pre = src.id + ':';
    [...S.edits.keys()].forEach(k => { if (k.startsWith(pre)) S.edits.delete(k); });
    [...S.removed].forEach(k => { if (k.startsWith(pre)) S.removed.delete(k); });
    if (S.editing && S.editing.startsWith(pre)) S.editing = null;
    if (!S.sources.length) { renderPick(); return; }
    if (S.cur >= i && S.cur > 0) S.cur--;
    S.view.page = 1;
    toast(`${src.name} removed from this import.`, 'success');
    renderMap();
  }

  /** Keeps what was typed in the row being edited; the row is then checked again like any other. */
  function saveRow(m) {
    const tr = m.querySelector('.oi-editing');
    if (!tr) return;
    const [srcId, n] = tr.dataset.item.split(':').map(Number);
    const src = S.sources.find(s => s.id === srcId), row = src && src.rows.find(r => r.n === n);
    if (!row) return;
    tr.querySelectorAll('[data-ecol]').forEach(inp => {
      const col = +inp.dataset.ecol, k = `${srcId}:${n}:${col}`;
      if (inp.value.trim() === text(row.cells[col])) S.edits.delete(k); else S.edits.set(k, inp.value.trim());
    });
    S.editing = null;
    renderMap();
  }

  // ---- step 3: send in chunks
  async function run(b) {
    const T = S.T;
    const files = active();
    const label = files.length === 1 ? files[0].name + (files[0].wb.SheetNames.length > 1 ? ' · ' + files[0].sheet : '')
      : `${files.length} files${S.folder ? ' from ' + S.folder : ''}`;
    const mapping = {};
    files.forEach(s => s.map.forEach((m, col) => { if (m.key && s.headers[col]) mapping[s.headers[col]] = m.key; }));
    // rows are numbered 1..n for the server; its answers are turned back into file + row
    const sent = b.records.map((it, i) => ({ row: i + 1, data: it.data }));
    const byNo = no => b.records[no - 1];
    const total = sent.length;
    const res = { batch: null, added: 0, duplicates: [], invalid: b.errors.map(it => ({ label: rowLabel(it), error: it.error })), failed: '' };
    modal(`${head('Importing…')}<div class="kx-modal-body"><div class="oi-progress"><i id="oi-bar" style="width:0%"></i></div><p class="kx-muted" id="oi-prog">Starting…</p></div>`, 'oi-modal');
    for (let i = 0; i < total; i += T.chunk) {
      try {
        const r = await T.send({ batch: res.batch, label, mapping, skipDuplicates: S.skipDup, rows: sent.slice(i, i + T.chunk) });
        res.batch = r.batch;
        res.added += r.added;
        res.duplicates.push(...r.duplicates.map(no => rowLabel(byNo(no))));
        res.invalid.push(...r.invalid.map(x => ({ label: rowLabel(byNo(x.row)), error: x.error })));
      } catch (e) { res.failed = e.message; break; }
      const done = Math.min(total, i + T.chunk);
      const bar = document.getElementById('oi-bar'), prog = document.getElementById('oi-prog');
      if (bar) bar.style.width = (done / total * 100) + '%';
      if (prog) prog.textContent = `${fmt(done)} of ${fmt(total)} rows sent`;
    }
    T.after();
    renderDone(res, label);
  }

  function renderDone(res, label) {
    const T = S.T, inv = res.invalid, dup = res.duplicates;
    const m = modal(`${head(res.failed ? 'Import stopped' : 'Import finished', esc(label))}
      <div class="kx-modal-body">
        ${res.failed ? `<p class="oi-fail">${esc(res.failed)}</p>` : ''}
        <div class="oi-result">
          <div class="oi-stat oi-stat-ok"><b>${fmt(res.added)}</b><span>added</span></div>
          <div class="oi-stat"><b>${fmt(dup.length)}</b><span>duplicates skipped</span></div>
          <div class="oi-stat${inv.length ? ' oi-stat-bad' : ''}"><b>${fmt(inv.length)}</b><span>with errors, skipped</span></div>
        </div>
        ${dup.length ? `<p class="kx-muted">Skipped as duplicates (${esc(T.dupRule)}): ${labelList(dup)}</p>` : ''}
        ${inv.length ? `<h4 class="oi-h">Rows with errors</h4><ul class="oi-errs">${inv.slice(0, 15).map(e => `<li>${esc(e.label)}: ${esc(e.error)}</li>`).join('')}${inv.length > 15 ? `<li class="kx-muted">…and ${fmt(inv.length - 15)} more</li>` : ''}</ul>
          <p class="kx-muted">Fix these rows and import the file again: rows already imported are skipped as duplicates.</p>` : ''}
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted"></span>${res.batch && res.added ? '<button type="button" class="btn btn-outline" data-act="undo">Undo this import</button>' : ''}<button type="button" class="btn btn-primary" data-act="close">Done</button></footer>`, 'oi-modal');
    m.addEventListener('click', async e => {
      if (e.target.closest('[data-act="close"]')) closeModal();
      const u = e.target.closest('[data-act="undo"]');
      if (u) {
        S.imports = [{ batch: res.batch, label, count: res.added }];
        if (await undo(res.batch, u)) closeModal();
      }
    });
  }

  window.ITKXImport = { open, downloadTemplate, downloadCsvTemplate, _test: { norm, close, autoMap, matchOption, toMonth, toDate, ALIASES, takeFiles, build, state: () => S, open } };
})();
