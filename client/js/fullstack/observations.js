/*
 * IT ControlLens - ITKX audit observations: dashboard (KPIs + charts), repository table with
 * filters / sorting / paging, add-edit form.
 * Builds on the helpers exposed by knowledge.js (window.ITKX).
 */
(function () {
  'use strict';
  const api = window.ITCLApi;
  const K = window.ITKX;
  if (!api || !K) return;
  const { esc, svg, ICONS, modal, closeModal, toast } = K;
  const $ = id => document.getElementById(id);
  const fmt = n => Number(n || 0).toLocaleString('en-IN');

  const RISKS = ['High', 'Medium', 'Low', 'Not Rated'];
  const RISK_COLORS = { High: '#dc2626', Medium: '#d97706', Low: '#059669', 'Not Rated': '#94a3b8' };
  const FILTERS = [['industry', 'Industry'], ['office', 'Office'], ['partner', 'Partner'], ['teamLeader', 'Eng. Leader'], ['process', 'Domain'], ['controlType', 'Control type'], ['risk', 'Risk rating']];
  const FIELDS = [
    ['date', 'Month/Year'], ['company', 'Client name'], ['industry', 'Industry'], ['office', 'Office'], ['partner', 'Partner'], ['teamLeader', 'Eng. Leader'],
    ['process', 'Domain'], ['controlArea', 'Control area'], ['system', 'System'], ['observation', 'Observation'], ['risk', 'Risk rating'],
    ['recommendation', 'Recommendation'], ['controlType', 'Control type'], ['mitigation', 'Mitigation, if any performed'],
  ];
  const LONG = ['observation', 'recommendation', 'controlArea', 'mitigation', 'impact', 'response'];

  // ---- dropdown lists (admin edits them in ITKX → Controls)
  const LIST_DEFAULTS = {
    industry: ['Banking', 'NBFC & Financial Services', 'Insurance', 'Asset & Wealth Management', 'IT / ITeS & Software', 'Manufacturing - Automotive & Engineering', 'Manufacturing - Industrial & Process', 'Pharma, Healthcare & Life Sciences', 'Consumer, Retail & FMCG', 'Food, Agri & Beverages', 'Energy, Power & Utilities', 'Real Estate, Infrastructure & Construction', 'Telecom, Media & Entertainment', 'Transport & Logistics', 'Hospitality & Travel', 'Education & EdTech', 'Government & Public Sector', 'Not-for-profit & Trusts', 'Professional & Other Services', 'Other'],
    office: ['Chennai', 'Mumbai', 'Hyderabad', 'Delhi', 'Bengaluru', 'Pune'],
    domain: ['Access management', 'Change management & SDLC', 'IT operations (backup, job scheduling)', 'Logging, monitoring & audit trail', 'Network security', 'Endpoints', 'Cyber security (threat management, vulnerability management, SOC)', 'AI governance & usage / security', 'Business continuity & disaster recovery', 'Data protection & privacy', 'Third-party / vendor management', 'IT governance and policies', 'IT Application controls (ITAC)', 'Incident & problem management', 'Cloud security', 'physical and environmental security'],
    controlType: ['ITGC', 'ITAC', 'Policy-process'],
    location: ['Chennai', 'Mumbai', 'Delhi', 'Bengaluru', 'Hyderabad', 'Pune', 'Kolkata', 'Ahmedabad', 'Coimbatore', 'Kochi', 'Overseas'],
    deliverableType: ['Audit report', 'Management letter', 'Control matrix', 'Presentation', 'Policy / procedure', 'Dashboard', 'Other'],
    serviceLines: ['ITGC', 'SOX/ICoFR', 'SOC 2', 'IS Audit', 'TPRM', 'Software Asset Management', 'Regulatory Assurance (RBI/IRDAI/SEBI)', 'AI Governance', 'DPDP Compliance', 'GRC Advisory', 'Other'],
    applicableTo: ['NBFCs', 'Banks', 'Insurance', 'FinTechs', 'Technology companies'],
    fwDomain: [], // domains of framework controls; separate from the observations' Domain list
  };
  const LIST_META = [['industry', 'Industry'], ['office', 'Office'], ['domain', 'Domain'], ['controlType', 'Control type'], ['location', 'Location'], ['serviceLines', 'Service lines'], ['deliverableType', 'Report / deliverable type'], ['applicableTo', 'Applicable to'], ['fwDomain', 'Domain']];
  const LIST_FIELD = { industry: 'industry', office: 'office', process: 'domain', controlType: 'controlType' };
  let LISTS = JSON.parse(JSON.stringify(LIST_DEFAULTS));
  const listFor = field => (LIST_FIELD[field] ? LISTS[LIST_FIELD[field]] : null);
  const FORM_DEFAULT = FIELDS.map(([key, label]) => ({ key, label, builtin: true, hidden: false, required: key === 'observation',
    type: key === 'date' ? 'month' : LIST_FIELD[key] ? 'select' : LONG.includes(key) ? 'long' : 'text' }));
  FORM_DEFAULT.push({ key: 'file', label: 'Upload document (any format)', builtin: true, hidden: false, required: false, type: 'file' });
  let FORM = JSON.parse(JSON.stringify(FORM_DEFAULT));
  function mergeForm(saved) {
    const out = saved.filter(f => !f.builtin || FORM_DEFAULT.some(d => d.key === f.key)).map(f => {
      if (!f.builtin) return f;
      const d = FORM_DEFAULT.find(x => x.key === f.key);
      return { ...d, label: f.label || d.label, hidden: d.key === 'observation' ? false : Boolean(f.hidden), required: d.key === 'observation' || Boolean(f.required) };
    });
    FORM_DEFAULT.forEach(d => { if (!out.some(f => f.key === d.key)) out.push({ ...d }); });
    return out;
  }
  async function loadForm() {
    try { const d = await api.getDoc('obsform'); FORM = d && d.data && Array.isArray(d.data.fields) ? mergeForm(d.data.fields) : JSON.parse(JSON.stringify(FORM_DEFAULT)); } catch (e) { /* keep */ }
  }
  const labelOf = (k, fallback) => (FORM.find(f => f.key === k) || {}).label || fallback;
  const shown = () => FORM.filter(f => !f.hidden);
  const fieldVal = (o, f) => (f.builtin ? o[f.key] : (o.extra || {})[f.key]) || '';

  async function loadLists() {
    try { const d = await api.getDoc('lists'); LISTS = { ...JSON.parse(JSON.stringify(LIST_DEFAULTS)), ...((d && d.data) || {}) }; } catch (e) { /* keep defaults */ }
  }
  const I = {
    db: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6"/>',
    alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4.5M12 17.5v.01"/>',
    building: '<rect x="5" y="3.5" width="14" height="17" rx="1.5"/><path d="M9 7.5h2M13 7.5h2M9 11h2M13 11h2M9 14.5h2M13 14.5h2M10.5 20.5v-3h3v3"/>',
    brief: '<rect x="3.5" y="7" width="17" height="12.5" rx="2"/><path d="M9 7V5.5A1.5 1.5 0 0110.5 4h3A1.5 1.5 0 0115 5.5V7M9 7v12.5M15 7v12.5"/>',
    users: '<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 20c.6-3.4 3.2-5.5 6.5-5.5s5.9 2.1 6.5 5.5"/><path d="M15.5 5.2a3.5 3.5 0 010 6.6M17.5 14.8c2.1.6 3.6 2.4 4 5.2"/>',
    flow: '<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="M7.5 15v-3M11 15V9.5M14.5 15v-4.5M18 15V12"/>',
    sort: '<path d="M8 4v16M8 4L5 7M8 4l3 3M16 20V4M16 20l-3-3M16 20l3-3"/>',
  };

  // ---------------------------------------------------------------- state
  const O = {
    total: null, facets: null,
    dash: { range: { from: '', to: '' }, stats: null, loading: false, error: null },
    list: { p: { q: '', industry: '', office: '', partner: '', teamLeader: '', process: '', controlType: '', risk: '', from: '', to: '', sort: 'no', dir: 'desc', page: 1, pageSize: 50 }, data: null, loading: false, error: null, seq: 0, sel: new Set(), allMatching: false },
  };

  async function refreshMeta() {
    try {
      const [st, fc] = await Promise.all([api.observationStats({}, { interactive: false }), api.observationFacets({ interactive: false }), loadLists(), loadForm()]);
      O.total = st.total;
      O.facets = fc;
      if (!O.dash.range.from && !O.dash.range.to) O.dash.stats = st;
    } catch (e) { /* the views show their own errors */ }
    K.render();
  }
  function invalidate() {
    O.dash.stats = null;
    O.list.data = null;
    refreshMeta().then(() => {
      if ($('kx-obs-dash')) loadDash();
      // redraw the list with fresh filter options (bulk edits and imports add new values)
      const list = $('kx-obs-list');
      if (list) renderList(list.parentNode);
    });
  }

  // ================================================================ DASHBOARD
  function renderDashboard(host) {
    host.innerHTML = `
      <div class="ob-dash-head">
        <div><h3>IT observations</h3><p class="kx-muted">KPIs and trends across every engagement.</p></div>
        <div class="ob-range">
          <label><span>From</span><input type="date" class="form-input" id="ob-from" value="${esc(O.dash.range.from)}"></label>
          <label><span>To</span><input type="date" class="form-input" id="ob-to" value="${esc(O.dash.range.to)}"></label>
          <button type="button" class="kx-linkbtn${O.dash.range.from || O.dash.range.to ? '' : ' hidden'}" id="ob-range-clear">Clear</button>
        </div>
      </div>
      <div id="ob-dash-body"></div>`;
    const onRange = () => { O.dash.range = { from: $('ob-from').value, to: $('ob-to').value }; $('ob-range-clear').classList.toggle('hidden', !O.dash.range.from && !O.dash.range.to); loadDash(true); };
    $('ob-from').addEventListener('change', onRange);
    $('ob-to').addEventListener('change', onRange);
    $('ob-range-clear').addEventListener('click', () => { $('ob-from').value = ''; $('ob-to').value = ''; onRange(); });
    host.addEventListener('click', e => {
      const b = e.target.closest('[data-drill]');
      if (b) { drill(b.dataset.drill, b.dataset.value); return; }
      if (e.target.closest('[data-ob-add]')) openEditor({});
      if (e.target.closest('[data-ob-retry]')) loadDash(true);
    });
    if (O.dash.stats) drawDash(); else loadDash();
  }

  async function loadDash(force) {
    const body = $('ob-dash-body');
    if (!body) return;
    if (O.dash.stats && !force) { drawDash(); return; }
    body.innerHTML = `<div class="ob-kpis">${'<div class="ux-skel ob-skel"></div>'.repeat(6)}</div>`;
    try {
      O.dash.stats = await api.observationStats(O.dash.range, { interactive: false });
      O.dash.error = null;
      if (!O.dash.range.from && !O.dash.range.to) O.total = O.dash.stats.total;
    } catch (e) { O.dash.error = e; }
    drawDash();
  }

  /** Clicking a bar or KPI opens the repository filtered to it. */
  function drill(key, value) {
    const p = O.list.p;
    Object.assign(p, { q: '', industry: '', office: '', partner: '', teamLeader: '', process: '', controlType: '', risk: '', page: 1, from: O.dash.range.from, to: O.dash.range.to });
    if (key && key !== 'all') p[key] = value;
    O.list.data = null;
    K.goTo('observations');
  }

  function drawDash() {
    const body = $('ob-dash-body');
    if (!body) return;
    const st = O.dash.stats;
    if (O.dash.error || !st) {
      body.innerHTML = `<div class="ux-empty ux-empty-wide"><h3>Observations unavailable</h3><p>${esc((O.dash.error && O.dash.error.message) || 'The server could not be reached.')}</p><button type="button" class="btn btn-outline" data-ob-retry>Try again</button></div>`;
      return;
    }
    const filtered = O.dash.range.from || O.dash.range.to;
    if (!st.total && !filtered) {
      body.innerHTML = `<div class="ux-empty ux-empty-wide ob-empty"><div class="ux-empty-icon">${svg(ICONS.observation)}</div><h3>No IT observations yet</h3>
        <p>Add IT observations to see KPIs, risk profile and trends here.</p>
        <div class="kx-welcome-actions"><button type="button" class="btn btn-primary" data-ob-add>Add IT observation</button></div></div>`;
      return;
    }
    const kpi = (label, value, icon, tone, drillKey, sub = '') => `<button type="button" class="premium-card ob-kpi ob-tone-${tone}" data-drill="${drillKey}" data-value="${drillKey === 'risk' ? 'High' : ''}">
        <span class="ob-kpi-text"><span class="ob-kpi-label">${label}</span><strong>${fmt(value)}</strong>${sub ? `<small>${sub}</small>` : ''}</span>
        <span class="ob-kpi-icon">${svg(icon)}</span></button>`;
    body.innerHTML = `
      <div class="ob-kpis">
        ${kpi('IT observations', st.total, I.db, 'slate', 'all')}
        ${kpi('High-risk findings', st.highRisk, I.alert, 'red', 'risk', 'Critical · High · Major')}
        ${kpi('Clients', st.clients, I.building, 'blue', 'all')}
        ${kpi('Industries', st.industries, I.brief, 'violet', 'all')}
        ${kpi('Partners', st.partners, I.users, 'teal', 'all')}
        ${kpi('Domains', st.processes, I.flow, 'green', 'all')}
      </div>
      <div class="ob-row ob-row-main">
        <section class="premium-card ob-chart"><h4>Risk profile</h4>${donut(st)}</section>
        <section class="premium-card ob-chart"><h4>Observations over time</h4>${area(st.overTime)}</section>
      </div>
      <div class="ob-row ob-row-3">
        ${bars('Top industries', st.top.industry, 'industry')}
        ${bars('Top domains', st.top.process, 'process')}
        ${bars('By PKF office', st.top.office, 'office')}
      </div>
      <div class="ob-row ob-row-2">
        ${bars('Top partners', st.top.partner, 'partner')}
        ${bars('Top team leaders', st.top.teamLeader, 'teamLeader')}
      </div>`;
  }

  function donut(st) {
    const total = st.riskProfile.reduce((n, r) => n + r.count, 0);
    const R = 70, C = 2 * Math.PI * R, gap = total ? 2.5 : 0;
    let off = 0;
    const segs = st.riskProfile.filter(r => r.count).map(r => {
      const len = Math.max(0, r.count / total * C - gap);
      const el = `<circle class="ob-seg" r="${R}" cx="90" cy="90" fill="none" stroke="${RISK_COLORS[r.label]}" stroke-width="26" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" data-drill="risk" data-value="${esc(r.label)}"><title>${esc(r.label)}: ${fmt(r.count)}</title></circle>`;
      off += r.count / total * C;
      return el;
    }).join('');
    return `<div class="ob-donut">
        <svg viewBox="0 0 180 180" role="img" aria-label="Risk profile"><g transform="rotate(-90 90 90)"><circle r="${R}" cx="90" cy="90" fill="none" stroke="var(--bg-surface-2)" stroke-width="26"/>${segs}</g>
          <text x="90" y="88" text-anchor="middle" class="ob-donut-num">${fmt(total)}</text><text x="90" y="108" text-anchor="middle" class="ob-donut-sub">observations</text></svg>
        <ul class="ob-legend">${st.riskProfile.map(r => `<li><button type="button" data-drill="risk" data-value="${esc(r.label)}"><i style="background:${RISK_COLORS[r.label]}"></i>${esc(r.label)}<b>${fmt(r.count)}</b></button></li>`).join('')}</ul>
      </div>`;
  }

  function area(points) {
    if (!points.length) return '<p class="kx-muted ob-nodata">No dated observations in this period. Add a date of observation to see the trend.</p>';
    const W = 640, H = 260, L = 40, Rm = 16, T = 16, B = 34;
    const max = Math.max(...points.map(p => p.count));
    const step = Math.max(1, Math.ceil(max / 4));
    const top = step * 4;
    const x = i => (points.length === 1 ? L + (W - L - Rm) / 2 : L + i * (W - L - Rm) / (points.length - 1));
    const y = v => T + (H - T - B) * (1 - v / top);
    const pts = points.map((p, i) => [x(i), y(p.count)]);
    // smooth curve (Catmull-Rom to Bezier)
    let d = `M${pts[0][0]},${pts[0][1]}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
      d += ` C${p1[0] + (p2[0] - p0[0]) / 6},${p1[1] + (p2[1] - p0[1]) / 6} ${p2[0] - (p3[0] - p1[0]) / 6},${p2[1] - (p3[1] - p1[1]) / 6} ${p2[0]},${p2[1]}`;
    }
    const fill = `${d} L${pts[pts.length - 1][0]},${y(0)} L${pts[0][0]},${y(0)} Z`;
    const grid = [0, 1, 2, 3, 4].map(k => `<line x1="${L}" x2="${W - Rm}" y1="${y(k * step)}" y2="${y(k * step)}" class="ob-grid"/><text x="${L - 8}" y="${y(k * step) + 4}" text-anchor="end" class="ob-axis">${fmt(k * step)}</text>`).join('');
    const every = Math.max(1, Math.ceil(points.length / 7));
    const month = m => { const [yy, mm] = m.split('-'); return new Date(+yy, +mm - 1, 1).toLocaleDateString('en-GB', { month: 'short', year: '2-digit' }); };
    const last = points.length - 1;
    const show = i => i === last || (i % every === 0 && last - i >= every / 2);
    const xl = points.map((p, i) => (show(i) ? `<text x="${x(i)}" y="${H - 12}" text-anchor="middle" class="ob-axis">${month(p.month)}</text>` : '')).join('');
    const dots = pts.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="${points.length > 40 ? 2 : 3.5}" class="ob-dot"><title>${month(points[i].month)}: ${fmt(points[i].count)}</title></circle>`).join('');
    return `<svg class="ob-area" viewBox="0 0 ${W} ${H}" role="img" aria-label="Observations per month">
        <defs><linearGradient id="ob-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2563eb" stop-opacity=".28"/><stop offset="1" stop-color="#2563eb" stop-opacity="0"/></linearGradient></defs>
        ${grid}<path d="${fill}" fill="url(#ob-fill)"/><path d="${d}" class="ob-line"/>${dots}${xl}</svg>`;
  }

  function bars(title, rows, key) {
    const max = rows.length ? rows[0].count : 1;
    return `<section class="premium-card ob-chart"><h4>${esc(title)}</h4>${rows.length ? `<ul class="ob-bars">${rows.map(r => `<li><button type="button" data-drill="${key}" data-value="${esc(r.label)}" title="${esc(r.label)}: ${fmt(r.count)} — click to see them">
        <span class="ob-bar-label">${esc(r.label)}</span><span class="ob-bar-track"><i style="width:${Math.max(2, r.count / max * 100)}%"></i></span><span class="ob-bar-num">${fmt(r.count)}</span></button></li>`).join('')}</ul>` : '<p class="kx-muted ob-nodata">No data in this period.</p>'}</section>`;
  }

  // ================================================================ REPOSITORY TABLE
  const COLS = [['no', '#', true], ['date', 'Month/Year', true], ['company', 'Client name', true], ['industry', 'Industry', true], ['office', 'Office', true], ['partner', 'Partner', true], ['process', 'Domain', true], ['observation', 'Observation', false], ['controlType', 'Control type', false], ['risk', 'Risk rating', true]];

  function renderList(host) {
    const p = O.list.p;
    const fc = O.facets || {};
    const sel = ([key, label0]) => {
      const label = labelOf(key, label0);
      const opts = key === 'risk' ? RISKS : [...new Set([...(listFor(key) || []), ...(fc[key] || [])])];
      const val = p[key];
      const list = val && !opts.includes(val) ? [val].concat(opts) : opts;
      return `<select class="form-input${val ? ' ob-active' : ''}" data-f="${key}" aria-label="${label}"><option value="">${label}</option>${list.map(o => `<option value="${esc(o)}"${o === val ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
    };
    host.innerHTML = `<div id="kx-obs-list" class="ob-list">
      <div class="ob-list-head">
        <p class="kx-muted" id="ob-total">${O.list.data ? fmt(O.list.data.total) + ' IT observations' : ' '}</p>
        <div class="ob-list-actions">
          <div class="ob-export"><button type="button" class="btn btn-outline" data-ob-export aria-haspopup="true" aria-expanded="false">${svg(ICONS.upload, 'oi-down')}<span id="ob-export-label">Export</span> ▾</button>
            <div class="ob-export-menu hidden" role="menu"><button type="button" role="menuitem" data-export="xlsx">Excel (.xlsx)</button><button type="button" role="menuitem" data-export="csv">CSV (.csv)</button></div></div>
          ${window.ITCLAccess && window.ITCLAccess.canAdd && window.ITKXImport ? `<button type="button" class="btn btn-outline" data-ob-import>${svg(ICONS.upload)}Import from Excel</button>` : ''}
          <button type="button" class="btn btn-primary" data-ob-add>${svg(ICONS.plus)}Add IT observation</button>
        </div>
      </div>
      <form class="premium-card ob-filters" id="ob-filter-form">
        <div class="ob-search"><label class="kx-search">${svg(ICONS.search)}<input id="ob-q" type="search" value="${esc(p.q)}" placeholder="Search observation, impact, recommendation, dept response…" aria-label="Search observations"></label><button type="submit" class="btn btn-primary">Search</button></div>
        <div class="ob-selects">${FILTERS.map(sel).join('')}</div>
        <div class="ob-dates"><span>Date of observation:</span><input type="date" class="form-input" data-f="from" value="${esc(p.from)}" aria-label="From date"><span>to</span><input type="date" class="form-input" data-f="to" value="${esc(p.to)}" aria-label="To date">
          <button type="button" class="kx-linkbtn" id="ob-clear">Clear filters</button></div>
      </form>
      <div id="ob-table"></div>
    </div>`;
    const form = $('ob-filter-form');
    form.addEventListener('submit', e => { e.preventDefault(); p.q = $('ob-q').value.trim(); p.page = 1; loadList(); });
    form.addEventListener('change', e => {
      const k = e.target.dataset.f;
      if (!k) return;
      p[k] = e.target.value;
      e.target.classList.toggle('ob-active', !!e.target.value);
      p.page = 1;
      loadList();
    });
    $('ob-clear').addEventListener('click', () => { Object.assign(p, { q: '', industry: '', office: '', partner: '', teamLeader: '', process: '', controlType: '', risk: '', from: '', to: '', page: 1 }); renderList(host); });
    host.querySelector('#kx-obs-list').addEventListener('click', e => {
      if (e.target.closest('[data-ob-add]')) { openEditor({}); return; }
      if (e.target.closest('[data-ob-import]')) { window.ITKXImport.open(); return; }
      const exp = e.target.closest('[data-export]');
      if (exp) { toggleExportMenu(false); exportObservations(exp.dataset.export); return; }
      if (e.target.closest('[data-ob-export]')) { toggleExportMenu(); return; }
      const th = e.target.closest('[data-sort]');
      if (th) { const k = th.dataset.sort; p.dir = p.sort === k && p.dir === 'desc' ? 'asc' : 'desc'; p.sort = k; p.page = 1; loadList(true); return; }
      const pg = e.target.closest('[data-page]');
      if (pg) { p.page = +pg.dataset.page; loadList(true); $('kx-obs-list').scrollIntoView({ behavior: 'smooth' }); return; }
      if (e.target.closest('.ob-check')) return; // checkbox clicks never open the row
      const bulk = e.target.closest('[data-bulk]');
      if (bulk) { bulkAction(bulk.dataset.bulk); return; }
      const row = e.target.closest('[data-obs]');
      if (row) openDetail(row.dataset.obs);
    });
    host.querySelector('#kx-obs-list').addEventListener('change', e => {
      const cb = e.target;
      if (cb.dataset.selAll !== undefined) {
        O.list.data.rows.forEach(r => (cb.checked ? O.list.sel.add(r.id) : O.list.sel.delete(r.id)));
        O.list.allMatching = false;
        drawTable();
      } else if (cb.dataset.sel) {
        if (cb.checked) O.list.sel.add(cb.dataset.sel); else { O.list.sel.delete(cb.dataset.sel); O.list.allMatching = false; }
        cb.closest('tr').classList.toggle('ob-selected', cb.checked);
        drawBulkBar();
        syncHeaderBox();
      } else if (cb.id === 'ob-bulk-risk' && cb.value) {
        bulkAction('risk', cb.value);
      }
    });
    host.querySelector('#kx-obs-list').addEventListener('keydown', e => {
      const row = e.target.closest('[data-obs]');
      if (row && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openDetail(row.dataset.obs); }
    });
    if (O.list.data) drawTable(); else loadList();
  }

  function clearSelection() { O.list.sel.clear(); O.list.allMatching = false; }

  async function loadList(keepSelection) {
    if (!keepSelection) clearSelection();
    const box = $('ob-table');
    if (!box) return;
    const seq = ++O.list.seq;
    if (!O.list.data) box.innerHTML = `<div class="ux-skel ob-skel-table"></div>`; else box.classList.add('ob-busy');
    try {
      const data = await api.listObservations(O.list.p, { interactive: false });
      if (seq !== O.list.seq) return; // a newer request superseded this one
      O.list.data = data;
      O.list.error = null;
    } catch (e) { if (seq !== O.list.seq) return; O.list.error = e; }
    box.classList.remove('ob-busy');
    drawTable();
  }

  function riskPill(o) {
    const l = o.riskLevel || 'Not Rated';
    return `<span class="ob-risk ob-risk-${l.replace(/\s/g, '').toLowerCase()}" title="${esc(o.risk || 'Not rated')}">${esc(o.risk || 'Not Rated')}</span>`;
  }
  const dateLabel = d => (d ? new Date(d.slice(0, 10) + 'T00:00:00').toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }) : '—'); // Month/Year

  function drawTable() {
    const box = $('ob-table');
    if (!box) return;
    const { data, error, p } = { ...O.list, p: O.list.p };
    if (error) { box.innerHTML = `<div class="ux-empty ux-empty-wide"><h3>Observations unavailable</h3><p>${esc(error.message)}</p></div>`; return; }
    if (!data) return;
    $('ob-total').textContent = fmt(data.total) + (data.total === 1 ? ' IT observation' : ' IT observations');
    const filtered = p.q || FILTERS.some(([k]) => p[k]) || p.from || p.to;
    if (!data.total) {
      box.innerHTML = filtered
        ? `<div class="ux-empty ux-empty-wide"><h3>No observations match</h3><p>Try a different search or clear the filters.</p></div>`
        : `<div class="ux-empty ux-empty-wide ob-empty"><div class="ux-empty-icon">${svg(ICONS.observation)}</div><h3>No IT observations yet</h3><p>Add observations one by one, or import many at once from Excel.</p><div class="kx-welcome-actions">${window.ITCLAccess && window.ITCLAccess.canAdd && window.ITKXImport ? '<button type="button" class="btn btn-outline" data-ob-import>Import from Excel</button>' : ''}<button type="button" class="btn btn-primary" data-ob-add>Add IT observation</button></div></div>`;
      return;
    }
    const sel = O.list.sel;
    const head = `<th scope="col" class="ob-th-check"><input type="checkbox" class="ob-check" data-sel-all aria-label="Select all on this page"></th>` + COLS.map(([k, l, sortable]) => [k, labelOf(k, l), sortable]).map(([k, label, sortable]) => sortable
      ? `<th scope="col" class="ob-th-${k}${p.sort === k ? ' ob-sorted' : ''}" aria-sort="${p.sort === k ? (p.dir === 'asc' ? 'ascending' : 'descending') : 'none'}"><button type="button" data-sort="${k}">${label}${svg(I.sort, 'ob-sort-icon')}${p.sort === k ? `<span class="ob-dir">${p.dir === 'asc' ? '▲' : '▼'}</span>` : ''}</button></th>`
      : `<th scope="col" class="ob-th-${k}">${label}</th>`).join('');
    const rows = data.rows.map(o => `<tr data-obs="${esc(o.id)}" tabindex="0"${sel.has(o.id) || O.list.allMatching ? ' class="ob-selected"' : ''}>
        <td class="ob-td-check"><input type="checkbox" class="ob-check" data-sel="${esc(o.id)}"${sel.has(o.id) || O.list.allMatching ? ' checked' : ''} aria-label="Select observation ${o.no}"></td><td class="ob-no">${o.no}</td><td class="ob-date">${dateLabel(o.date)}</td>
        <td><span class="ob-clip" title="${esc(o.company)}">${esc(o.company || '—')}</span></td><td>${esc(o.industry || '—')}</td><td>${esc(o.office || '—')}</td><td>${esc(o.partner || '—')}</td>
        <td>${esc(o.process || '—')}</td><td class="ob-obs"><span class="ob-clip" title="${esc(o.observation)}">${esc(o.observation)}</span></td><td>${esc(o.controlType || '—')}</td><td>${riskPill(o)}</td></tr>`).join('');
    const pages = Math.max(1, Math.ceil(data.total / p.pageSize));
    const nums = [...new Set([1, p.page - 1, p.page, p.page + 1, pages])].filter(n => n >= 1 && n <= pages).sort((a, b) => a - b);
    let last = 0;
    const pager = nums.map(n => { const gap = n - last > 1 ? '<span class="ob-gap">…</span>' : ''; last = n; return `${gap}<button type="button" class="ob-page${n === p.page ? ' active' : ''}" data-page="${n}"${n === p.page ? ' aria-current="page"' : ''}>${n}</button>`; }).join('');
    const from = (p.page - 1) * p.pageSize + 1, to = Math.min(data.total, p.page * p.pageSize);
    box.innerHTML = `<div id="ob-bulk" class="ob-bulk hidden" role="region" aria-label="Bulk actions"></div><div class="premium-card ob-table-card"><div class="ob-table-wrap"><table class="ob-table"><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>
      <div class="ob-pager"><span class="kx-muted">Showing ${fmt(from)}–${fmt(to)} of ${fmt(data.total)}</span><div>
        <button type="button" class="ob-page" data-page="${p.page - 1}"${p.page <= 1 ? ' disabled' : ''} aria-label="Previous page">‹</button>${pager}<button type="button" class="ob-page" data-page="${p.page + 1}"${p.page >= pages ? ' disabled' : ''} aria-label="Next page">›</button></div></div></div>`;
    drawBulkBar();
    syncHeaderBox();
  }

  // ================================================================ EXPORT (Excel / CSV)
  function toggleExportMenu(show) {
    const menu = document.querySelector('.ob-export-menu'), btn = document.querySelector('[data-ob-export]');
    if (!menu) return;
    const open = show === undefined ? menu.classList.contains('hidden') : show;
    menu.classList.toggle('hidden', !open);
    if (btn) btn.setAttribute('aria-expanded', String(open));
  }
  document.addEventListener('click', e => { if (!e.target.closest('.ob-export')) toggleExportMenu(false); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') toggleExportMenu(false); });

  /** The ticked observations, or else every observation matching the search and filters, as .xlsx or .csv. */
  async function exportObservations(format) {
    const sel = !O.list.allMatching && O.list.sel.size ? new Set(O.list.sel) : null;
    const btn = document.querySelector('[data-ob-export]');
    if (btn) btn.disabled = true;
    let rows = [];
    try {
      const p = { ...O.list.p, page: 1, pageSize: 200 };
      for (let total = Infinity; rows.length < total && p.page <= 100; p.page++) {
        const d = await api.listObservations(p, { interactive: false });
        total = d.total;
        if (!d.rows.length) break;
        rows.push(...d.rows);
      }
    } catch (e) { toast('Export failed: ' + e.message, 'error'); if (btn) btn.disabled = false; return; }
    if (btn) btn.disabled = false;
    if (sel) rows = rows.filter(r => sel.has(r.id));
    if (!rows.length) { toast('There are no observations to export.', 'warning'); return; }
    const fields = shown().filter(f => f.type !== 'file');
    const legacy = [['impact', 'Impact'], ['response', 'Management response']].filter(([k]) => rows.some(r => r[k]));
    const header = ['#', ...fields.map(f => f.label), ...legacy.map(x => x[1])];
    const month = (d, asDate) => {
      if (!d) return '';
      const [y, m] = d.split('-').map(Number);
      return asDate ? new Date(y, m - 1, 1, 12) : new Date(y, m - 1, 1).toLocaleDateString('en-GB', { month: 'short', year: 'numeric' }).replace(' ', '-');
    };
    const line = (r, xl) => [r.no, ...fields.map(f => (f.key === 'date' ? month(r.date, xl) : fieldVal(r, f))), ...legacy.map(([k]) => r[k] || '')];
    const stamp = new Date().toISOString().slice(0, 10);
    const name = `IT-observations${sel ? '-selected' : ''}-${stamp}.${format}`;
    if (format === 'xlsx') {
      if (!window.XLSX) { toast('The Excel writer did not load. Refresh the page and try again.', 'error'); return; }
      const ws = XLSX.utils.aoa_to_sheet([header, ...rows.map(r => line(r, true))], { cellDates: true, dateNF: 'mmm-yyyy' });
      ws['!cols'] = header.map((h, i) => ({ wch: i === 0 ? 6 : /observation|recommendation|mitigation|impact|response|area/i.test(h) ? 50 : Math.max(14, h.length + 2) }));
      ws['!autofilter'] = { ref: XLSX.utils.encode_range({ s: { r: 0, c: 0 }, e: { r: rows.length, c: header.length - 1 } }) };
      const wb = XLSX.utils.book_new();
      XLSX.utils.book_append_sheet(wb, ws, 'IT observations');
      XLSX.writeFile(wb, name);
    } else {
      const q = v => { const t = String(v == null ? '' : v); return /[",\r\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t; };
      const csv = [header, ...rows.map(r => line(r, false))].map(cols => cols.map(q).join(',')).join('\r\n') + '\r\n';
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' }));
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }
    toast(`${fmt(rows.length)} observation${rows.length === 1 ? '' : 's'} exported.`, 'success');
  }

  // ================================================================ BULK ACTIONS
  const selCount = () => (O.list.allMatching ? O.list.data.total : O.list.sel.size);
  function syncHeaderBox() {
    const all = document.querySelector('[data-sel-all]');
    if (!all || !O.list.data) return;
    const onPage = O.list.data.rows.filter(r => O.list.sel.has(r.id)).length;
    all.checked = O.list.allMatching || (onPage > 0 && onPage === O.list.data.rows.length);
    all.indeterminate = !all.checked && onPage > 0;
  }
  function drawBulkBar() {
    const lab = $('ob-export-label');
    if (lab) { const n = O.list.data ? selCount() : 0; lab.textContent = n ? `Export ${fmt(n)} selected` : 'Export'; }
    const bar = $('ob-bulk');
    if (!bar || !O.list.data) return;
    const n = selCount();
    bar.classList.toggle('hidden', !n);
    if (!n) { bar.innerHTML = ''; return; }
    const pageAll = O.list.data.rows.every(r => O.list.sel.has(r.id));
    const more = !O.list.allMatching && pageAll && O.list.data.total > O.list.data.rows.length;
    bar.innerHTML = `<span class="ob-bulk-count"><b>${fmt(n)}</b> selected${O.list.allMatching ? ' (every observation matching the filters)' : ''}</span>
      ${more ? `<button type="button" class="kx-linkbtn" data-bulk="all">Select all ${fmt(O.list.data.total)} matching observations</button>` : ''}
      <span class="ob-bulk-actions">
        <select class="form-input" id="ob-bulk-risk" aria-label="Set risk for the selected observations"><option value="">Set risk…</option>${['Critical', 'High', 'Major', 'Medium', 'Low', 'Not Rated'].map(r => `<option>${r}</option>`).join('')}</select>
        <button type="button" class="btn btn-outline" data-bulk="edit">Change a field…</button>
        <button type="button" class="btn btn-danger" data-bulk="delete">Delete</button>
        <button type="button" class="kx-x" data-bulk="clear" aria-label="Clear selection" title="Clear selection">&times;</button>
      </span>`;
  }

  async function bulkAction(kind, value) {
    const n = selCount();
    if (kind === 'clear') { clearSelection(); drawTable(); return; }
    if (kind === 'all') { O.list.allMatching = true; drawTable(); return; }
    const target = O.list.allMatching ? { filter: O.list.p } : { ids: [...O.list.sel] };
    if (kind === 'delete') {
      if (!confirm(`Delete ${fmt(n)} observation${n === 1 ? '' : 's'}? This cannot be undone.`)) return;
      return runBulk({ action: 'delete', ...target }, `${fmt(n)} observation${n === 1 ? '' : 's'} deleted.`);
    }
    if (kind === 'risk') {
      if (!confirm(`Set the risk rating of ${fmt(n)} observation${n === 1 ? '' : 's'} to "${value}"?`)) { $('ob-bulk-risk').value = ''; return; }
      return runBulk({ action: 'update', ...target, set: { risk: value === 'Not Rated' ? '' : value } }, `Risk set to ${value} for ${fmt(n)} observation${n === 1 ? '' : 's'}.`);
    }
    if (kind === 'edit') openBulkEditor(target, n);
  }

  async function runBulk(body, okMsg) {
    const bar = $('ob-bulk');
    if (bar) bar.classList.add('ob-busy');
    try {
      const r = await api.bulkObservations(body);
      toast(okMsg.replace(/^[\d,]+/, fmt(r.affected)), 'success');
      clearSelection();
      invalidate();
      return true;
    } catch (e) { toast(e.message, 'error'); if (bar) bar.classList.remove('ob-busy'); return false; }
  }

  function openBulkEditor(target, n) {
    const fields = [['process', 'Domain'], ['controlType', 'Control type'], ['industry', 'Industry'], ['office', 'Office'], ['partner', 'Partner'], ['teamLeader', 'Eng. Leader'], ['risk', 'Risk rating']];
    const fc = O.facets || {};
    const m = modal(`<form id="ob-bulk-form">
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-observation">${svg(ICONS.observation)}Bulk edit</span><h3>Change ${fmt(n)} observation${n === 1 ? '' : 's'}</h3><p class="kx-muted">The new value replaces the current one on every selected observation.</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <div class="kx-row kx-row-2">
          <label class="kx-field"><span>Field</span><select class="form-input" name="field">${fields.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
          <label class="kx-field"><span>New value</span><input class="form-input" name="value" maxlength="255" list="ob-bulk-dl" placeholder="Leave empty to clear"></label>
        </div>
        <datalist id="ob-bulk-dl"></datalist>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted"></span><button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">Apply to ${fmt(n)}</button></footer></form>`, 'ob-bulk-modal');
    const form = m.querySelector('#ob-bulk-form');
    const fill = () => {
      const k = form.field.value;
      const opts = k === 'risk' ? ['Critical', 'High', 'Major', 'Medium', 'Low'] : listFor(k) || fc[k] || [];
      m.querySelector('#ob-bulk-dl').innerHTML = opts.map(v => `<option value="${esc(v)}">`).join('');
    };
    fill();
    form.field.addEventListener('change', fill);
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const k = form.field.value, v = form.value.value.trim();
      const label = fields.find(f => f[0] === k)[1];
      form.querySelector('[type="submit"]').disabled = true;
      const ok = await runBulk({ action: 'update', ...target, set: { [k]: v } }, `${fmt(n)} observation${n === 1 ? '' : 's'} updated: ${label} ${v ? 'set to "' + v + '"' : 'cleared'}.`);
      if (ok) closeModal(); else form.querySelector('[type="submit"]').disabled = false;
    });
  }

  // ================================================================ DETAIL + EDIT
  async function openDetail(id) {
    let o;
    try { o = await api.getObservation(id); } catch (e) { toast(e.message, 'error'); return; }
    const fact = (k, v) => (v ? `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>` : '');
    const block = (t, v, cls) => (v ? `<section class="kx-block ob-block ${cls}"><h4>${t}</h4>${String(v).split(/\r?\n/).filter(Boolean).map(l => `<p>${esc(l)}</p>`).join('')}</section>` : '');
    const m = modal(`
      <header class="kx-modal-head">
        <div><span class="kx-kind kx-kind-observation">${svg(ICONS.observation)}IT observation #${o.no}</span> ${riskPill(o)}<h3>${esc(o.company || 'Observation')}</h3><p class="kx-muted">${esc([o.process, o.industry].filter(Boolean).join(' · '))}</p></div>
        <div class="kx-modal-actions">
          ${window.ITCLAccess.canEdit(o) ? '<button type="button" class="btn btn-outline" data-act="edit">Edit</button>' : ''}
          <button type="button" class="btn btn-outline" data-act="print">Print / PDF</button>
          ${window.ITCLAccess.canDelete(o) ? '<button type="button" class="btn btn-danger" data-act="delete">Delete</button>' : ''}
          <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button>
        </div>
      </header>
      <div class="kx-modal-body">
        <dl class="kx-facts">${shown().filter(f => f.key !== 'company' && f.type !== 'long' && f.type !== 'file').map(f => fact(esc(f.label), f.key === 'date' ? (o.date ? dateLabel(o.date) : '') : f.type === 'month' && fieldVal(o, f) ? dateLabel(fieldVal(o, f) + '-01') : fieldVal(o, f))).join('')}</dl>
        ${shown().filter(f => f.type === 'long').map(f => block(esc(f.label), fieldVal(o, f), { observation: 'ob-b-obs', recommendation: 'ob-b-rec', mitigation: 'ob-b-resp', controlArea: 'ob-b-area' }[f.key] || 'ob-b-area')).join('')}${block('Impact', o.impact, 'ob-b-impact')}${block('Department response', o.response, 'ob-b-resp')}
        ${o.file && shown().some(f => f.key === 'file') ? `<section class="kx-block"><h4>${esc(labelOf('file', 'Attachment'))}</h4><a class="kx-file" href="${api.observationFileUrl(o.id)}" download>${svg(ICONS.upload)}<span><strong>${esc(o.file.name)}</strong><small>${(o.file.size / 1024 < 1024 ? Math.max(1, Math.round(o.file.size / 1024)) + ' KB' : (o.file.size / 1048576).toFixed(1) + ' MB')} · Download</small></span></a></section>` : ''}
        <p class="kx-audit">Added ${esc(new Date(o.createdAt).toLocaleString())}${o.createdBy ? ' by ' + esc(String(o.createdBy).split(' <')[0]) : ''}${o.batch ? ' · from an Excel import' : ''}${esc(window.ITCLAccess.editNote(o))}</p>
      </div>`, 'ob-detail');
    m.addEventListener('click', async e => {
      const act = e.target.closest('[data-act]');
      if (!act) return;
      const a = act.dataset.act;
      if (a === 'close') closeModal();
      else if (a === 'edit') openEditor(o);
      else if (a === 'print') { document.body.classList.add('kx-printing'); window.print(); setTimeout(() => document.body.classList.remove('kx-printing'), 500); }
      else if (a === 'delete') {
        if (!confirm(`Delete observation #${o.no}? This cannot be undone.`)) return;
        try { await api.deleteObservation(o.id); closeModal(); toast('Observation deleted.', 'success'); invalidate(); }
        catch (err) { toast(err.message, 'error'); }
      }
    });
  }

  function openEditor(src) {
    const o = { ...src };
    const isNew = !o.id;
    const fc = O.facets || {};
    const lists = ['company', 'partner', 'teamLeader', 'system', 'risk'].map(k => `<datalist id="ob-dl-${k}">${(k === 'risk' ? ['Critical', 'High', 'Major', 'Medium', 'Low'] : k === 'company' ? [] : fc[k] || []).map(v => `<option value="${esc(v)}">`).join('')}</datalist>`).join('');
    // Dropdowns end with "Other": choosing it (or a list value named Other / Others) asks the user to specify.
    const isOther = v => v === '__other' || /^others?$/i.test(v || '');
    const pick = (k, label) => {
      const opts = (listFor(k) || []).filter(v => !/^others?$/i.test(v));
      const custom = o[k] && !opts.includes(o[k]); // a value typed under "Other" earlier
      return `<div class="kx-field ob-dd"><span>${label}</span><select class="form-input" name="${k}" data-other-for="${k}"><option value="">Select…</option>${opts.map(v => `<option${v === o[k] ? ' selected' : ''}>${esc(v)}</option>`).join('')}<option value="__other"${custom ? ' selected' : ''}>Other (please specify)</option></select>
        <input class="form-input ob-other${custom ? '' : ' hidden'}" name="${k}__other" maxlength="255" placeholder="Please specify ${label.replace(/<[^>]+>/g, '').replace(/ *$/, '').trim().toLowerCase()}" value="${custom && !/^others?$/i.test(o[k]) ? esc(o[k]) : ''}"></div>`;
    };
    const input = (k, label) => LONG.includes(k)
      ? `<label class="kx-field"><span>${label}${k === 'observation' ? ' <i>*</i>' : ''}</span><textarea class="form-input" name="${k}" rows="${k === 'observation' ? 4 : 3}" maxlength="20000">${esc(o[k] || '')}</textarea></label>`
      : `<label class="kx-field"><span>${label}</span><input class="form-input" name="${k}" ${k === 'date' ? 'type="month"' : `maxlength="255" list="ob-dl-${k}"`} value="${esc(k === 'date' ? (o.date || '').slice(0, 7) : o[k] || '')}"></label>`;
    const m = modal(`<form id="ob-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-observation">${svg(ICONS.observation)}IT observation${o.no ? ' #' + o.no : ''}</span><h3>${isNew ? 'Add IT observation' : 'Edit IT observation'}</h3></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <div class="ob-formgrid">${shown().map(f => {
          const label = esc(f.label) + (f.required && f.key !== 'observation' ? ' <i>*</i>' : '');
          let html;
          if (f.key === 'file') {
            return `<div class="ob-fcell ob-fwide"><div class="kx-field"><span>${esc(f.label)}</span><div class="kx-upload" id="ob-upload">
              <div class="kx-upload-current" id="ob-file-current">${o.file ? `<span>${esc(o.file.name)}</span><button type="button" class="kx-linkbtn" data-file-remove>Remove</button>` : '<span class="kx-muted">No file attached</span>'}</div>
              <label class="btn btn-outline kx-upload-btn">${svg(ICONS.upload)}Upload file<input type="file" id="ob-file" hidden></label></div>
              <small class="kx-hint">Any file type, up to 3 MB. For larger files, put the SharePoint link in the observation.</small></div></div>`;
          }
          if (f.builtin) html = LIST_FIELD[f.key] ? pick(f.key, label) : input(f.key, label);
          else if (f.type === 'select') html = `<label class="kx-field"><span>${label}</span><select class="form-input" name="${f.key}"><option value="">Select…</option>${[...new Set([...(f.options || []), fieldVal(o, f)].filter(Boolean))].map(v => `<option${v === fieldVal(o, f) ? ' selected' : ''}>${esc(v)}</option>`).join('')}</select></label>`;
          else if (f.type === 'long') html = `<label class="kx-field"><span>${label}</span><textarea class="form-input" name="${f.key}" rows="3" maxlength="5000">${esc(fieldVal(o, f))}</textarea></label>`;
          else html = `<label class="kx-field"><span>${label}</span><input class="form-input" name="${f.key}" ${f.type === 'month' ? 'type="month"' : 'maxlength="255"'} value="${esc(fieldVal(o, f))}"></label>`;
          return `<div class="ob-fcell${f.type === 'long' ? ' ob-fwide' : ''}">${html}</div>`;
        }).join('')}</div>
        ${lists}
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="ob-form-msg"></span><button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary" id="ob-save">${isNew ? 'Add IT observation' : 'Save changes'}</button></footer>
    </form>`, 'kx-editor');
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
    let fileChange; // undefined = keep, null = remove, { name, type, data } = replace
    const fileInput = m.querySelector('#ob-file');
    if (fileInput) {
      fileInput.addEventListener('change', () => {
        const f = fileInput.files[0];
        if (!f) return;
        if (f.size > 3 * 1024 * 1024) { toast(`"${f.name}" is larger than 3 MB.`, 'warning'); fileInput.value = ''; return; }
        const r = new FileReader();
        r.onload = () => { fileChange = { name: f.name, type: f.type || 'application/octet-stream', data: String(r.result).split(',')[1] || '' }; m.querySelector('#ob-file-current').innerHTML = `<span>${esc(f.name)} <small class="kx-muted">new</small></span><button type="button" class="kx-linkbtn" data-file-remove>Remove</button>`; };
        r.readAsDataURL(f);
      });
      m.querySelector('#ob-upload').addEventListener('click', e => {
        if (!e.target.closest('[data-file-remove]')) return;
        fileChange = o.file ? null : undefined;
        fileInput.value = '';
        m.querySelector('#ob-file-current').innerHTML = '<span class="kx-muted">No file attached</span>';
      });
    }
    m.addEventListener('change', e => {
      const sel = e.target.closest('[data-other-for]');
      if (!sel) return;
      const box = m.querySelector(`[name="${sel.dataset.otherFor}__other"]`);
      box.classList.toggle('hidden', !isOther(sel.value));
      if (isOther(sel.value)) box.focus();
    });
    m.querySelector('#ob-form').addEventListener('submit', async e => {
      e.preventDefault();
      const fd = new FormData(e.target);
      // hidden built-in fields keep their saved value
      const out = Object.fromEntries(FIELDS.map(([k]) => [k, fd.has(k) ? String(fd.get(k) || '').trim() : (o[k] || '')]));
      out.extra = { ...(o.extra || {}) };
      FORM.filter(f => !f.builtin && !f.hidden).forEach(f => { const v = String(fd.get(f.key) || '').trim(); if (v) out.extra[f.key] = v; else delete out.extra[f.key]; });
      const missing = shown().find(f => f.required && f.type !== 'file' && !(f.builtin ? out[f.key] : out.extra[f.key]) && !(f.builtin && LIST_FIELD[f.key] && fd.get(f.key) === '__other'));
      if (missing) { const el = m.querySelector(`[name="${missing.key}"]`); if (el) el.focus(); m.querySelector('#ob-form-msg').textContent = `"${missing.label}" is required.`; return; }
      for (const k of Object.keys(LIST_FIELD)) {
        if (!fd.has(k) || !isOther(out[k])) continue;
        const typed = String(fd.get(k + '__other') || '').trim();
        if (!typed) { const box = m.querySelector(`[name="${k}__other"]`); box.focus(); box.classList.add('kx-invalid'); m.querySelector('#ob-form-msg').textContent = 'Please specify the "Other" value.'; return; }
        out[k] = typed;
      }
      out.impact = o.impact || ''; out.response = o.response || ''; // kept from older imports
      if (!out.observation) { m.querySelector('[name="observation"]').focus(); m.querySelector('#ob-form-msg').textContent = 'The observation text is required.'; return; }
      const btn = m.querySelector('#ob-save');
      btn.disabled = true;
      try {
        const saved = isNew ? await api.createObservation(out) : await api.updateObservation(o.id, out);
        if (fileChange) await api.uploadObservationFile(saved.id, fileChange);
        else if (fileChange === null) await api.deleteObservationFile(saved.id);
        toast(isNew ? 'Observation added.' : 'Observation saved.', 'success');
        invalidate();
        openDetail(saved.id);
      } catch (err) { btn.disabled = false; m.querySelector('#ob-form-msg').textContent = err.message; }
    });
  }

  // ================================================================ form fields editor (ITKX → Controls)
  const TYPE_NAMES = { text: 'Short text', long: 'Long text', select: 'Dropdown', month: 'Month/Year', file: 'File upload' };
  function renderForm(host) {
    if (!host) return;
    const b = (attrs, text, cls = 'btn-outline') => `<button type="button" class="btn ${cls} kx-ctl-btn" ${attrs}>${text}</button>`;
    host.innerHTML = `<div class="kx-ctl-top"><p class="kx-muted">The fields of the IT observation form, in order. Rename, reorder, hide or require built-in fields; add your own. Hiding a field keeps its saved values.</p>${b('data-ff="add"', '+ Add field', 'btn-primary')}</div>
      <div class="ob-fields">${FORM.map((f, i) => `<div class="ob-frow${f.hidden ? ' ob-fhidden' : ''}" data-i="${i}">
        <span class="ob-fmove">${b(`data-ff="up"${i === 0 ? ' disabled' : ''} aria-label="Move up"`, '↑')}${b(`data-ff="down"${i === FORM.length - 1 ? ' disabled' : ''} aria-label="Move down"`, '↓')}</span>
        <span class="ob-fname"><strong>${esc(f.label)}</strong><small>${TYPE_NAMES[f.type] || 'Short text'}${f.builtin ? ' · built-in' : ' · your field'}${f.required ? ' · required' : ''}${f.hidden ? ' · hidden' : ''}${f.type === 'select' && !f.builtin ? ' · ' + (f.options || []).length + ' options' : ''}</small></span>
        <span class="kx-ctl-actions">${b('data-ff="edit"', 'Update')}${f.key === 'observation' ? '' : f.builtin ? b('data-ff="toggle"', f.hidden ? 'Show' : 'Remove (hide)', f.hidden ? 'btn-outline' : 'btn-danger') : b('data-ff="delete"', 'Delete', 'btn-danger')}</span>
      </div>`).join('')}</div>
      <button type="button" class="kx-linkbtn" data-ff="reset">Reset the form to the default fields</button>`;
    const save = async (next, msg) => {
      try { const r = await api.saveDoc('obsform', { fields: next }); FORM = mergeForm(r.data.fields); toast(msg, 'success'); }
      catch (err) { toast(err.message, 'error'); await loadForm(); }
      renderForm(host);
    };
    host.onclick = e => {
      const btn = e.target.closest('[data-ff]');
      if (!btn) return;
      const row = btn.closest('[data-i]'), i = row ? +row.dataset.i : -1, f = FORM[i];
      const next = FORM.map(x => ({ ...x }));
      switch (btn.dataset.ff) {
        case 'up': case 'down': { const j = btn.dataset.ff === 'up' ? i - 1 : i + 1; [next[i], next[j]] = [next[j], next[i]]; save(next, 'Order saved.'); break; }
        case 'toggle': next[i].hidden = !f.hidden; save(next, f.hidden ? `"${f.label}" shown.` : `"${f.label}" hidden from the form.`); break;
        case 'delete': if (confirm(`Delete the field "${f.label}"? Values already saved in observations are kept but no longer shown.`)) save(next.filter((_, j) => j !== i), `"${f.label}" deleted.`); break;
        case 'reset': if (confirm('Reset the form to the default fields? Your own fields are removed from the form.')) save(JSON.parse(JSON.stringify(FORM_DEFAULT)), 'Form reset.'); break;
        case 'add': fieldDialog(null, rec => save(FORM.concat(rec), `"${rec.label}" added.`)); break;
        case 'edit': fieldDialog(f, rec => { next[i] = { ...f, ...rec }; save(next, `"${rec.label}" saved.`); }); break;
      }
    };
  }
  function fieldDialog(f, done) {
    const isNew = !f, builtin = f && f.builtin;
    const m = modal(`<form id="ob-ff-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-observation">${svg(ICONS.observation)}IT observation form</span><h3>${isNew ? 'Add a field' : 'Update field'}</h3>${builtin ? '<p class="kx-muted">Built-in field: you can change its name and whether it is required.' + (LIST_FIELD[f.key] ? ' Its values are managed in the dropdown lists below.' : '') + '</p>' : ''}</div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <label class="kx-field"><span>Field name <i>*</i></span><input class="form-input" name="label" maxlength="60" value="${esc(f ? f.label : '')}" placeholder="e.g. Root cause"></label>
        ${builtin ? '' : `<label class="kx-field"><span>Type</span><select class="form-input" name="type">${Object.entries(TYPE_NAMES).map(([k, v]) => `<option value="${k}"${f && f.type === k ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
        <label class="kx-field ob-ff-opts"><span>Dropdown options (one per line)</span><textarea class="form-input" name="options" rows="5">${esc(((f && f.options) || []).join('\n'))}</textarea></label>`}
        ${f && f.key === 'observation' ? '' : `<label class="kx-check"><input type="checkbox" name="required"${f && f.required ? ' checked' : ''}><span>Required</span></label>`}
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="ob-ff-msg"></span><button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add field' : 'Save'}</button></footer></form>`, 'kx-sec-modal');
    const form = m.querySelector('#ob-ff-form'), msg = m.querySelector('#ob-ff-msg');
    const sync = () => { const o = m.querySelector('.ob-ff-opts'); if (o) o.hidden = form.type.value !== 'select'; };
    if (form.type) { form.type.addEventListener('change', sync); sync(); }
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); });
    form.addEventListener('submit', e => {
      e.preventDefault();
      const label = form.label.value.trim();
      if (!label || /[<>"'`]/.test(label)) { msg.textContent = 'Enter a name (without < > " \' or `).'; return; }
      if (FORM.some(x => x.label.toLowerCase() === label.toLowerCase() && x !== f)) { msg.textContent = 'Another field already has this name.'; return; }
      const rec = { label, required: form.required ? form.required.checked : true };
      if (!builtin) {
        rec.type = form.type.value;
        if (rec.type === 'select') {
          rec.options = [...new Set(form.options.value.split(/\r?\n/).map(x => x.trim()).filter(Boolean))];
          if (!rec.options.length) { msg.textContent = 'Add at least one dropdown option.'; return; }
          if (rec.options.some(x => /[<>"'`]/.test(x))) { msg.textContent = 'Options cannot contain < > " \' or `.'; return; }
        }
        if (isNew) {
          const base = 'x_' + (label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 30) || 'field');
          let key = base, n = 2;
          while (FORM.some(x => x.key === key)) key = base + '_' + n++;
          Object.assign(rec, { key, builtin: false, hidden: false });
        }
      }
      closeModal();
      done(rec);
    });
  }

  // ================================================================ dropdown lists editor (ITKX → Controls)
  function renderLists(host, keys) {
    if (!host) return;
    if (keys) host.dataset.keys = keys.join(',');
    const only = host.dataset.keys ? host.dataset.keys.split(',') : LIST_META.map(x => x[0]);
    host.innerHTML = `<p class="kx-muted ob-lists-note">Values offered in forms and filters. ${only.includes('fwDomain') ? 'These lists are used by this section only.' : 'Lists with the same name are shared between IT Observations, Case Studies, Proposals and Reports.'} Removing a value does not change records that already use it.</p>
      <div class="ob-lists">${LIST_META.filter(([k]) => only.includes(k)).map(([k, label]) => `<section class="premium-card ob-listcard" data-list="${k}">
        <div class="ob-listcard-head"><h4>${label}</h4><span class="kx-muted">${LISTS[k].length} values</span></div>
        <div class="ob-chips">${LISTS[k].map((v, i) => `<span class="ob-chip">${esc(v)}<button type="button" data-rm="${i}" aria-label="Remove ${esc(v)}" title="Remove">&times;</button></span>`).join('') || '<span class="kx-muted">No values</span>'}</div>
        <form class="ob-addval"><input class="form-input" maxlength="120" placeholder="Add a value…" aria-label="Add a value to ${label}"><button type="submit" class="btn btn-outline">Add</button></form>
        <button type="button" class="kx-linkbtn" data-reset>Reset to defaults</button></section>`).join('')}</div>`;
    const save = async (k, next, msg) => {
      const all = { ...LISTS, [k]: next };
      try { const r = await api.saveDoc('lists', all); LISTS = { ...JSON.parse(JSON.stringify(LIST_DEFAULTS)), ...r.data }; toast(msg, 'success'); }
      catch (err) { toast(err.message, 'error'); await loadLists(); }
      renderLists(host);
    };
    host.onclick = e => {
      const card = e.target.closest('[data-list]');
      if (!card) return;
      const k = card.dataset.list;
      const rm = e.target.closest('[data-rm]');
      if (rm) { const v = LISTS[k][+rm.dataset.rm]; save(k, LISTS[k].filter((_, i) => i !== +rm.dataset.rm), `"${v}" removed.`); }
      if (e.target.closest('[data-reset]') && confirm('Reset this list to the default values?')) save(k, LIST_DEFAULTS[k].slice(), 'List reset to defaults.');
    };
    host.onsubmit = e => {
      e.preventDefault();
      const card = e.target.closest('[data-list]'), input = e.target.querySelector('input');
      const k = card.dataset.list, v = input.value.trim();
      if (!v) return;
      if (/[<>"'`]/.test(v)) { toast('Values cannot contain < > " \' or `.', 'warning'); return; }
      if (LISTS[k].some(x => x.toLowerCase() === v.toLowerCase())) { toast(`"${v}" is already in the list.`, 'warning'); return; }
      save(k, LISTS[k].concat(v), `"${v}" added.`);
    };
  }

  /** Changes one list, starting from the saved version so another person's change is kept. */
  async function changeList(key, fn) {
    const d = await api.getDoc('lists');
    const all = { ...JSON.parse(JSON.stringify(LIST_DEFAULTS)), ...((d && d.data) || {}) };
    const r = await api.saveDoc('lists', { ...all, [key]: fn(all[key]) });
    LISTS = { ...JSON.parse(JSON.stringify(LIST_DEFAULTS)), ...r.data };
  }

  // ================================================================ register
  /** What the Excel import needs: the visible form fields (in order), their dropdown values, and a refresh. */
  const RISK_VALUES = ['Critical', 'High', 'Major', 'Medium', 'Moderate', 'Low', 'Minor', 'Not Rated'];
  function importContext() {
    const fields = shown().filter(f => f.type !== 'file').map(f => ({
      key: f.key, label: f.label, builtin: Boolean(f.builtin), required: f.key === 'observation' || Boolean(f.required),
      type: f.key === 'risk' ? 'select' : f.type, defaultLabel: (FIELDS.find(x => x[0] === f.key) || [])[1] || '',
      options: f.key === 'risk' ? RISK_VALUES : f.builtin ? listFor(f.key) : f.type === 'select' ? (f.options || []) : null,
    }));
    // kept from older imports; not on the form, but still stored and searched
    [['impact', 'Impact'], ['response', 'Management response']].forEach(([key, label]) => fields.push({ key, label, builtin: true, legacy: true, required: false, type: 'long', defaultLabel: label, options: null }));
    return { fields, invalidate };
  }

  window.ITKXObs = { importContext, renderDashboard, renderList, openEditor, renderLists: (host, keys) => loadLists().then(() => renderLists(host, keys)), list: k => LISTS[k], loadLists, changeList, renderForm: host => loadForm().then(() => renderForm(host)), count: () => O.total };
  const page = $('view-knowledge-repo');
  if (page) {
    let loaded = false;
    const onShow = () => { if (!page.classList.contains('hidden') && !loaded) { loaded = true; refreshMeta(); } };
    new MutationObserver(onShow).observe(page, { attributes: true, attributeFilter: ['class'] });
    onShow();
  }
  K.render();
})();
