/* ITKX → Relevant IT Governance Frameworks. One page, one filter bar, two collapsible sections:
   1. Frameworks & guidelines (records of kind "framework")
   2. Controls & checklists   (kind "fwcontrol", each belonging to a framework from the first list) */
(function () {
  'use strict';
  const K = window.ITKX, api = window.ITCLApi, A = window.ITCLAccess;
  if (!K || !api || !A) return;
  const { esc, svg, ICONS, closeModal, toast } = K;
  const modal = (html, cls) => { const m = K.modal(html, cls), f = m.querySelector('[autofocus]'); if (f) f.focus(); return m; };
  const $ = id => document.getElementById(id);
  const PAGE = 50;
  const HTTP = /^https?:\/\/[^\s]+$/i;
  const EXT = '<path d="M14 4.500h5.500V10M19.500 4.500L11 13"/><path d="M18 14v4a1.500 1.500 0 01-1.500 1.500h-10A1.500 1.500 0 015 18V8a1.500 1.500 0 011.500-1.500h4"/>';
  const NO_FILTER = { q: '', framework: '', issuer: '', applicable: '' };
  const F = {
    fw: [], ctl: [], loaded: false, error: null, loading: null,
    flt: { ...NO_FILTER }, domain: '', // the filter bar works on both sections; domain exists on controls only
    page: { list: 1, controls: 1 }, open: { list: true, controls: true },
  };
  try { Object.assign(F.open, JSON.parse(localStorage.getItem('fw-open') || '{}')); } catch (e) { /* both open */ }
  // ------------------------------------------------------------------ form fields (edited in ITKX → Controls)
  const NAME = 'Name of standard / framework / regulation';
  const field = (key, label, type, required = false) => ({ key, label, type, required, builtin: true, hidden: false });
  const FORMS = {
    framework: { doc: 'frameworkform', what: 'framework / guideline', locked: ['title'],
      defaults: [field('title', NAME, 'text', true), field('issuedBy', 'Issued by', 'text', true), field('date', 'Issued on', 'date'), field('applicableTo', 'Applicable to', 'chips'), field('link', 'Link to the external site / document', 'link')],
      notes: { applicableTo: 'Its values are the Applicable to dropdown list.', issuedBy: 'It is also a filter and a column of the controls list.' } },
    fwcontrol: { doc: 'fwcontrolform', what: 'control / checklist', locked: ['frameworkId', 'requirement'],
      defaults: [field('frameworkId', NAME, 'select', true), field('domain', 'Domain', 'text', true), field('requirement', 'Requirement', 'long', true)],
      notes: { frameworkId: 'Its values are the frameworks on the list.', domain: 'Suggestions come from the Domain list of this section.' } },
  };
  Object.values(FORMS).forEach(x => { x.fields = x.defaults.map(f => ({ ...f })); });
  function mergeForm(kind, saved) {
    const { defaults, locked } = FORMS[kind];
    const out = (saved || []).filter(f => !f.builtin || defaults.some(d => d.key === f.key)).map(f => {
      if (!f.builtin) return f;
      const d = defaults.find(x => x.key === f.key), must = locked.includes(f.key);
      return { ...d, label: f.label || d.label, hidden: !must && Boolean(f.hidden), required: must || Boolean(f.required) };
    });
    defaults.forEach(d => { if (!out.some(f => f.key === d.key)) out.push({ ...d }); });
    return out;
  }
  const shown = kind => FORMS[kind].fields.filter(f => !f.hidden);
  const shownField = (kind, key) => shown(kind).find(f => f.key === key);
  const formModel = kind => ({
    what: FORMS[kind].what, locked: FORMS[kind].locked, defaults: FORMS[kind].defaults,
    fields: () => FORMS[kind].fields,
    listNote: k => FORMS[kind].notes[k] || '',
    async save(next) { const r = await api.saveDoc(FORMS[kind].doc, { fields: next }); FORMS[kind].fields = mergeForm(kind, r.data.fields); draw(); },
  });
  const byId = id => F.fw.find(x => x.id === id);
  const controlsOf = id => F.ctl.filter(c => c.frameworkId === id);
  const uniq = a => [...new Set(a.filter(Boolean))];
  const az = (a, b) => a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true });
  const categories = () => (window.ITKXObs && window.ITKXObs.list('applicableTo')) || [];
  const allCategories = () => uniq(categories().concat(F.fw.flatMap(x => x.applicableTo || []))); // a removed category stays usable where it is still in use
  const dateLabel = d => { if (!d) return ''; const t = new Date(d + 'T00:00:00'); return isNaN(t) ? d : t.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }); };
  const plural = (n, one, many) => `${n.toLocaleString('en-IN')} ${n === 1 ? one : many}`;
  const tags = list => ((list || []).length ? `<span class="fw-tags">${list.map(t => `<span>${esc(t)}</span>`).join('')}</span>` : '—');
  const audit = r => `<p class="kx-audit">Added ${esc(new Date(r.createdAt).toLocaleString())}${r.createdBy ? ' by ' + esc(String(r.createdBy).split(' <')[0]) : ''}${esc(A.editNote(r))}</p>`;

  // ------------------------------------------------------------------ data
  function load(force) {
    if (F.loading) return force ? F.loading.then(() => load(true)) : F.loading; // a save during a load needs a fresh one
    if (F.loaded && !force) return Promise.resolve();
    const quiet = { interactive: false };
    F.loading = Promise.all([api.listKnowledge({ kind: 'framework' }, quiet), api.listKnowledge({ kind: 'fwcontrol' }, quiet), ...Object.values(FORMS).map(x => api.getDoc(x.doc).catch(() => undefined)), window.ITKXObs ? window.ITKXObs.loadLists() : null])
      .then(([fw, ctl, ...docs]) => {
        Object.keys(FORMS).forEach((k, i) => { if (docs[i] !== undefined) FORMS[k].fields = mergeForm(k, docs[i] && docs[i].data && docs[i].data.fields); });
        F.fw = fw.sort((a, b) => az(a.title, b.title)); F.ctl = ctl; F.loaded = true; F.error = null; })
      .catch(e => { F.error = e; })
      .finally(() => { F.loading = null; draw(); K.render(); }); // the sidebar shows the count
    return F.loading;
  }

  // ------------------------------------------------------------------ page
  function render(host) {
    host.innerHTML = '<div id="fw-root" class="fw"></div>';
    const root = $('fw-root');
    root.addEventListener('click', onClick);
    root.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr[data-id]')) { e.preventDefault(); detail(e.target.dataset.id); } });
    root.addEventListener('change', e => {
      const k = e.target.dataset.f;
      if (!k) return;
      if (k === 'domain') F.domain = e.target.value; else F.flt[k] = e.target.value;
      F.page = { list: 1, controls: 1 };
      draw();
      const again = root.querySelector(`[data-f="${k}"]`);
      if (again) again.focus();
    });
    let t;
    root.addEventListener('input', e => { if (e.target.id !== 'fw-q') return; clearTimeout(t); t = setTimeout(() => { if (!$('fw-q')) return; F.flt.q = $('fw-q').value; F.page = { list: 1, controls: 1 }; drawTables(); }, 150); });
    // "toggle" does not bubble, so it is caught on the way down
    root.addEventListener('toggle', e => { const k = e.target.dataset && e.target.dataset.sec; if (!k) return; F.open[k] = e.target.open; try { localStorage.setItem('fw-open', JSON.stringify(F.open)); } catch (err) { /* not remembered */ } }, true);
    draw();
    load(true);
  }

  const select = (key, label, options, value) => `<select class="form-input${value ? ' ob-active' : ''}" data-f="${key}" aria-label="${esc(label)}"><option value="">${esc(label)}</option>${options.map(o => { const [v, l] = Array.isArray(o) ? o : [o, o]; return `<option value="${esc(v)}"${v === value ? ' selected' : ''}>${esc(l)}</option>`; }).join('')}</select>`;

  const SECTIONS = {
    list: { title: 'List of Frameworks & Guidelines', note: 'Standards, frameworks and regulations', icon: ICONS.framework, add: 'framework', addLabel: 'Add framework' },
    controls: { title: 'Controls / Checklists', note: 'Requirements laid out in Frameworks and Guidelines', icon: ICONS.observation, add: 'control', addLabel: 'Add control' },
  };
  function draw() {
    const root = $('fw-root');
    if (!root) return;
    if (!F.loaded) {
      root.innerHTML = F.error ? `<div class="ux-empty ux-empty-wide"><h3>Could not load this page</h3><p>${esc(F.error.message)}</p><button type="button" class="btn btn-outline" data-fw-retry>Try again</button></div>` : '<div class="ux-skel ob-skel-table"></div>';
      return;
    }
    const typing = document.activeElement && document.activeElement.id === 'fw-q' ? $('fw-q') : null;
    if (typing) F.flt.q = typing.value;
    const p = F.flt, issuer = shownField('framework', 'issuedBy'), applicable = shownField('framework', 'applicableTo'), domain = shownField('fwcontrol', 'domain');
    if (!issuer) p.issuer = '';
    if (!applicable) p.applicable = '';
    if (!domain) F.domain = '';
    root.innerHTML = `
      <div class="premium-card ob-filters">
        <label class="kx-search fw-search">${svg(ICONS.search)}<input id="fw-q" type="search" value="${esc(p.q)}" placeholder="Search frameworks and controls…" aria-label="Search frameworks and controls"></label>
        <div class="ob-selects fw-selects">
          ${select('framework', shownField('framework', 'title').label, F.fw.map(x => [x.id, x.title]), p.framework)}
          ${issuer ? select('issuer', issuer.label, uniq(F.fw.map(x => x.issuedBy)).sort(az), p.issuer) : ''}
          ${applicable ? select('applicable', applicable.label, allCategories(), p.applicable) : ''}
          <button type="button" class="kx-linkbtn fw-clear" data-fw-clear>Clear filters</button>
        </div>
      </div>
      ${Object.entries(SECTIONS).map(([k, s]) => `<details class="kx-acc fw-sec" data-sec="${k}"${F.open[k] ? ' open' : ''}>
        <summary><span class="kx-menu-icon kx-tone-framework">${svg(s.icon)}</span><span class="kx-acc-title"><strong>${esc(s.title)}</strong><small>${esc(s.note)}</small></span><span class="fw-count" id="fw-count-${k}"></span><span class="kx-acc-chev" aria-hidden="true"></span></summary>
        <div class="kx-acc-body">
          <div class="fw-bar">${k === 'controls' ? (domain ? select('domain', domain.label, uniq(F.ctl.map(x => x.domain)).sort(az), F.domain) : '') : applicable ? `<button type="button" class="btn btn-outline" data-fw-manage>${svg(ICONS.settings)}${esc(applicable.label)} categories</button>` : ''}
            <button type="button" class="btn btn-primary" data-fw-add="${s.add}">${svg(ICONS.plus)}${s.addLabel}</button></div>
          <div id="fw-table-${k}"></div>
        </div></details>`).join('')}`;
    if (typing) { $('fw-q').focus(); $('fw-q').setSelectionRange(p.q.length, p.q.length); }
    drawTables();
  }
  const drawTables = () => Object.keys(SECTIONS).forEach(drawTable);

  function rowsFor(sec) {
    const p = F.flt, words = p.q.toLowerCase().split(/\s+/).filter(Boolean);
    const hit = (...v) => { const t = v.join(' ').toLowerCase(); return words.every(w => t.includes(w)); };
    const fits = f => (!p.framework || f.id === p.framework) && (!p.applicable || (f.applicableTo || []).includes(p.applicable)) && (!p.issuer || f.issuedBy === p.issuer);
    const own = r => Object.values(r.extra || {}).join(' ');
    const about = f => [f.title, f.issuedBy, (f.applicableTo || []).join(' '), own(f)];
    if (sec === 'list') return F.fw.filter(f => fits(f) && hit(...about(f)));
    // grouped by framework, in the order they were added, so a checklist reads top to bottom
    return F.ctl.map(c => ({ ...c, fw: byId(c.frameworkId) || { title: '(framework removed)', applicableTo: [] } }))
      .filter(c => (!F.domain || c.domain === F.domain) && fits(c.fw) && hit(c.requirement, c.domain, own(c), ...about(c.fw)))
      .sort((a, b) => az(a.fw.title, b.fw.title) || a.createdAt.localeCompare(b.createdAt));
  }

  /** One field of a framework or control as HTML ('—' when empty). */
  function valueOf(f, r) {
    if (f.key === 'date') return esc(dateLabel(r.date)) || '—';
    if (f.key === 'applicableTo') return tags(r.applicableTo);
    if (f.key === 'link') return linkTo(r);
    const v = String((f.builtin ? r[f.key] : (r.extra || {})[f.key]) || '');
    if (!v) return '—';
    if (f.type === 'month') { const t = new Date(v + '-01T00:00:00'); return esc(isNaN(t) ? v : t.toLocaleDateString('en-GB', { month: 'short', year: 'numeric' })); }
    return esc(v);
  }
  function columns(sec) {
    const col = (f, from = r => r) => ({ key: f.key, label: f.key === 'link' && f.label === FORMS.framework.defaults[4].label ? 'Link' : f.label,
      html: r => (f.type === 'long' ? `<span class="fw-long">${valueOf(f, from(r))}</span>` : valueOf(f, from(r))) });
    if (sec === 'list') {
      return shown('framework').map(f => (f.key !== 'title' ? col(f) : { key: 'title', label: f.label, html: r => { const n = controlsOf(r.id).length; return `<b>${esc(r.title)}</b>${n ? `<button type="button" class="kx-linkbtn" data-fw-controls="${esc(r.id)}">${plural(n, 'control', 'controls')}</button>` : ''}`; } }));
    }
    // Issued by and Applicable to follow the framework's name
    return shown('fwcontrol').flatMap(f => (f.key !== 'frameworkId' ? [col(f)]
      : [{ key: 'title', label: f.label, html: r => `<b>${esc(r.fw.title)}</b>` }].concat(shown('framework').filter(x => ['issuedBy', 'applicableTo'].includes(x.key)).map(x => col(x, r => r.fw)))));
  }

  function drawTable(sec) {
    const box = $('fw-table-' + sec);
    if (!box) return;
    const isList = sec === 'list', rows = rowsFor(sec), all = isList ? F.fw : F.ctl, num = n => n.toLocaleString('en-IN');
    $('fw-count-' + sec).textContent = rows.length === all.length ? num(all.length) : `${num(rows.length)} of ${num(all.length)}`;
    if (!rows.length) {
      const [h, t] = all.length ? ['Nothing matches', 'Try a different search or clear the filters.']
        : isList ? ['No frameworks yet', 'Standards, frameworks and regulations that apply to clients are listed here.']
        : F.fw.length ? ['No controls yet', 'Checklist requirements of each framework are listed here.'] : ['Add a framework first', 'Controls belong to a framework or guideline from the list above.'];
      box.innerHTML = `<div class="fw-empty"><strong>${h}</strong><p>${t}</p></div>`;
      return;
    }
    const pages = Math.ceil(rows.length / PAGE), page = F.page[sec] = Math.min(Math.max(1, F.page[sec]), pages);
    const from = (page - 1) * PAGE, show = rows.slice(from, from + PAGE);
    const cols = columns(sec);
    const step = (to, off, label, mark) => `<button type="button" class="ob-page" data-fw-sec="${sec}" data-fw-page="${to}"${off ? ' disabled' : ''} aria-label="${label}">${mark}</button>`;
    box.innerHTML = `<div class="fw-tablebox"><div class="ob-table-wrap"><table class="ob-table fw-table fw-table-${sec}"><thead><tr><th scope="col">S.No</th>${cols.map(c => `<th scope="col">${esc(c.label)}</th>`).join('')}</tr></thead>
      <tbody>${show.map((r, i) => `<tr data-id="${esc(r.id)}" tabindex="0"><td class="ob-no">${from + i + 1}</td>${cols.map(c => `<td class="fw-c-${esc(c.key)}">${c.html(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
      ${pages > 1 ? `<div class="ob-pager"><span class="kx-muted">Showing ${from + 1}–${from + show.length} of ${num(rows.length)}</span><div>${step(page - 1, page <= 1, 'Previous page', '‹')}<span class="kx-muted">Page ${page} of ${pages}</span>${step(page + 1, page >= pages, 'Next page', '›')}</div></div>` : ''}</div>`;
  }
  const secEl = k => document.querySelector(`#fw-root [data-sec="${k}"]`);
  // only http(s) links are ever made clickable
  const linkTo = r => (HTTP.test(r.link || '') ? `<a class="fw-link" href="${esc(r.link)}" target="_blank" rel="noopener noreferrer" aria-label="Open ${esc(r.title)} in a new tab">Open${svg(EXT)}</a>` : '—');

  function onClick(e) {
    const t = e.target;
    if (t.closest('a')) return;
    if (t.closest('[data-fw-retry]')) { F.error = null; draw(); load(true); return; }
    if (t.closest('[data-fw-manage]')) { manage(); return; }
    if (t.closest('[data-fw-clear]')) { F.flt = { ...NO_FILTER }; F.domain = ''; F.page = { list: 1, controls: 1 }; if ($('fw-q')) $('fw-q').value = ''; draw(); return; }
    const add = t.closest('[data-fw-add]');
    if (add) { if (add.dataset.fwAdd === 'framework') editFramework({}); else editControl({ frameworkId: F.flt.framework }); return; }
    const pg = t.closest('[data-fw-page]');
    if (pg) { const k = pg.dataset.fwSec; F.page[k] = +pg.dataset.fwPage; drawTable(k); secEl(k).scrollIntoView({ behavior: 'smooth' }); return; }
    const c = t.closest('[data-fw-controls]');
    if (c) { showControls(c.dataset.fwControls); return; }
    const row = t.closest('tr[data-id]');
    if (row) detail(row.dataset.id);
  }
  function showControls(id) {
    F.flt = { ...NO_FILTER, framework: id };
    F.domain = '';
    F.page = { list: 1, controls: 1 };
    F.open.controls = true;
    draw();
    secEl('controls').scrollIntoView({ behavior: 'smooth' });
  }

  // ------------------------------------------------------------------ detail
  function detail(id) {
    const f = byId(id), c = f ? null : F.ctl.find(x => x.id === id), r = f || c;
    if (!r) return;
    const fw = f || byId(c.frameworkId) || { title: '(framework removed)', applicableTo: [] };
    const n = f ? controlsOf(f.id).length : 0;
    const fact = (k, html) => `<div><dt>${k}</dt><dd>${html || '—'}</dd></div>`;
    const m = modal(`<header class="kx-modal-head"><div><span class="kx-kind kx-kind-framework">${svg(ICONS.framework)}${f ? 'Framework / guideline' : 'Control'}</span><h3>${esc(fw.title)}</h3></div>
        <div class="kx-modal-actions">${A.canEdit(r) ? '<button type="button" class="btn btn-outline" data-act="edit">Edit</button>' : ''}${A.canDelete(r) ? '<button type="button" class="btn btn-danger" data-act="delete">Delete</button>' : ''}<button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></div></header>
      <div class="kx-modal-body"><dl class="kx-facts">${shown('framework').filter(x => x.key !== 'title' && (f ? x.type !== 'long' : x.builtin)).map(x => fact(esc(x.label), valueOf(x, fw))).join('')}${f ? fact('Controls', n ? `<button type="button" class="kx-linkbtn" data-act="controls">View ${plural(n, 'control', 'controls')}</button>` : 'None yet') : shown('fwcontrol').filter(x => x.key !== 'frameworkId' && x.type !== 'long').map(x => fact(esc(x.label), valueOf(x, c))).join('')}</dl>
        ${shown(r.kind).filter(x => x.type === 'long').map(x => `<section class="kx-block"><h4>${esc(x.label)}</h4><p class="fw-pre">${valueOf(x, r)}</p></section>`).join('')}${audit(r)}</div>`, 'ob-detail');
    m.addEventListener('click', async e => {
      const a = e.target.closest('[data-act]');
      if (!a) return;
      if (a.dataset.act === 'close') closeModal();
      else if (a.dataset.act === 'controls') { closeModal(); showControls(f.id); }
      else if (a.dataset.act === 'edit') { if (f) editFramework(f); else editControl(c); }
      else if (a.dataset.act === 'delete') {
        if (n) { toast(`Delete its ${plural(n, 'control', 'controls')} first.`, 'warning'); return; }
        if (!confirm(f ? `Delete "${f.title}"? This cannot be undone.` : 'Delete this control? This cannot be undone.')) return;
        a.disabled = true;
        try { await api.deleteKnowledge(r.id); closeModal(); toast('Deleted.', 'success'); load(true); } catch (err) { a.disabled = false; toast(err.message, 'error'); }
      }
    });
  }

  // ------------------------------------------------------------------ forms
  const formShell = (title, note, fields, extra = '') => `<form id="fw-form" novalidate><header class="kx-modal-head"><div><span class="kx-kind kx-kind-framework">${svg(ICONS.framework)}Frameworks &amp; guidelines</span><h3>${title}</h3>${note ? `<p class="kx-muted">${note}</p>` : ''}</div><button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
    <div class="kx-modal-body kx-form">${fields}</div>
    <footer class="kx-modal-foot"><span class="kx-muted" id="fw-msg" role="alert"></span><button type="button" class="btn btn-outline" data-act="close">Cancel</button>${extra}<button type="submit" class="btn btn-primary">Save</button></footer></form>`;
  const chip = (c, on) => `<label class="fw-chip"><input type="checkbox" name="applicable" value="${esc(c)}"${on ? ' checked' : ''}><span>${esc(c)}</span></label>`;

  /** Adds a category to the shared list. Returns the saved name, or null with a message shown. */
  async function addCategory(v) {
    const name = v.trim();
    if (!name) return null;
    if (/[<>"'`]/.test(name)) { toast('Categories cannot contain < > " \' or `.', 'warning'); return null; }
    const same = categories().find(x => x.toLowerCase() === name.toLowerCase());
    if (same) return same;
    try { await window.ITKXObs.changeList('applicableTo', l => l.concat(name)); return name; } catch (err) { toast(err.message, 'error'); return null; }
  }

  const HINTS = { title: 'e.g. ISO/IEC 27001:2022', issuedBy: 'e.g. RBI', link: 'https://', domain: 'e.g. Access management' };
  const suggestions = key => (key === 'issuedBy' ? uniq(F.fw.map(x => x.issuedBy)) : uniq(F.ctl.map(x => x.domain).concat((window.ITKXObs && window.ITKXObs.list('fwDomain')) || []))).sort(az);
  function control(f, r) {
    const v = String((f.builtin ? r[f.key] : (r.extra || {})[f.key]) || ''), name = `name="${esc(f.key)}"`;
    const label = `${esc(f.label)}${f.required ? ' <i>*</i>' : ''}`, wrap = html => `<label class="kx-field"><span>${label}</span>${html}</label>`;
    if (f.key === 'applicableTo') {
      const picked = r.applicableTo || [];
      return `<fieldset class="kx-field"><legend>${label}</legend><div class="fw-chips" id="fw-chips">${uniq(categories().concat(picked)).map(c => chip(c, picked.includes(c))).join('')}</div>
        ${A.admin ? '<div class="fw-newcat"><input class="form-input" id="fw-newcat" maxlength="120" placeholder="New category" aria-label="New category"><button type="button" class="btn btn-outline" data-act="cat">Add category</button></div>' : '<small class="kx-hint">An administrator can add more categories.</small>'}</fieldset>`;
    }
    if (f.key === 'frameworkId') return `${wrap(`<select class="form-input" ${name}><option value="">Choose from the list</option>${F.fw.map(x => `<option value="${esc(x.id)}"${x.id === v ? ' selected' : ''}>${esc(x.title)}</option>`).join('')}</select>`)}<dl class="fw-from" id="fw-from"></dl>`;
    if (f.type === 'long') return wrap(`<textarea class="form-input" ${name} rows="${f.builtin ? 6 : 3}" maxlength="${f.builtin ? 20000 : 5000}">${esc(v)}</textarea>`);
    if (f.type === 'select') return wrap(`<select class="form-input" ${name}><option value="">Select</option>${uniq((f.options || []).concat(v)).map(o => `<option value="${esc(o)}"${o === v ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`);
    if (['issuedBy', 'domain'].includes(f.key)) return wrap(`<input class="form-input" ${name} maxlength="255" value="${esc(v)}" list="fw-s-${f.key}" placeholder="${HINTS[f.key]}"><datalist id="fw-s-${f.key}">${suggestions(f.key).map(x => `<option value="${esc(x)}">`).join('')}</datalist>`);
    const type = { date: 'date', month: 'month', link: 'url' }[f.type] || 'text';
    return wrap(`<input class="form-input" type="${type}" ${name} maxlength="${f.key === 'link' ? 2000 : f.builtin ? 255 : 5000}" value="${esc(v)}" placeholder="${HINTS[f.key] || ''}">`);
  }
  /** Fields in the order set in Controls; short ones sit two to a row. */
  function layout(kind, r) {
    const wide = f => ['long', 'chips', 'link'].includes(f.type) || ['title', 'frameworkId', 'domain'].includes(f.key);
    let html = '', pair = [];
    const flush = () => { if (pair.length) html += pair.length === 2 ? `<div class="fw-two">${pair.join('')}</div>` : pair[0]; pair = []; };
    shown(kind).forEach(f => { if (wide(f)) { flush(); html += control(f, r); } else { pair.push(control(f, r)); if (pair.length === 2) flush(); } });
    flush();
    return html;
  }
  /** Reads the form over the saved record (hidden fields keep their values). Returns { v } or { error, el }. */
  function read(form, kind, r) {
    const v = { ...r, kind, extra: { ...(r.extra || {}) } };
    for (const f of shown(kind)) {
      const el = form.elements[f.key];
      const val = f.key === 'applicableTo' ? [...form.querySelectorAll('[name="applicable"]:checked')].map(x => x.value) : el.value.trim();
      if (f.required && !val.length) return { error: f.type === 'select' || f.type === 'chips' ? `Choose: ${f.label}.` : `Enter: ${f.label}.`, el: el || form.querySelector('[name="applicable"]') };
      if (f.key === 'link' && val && !HTTP.test(val)) return { error: 'The link must start with https:// or http://', el };
      if (f.builtin) v[f.key] = val; else if (val) v.extra[f.key] = val; else delete v.extra[f.key];
    }
    return { v };
  }
  function openForm(kind, r) {
    const isNew = !r.id, isFw = kind === 'framework', thing = isFw ? 'framework / guideline' : 'control';
    const m = modal(formShell(`${isNew ? 'Add' : 'Edit'} ${thing}`, '', layout(kind, r), isNew && !isFw ? '<button type="button" class="btn btn-outline" data-act="again">Save and add another</button>' : ''), 'fw-modal');
    const form = m.querySelector('#fw-form'), msg = m.querySelector('#fw-msg');
    const bad = (t, el) => { msg.textContent = t; if (el) el.focus(); };
    const first = shown(kind).find(f => f.key !== 'applicableTo' && !(f.key === 'frameworkId' && r.frameworkId));
    if (first) form.elements[first.key].focus();
    if (!isFw) {
      const sel = form.elements.frameworkId;
      const from = () => { const x = byId(sel.value); m.querySelector('#fw-from').innerHTML = x ? shown('framework').filter(f => ['issuedBy', 'applicableTo'].includes(f.key)).map(f => `<div><dt>${esc(f.label)}</dt><dd>${valueOf(f, x)}</dd></div>`).join('') : ''; };
      sel.addEventListener('change', from);
      from();
    }
    const newCat = async () => {
      const input = m.querySelector('#fw-newcat'), name = await addCategory(input.value);
      if (!name) return;
      const box = [...m.querySelectorAll('[name="applicable"]')].find(x => x.value === name);
      if (box) box.checked = true; else m.querySelector('#fw-chips').insertAdjacentHTML('beforeend', chip(name, true));
      input.value = '';
      draw();
    };
    async function save(again) {
      const { v, error, el } = read(form, kind, r);
      if (error) { bad(error, el); return; }
      if (isFw && F.fw.some(x => x.id !== r.id && x.title.toLowerCase() === v.title.toLowerCase())) { bad('This framework is already on the list.', form.elements.title); return; }
      const btns = form.querySelectorAll('[type="submit"], [data-act="again"]');
      btns.forEach(b => { b.disabled = true; });
      try {
        await (isNew ? api.createKnowledge(v) : api.updateKnowledge(r.id, v));
        toast(isNew ? `${isFw ? 'Framework' : 'Control'} added.` : 'Saved.', 'success');
        load(true);
        if (again) { // the framework, domain and dropdown choices stay for the next one
          msg.textContent = '';
          shown(kind).filter(f => f.key === 'requirement' || (!f.builtin && f.type !== 'select')).forEach(f => { form.elements[f.key].value = ''; });
          form.elements.requirement.focus();
        } else closeModal();
      } catch (err) { bad(err.message); }
      btns.forEach(b => { b.disabled = false; });
    }
    m.addEventListener('click', e => { const a = e.target.closest('[data-act]'); if (!a) return; ({ close: closeModal, cat: newCat, again: () => save(true) })[a.dataset.act](); });
    m.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.id === 'fw-newcat') { e.preventDefault(); newCat(); } });
    form.addEventListener('submit', e => { e.preventDefault(); save(false); });
  }
  const editFramework = r => openForm('framework', r);
  function editControl(r) {
    if (F.fw.length) openForm('fwcontrol', r);
    else { toast('Add a framework or guideline first.', 'info'); editFramework({}); }
  }

  // ------------------------------------------------------------------ "Applicable to" categories (administrators)
  function manage() {
    const m = modal(`<header class="kx-modal-head"><div><h3>Applicable to categories</h3><p class="kx-muted">Used to tag frameworks and as a filter on this page. Removing one does not change frameworks that already use it.</p></div><button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body"><div class="ob-chips" id="fw-cats"></div><form class="ob-addval" id="fw-catform"><input class="form-input" maxlength="120" placeholder="e.g. Payment aggregators" aria-label="New category" autofocus><button type="submit" class="btn btn-primary">Add</button></form></div>`, 'fw-modal');
    const show = () => { m.querySelector('#fw-cats').innerHTML = categories().map((c, i) => `<span class="ob-chip">${esc(c)}<button type="button" data-rm="${i}" aria-label="Remove ${esc(c)}" title="Remove">&times;</button></span>`).join('') || '<span class="kx-muted">No categories yet.</span>'; };
    show();
    m.addEventListener('click', async e => {
      if (e.target.closest('[data-act="close"]')) { closeModal(); return; }
      const rm = e.target.closest('[data-rm]');
      if (!rm) return;
      const name = categories()[+rm.dataset.rm];
      try { await window.ITKXObs.changeList('applicableTo', l => l.filter(x => x !== name)); toast(`"${name}" removed.`, 'success'); } catch (err) { toast(err.message, 'error'); }
      show(); draw();
    });
    m.querySelector('#fw-catform').addEventListener('submit', async e => {
      e.preventDefault();
      const input = e.target.querySelector('input'), name = await addCategory(input.value);
      if (name) { input.value = ''; toast(`"${name}" added.`, 'success'); }
      show(); draw(); input.focus();
    });
  }

  /** Deletes every control, then every framework (ITKX → Controls → Delete section). */
  async function removeAll() {
    for (const r of F.ctl.concat(F.fw)) await api.deleteKnowledge(r.id);
    await load(true);
  }
  /** Current numbers from the server, so a delete warning is never out of date. */
  async function totals() {
    await load(true);
    if (F.error) throw F.error;
    return { frameworks: F.fw.length, controls: F.ctl.length };
  }
  window.ITKXFrameworks = { render, load, formModel, removeAll, totals, count: () => (F.loaded ? F.fw.length : null) };
  const page = $('view-knowledge-repo'); // the sidebar shows the count as soon as ITKX opens
  if (page) {
    const onShow = () => { if (!page.classList.contains('hidden')) load(); };
    new MutationObserver(onShow).observe(page, { attributes: true, attributeFilter: ['class'] });
    onShow();
  }
})();
