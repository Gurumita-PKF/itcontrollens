/*
 * IT ControlLens - "Controls" menus: add / edit / update / delete / download for
 *   1. ITKX sections (Knowledge Repository sidebar)
 *   2. the ITGC Requirements Assistant catalogue (systems and their requirements)
 *   3. evidence collection scripts (edit built-in scripts, add your own)
 * Edits are shared through the server (/api/docs/requirements, /api/docs/scripts).
 */
(function () {
  'use strict';
  const api = window.ITCLApi, K = window.ITKX;
  if (!api || !K) return;
  const { esc, svg, modal, closeModal, toast } = K;
  const $ = id => document.getElementById(id);
  const SAFE = /^[^<>"'`]*$/;
  const I = {
    gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
    plus: '<path d="M12 5v14M5 12h14"/>', edit: '<path d="M4 20h4l10.5-10.5a2.8 2.8 0 00-4-4L4 16v4z"/><path d="M13.5 6.5l4 4"/>',
    down: '<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5"/><path d="M4 17v1a2 2 0 002 2h12a2 2 0 002-2v-1"/>',
    up: '<path d="M12 15V4M7.5 8.5L12 4l4.5 4.5"/><path d="M4 15v3a2 2 0 002 2h12a2 2 0 002-2v-3"/>',
    reset: '<path d="M4 12a8 8 0 108-8 8.5 8.5 0 00-6 2.5L4 8"/><path d="M4 3v5h5"/>', trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
    file: '<path d="M7 3.5h7l4.5 4.5v12.5h-11.5z"/><path d="M14 3.5V8h4.5"/>',
  };
  const icon = d => svg(d);
  function saveText(name, content) {
    const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }));
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  const readText = file => new Promise((ok, fail) => { const r = new FileReader(); r.onload = () => ok(String(r.result)); r.onerror = fail; r.readAsText(file); });

  // ------------------------------------------------------------------ the Controls button
  function controlsButton(host, getItems) {
    host.innerHTML = `<div class="ct-wrap"><button type="button" class="btn btn-outline ct-btn" aria-haspopup="true" aria-expanded="false">${icon(I.gear)}<span>Controls</span><svg class="ct-chev" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg></button><div class="ct-menu hidden" role="menu"></div></div>`;
    const btn = host.querySelector('.ct-btn'), menu = host.querySelector('.ct-menu');
    const close = () => { menu.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
    let items = [];
    btn.addEventListener('click', e => {
      e.stopPropagation();
      if (!menu.classList.contains('hidden')) { close(); return; }
      items = getItems();
      menu.innerHTML = items.map((it, i) => it.sep ? `<p class="ct-sep">${esc(it.sep)}</p>`
        : `<button type="button" role="menuitem" data-i="${i}" class="${it.danger ? 'ct-danger' : ''}">${icon(it.icon || I.edit)}<span><strong>${esc(it.label)}</strong>${it.hint ? `<small>${esc(it.hint)}</small>` : ''}</span></button>`).join('');
      menu.classList.remove('hidden');
      btn.setAttribute('aria-expanded', 'true');
    });
    menu.addEventListener('click', e => { const b = e.target.closest('[data-i]'); if (!b) return; close(); items[+b.dataset.i].act(); });
    document.addEventListener('click', e => { if (!host.contains(e.target)) close(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
  }
  /** Puts the page's back button and a Controls button on one row. */
  function toolbar(sectionId, hostId) {
    const sec = $(sectionId);
    if (!sec || $(hostId)) return null;
    const back = sec.querySelector(':scope > button.btn');
    const row = document.createElement('div');
    row.className = 'ct-row';
    if (back) { sec.insertBefore(row, back); row.appendChild(back); back.classList.remove('mb-8', 'mb-4'); } else sec.prepend(row);
    const host = document.createElement('div'); host.id = hostId; row.appendChild(host);
    return host;
  }

  // ------------------------------------------------------------------ 1. ITKX sections
  function mountItkx() {
    const host = $('kx-controls');
    if (!host || host.dataset.ready) return;
    host.dataset.ready = '1';
    controlsButton(host, () => {
      const secs = K.sections().slice().sort((a, b) => a.createdAt.localeCompare(b.createdAt));
      return [{ label: 'Add section', hint: 'A new section in the sidebar', icon: I.plus, act: () => K.openSection() }]
        .concat(secs.length ? [{ sep: 'Your sections · rename or delete' }] : [])
        .concat(secs.map(s => ({ label: s.title, hint: 'Rename, edit description or delete', icon: I.edit, act: () => K.openSection(s) })));
    });
  }

  // ------------------------------------------------------------------ 2. Requirements Assistant
  const hasReq = typeof ITGC_DATA !== 'undefined'; // eslint-disable-line no-undef
  const REQ = hasReq ? ITGC_DATA : null;          // eslint-disable-line no-undef
  const DEFAULT_REQ = hasReq ? JSON.parse(JSON.stringify(REQ)) : null;
  let reqCustom = false;
  function applyReq(systems) {
    Object.keys(REQ).forEach(k => delete REQ[k]);
    Object.assign(REQ, JSON.parse(JSON.stringify(systems)));
    if (window.ITCLReqAssistant) window.ITCLReqAssistant.rebuild();
    renderReqPage();
  }
  async function saveReq(systems, msg) {
    const r = await api.saveDoc('requirements', { systems });
    reqCustom = true;
    applyReq(r.data.systems);
    toast(msg, 'success');
  }
  function reqEditor(name) {
    const isNew = name == null;
    const rows = isNew ? [{ Domain: '', Control: '', Requirement: '' }] : REQ[name].map(r => ({ ...r }));
    const rowHtml = (r, i) => `<div class="ct-req" data-row="${i}">
        <input class="form-input" data-f="Domain" placeholder="Domain" maxlength="120" value="${esc(r.Domain || '')}">
        <input class="form-input" data-f="Control" placeholder="Control" maxlength="200" value="${esc(r.Control || '')}">
        <textarea class="form-input" data-f="Requirement" rows="2" placeholder="Requirement text (what the client must provide)" maxlength="5000">${esc(r.Requirement || '')}</textarea>
        <button type="button" class="kx-x" data-del title="Remove this requirement" aria-label="Remove requirement">&times;</button></div>`;
    const m = modal(`<form id="ct-req-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-observation">${icon(I.file)}Evidence Requirements</span><h3>${isNew ? 'Add system' : 'Edit system'}</h3><p class="kx-muted">A system and the evidence requirements listed for it.</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        <label class="kx-field"><span>System name <i>*</i></span><input class="form-input" name="sys" maxlength="80" value="${esc(name || '')}" placeholder="e.g. Oracle E-Business Suite"></label>
        <div class="ct-req-head"><span>Domain</span><span>Control</span><span>Requirement</span></div>
        <div id="ct-req-rows">${rows.map(rowHtml).join('')}</div>
        <button type="button" class="btn btn-outline ct-add-row">${icon(I.plus)}Add requirement</button>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="ct-req-msg"></span>
        ${isNew ? '' : '<button type="button" class="btn btn-danger" data-act="delete">Delete system</button>'}
        <button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add system' : 'Save changes'}</button></footer></form>`, 'ct-modal');
    const box = m.querySelector('#ct-req-rows'), msg = m.querySelector('#ct-req-msg');
    m.querySelector('.ct-add-row').addEventListener('click', () => { box.insertAdjacentHTML('beforeend', rowHtml({}, box.children.length)); box.lastElementChild.querySelector('input').focus(); });
    box.addEventListener('click', e => { if (e.target.closest('[data-del]')) e.target.closest('.ct-req').remove(); });
    m.addEventListener('click', async e => {
      const a = e.target.closest('[data-act]');
      if (!a) return;
      if (a.dataset.act === 'close') closeModal();
      if (a.dataset.act === 'delete') {
        if (!confirm(`Delete the system "${name}" and its ${REQ[name].length} requirements?`)) return;
        const next = { ...REQ }; delete next[name];
        try { await saveReq(next, `"${name}" deleted.`); closeModal(); } catch (err) { msg.textContent = err.message; }
      }
    });
    m.querySelector('#ct-req-form').addEventListener('submit', async e => {
      e.preventDefault();
      const sys = e.target.sys.value.trim();
      if (!sys || !SAFE.test(sys)) { msg.textContent = 'Enter a system name (without < > " \' or `).'; return; }
      if (sys !== name && REQ[sys]) { msg.textContent = 'A system with this name already exists.'; return; }
      const list = [...box.querySelectorAll('.ct-req')].map(row => {
        const v = f => row.querySelector(`[data-f="${f}"]`).value.trim();
        return { Area: 'ITGC', Application: sys, Domain: v('Domain'), Control: v('Control'), Requirement: v('Requirement') };
      }).filter(r => r.Requirement);
      if (!list.length) { msg.textContent = 'Add at least one requirement.'; return; }
      if (list.some(r => !SAFE.test(r.Domain) || !SAFE.test(r.Control))) { msg.textContent = 'Domain and Control cannot contain < > " \' or `.'; return; }
      // keep the system's position when renaming
      const next = {};
      Object.keys(REQ).forEach(k => { next[k === name ? sys : k] = k === name ? list : REQ[k]; });
      if (isNew) next[sys] = list;
      e.target.querySelector('[type="submit"]').disabled = true;
      try { await saveReq(next, isNew ? `System "${sys}" added.` : `"${sys}" saved.`); closeModal(); }
      catch (err) { e.target.querySelector('[type="submit"]').disabled = false; msg.textContent = err.message; }
    });
  }
  function pickSystem(title, then) {
    const names = Object.keys(REQ);
    const m = modal(`<header class="kx-modal-head"><div><h3>${esc(title)}</h3><p class="kx-muted">${names.length} systems</p></div><button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body"><input class="form-input ct-filter" placeholder="Filter systems…"><div class="ct-pick">${names.map(n => `<button type="button" data-n="${esc(n)}"><span>${esc(n)}</span><small>${REQ[n].length} requirements</small></button>`).join('')}</div></div>`, 'ct-modal ct-modal-sm');
    m.querySelector('.ct-filter').addEventListener('input', e => { const q = e.target.value.toLowerCase(); m.querySelectorAll('[data-n]').forEach(b => { b.hidden = !b.dataset.n.toLowerCase().includes(q); }); });
    m.addEventListener('click', e => { if (e.target.closest('[data-act="close"]')) closeModal(); const b = e.target.closest('[data-n]'); if (b) then(b.dataset.n); });
  }
  function downloadCatalogue() {
    if (typeof XLSX === 'undefined') { toast('The spreadsheet library did not load.', 'error'); return; }
    const rows = [['System', 'Domain', 'Control', 'Requirement']];
    Object.keys(REQ).forEach(n => REQ[n].forEach(r => rows.push([n, r.Domain || '', r.Control || '', r.Requirement || ''])));
    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(rows), 'Requirements');
    XLSX.writeFile(wb, 'ITGC_Requirements_Catalogue.xlsx');
  }
  function uploadCatalogue() {
    const input = Object.assign(document.createElement('input'), { type: 'file', accept: '.xlsx,.xls,.csv' });
    input.addEventListener('change', async () => {
      const f = input.files[0];
      if (!f) return;
      try {
        const wb = XLSX.read(new Uint8Array(await f.arrayBuffer()), { type: 'array' });
        const rows = XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]], { defval: '' });
        const col = (r, re) => { const k = Object.keys(r).find(h => re.test(h)); return k ? String(r[k]).trim() : ''; };
        const next = {};
        rows.forEach(r => {
          const sys = col(r, /system|application|platform/i), req = col(r, /requirement|request|evidence/i);
          if (!sys || !req) return;
          (next[sys] = next[sys] || []).push({ Area: 'ITGC', Application: sys, Domain: col(r, /domain/i), Control: col(r, /control/i), Requirement: req });
        });
        const n = Object.keys(next).length;
        if (!n) { toast('No rows found. The sheet needs System and Requirement columns (Domain and Control are optional).', 'warning'); return; }
        if (!confirm(`Replace the whole catalogue with ${n} systems from "${f.name}"? You can reset to the defaults later.`)) return;
        await saveReq(next, `Catalogue replaced: ${n} systems.`);
      } catch (err) { toast(err.message, 'error'); }
    });
    input.click();
  }
  function mountRequirements() {
    if (!hasReq) return;
    const host = toolbar('view-requirements-assistant', 'ct-req-controls');
    if (!host) return;
    pageButton(host, 'controls-req');
    api.getDoc('requirements').then(d => { if (d && d.data) { applyReq(d.data.systems); reqCustom = true; } renderReqPage(); }).catch(() => renderReqPage());
  }

  // ------------------------------------------------------------------ 3. Evidence collection scripts
  let SCR = { overrides: {}, custom: [] };
  const BUILT = [['linux', 'Linux script', 'RHEL, Ubuntu, Debian, SUSE and compatible'], ['unix', 'Unix script', 'IBM AIX, Oracle Solaris, HP-UX'], ['windows', 'Windows Server / AD script', 'PowerShell 5.1, Windows Server 2012 R2 – 2025 and Active Directory'], ['fleet', 'Windows fleet script', 'Runs the Windows collector on many servers over WinRM'], ['sql', 'MS SQL Server script', 'SQL Server ITGC evidence (PowerShell)']];
  const C = () => window.ITCLCollectors;
  /** Platforms without a built-in script: one script each can be added from Controls. */
  const SLOTS = [
    ['windows', 'Windows Server', 'Windows Server 2012 R2 – 2025', /^Windows Server/i],
    ['mssql', 'Microsoft SQL Server', 'Databases', /^Microsoft SQL Server$/i],
    ['oracle-db', 'Oracle Database', 'Databases', /^Oracle Database$/i],
    ['mysql', 'MySQL', 'Databases', /^MySQL$/i],
    ['postgresql', 'PostgreSQL', 'Databases', /^PostgreSQL$/i],
    ['sap-hana', 'SAP HANA', 'Databases', /^SAP HANA$/i],
    ['sap-ecc', 'SAP ECC', 'SAP', /^SAP ECC$/i],
    ['sap-s4', 'SAP S/4HANA', 'SAP', /^SAP S\/4HANA$/i],
  ];
  const slotScript = id => SCR.custom.find(s => s.platform === id);
  function applyScripts() {
    const c = C();
    if (c && c.setScript) BUILT.forEach(([k]) => { const o = SCR.overrides[k]; c.setScript(k, o ? o.content : null, o ? o.filename : null); });
    renderCustom();
    renderScrPage();
  }
  async function saveScripts(msg) {
    const r = await api.saveDoc('scripts', SCR);
    SCR = r.data;
    applyScripts();
    toast(msg, 'success');
  }
  function renderCustom() {
    const sec = $('view-collector-select');
    if (!sec) return;
    let box = $('ct-scripts');
    if (!box) { box = document.createElement('section'); box.id = 'ct-scripts'; box.className = 'ct-scripts'; sec.appendChild(box); }
    const loose = SCR.custom.filter(s => !s.platform);
    box.hidden = !loose.length;
    box.innerHTML = loose.length ? `<h3>Your collection scripts</h3><p class="kx-muted">Added from Controls. Download and run them with authorised access; upload the output in the assessment workspace.</p>
      <div class="ct-script-grid">${loose.map(s => `<article class="premium-card ct-script">
        <div class="ct-script-top"><strong>${esc(s.name)}</strong><span class="ct-file">${esc(s.filename)}</span></div>
        ${s.desc ? `<p>${esc(s.desc)}</p>` : ''}${s.command ? `<pre class="itcl-script-command">${esc(s.command)}</pre>` : ''}${s.notes ? `<p class="kx-muted">${esc(s.notes)}</p>` : ''}
        <div class="ct-script-actions"><button type="button" class="btn btn-primary" data-dl="${esc(s.id)}">${icon(I.down)}Download</button><button type="button" class="btn btn-outline" data-dl-txt="${esc(s.id)}">.txt</button><button type="button" class="btn btn-outline" data-ed="${esc(s.id)}">${icon(I.edit)}Edit</button></div>
      </article>`).join('')}</div>` : '';
  }
  document.addEventListener('click', e => {
    const box = e.target.closest('#ct-scripts');
    if (!box) return;
    const find = id => SCR.custom.find(s => s.id === id);
    const d = e.target.closest('[data-dl]'), t = e.target.closest('[data-dl-txt]'), ed = e.target.closest('[data-ed]');
    if (d) { const s = find(d.dataset.dl); saveText(s.filename, s.content); }
    if (t) { const s = find(t.dataset.dlTxt); saveText(s.filename.replace(/\.[^.]+$/, '') + '.txt', s.content); }
    if (ed) scriptEditor(find(ed.dataset.ed));
  });
  /** builtIn: 'linux' | 'unix'; script: a custom script, or null for a new one */
  function scriptEditor(script, builtIn, slot) {
    const c = C();
    const isNew = !script && !builtIn;
    const sl = slot && SLOTS.find(x => x[0] === slot);
    const cur = builtIn ? { name: BUILT.find(b => b[0] === builtIn)[1], filename: c.fileName(builtIn), content: c.getScript(builtIn) } : script || { name: sl ? sl[1] : '', desc: sl ? sl[2] : '', filename: '', command: '', notes: '', content: '', platform: slot || '' };
    const m = modal(`<form id="ct-sc-form" novalidate>
      <header class="kx-modal-head"><div><span class="kx-kind kx-kind-observation">${icon(I.file)}Evidence collection script</span><h3>${builtIn ? 'Edit ' + esc(cur.name) : isNew ? 'Add a collection script' : 'Edit ' + esc(cur.name)}</h3>
        <p class="kx-muted">${builtIn ? 'Changes replace the built-in script for everyone. You can restore the original at any time.' : 'Shown on this page for everyone to download.'}</p></div>
        <button type="button" class="kx-x" data-act="close" aria-label="Close">&times;</button></header>
      <div class="kx-modal-body kx-form">
        ${builtIn ? '' : `<div class="kx-row kx-row-2"><label class="kx-field"><span>Name <i>*</i></span><input class="form-input" name="name" maxlength="80" value="${esc(cur.name)}" placeholder="e.g. Windows Server"></label>
          <label class="kx-field"><span>Description</span><input class="form-input" name="desc" maxlength="300" value="${esc(cur.desc || '')}" placeholder="Supported versions"></label></div>`}
        <div class="kx-row kx-row-2"><label class="kx-field"><span>File name <i>*</i></span><input class="form-input" name="filename" maxlength="100" value="${esc(cur.filename)}" placeholder="collector.ps1"></label>
          ${builtIn ? '' : `<label class="kx-field"><span>Execution command</span><input class="form-input" name="command" maxlength="300" value="${esc(cur.command || '')}" placeholder="powershell -ExecutionPolicy Bypass -File collector.ps1"></label>`}</div>
        ${builtIn ? '' : `<label class="kx-field"><span>Notes for the client</span><textarea class="form-input" name="notes" rows="2" maxlength="2000">${esc(cur.notes || '')}</textarea></label>`}
        <label class="kx-field"><span>Script <i>*</i></span><textarea class="form-input ct-code" name="content" rows="14" spellcheck="false">${esc(cur.content)}</textarea></label>
        <div class="ct-script-tools"><label class="btn btn-outline">${icon(I.up)}Load from file<input type="file" hidden id="ct-sc-file"></label><button type="button" class="btn btn-outline" data-act="download">${icon(I.down)}Download</button></div>
      </div>
      <footer class="kx-modal-foot"><span class="kx-muted" id="ct-sc-msg"></span>
        ${builtIn && SCR.overrides[builtIn] ? '<button type="button" class="btn btn-danger" data-act="restore">Restore original</button>' : ''}
        ${script ? '<button type="button" class="btn btn-danger" data-act="delete">Delete script</button>' : ''}
        <button type="button" class="btn btn-outline" data-act="close">Cancel</button><button type="submit" class="btn btn-primary">${isNew ? 'Add script' : 'Save'}</button></footer></form>`, 'ct-modal');
    const form = m.querySelector('#ct-sc-form'), msg = m.querySelector('#ct-sc-msg');
    m.querySelector('#ct-sc-file').addEventListener('change', async e => {
      const f = e.target.files[0];
      if (!f) return;
      if (f.size > 1024 * 1024) { msg.textContent = 'Scripts can be up to 1 MB.'; return; }
      form.content.value = await readText(f);
      if (!form.filename.value) form.filename.value = f.name;
    });
    m.addEventListener('click', async e => {
      const a = e.target.closest('[data-act]');
      if (!a) return;
      const act = a.dataset.act;
      if (act === 'close') closeModal();
      if (act === 'download') saveText(form.filename.value || 'script.txt', form.content.value);
      try {
        if (act === 'restore' && confirm('Restore the original built-in script?')) { delete SCR.overrides[builtIn]; await saveScripts('Original script restored.'); closeModal(); }
        if (act === 'delete' && confirm(`Delete "${script.name}"?`)) { SCR.custom = SCR.custom.filter(s => s.id !== script.id); await saveScripts(`"${script.name}" deleted.`); closeModal(); }
      } catch (err) { msg.textContent = err.message; }
    });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const v = n => (form[n] ? form[n].value.trim() : '');
      const content = form.content.value;
      if (!v('filename') || !SAFE.test(v('filename'))) { msg.textContent = 'Enter a file name (without < > " \' or `).'; return; }
      if (!content.trim()) { msg.textContent = 'The script is empty.'; return; }
      if (!builtIn && (!v('name') || !SAFE.test(v('name')) || !SAFE.test(v('desc')))) { msg.textContent = 'Enter a name; name and description cannot contain < > " \' or `.'; return; }
      if (builtIn) SCR.overrides[builtIn] = { filename: v('filename'), content };
      else {
        const rec = { id: script ? script.id : (v('name').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'script') + '-' + Date.now().toString(36).slice(-4), name: v('name'), desc: v('desc'), filename: v('filename'), command: v('command'), notes: v('notes'), content, platform: cur.platform || '' };
        SCR.custom = script ? SCR.custom.map(s => (s.id === script.id ? rec : s)) : SCR.custom.concat(rec);
      }
      form.querySelector('[type="submit"]').disabled = true;
      try { await saveScripts(builtIn ? `${cur.name} updated.` : isNew ? `"${v('name')}" added.` : `"${v('name')}" saved.`); closeModal(); }
      catch (err) { form.querySelector('[type="submit"]').disabled = false; msg.textContent = err.message; }
    });
  }
  function mountScripts() {
    if (!C() || !C().setScript) return;
    const host = toolbar('view-collector-select', 'ct-scr-controls');
    if (!host) return;
    pageButton(host, 'controls-scr');
    api.getDoc('scripts').then(d => { if (d && d.data) { SCR = d.data; applyScripts(); } renderScrPage(); }).catch(() => renderScrPage());
  }

  // ------------------------------------------------------------------ Controls pages
  function pageButton(host, view) {
    host.innerHTML = `<button type="button" class="btn btn-outline ct-btn">${icon(I.gear)}<span>Controls</span></button>`;
    host.querySelector('button').addEventListener('click', () => navigateTo(view));
  }
  const cbtn = (attrs, ic, text, cls = 'btn-outline') => `<button type="button" class="btn ${cls} kx-ctl-btn" ${attrs}>${icon(ic)}${text}</button>`;
  function renderReqPage() {
    const host = $('ctp-req');
    if (!host || !hasReq) return;
    const names = Object.keys(REQ);
    const total = names.reduce((n, k) => n + REQ[k].length, 0);
    const q = (host.querySelector('.ctp-filter') || {}).value || '';
    host.innerHTML = `<div class="kx-ctl-top ctp-head"><div><h2>Evidence Requirements · Controls</h2><p class="kx-muted">${names.length} systems · ${total} requirements · ${reqCustom ? 'edited catalogue' : 'default catalogue'}</p></div>
      <div class="ctp-actions">${cbtn('data-c="req-add"', I.plus, 'Add system', 'btn-primary')}${cbtn('data-c="req-dl"', I.down, 'Download Excel')}${cbtn('data-c="req-up"', I.up, 'Upload Excel')}${reqCustom ? cbtn('data-c="req-reset"', I.reset, 'Reset to defaults', 'btn-danger') : ''}</div></div>
      <input class="form-input ctp-filter" placeholder="Search systems…" aria-label="Search systems" value="${esc(q)}">
      <div class="kx-ctl-list">${names.map(n => `<article class="premium-card kx-ctl-row ctp-row" data-name="${esc(n.toLowerCase())}"${q && !n.toLowerCase().includes(q.toLowerCase()) ? ' hidden' : ''}>
        <span class="kx-menu-icon kx-tone-case">${icon(I.file)}</span>
        <div class="kx-ctl-info"><strong>${esc(n)}</strong><small>${esc([...new Set(REQ[n].map(r => r.Domain).filter(Boolean))].slice(0, 4).join(' · ') || 'No domains')}</small></div>
        <div class="kx-ctl-meta"><b>${REQ[n].length}</b><span>requirements</span></div>
        <div class="kx-ctl-actions">${cbtn(`data-c="req-edit" data-n="${esc(n)}"`, I.edit, 'Edit')}${cbtn(`data-c="req-del" data-n="${esc(n)}"`, I.trash, 'Delete', 'btn-danger')}</div></article>`).join('')}</div>`;
  }
  function renderScrPage() {
    const host = $('ctp-scr'), c = C();
    if (!host || !c || !c.setScript) return;
    const rows = BUILT.map(([k, label, hint]) => ({ k, label, hint, file: c.fileName(k), built: true, edited: Boolean(SCR.overrides[k]) }))
      .concat(SLOTS.map(([id, label, hint]) => { const s = slotScript(id); return s ? { s, label, hint: hint + (s.desc && s.desc !== hint ? ' · ' + s.desc : ''), file: s.filename } : { slot: id, label, hint, file: 'No script yet' }; }))
      .concat(SCR.custom.filter(s => !s.platform).map(s => ({ s, label: s.name, hint: s.desc, file: s.filename })));
    const ref = r => (r.built ? `data-k="${r.k}"` : `data-id="${esc(r.s.id)}"`);
    host.innerHTML = `<div class="kx-ctl-top ctp-head"><div><h2>ITGC Evidence Extraction Scripts · Controls</h2><p class="kx-muted">${rows.length} platforms and scripts. Built-in scripts can be edited and restored; add a script for any other platform, then edit or delete it.</p></div>
      <div class="ctp-actions">${cbtn('data-c="scr-add"', I.plus, 'Add script', 'btn-primary')}</div></div>
      <div class="kx-ctl-list">${rows.map(r => `<article class="premium-card kx-ctl-row">
        <span class="kx-menu-icon kx-tone-deliverable">${icon(I.file)}</span>
        <div class="kx-ctl-info"><strong>${esc(r.label)}</strong><small>${esc(r.hint || '')}</small></div>
        <div class="kx-ctl-meta ctp-file"><span>${esc(r.file)}</span></div>
        <span class="kx-pill ${r.built ? '' : r.slot ? 'ct-pill-empty' : 'kx-pill-group'}">${r.built ? (r.edited ? 'Built-in · edited' : 'Built-in') : r.slot ? 'No script' : 'Your script'}</span>
        <div class="kx-ctl-actions">${r.slot ? cbtn(`data-c="scr-slot" data-slot="${r.slot}"`, I.plus, 'Add script', 'btn-primary') : cbtn(`data-c="scr-dl" ${ref(r)}`, I.down, 'Download')}${r.slot ? '' : cbtn(`data-c="scr-edit" ${ref(r)}`, I.edit, 'Edit')}
          ${r.slot ? '' : r.built ? (r.edited ? cbtn(`data-c="scr-restore" ${ref(r)}`, I.reset, 'Restore original', 'btn-danger') : '') : cbtn(`data-c="scr-del" ${ref(r)}`, I.trash, 'Delete', 'btn-danger')}</div></article>`).join('')}</div>`;
  }
  document.addEventListener('input', e => {
    if (!e.target.matches('#ctp-req .ctp-filter')) return;
    const q = e.target.value.toLowerCase();
    document.querySelectorAll('#ctp-req .ctp-row').forEach(r => { r.hidden = !r.dataset.name.includes(q); });
  });
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-c]');
    if (!b) return;
    const n = b.dataset.n, k = b.dataset.k, sc = b.dataset.id && SCR.custom.find(x => x.id === b.dataset.id);
    try {
      switch (b.dataset.c) {
        case 'req-add': reqEditor(null); break;
        case 'req-edit': reqEditor(n); break;
        case 'req-dl': downloadCatalogue(); break;
        case 'req-up': uploadCatalogue(); break;
        case 'req-del': {
          if (!confirm(`Delete the system "${n}" and its ${REQ[n].length} requirements?`)) return;
          const next = { ...REQ }; delete next[n];
          await saveReq(next, `"${n}" deleted.`);
          break;
        }
        case 'req-reset':
          if (!confirm('Discard every change to the requirements catalogue and restore the defaults?')) return;
          await api.resetDoc('requirements'); reqCustom = false; applyReq(DEFAULT_REQ); toast('Catalogue restored to defaults.', 'success');
          break;
        case 'scr-add': scriptEditor(null); break;
        case 'scr-slot': scriptEditor(null, null, b.dataset.slot); break;
        case 'scr-edit': if (k) scriptEditor(null, k); else scriptEditor(sc); break;
        case 'scr-dl': if (k) C().download(k, 'sh'); else saveText(sc.filename, sc.content); break;
        case 'scr-restore':
          if (!confirm('Restore the original built-in script?')) return;
          delete SCR.overrides[k]; await saveScripts('Original script restored.');
          break;
        case 'scr-del':
          if (!confirm(`Delete "${sc.name}"?`)) return;
          SCR.custom = SCR.custom.filter(x => x.id !== sc.id); await saveScripts(`"${sc.name}" deleted.`);
          break;
      }
    } catch (err) { toast(err.message, 'error'); }
  });

  // ------------------------------------------------------------------ platform buttons on the scripts page
  function openScriptPanel(s, label) {
    const output = $('view-collector-output');
    if (!output) return;
    output.classList.add('collector-live');
    $('collector-output-title').textContent = label + ' Evidence Collector';
    let panel = $('itcl-script-panel');
    if (!panel) { panel = document.createElement('div'); panel.id = 'itcl-script-panel'; output.appendChild(panel); }
    panel.innerHTML = `<div class="premium-card itcl-script-container"><h3>Download the collection script</h3>
      <p class="itcl-script-detail">${esc(s.desc || label)}</p>
      <div class="itcl-script-actions"><button type="button" class="btn btn-primary" data-sp="main">Download ${esc((s.filename.match(/\.[^.]+$/) || ['file'])[0])}</button><button type="button" class="btn btn-outline" data-sp="txt">Download .txt</button></div>
      ${s.command ? '<p class="form-label">Execution command</p><pre class="itcl-script-command"></pre>' : ''}
      ${s.notes ? `<p class="itcl-script-detail">${esc(s.notes)}</p>` : ''}</div>`;
    if (s.command) panel.querySelector('pre').textContent = s.command;
    panel.querySelector('[data-sp="main"]').addEventListener('click', () => saveText(s.filename, s.content));
    panel.querySelector('[data-sp="txt"]').addEventListener('click', () => saveText(s.filename.replace(/\.[^.]+$/, '') + '.txt', s.content));
    navigateTo('collector-output');
  }
  function hookPlatformButtons() {
    const orig = window.showOsOptions;
    if (typeof orig !== 'function' || orig.itclHooked) return;
    const hooked = function (category) {
      orig(category);
      if (category === 'unix') return;
      document.querySelectorAll('#os-options-grid button').forEach(btn => {
        const label = btn.textContent.trim();
        const slot = SLOTS.find(x => x[3].test(label));
        const s = slot && slotScript(slot[0]);
        if (!s) return;
        btn.onclick = () => openScriptPanel(s, label);
        btn.insertAdjacentHTML('beforeend', '<span class="ct-avail">Script available</span>');
      });
    };
    hooked.itclHooked = true;
    window.showOsOptions = hooked;
  }

  // ------------------------------------------------------------------ IT Controls Hub numbers
  function hubStats() {
    const set = (id, v) => { const el = $(id); if (el) el.textContent = v == null ? '–' : String(v); };
    set('hub-n-sys', hasReq ? Object.keys(REQ).length : null);
    set('hub-n-scr', BUILT.length + SCR.custom.length);
    const items = K.items ? K.items() : [];
    set('hub-n-tcr', items.filter(i => i.kind === 'methodology').length);
  }
  const hub = $('view-collector-hub');
  if (hub) new MutationObserver(() => { if (!hub.classList.contains('hidden')) { hubStats(); if (K.reload) K.reload().then(hubStats); } }).observe(hub, { attributes: true, attributeFilter: ['class'] });

  // ------------------------------------------------------------------ boot
  function boot() {
    mountRequirements();
    mountScripts();
    hookPlatformButtons();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
