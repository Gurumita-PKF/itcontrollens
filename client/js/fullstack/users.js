/* Users & Access (/users): administrators decide which PKF email ID gets which access.
   A list of people, a side panel to add or manage one, and tabs for the contributor rules and the history. */
(function () {
  'use strict';
  const A = window.ITCLAccess, api = window.ITCLApi;
  if (!A || !A.admin || !api) return;
  const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const toast = (m, t) => (window.ITCLToast || alert)(m, t);
  const svg = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const HOURS = [[0, 'Not allowed'], [24, '24 hours'], [48, '48 hours'], [72, '3 days'], [168, '7 days'], [720, '30 days'], [-1, 'No time limit']];
  const hourOptions = v => HOURS.map(([k, l]) => `<option value="${k}"${k === v ? ' selected' : ''}>${l}</option>`).join('');
  const REPO = [['none', 'No access', 'Cannot open the Knowledge Repository or IT Controls Hub.'], ['read', 'Read only', 'View and download everything.'], ['contributor', 'Contributor', 'Also add records, within the contributor rules.']];
  const who = by => { const m = /^(.*) <([^>]+)>$/.exec(by || ''); return m ? m[1] : by || 'Local server'; };
  const when = t => (t ? new Date(t).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' }) : 'Never');
  const nameOf = u => u.name || u.email.split('@')[0].split(/[._-]+/).filter(Boolean).map(s => s[0].toUpperCase() + s.slice(1)).join(' ');
  const initials = u => nameOf(u).split(/\s+/).slice(0, 2).map(s => s[0]).join('').toUpperCase();
  const isAdmin = u => Boolean(u.admin || u.always);
  const isOn = u => Boolean(u.active || u.always);
  const rulesLine = r => [r.editHours === 0 ? 'No editing' : 'Edit ' + (r.editHours < 0 ? 'any time' : 'for ' + HOURS.find(h => h[0] === r.editHours)[1]), r.deleteOwn && r.editHours !== 0 ? 'can delete own' : 'no deleting'].join(' · ');

  const FILTERS = [
    ['all', 'All', () => true], ['admin', 'Admins', isAdmin], ['contributor', 'Contributors', u => !isAdmin(u) && u.repository === 'contributor'],
    ['read', 'Read only', u => !isAdmin(u) && u.repository === 'read'], ['engine', 'Engine', u => !isAdmin(u) && u.engine], ['off', 'Turned off', u => !isOn(u)],
  ];
  const TABS = [['people', 'People'], ['rules', 'Contributor rules'], ['history', 'History']];

  const view = document.createElement('section');
  view.id = 'view-users';
  view.className = 'view-section hidden us';
  view.innerHTML = `
    <button type="button" class="btn btn-outline us-back" id="us-back">&larr; Back to Home</button>
    <header class="us-head">
      <div><h2>Users &amp; Access</h2><p>Choose who can open IT ControlLens and what they can do. Changes apply immediately.</p></div>
      <button type="button" class="btn btn-primary" id="us-new">${svg('<path d="M12 5v14M5 12h14"/>')}Add people</button>
    </header>
    <p class="us-note hidden" id="us-note"></p>
    <div class="us-tabs" role="tablist" aria-label="Users and access">${TABS.map(([k, l], i) => `<button type="button" role="tab" id="us-tab-${k}" data-tab="${k}" aria-controls="us-p-${k}" aria-selected="${!i}"${i ? ' tabindex="-1"' : ''}>${l}</button>`).join('')}</div>

    <div role="tabpanel" id="us-p-people" aria-labelledby="us-tab-people">
      <div class="us-tools">
        <div class="us-chips" id="us-chips" role="group" aria-label="Filter people"></div>
        <label class="us-search">${svg('<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>')}<input type="search" id="us-q" placeholder="Search name or email" aria-label="Search people"></label>
      </div>
      <div class="premium-card us-card"><div class="us-cols" aria-hidden="true"><span>Person</span><span>Access</span><span>Last sign-in</span><span></span></div><ul class="us-list" id="us-list"></ul></div>
    </div>

    <div role="tabpanel" id="us-p-rules" aria-labelledby="us-tab-rules" hidden>
      <div class="premium-card us-rules" id="us-rules">
        <h3>Rules for all contributors</h3>
        <p>These also apply to records already added. To treat one person differently, open that person and choose <b>Own rules</b>.</p>
        <div id="us-rules-fields"></div>
      </div>
      <div class="us-fixed">${svg('<path d="M12 3l7 3v5.500c0 4.500-3 8-7 9.500-4-1.500-7-5-7-9.500V6z"/>')}<p><b>Always the same:</b> contributors never edit or delete other people's records, and never see the Controls menus.</p></div>
    </div>

    <div role="tabpanel" id="us-p-history" aria-labelledby="us-tab-history" hidden><div class="premium-card us-card" id="us-log"></div></div>

    <dialog class="us-panel" id="us-panel" aria-labelledby="us-panel-title"></dialog>`;
  document.getElementById('app-root').appendChild(view);
  const $ = id => document.getElementById(id);
  const panel = $('us-panel');
  let people = [], rules = null, domains = [], filter = 'all', tab = 'people', current = ''; // current: email open in the panel, '' when adding

  // ------------------------------------------------------------------ shared pieces
  const sw = (key, title, text, on, off) => `<label class="us-line"><span><b>${title}</b><small>${text}</small></span><span class="us-switch"><input type="checkbox" role="switch" data-key="${key}"${on ? ' checked' : ''}${off ? ' disabled' : ''}><i></i></span></label>`;
  const repoCards = (value, off) => `<div class="us-choices" role="radiogroup" aria-label="Repository access">${REPO.map(([k, l, t]) => `<label class="us-choice"><input type="radio" name="us-repo" data-key="repository" value="${k}"${k === value ? ' checked' : ''}${off ? ' disabled' : ''}><span><b>${l}</b><small>${t}</small></span></label>`).join('')}</div>`;
  const ruleFields = r => `<label class="us-line"><span><b>Edit their own records</b><small>Counted from when the record was added.</small></span><select class="form-input" data-rule="editHours">${hourOptions(r.editHours)}</select></label>
    <label class="us-line"><span><b>Delete their own records</b><small>${r.editHours === 0 ? 'Needs editing to be allowed.' : 'Within the same time as editing.'}</small></span><span class="us-switch"><input type="checkbox" role="switch" data-rule="deleteOwn"${r.deleteOwn && r.editHours !== 0 ? ' checked' : ''}${r.editHours === 0 ? ' disabled' : ''}><i></i></span></label>`;
  const readRules = root => {
    const el = k => root.querySelector(`[data-rule="${k}"]`), editHours = Number(el('editHours').value);
    return { editHours, deleteOwn: editHours !== 0 && el('deleteOwn').checked };
  };

  // ------------------------------------------------------------------ list
  function badges(u) {
    if (isAdmin(u)) return '<span class="us-badge us-b-admin">Administrator</span>';
    const out = [];
    if (u.repository === 'contributor') out.push(`<span class="us-badge us-b-main">Contributor</span>${u.rules ? '<span class="us-badge">Own rules</span>' : ''}`);
    if (u.repository === 'read') out.push('<span class="us-badge">Read only</span>');
    if (u.engine) out.push('<span class="us-badge us-b-engine">Assessment Engine</span>');
    return out.join('') || '<span class="us-none-yet">No access</span>';
  }
  function draw() {
    $('us-chips').innerHTML = FILTERS.map(([k, l, f]) => `<button type="button" data-filter="${k}" aria-pressed="${filter === k}">${l}<em>${people.filter(f).length}</em></button>`).join('');
    const q = $('us-q').value.trim().toLowerCase();
    const list = people.filter(FILTERS.find(f => f[0] === filter)[2]).filter(u => !q || u.email.includes(q) || nameOf(u).toLowerCase().includes(q));
    $('us-list').innerHTML = list.map(u => `<li><button type="button" class="us-row${isOn(u) ? '' : ' us-off'}" data-email="${esc(u.email)}">
        <span class="us-who"><span class="us-avatar" aria-hidden="true">${esc(initials(u))}</span><span class="us-id"><b>${esc(nameOf(u))}${u.email === A.email ? ' <em>You</em>' : ''}</b><small>${esc(u.email)}</small></span></span>
        <span class="us-badges">${isOn(u) ? '' : '<span class="us-badge us-b-off">Turned off</span>'}${badges(u)}</span>
        <span class="us-when"><i>Last sign-in: </i>${esc(when(u.lastSignIn))}</span>
        <span class="us-manage">Manage</span></button></li>`).join('')
      || `<li class="us-empty">${people.length ? '<b>No one matches</b><p>Try another filter or search.</p>' : '<b>No one has been added yet</b><p>Add the PKF email IDs of the people who should use IT ControlLens.</p><button type="button" class="btn btn-primary" data-new-person>Add people</button>'}</li>`;
  }
  function drawRules() { if (rules) $('us-rules-fields').innerHTML = ruleFields(rules); }

  // ------------------------------------------------------------------ side panel
  const head = (title, sub, avatar) => `<header>${avatar || ''}<div class="us-id"><h3 id="us-panel-title">${esc(title)}</h3>${sub ? `<small>${esc(sub)}</small>` : ''}</div><button type="button" class="us-x" data-close aria-label="Close">&times;</button></header>`;
  function drawPerson() {
    const u = people.find(x => x.email === current);
    if (!u) { panel.close(); return; }
    const admin = isAdmin(u), fixed = u.email === A.email || u.always;
    const r = u.rules || rules, contributor = !admin && u.repository === 'contributor';
    const top = panel.querySelector('.us-body') ? panel.querySelector('.us-body').scrollTop : 0;
    panel.innerHTML = head(nameOf(u), u.email, `<span class="us-avatar us-avatar-l" aria-hidden="true">${esc(initials(u))}</span>`) + `
      <div class="us-body">
        <label class="us-f"><span>Name</span><input class="form-input" data-key="name" value="${esc(u.name)}" placeholder="${esc(nameOf(u))}" maxlength="120" autocomplete="off"></label>
        <section><h4>Repository</h4>${admin ? '<p class="us-hint">Administrators have all access.</p>' : ''}${repoCards(admin ? '' : u.repository, admin)}</section>
        ${contributor ? `<section><h4>Contributor rules</h4>
          <div class="us-seg" role="radiogroup" aria-label="Contributor rules"><label><input type="radio" name="us-own" value="common"${u.rules ? '' : ' checked'}><span>Common rules</span></label><label><input type="radio" name="us-own" value="own"${u.rules ? ' checked' : ''}><span>Own rules</span></label></div>
          ${u.rules ? `<div class="us-lines" id="us-own">${ruleFields(r)}</div>` : `<p class="us-hint">${esc(rulesLine(rules))}</p>`}</section>` : ''}
        <section><h4>Other access</h4><div class="us-lines">
          ${sw('engine', 'Assessment Engine', 'Runs assessments and sees only their own.', u.engine || admin, admin)}
          ${sw('admin', 'Administrator', u.always ? 'Always an administrator (server setting).' : fixed ? 'Ask another administrator to change this.' : 'All access, including this page.', admin, fixed)}
          ${sw('active', 'Can sign in', fixed ? 'You cannot turn off this account.' : 'Turn off to block this person without removing them.', isOn(u), fixed)}</div></section>
        <p class="us-hint">Added ${esc(when(u.createdAt))} by ${esc(who(u.createdBy))}<br>Last sign-in: ${esc(when(u.lastSignIn))}</p>
      </div>
      <footer>${fixed ? '' : '<button type="button" class="btn us-remove" data-remove>Remove</button>'}<span class="us-status" id="us-status" role="status"></span><button type="button" class="btn btn-primary" data-close>Done</button></footer>`;
    panel.querySelector('.us-body').scrollTop = top;
  }
  function openPerson(email) { current = email; panel.innerHTML = ''; drawPerson(); if (!panel.open) panel.showModal(); }
  function openAdd() {
    current = '';
    panel.innerHTML = head('Add people', '') + `
      <div class="us-body">
        <label class="us-f"><span>PKF email IDs</span><textarea class="form-input" id="us-emails" rows="4" spellcheck="false" autocapitalize="none" placeholder="name@pkfindia.in" autofocus></textarea><small>One or many, separated by a new line, comma or space. Allowed: ${esc(domains.map(d => '@' + d).join(', '))}.</small></label>
        <section><h4>Repository</h4>${repoCards('read')}</section>
        <section><h4>Other access</h4><div class="us-lines">${sw('engine', 'Assessment Engine', 'Runs assessments and sees only their own.', false)}${sw('admin', 'Administrator', 'All access, including this page.', false)}</div></section>
        <p class="us-msg" id="us-msg" role="alert"></p>
      </div>
      <footer><span class="us-status"></span><button type="button" class="btn btn-outline" data-close>Cancel</button><button type="button" class="btn btn-primary" id="us-go">Add</button></footer>`;
    if (!panel.open) panel.showModal();
    $('us-emails').focus();
  }
  const status = (t, bad) => { const s = $('us-status'); if (s) { s.textContent = t; s.classList.toggle('us-bad', Boolean(bad)); } };

  /** Saves one change, then redraws the panel keeping the keyboard focus on the control that was used. */
  async function save(patch, focus) {
    const email = current;
    status('Saving…');
    let msg = 'Saved', bad = false;
    try {
      const saved = await api.updateUser(email, patch);
      people = people.map(u => (u.email === email ? { ...u, ...saved } : u));
    } catch (err) { msg = err.message; bad = true; }
    draw();
    if (current !== email || !panel.open) { if (bad) toast(msg, 'error'); return; }
    drawPerson();
    status(msg, bad);
    const el = focus && panel.querySelector(focus);
    if (el) el.focus();
  }
  async function addPeople() {
    const emails = $('us-emails').value.split(/[\s,;]+/).map(x => x.replace(/^<|>$/g, '')).filter(Boolean);
    const msg = t => { $('us-msg').textContent = t; $('us-msg').scrollIntoView({ block: 'nearest' }); };
    if (!emails.length) { msg('Enter at least one email ID.'); $('us-emails').focus(); return; }
    const on = k => panel.querySelector(`[data-key="${k}"]`).checked;
    const repository = panel.querySelector('[name="us-repo"]:checked').value, admin = on('admin');
    if (admin && !confirm(`Give full administrator access to ${emails.length === 1 ? emails[0] : emails.length + ' people'}?`)) return;
    $('us-go').disabled = true;
    try {
      const r = await api.addUsers({ emails, repository, engine: on('engine'), admin });
      await load();
      const done = r.added.length ? `${r.added.length} ${r.added.length === 1 ? 'person' : 'people'} added.` : '';
      const left = [r.existing.length ? `Already on the list: ${r.existing.join(', ')}.` : '', r.invalid.length ? `Not a PKF email ID: ${r.invalid.join(', ')}.` : ''].filter(Boolean).join(' ');
      if (!left) { panel.close(); toast(done, 'success'); return; }
      $('us-emails').value = r.invalid.join('\n');
      msg([done, left].filter(Boolean).join(' '));
    } catch (err) { msg(err.message); }
    $('us-go').disabled = false;
  }

  panel.addEventListener('click', async e => {
    if (e.target === panel || e.target.closest('[data-close]')) { panel.close(); return; } // the backdrop counts as the dialog itself
    if (e.target.closest('#us-go')) { addPeople(); return; }
    if (e.target.closest('[data-remove]')) {
      if (!confirm(`Remove ${current}? They lose access immediately. Records they added stay.`)) return;
      try { await api.removeUser(current); panel.close(); toast('Removed: ' + current, 'success'); load(); } catch (err) { status(err.message, true); }
    }
  });
  panel.addEventListener('change', e => {
    const el = e.target;
    if (!current) { // adding: administrators get everything, so the other choices do not matter
      if (el.dataset.key === 'admin') panel.querySelectorAll('[data-key="repository"], [data-key="engine"]').forEach(x => { x.disabled = el.checked; });
      return;
    }
    if (el.name === 'us-own') { save({ rules: el.value === 'own' ? { ...rules } : null }, `[name="us-own"][value="${el.value}"]`); return; }
    if (el.dataset.rule) { save({ rules: readRules($('us-own')) }, `[data-rule="${el.dataset.rule}"]`); return; }
    const key = el.dataset.key;
    if (!key) return;
    if (key === 'admin' && el.checked && !confirm(`Give full administrator access to ${current}?`)) { el.checked = false; return; }
    save({ [key]: el.type === 'checkbox' ? el.checked : el.value }, key === 'repository' ? `[data-key="repository"][value="${el.value}"]` : key === 'name' ? '' : `[data-key="${key}"]`);
  });

  // ------------------------------------------------------------------ loading, tabs
  async function load() {
    try {
      const r = await api.listUsers();
      people = r.users; rules = r.rules; domains = r.allowedDomains;
      const note = { 'admin-only': 'The common password is not set, so people listed here cannot sign in yet.', open: 'Sign-in is off on this server, so everyone has full access.' }[r.signIn];
      $('us-note').textContent = note || '';
      $('us-note').classList.toggle('hidden', !note);
      draw(); drawRules();
    } catch (e) { $('us-list').innerHTML = `<li class="us-empty"><b>Could not load the list</b><p>${esc(e.message)}</p></li>`; }
    if (tab === 'history') loadHistory();
  }
  async function loadHistory() {
    try {
      const rows = await api.accessHistory();
      $('us-log').innerHTML = rows.length ? '<ol class="us-log">' + rows.map(h => `<li><div><b>${esc(h.email)}</b><span>${esc(h.change)}</span></div><small>${esc(when(h.at))} · by ${esc(who(h.by))}</small></li>`).join('') + '</ol>' : '<div class="us-empty"><b>No changes yet</b><p>Every change to access is recorded here.</p></div>';
    } catch (e) { $('us-log').innerHTML = `<div class="us-empty"><p>${esc(e.message)}</p></div>`; }
  }
  function showTab(k) {
    tab = k;
    TABS.forEach(([t]) => { const b = $('us-tab-' + t), on = t === k; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; $('us-p-' + t).hidden = !on; });
    if (k === 'history') loadHistory();
  }

  $('us-back').addEventListener('click', () => window.navigateTo('landing'));
  $('us-new').addEventListener('click', openAdd);
  $('us-q').addEventListener('input', draw);
  view.querySelector('.us-tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) showTab(b.dataset.tab); });
  view.querySelector('.us-tabs').addEventListener('keydown', e => {
    const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!d) return;
    const k = TABS[(TABS.findIndex(t => t[0] === tab) + d + TABS.length) % TABS.length][0];
    showTab(k); $('us-tab-' + k).focus();
  });
  $('us-chips').addEventListener('click', e => { const b = e.target.closest('[data-filter]'); if (b) { filter = b.dataset.filter; draw(); $('us-chips').querySelector(`[data-filter="${filter}"]`).focus(); } });
  $('us-list').addEventListener('click', e => { if (e.target.closest('[data-new-person]')) { openAdd(); return; } const b = e.target.closest('[data-email]'); if (b) openPerson(b.dataset.email); });
  $('us-rules').addEventListener('change', async () => {
    try { rules = await api.saveContributorRules(readRules($('us-rules'))); toast('Contributor rules saved.', 'success'); } catch (err) { toast(err.message, 'error'); }
    drawRules();
  });

  new MutationObserver(() => { if (!view.classList.contains('hidden')) load(); }).observe(view, { attributes: true, attributeFilter: ['class'] });
})();
