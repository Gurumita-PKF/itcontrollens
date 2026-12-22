/*
 * IT ControlLens - server persistence layer.
 * Adds Save / Load / Delete of assessments and server-synced preferences on top of the
 * unchanged browser audit engines. It only reads and writes engine state through the same
 * globals and UI events the original single-file app uses (State, Lens, Win, openWorkspace, ...).
 *
 * Stored evidence is the post-upload, already-redacted evidence blocks (State.files), never the
 * raw uploaded files, so secrets the engines redact never reach the server.
 */
(function () {
  'use strict';
  const api = window.ITCLApi;
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const PLATFORM_LABELS = {
    unix: 'Unix / Linux', 'windows:server': 'Windows Server', 'windows:domain': 'Active Directory',
    'db:mssql': 'MS SQL Server', 'db:oracle': 'Oracle DB', 'db:hana': 'SAP HANA DB',
    'sap:abap': 'SAP ABAP', 'sap:java': 'SAP AS Java',
  };

  /** The assessment currently open in the workspace, if it came from (or was saved to) the server. */
  let current = null; // { id, name, platform }

  // ---------- Engine state <-> payload ----------
  function lens() { return (window.ITControlLens && window.ITControlLens.Lens) || (typeof Lens !== 'undefined' ? Lens : null); }

  function currentPlatform() {
    const L = window.ITControlLens || {};
    if (L.SAP && L.SAP.SAP && L.SAP.SAP.active) return 'sap:' + L.SAP.SAP.engine;
    if (L.Database && L.Database.DB && L.Database.DB.active) return 'db:' + L.Database.DB.engine;
    if (typeof Win !== 'undefined' && Win.selected) return 'windows:' + Win.scope;
    return 'unix';
  }

  function plain(obj) { return JSON.parse(JSON.stringify(obj || {}, (_k, v) => (v instanceof Set ? [...v] : v))); }

  function snapshot() {
    const l = lens();
    const results = (l && l.results) || [];
    const stats = results.reduce((acc, r) => { const k = String(r.status || 'NT'); acc[k] = (acc[k] || 0) + 1; return acc; }, {});
    const platform = currentPlatform();
    return {
      name: $('server-name').value.trim(),
      platform,
      evidence: State.files.map(f => ({
        name: f.name, content: f.content, origin: f.origin || '', host: f.host || '',
        command: f.command || '', manualOverride: f.manualOverride || '',
      })),
      policy: plain(platform === 'unix' ? State.policy : platform.startsWith('windows') ? State.windowsPolicy : {}),
      remarks: plain(l && l.remarks),
      na: plain(l && l.na),
      os: plain(State.os),
      stats: results.length ? stats : null,
      results: plain(results), // functions on rule objects are dropped by JSON serialisation
    };
  }

  function openPlatform(platform) {
    const [kind, engine] = platform.split(':');
    if (kind === 'unix') openWorkspace();
    else if (kind === 'windows') {
      openWindowsWorkspace();
      const sel = $('windows-scope');
      if (sel.value !== engine) { sel.value = engine; sel.dispatchEvent(new Event('change')); }
    } else {
      const btn = document.querySelector(kind === 'db' ? `[data-db-engine="${engine}"]` : `[data-sap-engine="${engine}"]`);
      if (!btn) throw new Error('This build has no ' + platform + ' engine.');
      btn.click();
    }
    return kind;
  }

  function restore(a) {
    const kind = openPlatform(a.platform);
    State.files = (a.evidence || []).map(f => ({
      ...f, manualOverride: f.manualOverride || null, type: '', status: 'Unprocessed', segmented: true,
    }));
    const nameInput = $('server-name');
    nameInput.value = a.name;
    nameInput.dispatchEvent(new Event('input', { bubbles: true }));

    const l = lens();
    if (l) {
      l.remarks = Object.assign(Object.create(null), a.remarks || {});
      l.na = Object.assign(Object.create(null), a.na || {});
    }
    if (kind === 'unix' && a.policy && Object.keys(a.policy).length) {
      State.policy = { ...State.policy, ...a.policy };
      for (const [k, v] of Object.entries(State.policy)) { const el = $('pol_' + k); if (el) el.value = v; }
    } else if (kind === 'windows' && a.policy && Object.keys(a.policy).length) {
      State.windowsPolicy = { ...State.windowsPolicy, ...a.policy };
    }

    if (kind === 'db') window.ITControlLens.Database.parseEvidence();
    else if (kind === 'sap') window.ITControlLens.SAP.parseEvidence();
    else refreshEvidence();
    invalidate();
    if (typeof UI !== 'undefined' && UI.renderFileTable) UI.renderFileTable();

    current = { id: a.id, name: a.name, platform: a.platform };
    switchTab('tab-upload');
    notify(`Loaded "${a.name}" from the server: ${State.files.length} evidence block(s). Run analysis to regenerate results.`);
  }

  // ---------- Modal UI ----------
  const modal = document.createElement('div');
  modal.id = 'fs-modal';
  modal.className = 'fs-modal hidden';
  modal.setAttribute('role', 'dialog');
  modal.setAttribute('aria-modal', 'true');
  modal.innerHTML = '<div class="fs-modal-card premium-card"><div class="fs-modal-head"><h2 id="fs-modal-title" style="margin:0"></h2><button type="button" class="btn btn-outline fs-close" aria-label="Close">&times;</button></div><div id="fs-modal-body"></div></div>';
  document.body.appendChild(modal);
  const close = () => modal.classList.add('hidden');
  modal.addEventListener('click', e => { if (e.target === modal || e.target.closest('.fs-close')) close(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });

  function show(title, html) {
    $('fs-modal-title').textContent = title;
    $('fs-modal-body').innerHTML = html;
    modal.classList.remove('hidden');
  }

  function fmtStats(s) {
    if (!s) return '<span class="fs-muted">Not analysed</span>';
    return ['PASS', 'FAIL', 'REVIEW', 'NT', 'N/A'].filter(k => s[k]).map(k => `<span class="fs-chip fs-${k.replace('/', '').toLowerCase()}">${k} ${s[k]}</span>`).join(' ') || '<span class="fs-muted">—</span>';
  }

  async function openSaved() {
    show('Saved Assessments', '<div class="flex gap-4 mb-4"><input id="fs-search" type="search" class="form-input" placeholder="Search by name or notes"><select id="fs-filter" class="form-input" style="max-width:220px"><option value="">All platforms</option><option value="unix">Unix / Linux</option><option value="windows">Windows / AD</option><option value="db">Databases</option><option value="sap">SAP</option></select></div><div id="fs-list" class="fs-list" aria-busy="true"><div class="ux-skel" style="height:44px"></div><div class="ux-skel" style="height:44px"></div><div class="ux-skel" style="height:44px"></div></div>');
    const load = async () => {
      const list = $('fs-list');
      try {
        const rows = await api.listAssessments({ q: $('fs-search').value, platform: $('fs-filter').value });
        list.innerHTML = rows.length ? '<table class="fs-table"><thead><tr><th>Name</th><th>Platform</th><th>Evidence</th><th>Results</th><th>Updated</th><th></th></tr></thead><tbody>' + rows.map(r =>
          `<tr><td><strong>${esc(r.name)}</strong>${r.notes ? `<p class="fs-muted">${esc(r.notes)}</p>` : ''}</td><td>${esc(PLATFORM_LABELS[r.platform] || r.platform)}</td><td>${r.evidenceCount} block(s)<p class="fs-muted">${(r.evidenceBytes / 1024).toFixed(1)} KB</p></td><td>${fmtStats(r.stats)}</td><td>${esc(new Date(r.updatedAt).toLocaleString())}${r.updatedBy ? `<p class="fs-muted">by ${esc(String(r.updatedBy).split(' <')[0])}</p>` : ''}</td><td class="fs-actions"><button class="btn btn-primary" data-load="${esc(r.id)}">Open</button><button class="btn btn-danger" data-del="${esc(r.id)}" data-name="${esc(r.name)}">Delete</button></td></tr>`
        ).join('') + '</tbody></table>' : ($('fs-search').value || $('fs-filter').value
          ? '<div class="ux-empty"><div class="ux-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg></div><h3>No matches</h3><p>No saved assessment matches this search or platform filter.</p></div>'
          : '<div class="ux-empty"><div class="ux-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7a2 2 0 012-2h4l2 2h6a2 2 0 012 2v8a2 2 0 01-2 2H6a2 2 0 01-2-2z"/></svg></div><h3>No saved assessments yet</h3><p>Run an assessment, then use <strong>Save Assessment</strong> in the workspace bar or the Export Reports tab. Saved work appears here and on the home page.</p></div>');
      } catch (e) {
        list.innerHTML = e.unavailable
          ? `<div class="ux-empty"><h3>Saved assessments are coming soon</h3><p>${esc(e.message)}</p></div>`
          : e.authRequired
          ? '<div class="ux-empty"><div class="ux-empty-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 018 0v3"/></svg></div><h3>Your sign-in has expired</h3><p>Sign in again in a new tab; your current work stays open here.</p><button type="button" class="btn btn-primary" id="fs-signin">Sign in again</button></div>'
          : `<p class="fs-error">${esc(e.message)}</p>`;
        const b = $('fs-signin'); if (b) b.addEventListener('click', () => api.auth.signInAgain());
      }
    };
    let t;
    $('fs-search').addEventListener('input', () => { clearTimeout(t); t = setTimeout(load, 250); });
    $('fs-filter').addEventListener('change', load);
    $('fs-list').addEventListener('click', async e => {
      const open = e.target.closest('[data-load]'); const del = e.target.closest('[data-del]');
      try {
        if (open) {
          if (State.files.length && !confirm('Replace the evidence currently in the workspace with the saved assessment?')) return;
          open.disabled = true;
          restore(await api.getAssessment(open.dataset.load));
          close();
        } else if (del) {
          if (!confirm(`Permanently delete "${del.dataset.name}" from the server?`)) return;
          await api.deleteAssessment(del.dataset.del);
          if (current && current.id === del.dataset.del) current = null;
          load();
        }
      } catch (err) { alert(err.message); if (open) open.disabled = false; }
    });
    load();
  }

  async function openSave() {
    const cfg = api.config ? await api.config() : { savingEnabled: true };
    if (cfg.savingEnabled === false) {
      (window.ITCLToast || alert)('Saving is not available yet. It will be switched on together with Microsoft sign-in. Use Export Reports to download results.', 'info');
      return;
    }
    const data = snapshot();
    if (!data.name) { alert('Enter the server / system name in the Upload Evidence tab before saving.'); return; }
    if (!data.evidence.length) { alert('Upload evidence before saving an assessment.'); return; }
    const canUpdate = current && current.platform === data.platform;
    show('Save Assessment to Server',
      `<div class="form-group"><label class="form-label" for="fs-name">Name</label><input id="fs-name" class="form-input" maxlength="255" value="${esc(data.name)}"></div>
       <div class="form-group mt-4"><label class="form-label" for="fs-notes">Notes (optional)</label><textarea id="fs-notes" class="form-input" rows="3" maxlength="10000" placeholder="Engagement, period, reviewer…"></textarea></div>
       <p class="mt-4 fs-muted">${esc(PLATFORM_LABELS[data.platform])} · ${data.evidence.length} redacted evidence block(s) · ${data.stats ? Object.values(data.stats).reduce((a, b) => a + b, 0) + ' control result(s)' : 'not yet analysed'} · auditor comments included.</p>
       <div class="flex gap-4 mt-4">${canUpdate ? `<button id="fs-do-update" class="btn btn-primary" type="button">Update “${esc(current.name)}”</button><button id="fs-do-create" class="btn btn-outline" type="button">Save as New</button>` : '<button id="fs-do-create" class="btn btn-primary" type="button">Save</button>'}</div>
       <p id="fs-save-msg" class="mt-4"></p>`);
    const go = async mode => {
      const msg = $('fs-save-msg');
      const payload = { ...data, name: $('fs-name').value.trim() || data.name, notes: $('fs-notes').value };
      msg.textContent = 'Saving…'; msg.className = 'mt-4';
      try {
        const saved = mode === 'update' ? await api.updateAssessment(current.id, payload) : await api.createAssessment(payload);
        current = { id: saved.id, name: saved.name, platform: saved.platform };
        msg.textContent = 'Saved.'; msg.className = 'mt-4 fs-ok';
        setTimeout(close, 700);
      } catch (e) { msg.textContent = e.message; msg.className = 'mt-4 fs-error'; }
    };
    $('fs-do-create').addEventListener('click', () => go('create'));
    if (canUpdate) $('fs-do-update').addEventListener('click', () => go('update'));
  }

  $('fs-open-saved').addEventListener('click', openSaved);
  $('fs-save-assessment').addEventListener('click', openSave);

  // Theme is a per-device choice: light by default, dark only if this browser picked it
  // (stored in localStorage by the theme toggle). No server round-trip, so the page never flips on load.

  window.ITCLPersistence = { snapshot, restore, openSaved, openSave, currentPlatform, PLATFORM_LABELS, get current() { return current; } };
})();
