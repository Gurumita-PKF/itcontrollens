/*
 * IT ControlLens - UX enhancements (presentation only).
 *  1. Dashboard charts (donut + per-domain bars)
 *  2. Toast notifications (replaces the inline banner and alert())
 *  3. Workspace bar: platform, evidence, analysis status, Run / Save actions
 *  4. Sidebar progress steps
 *  5. Recent assessments on the landing page
 * Reads engine state only through the same globals the UI already uses
 * (State, Lens, runAnalysisEngine, switchTab); never changes audit logic.
 */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const P = () => window.ITCLPersistence;
  const lens = () => (typeof Lens !== 'undefined' ? Lens : (window.ITControlLens || {}).Lens);
  const results = () => { const l = lens(); return (l && l.results) || []; };
  const files = () => (typeof State !== 'undefined' && State.files) || [];
  const STATUSES = [
    { key: 'PASS', label: 'Pass', cls: 'pass' },
    { key: 'FAIL', label: 'Fail', cls: 'fail' },
    { key: 'REVIEW', label: 'Review', cls: 'review' },
    { key: 'NT', label: 'Not tested', cls: 'nt' },
    { key: 'N/A', label: 'N/A', cls: 'na' },
  ];
  const ICON = {
    success: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    error: '<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5v.01"/>',
    warning: '<path d="M12 3.5l9.5 17h-19z"/><path d="M12 10v4.5M12 17.5v.01"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>',
  };
  const svgIcon = (paths, cls = '') => `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;

  function relTime(iso) {
    const d = (Date.now() - new Date(iso).getTime()) / 1000;
    if (d < 60) return 'just now';
    if (d < 3600) return Math.floor(d / 60) + ' min ago';
    if (d < 86400) return Math.floor(d / 3600) + ' h ago';
    if (d < 86400 * 7) return Math.floor(d / 86400) + ' d ago';
    return new Date(iso).toLocaleDateString();
  }

  // =====================================================================
  // 2. Toasts
  // =====================================================================
  const toastHost = document.createElement('div');
  toastHost.id = 'ux-toasts';
  toastHost.setAttribute('role', 'region');
  toastHost.setAttribute('aria-label', 'Notifications');
  document.body.appendChild(toastHost);

  function classify(msg) {
    const m = String(msg);
    if (/error|exceed|not accepted|unsupported|invalid|cannot|could not|binary|maximum|only .*accept|accept.* only|enter (a |the )?(valid|server|domain|database|instance|system|name)|required|unauthori[sz]ed|not found/i.test(m)) return 'error';
    if (/duplicate|skipped|warning|withheld|excluded|conflict|before (exporting|saving)|run analysis before|need(s)? (refresh|re-?run)/i.test(m)) return 'warning';
    if (/complete|loaded|saved|imported|restored|applied|deleted|exported|success/i.test(m)) return 'success';
    return 'info';
  }
  let lastToast = { msg: '', at: 0 };
  function toast(msg, type, opts = {}) {
    msg = String(msg || '').trim();
    if (!msg) return;
    if (msg === lastToast.msg && Date.now() - lastToast.at < 400) return;
    lastToast = { msg, at: Date.now() };
    type = type || classify(msg);
    const el = document.createElement('div');
    el.className = 'ux-toast ux-toast-' + type;
    el.setAttribute('role', type === 'error' ? 'alert' : 'status');
    el.innerHTML = `<span class="ux-toast-icon">${svgIcon(ICON[type])}</span><div class="ux-toast-body">${esc(msg).replace(/ \| /g, '<br>')}</div><button type="button" class="ux-toast-close" aria-label="Dismiss">&times;</button><span class="ux-toast-timer"></span>`;
    const remove = () => { el.classList.add('ux-out'); setTimeout(() => el.remove(), 220); };
    el.querySelector('.ux-toast-close').addEventListener('click', remove);
    toastHost.appendChild(el);
    while (toastHost.children.length > 4) toastHost.firstElementChild.remove();
    const ms = opts.timeout ?? (type === 'error' ? 9000 : type === 'warning' ? 7000 : 4500);
    if (ms > 0) {
      el.querySelector('.ux-toast-timer').style.animationDuration = ms + 'ms';
      let t = setTimeout(remove, ms);
      el.addEventListener('mouseenter', () => { clearTimeout(t); el.classList.add('ux-paused'); });
      el.addEventListener('mouseleave', () => { el.classList.remove('ux-paused'); t = setTimeout(remove, 2500); });
    }
  }
  window.ITCLToast = toast;

  // Mirror engine notifications (notify() writes to #upload-toast-msg) into toasts.
  const toastMsg = $('upload-toast-msg');
  if (toastMsg) {
    new MutationObserver(() => toast(toastMsg.textContent)).observe(toastMsg, { childList: true, characterData: true, subtree: true });
  }
  // Non-blocking replacement for alert(); confirm() stays native because callers depend on its answer.
  window.alert = msg => toast(msg);

  // =====================================================================
  // 1. Dashboard charts
  // =====================================================================
  function countsOf(rows) {
    const c = { PASS: 0, FAIL: 0, REVIEW: 0, NT: 0, 'N/A': 0 };
    rows.forEach(r => { if (r.status in c) c[r.status]++; });
    return c;
  }

  function donutSVG(c) {
    const total = Object.values(c).reduce((a, b) => a + b, 0);
    const R = 54, C = 2 * Math.PI * R;
    let offset = 0;
    const segs = total ? STATUSES.filter(s => c[s.key]).map(s => {
      const len = (c[s.key] / total) * C;
      const gap = Object.values(c).filter(Boolean).length > 1 ? 2 : 0;
      const seg = `<circle class="ux-donut-seg ux-c-${s.cls}" r="${R}" cx="70" cy="70" stroke-dasharray="${Math.max(len - gap, 0.01)} ${C}" stroke-dashoffset="${-offset}"><title>${s.label}: ${c[s.key]}</title></circle>`;
      offset += len;
      return seg;
    }).join('') : '';
    const applicable = total - c['N/A'];
    const assessed = c.PASS + c.FAIL + c.REVIEW;
    const pct = applicable ? Math.round((c.PASS / Math.max(assessed, 1)) * 100) : 0;
    return `<svg viewBox="0 0 140 140" class="ux-donut" role="img" aria-label="${STATUSES.map(s => s.label + ' ' + c[s.key]).join(', ')}">
      <circle class="ux-donut-track" r="${R}" cx="70" cy="70"/>${segs}
      <text x="70" y="66" class="ux-donut-big">${assessed ? pct + '%' : '—'}</text>
      <text x="70" y="86" class="ux-donut-small">pass rate</text></svg>`;
  }

  function renderCharts() {
    const host = $('ux-charts');
    if (!host) return;
    const l = lens();
    const rows = results();
    if (!rows.length || (l && l.dirty)) {
      host.innerHTML = `<div class="ux-empty ux-empty-inline"><div class="ux-empty-icon">${svgIcon('<path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/>')}</div><h3>${rows.length ? 'Results need refreshing' : 'No results yet'}</h3><p>${rows.length ? 'Evidence or policy changed since the last run.' : 'Upload evidence and run analysis to see the outcome breakdown.'}</p><button type="button" class="btn btn-primary ux-run">Run Analysis</button></div>`;
      return;
    }
    const c = countsOf(rows);
    const assessed = c.PASS + c.FAIL + c.REVIEW;
    const groups = new Map();
    rows.forEach(r => { const k = r.area || r.domain || 'Other'; if (!groups.has(k)) groups.set(k, countsOf([])); if (r.status in groups.get(k)) groups.get(k)[r.status]++; });
    const sorted = [...groups].sort((a, b) => (b[1].FAIL - a[1].FAIL) || (b[1].REVIEW - a[1].REVIEW) || a[0].localeCompare(b[0]));
    const bars = sorted.map(([name, g]) => {
      const tot = Object.values(g).reduce((a, b) => a + b, 0);
      const segs = STATUSES.filter(s => g[s.key]).map(s => `<span class="ux-c-${s.cls}" style="width:${(g[s.key] / tot) * 100}%" title="${s.label}: ${g[s.key]}"></span>`).join('');
      const flags = [g.FAIL ? `<b class="ux-t-fail">${g.FAIL} fail</b>` : '', g.REVIEW ? `<b class="ux-t-review">${g.REVIEW} review</b>` : ''].filter(Boolean).join(' · ');
      return `<div class="ux-bar-row"><div class="ux-bar-head"><span class="ux-bar-name">${esc(name)}</span><span class="ux-bar-meta">${flags || '<span class="ux-muted">no exceptions</span>'} <span class="ux-bar-total">${tot}</span></span></div><div class="ux-bar">${segs}</div></div>`;
    }).join('');
    host.innerHTML = `
      <div class="premium-card ux-chart-card">
        <h3 class="card-title">Outcome Breakdown</h3>
        <div class="ux-donut-wrap">${donutSVG(c)}
          <ul class="ux-legend">${STATUSES.map(s => `<li><i class="ux-c-${s.cls}"></i><span>${s.label}</span><b>${c[s.key]}</b></li>`).join('')}</ul>
        </div>
        <p class="ux-chart-foot">${assessed} of ${rows.length - c['N/A']} applicable controls assessed</p>
      </div>
      <div class="premium-card ux-chart-card">
        <h3 class="card-title">Results by Control Domain</h3>
        <div class="ux-bars">${bars}</div>
      </div>`;
  }

  function mountCharts() {
    const kpi = document.querySelector('#tab-dashboard .kpi-grid');
    if (!kpi || $('ux-charts')) return;
    const host = document.createElement('div');
    host.id = 'ux-charts';
    host.className = 'ux-charts';
    kpi.insertAdjacentElement('afterend', host);
    const watch = $('dashboard-progress-text');
    if (watch) new MutationObserver(() => { renderCharts(); updateWorkspace(); }).observe(watch, { childList: true, characterData: true, subtree: true });
    renderCharts();
  }

  // =====================================================================
  // 3. Workspace bar
  // =====================================================================
  let lastResultsRef = null, lastRunAt = null;

  function mountWorkspaceBar() {
    const header = document.querySelector('.workspace-header');
    if (!header || $('ux-wsbar')) return;
    const left = header.querySelector('.flex');
    left.classList.add('ux-ws-left');
    left.insertAdjacentHTML('beforeend', `
      <div class="meta-pill" id="ux-ws-platform"><span class="meta-label">Platform</span><span class="meta-val">—</span></div>
      <div class="meta-pill" id="ux-ws-evidence"><span class="meta-label">Evidence</span><span class="meta-val">0 blocks</span></div>
      <div class="ux-status-chip" id="ux-ws-status"><i></i><span>Not analysed</span></div>`);
    const right = document.createElement('div');
    right.id = 'ux-wsbar';
    right.className = 'ux-ws-actions';
    right.innerHTML = `<button type="button" class="btn btn-outline" id="ux-ws-save">${svgIcon('<path d="M5 4h11l3 3v13H5z"/><path d="M8 4v5h7V4M8 20v-6h8v6"/>')}Save</button>
      <button type="button" class="btn btn-primary ux-run" id="ux-ws-run">${svgIcon('<path d="M7 5l12 7-12 7z"/>')}Run Analysis</button>`;
    header.appendChild(right);
    $('ux-ws-save').addEventListener('click', () => P() && P().openSave());
  }

  document.addEventListener('click', e => {
    if (!e.target.closest('.ux-run')) return;
    if (typeof window.runAnalysisEngine !== 'function') return;
    const btn = e.target.closest('.ux-run');
    btn.classList.add('ux-busy');
    setTimeout(() => {
      try { window.runAnalysisEngine(); } finally { btn.classList.remove('ux-busy'); updateWorkspace(); }
    }, 30);
  });

  function updateWorkspaceBar() {
    if (!$('ux-wsbar')) return;
    const l = lens();
    const rows = results();
    if (rows !== lastResultsRef) { if (rows.length && l && !l.dirty) lastRunAt = new Date(); lastResultsRef = rows; }
    const platform = P() ? P().currentPlatform() : 'unix';
    $('ux-ws-platform').querySelector('.meta-val').textContent = (P() && P().PLATFORM_LABELS[platform]) || platform;
    const n = files().length;
    $('ux-ws-evidence').querySelector('.meta-val').textContent = n + (n === 1 ? ' block' : ' blocks');
    const chip = $('ux-ws-status');
    let state = 'idle', text = 'Not analysed';
    if (rows.length && l && l.dirty) { state = 'stale'; text = 'Re-run needed'; }
    else if (rows.length) { state = 'ok'; text = 'Results current' + (lastRunAt ? ' · ' + lastRunAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : ''); }
    chip.className = 'ux-status-chip ux-' + state;
    chip.querySelector('span').textContent = text;
    $('ux-ws-run').classList.toggle('ux-attention', n > 0 && state !== 'ok');
  }

  // =====================================================================
  // 4. Sidebar progress steps
  // =====================================================================
  const STEP_TABS = ['tab-upload', 'tab-policy', 'tab-findings', 'tab-dashboard', 'tab-export'];
  const progress = new Map(); // platform -> { visited:Set, exported:boolean }
  const prog = () => {
    // Per platform AND per system, so ticks never carry over to a different assessment.
    const name = (($('server-name') || {}).value || '').trim().toLowerCase();
    const key = (P() ? P().currentPlatform() : 'unix') + '|' + name;
    if (!progress.has(key)) progress.set(key, { visited: new Set(), exported: false });
    return progress.get(key);
  };

  function mountSteps() {
    const nav = document.querySelector('.sidebar nav');
    if (!nav || nav.dataset.uxSteps) return;
    nav.dataset.uxSteps = '1';
    nav.querySelectorAll('.nav-item').forEach(item => {
      const m = (item.getAttribute('onclick') || '').match(/tab-[a-z]+/);
      const tab = m && m[0];
      item.dataset.tab = tab || '';
      const idx = STEP_TABS.indexOf(tab);
      item.insertAdjacentHTML('beforeend', idx >= 0 ? `<span class="ux-step" data-n="${idx + 1}">${idx + 1}</span>` : '<span class="ux-step ux-step-ref">REF</span>');
    });
    nav.insertAdjacentHTML('afterend', `<div class="ux-progress" id="ux-progress"><div class="ux-progress-head"><span>Assessment progress</span><b>0 / 5</b></div><div class="ux-progress-bar"><span></span></div><p>Upload evidence to begin.</p></div>`);
    document.getElementById('tab-export').addEventListener('click', e => { if (e.target.closest('button')) { prog().exported = true; updateWorkspace(); } });
  }

  function updateSteps() {
    const nav = document.querySelector('.sidebar nav');
    if (!nav || !nav.dataset.uxSteps) return;
    const p = prog();
    const visible = document.querySelector('.workspace-content > .tab-pane:not(.hidden)');
    const l = lens();
    const current = results().length > 0 && l && !l.dirty;
    if (visible) {
      if (visible.id === 'tab-policy') p.visited.add('tab-policy');
      if (current && (visible.id === 'tab-findings' || visible.id === 'tab-dashboard')) p.visited.add(visible.id);
    }
    if (!files().length) { p.visited.clear(); p.exported = false; }
    const done = {
      'tab-upload': files().length > 0,
      'tab-policy': p.visited.has('tab-policy'),
      'tab-findings': current && p.visited.has('tab-findings'),
      'tab-dashboard': current && p.visited.has('tab-dashboard'),
      'tab-export': p.exported && current,
    };
    let count = 0, next = null;
    STEP_TABS.forEach(t => { if (done[t]) count++; else if (!next) next = t; });
    nav.querySelectorAll('.nav-item').forEach(item => {
      const step = item.querySelector('.ux-step:not(.ux-step-ref)');
      if (!step) return;
      const isDone = !!done[item.dataset.tab];
      step.classList.toggle('ux-done', isDone);
      step.innerHTML = isDone ? svgIcon('<path d="M5 12.5l4.5 4.5L19 7.5"/>') : step.dataset.n;
      item.classList.toggle('ux-next', item.dataset.tab === next);
    });
    const box = $('ux-progress');
    if (box) {
      box.querySelector('b').textContent = count + ' / 5';
      box.querySelector('.ux-progress-bar span').style.width = (count / 5 * 100) + '%';
      const hints = {
        'tab-upload': 'Upload evidence to begin.',
        'tab-policy': 'Next: review the policy baseline.',
        'tab-findings': current ? 'Next: review the audit findings.' : 'Next: run analysis, then review findings.',
        'tab-dashboard': 'Next: check the dashboard summary.',
        'tab-export': 'Next: export or save the assessment.',
      };
      box.querySelector('p').textContent = next ? hints[next] : 'All steps complete.';
    }
  }

  function updateWorkspace() { updateWorkspaceBar(); updateSteps(); }

  // =====================================================================
  // 5. Recent assessments on the landing page
  // =====================================================================
  function mountRecent() {
    const page = $('view-target-select');
    if (!page || $('ux-recent')) return;
    page.insertAdjacentHTML('beforeend', `<section id="ux-recent" class="ux-recent" aria-labelledby="ux-recent-title">
      <div class="ux-recent-head"><div><h2 id="ux-recent-title">Continue an assessment</h2><p>Pick up where you left off.</p></div>
      <button type="button" class="btn btn-outline" id="ux-recent-all">View all</button></div>
      <div class="ux-recent-grid" id="ux-recent-grid"></div></section>`);
    $('ux-recent-all').addEventListener('click', () => P() && P().openSaved());
    $('ux-recent-grid').addEventListener('click', async e => {
      const open = e.target.closest('[data-open]');
      const start = e.target.closest('[data-start]');
      if (start) { window.scrollTo({ top: 0, behavior: 'smooth' }); return; }
      if (e.target.closest('[data-signin]')) { window.ITCLApi.auth.signInAgain(); return; }
      if (!open) return;
      if (files().length && !confirm('Replace the evidence currently in the workspace with the saved assessment?')) return;
      open.classList.add('ux-busy');
      try { P().restore(await window.ITCLApi.getAssessment(open.dataset.open)); }
      catch (err) { toast(err.message, 'error'); }
      finally { open.classList.remove('ux-busy'); }
    });
    new MutationObserver(() => { if (!page.classList.contains('hidden')) loadRecent(); })
      .observe(page, { attributes: true, attributeFilter: ['class'] });
    window.addEventListener('itcl-auth-changed', () => loadRecent());
    loadRecent();
  }

  async function loadRecent() {
    const host = $('ux-recent-grid');
    if (!host || !window.ITCLApi) return;
    if (!host.children.length) host.innerHTML = '<div class="ux-skel ux-skel-card"></div>'.repeat(3);
    try {
      const rows = (await window.ITCLApi.listAssessments({}, { interactive: false })).slice(0, 6);
      $('ux-recent-all').classList.toggle('hidden', !rows.length);
      if (!rows.length) {
        host.innerHTML = `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svgIcon('<path d="M12 8v4l2.5 2.5"/><circle cx="12" cy="12" r="9"/>')}</div><h3>No saved assessments yet</h3><p>Choose a target environment above to start. Assessments you save appear here for one-click resume.</p><button type="button" class="btn btn-primary" data-start>Choose an environment</button></div>`;
        return;
      }
      const labels = (P() && P().PLATFORM_LABELS) || {};
      host.innerHTML = rows.map(r => {
        const s = r.stats || {};
        const tot = Object.values(s).reduce((a, b) => a + b, 0);
        const bar = tot ? STATUSES.filter(x => s[x.key]).map(x => `<span class="ux-c-${x.cls}" style="width:${s[x.key] / tot * 100}%"></span>`).join('') : '';
        const chips = tot ? ['FAIL', 'REVIEW', 'PASS'].filter(k => s[k]).map(k => `<span class="ux-chip ux-chip-${k.toLowerCase()}">${s[k]} ${k === 'REVIEW' ? 'review' : k.toLowerCase()}</span>`).join('') : '<span class="ux-chip">Not analysed</span>';
        return `<article class="premium-card ux-recent-card">
          <div class="ux-recent-top"><span class="ux-platform">${esc(labels[r.platform] || r.platform)}</span><span class="ux-when" title="${esc(new Date(r.updatedAt).toLocaleString())}">${relTime(r.updatedAt)}</span></div>
          <h3 title="${esc(r.name)}">${esc(r.name)}</h3>
          <p class="ux-recent-notes">${esc(r.notes || r.evidenceCount + ' evidence block' + (r.evidenceCount === 1 ? '' : 's'))}</p>
          ${r.updatedBy ? `<p class="ux-recent-by">Updated by ${esc(String(r.updatedBy).split(' <')[0])}</p>` : ''}
          <div class="ux-bar ux-bar-thin">${bar}</div>
          <div class="ux-recent-foot"><div class="ux-chips">${chips}</div><button type="button" class="btn btn-outline" data-open="${esc(r.id)}">Open</button></div>
        </article>`;
      }).join('');
    } catch (e) {
      $('ux-recent-all').classList.add('hidden');
      host.innerHTML = e.unavailable
        ? `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svgIcon('<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 018 0v3"/><circle cx="12" cy="15.5" r="1.2"/>')}</div><h3>Saved assessments are coming soon</h3><p>Saving and reopening assessments will be switched on together with Microsoft sign-in. Until then every audit tool works as usual, and results can be downloaded from Export Reports.</p></div>`
        : e.authRequired
        ? `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svgIcon('<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V7.5a4 4 0 018 0v3"/><circle cx="12" cy="15.5" r="1.2"/>')}</div><h3>Your sign-in has expired</h3><p>Sign in again to see recent assessments. It opens in a new tab so nothing here is lost.</p><button type="button" class="btn btn-primary" data-signin>Sign in again</button></div>`
        : `<div class="ux-empty ux-empty-wide"><div class="ux-empty-icon">${svgIcon(ICON.warning)}</div><h3>Server unavailable</h3><p>${esc(e.message)}</p></div>`;
    }
  }

  // =====================================================================
  // Empty states inside engine-rendered regions
  // =====================================================================
  function decorateEmpty() {
    const body = $('file-list-body');
    if (body) {
      const td = body.querySelector('td[colspan]');
      if (td && !td.querySelector('.ux-empty') && /no evidence/i.test(td.textContent)) {
        td.innerHTML = `<div class="ux-empty ux-empty-inline"><div class="ux-empty-icon">${svgIcon('<path d="M7 18a4 4 0 01-.9-7.9A5 5 0 0116 7a5 5 0 011 9.9"/><path d="M12 12v8M9 15l3-3 3 3"/>')}</div><h3>No evidence uploaded yet</h3><p>Drop collector output above, or use Browse Files. Detected evidence blocks will be listed here.</p></div>`;
      }
    }
  }

  // =====================================================================
  // Boot
  // =====================================================================
  // =====================================================================
  // Signed-in user (Microsoft Entra ID) + expired-session banner
  // =====================================================================
  async function mountUser() {
    if ($('ux-user')) { wireUser($('ux-user')); return; } // rendered by the server
    const api = window.ITCLApi;
    if (!api) return;
    const cfg = await api.config();
    if (!cfg.ssoEnabled && cfg.authMode !== 'local') return;
    const user = await api.me();
    if (!user) return;
    const right = document.querySelector('.app-header > .flex:last-child');
    if (!right) return;
    if ($('ux-user')) { wireUser($('ux-user')); return; }
    const initials = (user.name || user.email).split(/[\s.@_-]+/).filter(Boolean).slice(0, 2).map(s => s[0].toUpperCase()).join('') || '?';
    const wrap = document.createElement('div');
    wrap.className = 'ux-user';
    wrap.id = 'ux-user';
    wrap.innerHTML = `<button type="button" class="ux-user-btn" aria-haspopup="true" aria-expanded="false" title="${esc(user.email)}"><span class="ux-avatar">${esc(initials)}</span><span class="ux-user-name">${esc((user.name || user.email).split(' ')[0])}</span></button>
      <div class="ux-user-menu hidden" role="menu"><strong>${esc(user.name)}</strong><div class="ux-user-email">${esc(user.email)}</div><div class="ux-user-org">${esc(user.org || '')}</div>
      <button type="button" class="btn btn-outline" role="menuitem" id="ux-signout">Sign out</button></div>`;
    right.insertBefore(wrap, $('theme-toggle'));
    wireUser(wrap);
  }
  function wireUser(wrap) {
    if (wrap.dataset.wired) return;
    wrap.dataset.wired = '1';
    const btn = wrap.querySelector('.ux-user-btn'), menu = wrap.querySelector('.ux-user-menu');
    const setOpen = open => { menu.classList.toggle('hidden', !open); btn.setAttribute('aria-expanded', String(open)); };
    btn.addEventListener('click', e => { e.stopPropagation(); setOpen(menu.classList.contains('hidden')); });
    document.addEventListener('click', e => { if (!wrap.contains(e.target)) setOpen(false); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') setOpen(false); });
    $('ux-signout').addEventListener('click', () => {
      if (files().length && !confirm('Sign out? Evidence in the workspace that has not been saved will be cleared.')) return;
      location.href = (window.ITCLApi && window.ITCLApi.auth.signOutUrl) || '/auth/logout';
    });
  }

  window.addEventListener('itcl-session-expired', () => {
    if ($('ux-session-banner')) return;
    const el = document.createElement('div');
    el.id = 'ux-session-banner';
    el.className = 'ux-session-banner';
    el.setAttribute('role', 'alert');
    el.innerHTML = `<span>${svgIcon(ICON.warning, 'ux-banner-icon')}</span><span><strong>Your sign-in has expired.</strong> Sign in again in a new tab; your work here stays open.</span>
      <button type="button" class="btn btn-primary" id="ux-session-signin">Sign in again</button><button type="button" class="ux-toast-close" aria-label="Dismiss">&times;</button>`;
    document.body.appendChild(el);
    $('ux-session-signin').addEventListener('click', () => { window.ITCLApi.auth.signInAgain(); el.remove(); });
    el.querySelector('.ux-toast-close').addEventListener('click', () => el.remove());
  });

  async function applyServerCapabilities() {
    if (!window.ITCLApi || !window.ITCLApi.config) return;
    const cfg = await window.ITCLApi.config();
    document.body.classList.toggle('itcl-no-saving', cfg.savingEnabled === false);
  }

  // =====================================================================
  // Page URLs: each home card opens its own page (/assessment, /collector, /knowledge)
  // =====================================================================
  const ROUTES = { landing: '/', 'target-select': '/assessment', 'collector-hub': '/collector', 'knowledge-repo': '/knowledge', tcr: '/testing-repository', 'controls-req': '/requirements-controls', 'controls-scr': '/scripts-controls', users: '/users' };
  function mountRoutes() {
    const show = window.navigateTo;
    if (typeof show !== 'function') return;
    window.navigateTo = function (id, fromHistory) {
      if (window.ITCLAccess && !window.ITCLAccess.canOpen(id)) { toast('You do not have access to that page. Ask an administrator.', 'info'); id = 'landing'; }
      show(id);
      const path = ROUTES[id];
      if (path && !fromHistory && location.pathname !== path) history.pushState({ view: id }, '', path);
      window.scrollTo(0, 0);
    };
    const viewFor = p => Object.keys(ROUTES).find(k => ROUTES[k] === p.replace(/\/+$/, '') ) || 'landing';
    window.addEventListener('popstate', () => window.navigateTo(viewFor(location.pathname), true));
    if (location.pathname !== '/') window.navigateTo(viewFor(location.pathname), true);
  }

  function boot() {
    mountRoutes();
    applyServerCapabilities();
    mountUser();
    mountCharts();
    mountWorkspaceBar();
    mountSteps();
    mountRecent();
    decorateEmpty();
    const fl = $('file-list-body');
    if (fl) new MutationObserver(decorateEmpty).observe(fl, { childList: true });
    const ws = $('view-analyzer-workspace');
    setInterval(() => { if (ws && !ws.classList.contains('hidden')) updateWorkspace(); }, 700);
    document.addEventListener('click', e => { if (e.target.closest('.nav-item, .btn, .db-engine-option')) setTimeout(updateWorkspace, 60); });
    updateWorkspace();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();

/* "Saved Assessments" belongs to the Assessment Engine: only shown on the Start / Continue page and in the workspace. */
(function () {
  'use strict';
  const btn = document.getElementById('fs-open-saved');
  if (!btn) return;
  const engine = ['view-target-select', 'view-analyzer-workspace'].map(id => document.getElementById(id)).filter(Boolean);
  const update = () => { btn.hidden = !engine.some(v => !v.classList.contains('hidden')); };
  engine.forEach(v => new MutationObserver(update).observe(v, { attributes: true, attributeFilter: ['class'] }));
  update();
})();
