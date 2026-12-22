/*
 * What the signed-in person may do, as sent by the server with the page. Used to hide buttons only:
 * the server checks every request itself (server/access.js).
 */
(function () {
  'use strict';
  let a = {};
  try { a = JSON.parse(document.documentElement.dataset.access || '{}'); } catch (e) { /* no access shown */ }
  const rules = a.rules || { editHours: 0, deleteOwn: false }; // set by administrators
  const repo = Boolean(a.admin) || a.repository === 'read' || a.repository === 'contributor';
  const mine = r => Boolean(r && r.createdBy && a.email) && String(r.createdBy).toLowerCase().endsWith('<' + a.email + '>');
  const until = r => (rules.editHours < 0 ? Infinity : Date.parse(r.createdAt) + rules.editHours * 3600 * 1000);
  const canAdd = Boolean(a.admin) || a.repository === 'contributor';
  const VIEWS = {
    'target-select': () => a.engine, 'analyzer-workspace': () => a.engine,
    'knowledge-repo': () => repo, 'collector-hub': () => repo, 'collector-select': () => repo, 'collector-output': () => repo, 'requirements-assistant': () => repo, tcr: () => repo,
    'controls-req': () => a.admin, 'controls-scr': () => a.admin, users: () => a.admin,
  };
  window.ITCLAccess = {
    email: a.email || '', admin: Boolean(a.admin), engine: Boolean(a.engine), repo, canAdd,
    /** Administrators: any record. Contributors: their own, for the time administrators allow. */
    canEdit: r => Boolean(a.admin) || (canAdd && mine(r) && Date.now() < until(r)),
    canDelete: r => Boolean(a.admin) || (canAdd && rules.deleteOwn && mine(r) && Date.now() < until(r)),
    /** " · You can edit this until …" on a contributor's own record. */
    editNote: r => (a.admin || !canAdd || !mine(r) || rules.editHours <= 0 ? '' : Date.now() < until(r)
      ? ' · You can edit this until ' + new Date(until(r)).toLocaleString([], { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })
      : ' · The time for editing has passed'),
    canOpen: view => !VIEWS[view] || Boolean(VIEWS[view]()),
  };

  // Areas this person cannot open: greyed out, not clickable, with a message at the cursor (or on keyboard focus).
  const LOCKS = [
    [!repo, '[data-hd="itkx"], .ld-repo-k', 'the Knowledge Repository'],
    [!repo, '[data-hd="hub"], .ld-repo-t', 'the IT Controls Hub'],
    [!repo, '.ld3-live', 'the repository'],
    [!a.engine && !a.admin, '[data-hd="engine"], .ld3-engine', 'the Assessment Engine'],
  ];
  let locked = 0;
  LOCKS.filter(l => l[0]).forEach(([, sel, name]) => document.querySelectorAll(sel).forEach(el => {
    el.classList.add('ac-locked');
    el.dataset.locked = name;
    el.removeAttribute('title');
    if (el.tagName === 'BUTTON') { el.setAttribute('aria-disabled', 'true'); el.setAttribute('aria-describedby', 'ac-tip'); }
    locked++;
  }));
  if (!locked) return;
  const tip = document.createElement('div');
  tip.className = 'ac-tip'; tip.id = 'ac-tip'; tip.hidden = true;
  tip.setAttribute('role', 'tooltip');
  tip.innerHTML = '<strong></strong>Ask an administrator to give you access.';
  document.body.appendChild(tip);
  const lockOf = e => (e.target.closest ? e.target.closest('.ac-locked') : null);
  const show = (el, x, y) => {
    tip.firstChild.textContent = "You don't have access to " + el.dataset.locked;
    tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - w - 8)) + 'px';
    tip.style.top = (y + 18 + h > innerHeight ? Math.max(8, y - h - 10) : y + 18) + 'px';
  };
  const hide = () => { tip.hidden = true; };
  const atElement = el => { const r = el.getBoundingClientRect(); show(el, r.left, Math.min(r.bottom - 10, innerHeight - 90)); };
  document.addEventListener('pointermove', e => { const el = lockOf(e); if (el) show(el, e.clientX, e.clientY); else hide(); });
  document.addEventListener('pointerleave', hide);
  document.addEventListener('scroll', hide, { passive: true });
  document.addEventListener('focusin', e => { const el = lockOf(e); if (el && el.matches(':focus-visible')) atElement(el); else hide(); });
  document.addEventListener('click', e => { // capture: runs before the button's own action
    const el = lockOf(e);
    if (!el) { hide(); return; }
    e.preventDefault(); e.stopImmediatePropagation();
    if (e.detail) show(el, e.clientX, e.clientY); else atElement(el);
  }, true);
})();
