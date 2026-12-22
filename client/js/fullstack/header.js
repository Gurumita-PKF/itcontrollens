/* Top bar: highlights the current section and slides the pill under it. */
(function () {
  'use strict';
  const nav = document.querySelector('.af-nav');
  if (!nav) return;
  const pill = nav.querySelector('.hd-pill') || document.createElement('span');
  const SECTION = {
    'view-landing': 'home',
    'view-target-select': 'engine', 'view-analyzer-workspace': 'engine',
    'view-knowledge-repo': 'itkx', 'view-users': 'users',
    'view-collector-hub': 'hub', 'view-requirements-assistant': 'hub', 'view-collector-select': 'hub', 'view-collector-output': 'hub',
    'view-tcr': 'hub', 'view-controls-req': 'hub', 'view-controls-scr': 'hub',
  };
  const views = Object.keys(SECTION).map(id => document.getElementById(id)).filter(Boolean);
  function update() {
    const open = views.find(v => !v.classList.contains('hidden'));
    const key = open ? SECTION[open.id] : null;
    const footer = document.querySelector('.app-footer');
    if (footer) footer.hidden = key !== 'home'; // the slim footer is shown on the home page only
    let active = null;
    nav.querySelectorAll('[data-hd]').forEach(b => { const on = b.dataset.hd === key; b.classList.toggle('active', on); b.setAttribute('aria-current', on ? 'page' : 'false'); if (on) active = b; });
    if (active) {
      pill.style.width = active.offsetWidth + 'px';
      pill.style.transform = `translateX(${active.offsetLeft}px)`;
      pill.style.opacity = '1';
    } else pill.style.opacity = '0';
  }
  views.forEach(v => new MutationObserver(update).observe(v, { attributes: true, attributeFilter: ['class'] }));
  window.addEventListener('resize', update);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(update);
  update();
  setTimeout(update, 300);
})();

/* Sign out button in the top bar whenever sign-in is on. */
(function () {
  'use strict';
  const right = document.querySelector('.app-header > .flex:last-child');
  if (!right || !window.ITCLApi || !window.ITCLApi.config) return;
  window.ITCLApi.config().then(cfg => {
    if (!cfg || (cfg.authMode !== 'local' && !cfg.ssoEnabled) || document.getElementById('hd-signout')) return;
    const a = document.createElement('a');
    a.id = 'hd-signout';
    a.className = 'hd-signout';
    a.href = window.ITCLApi.auth.signOutUrl || '/auth/logout';
    a.title = 'Sign out';
    a.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3"/><path d="M10 17l-5-5 5-5M5 12h11"/></svg><span>Sign out</span>';
    right.appendChild(a);
  });
})();
