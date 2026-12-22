/* IT ControlLens sign-in page (username / password). */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const q = new URLSearchParams(location.search);
  const returnTo = (() => { const r = q.get('returnTo') || '/'; return r.startsWith('/') && !r.startsWith('//') && !/^\/(login|signin)/.test(r) ? r : '/'; })();
  function show(kind, title, text) {
    $('lg-message').className = 'lg-msg lg-' + kind;
    $('lg-message-title').textContent = title;
    $('lg-message-text').textContent = text || '';
  }
  if (q.has('signedout')) show('ok', 'You have been signed out', 'Sign in again to continue.');

  $('lg-show').addEventListener('click', () => {
    const p = $('lg-pass'), on = p.type === 'password';
    p.type = on ? 'text' : 'password';
    $('lg-show').setAttribute('aria-pressed', String(on));
    $('lg-show').setAttribute('aria-label', on ? 'Hide password' : 'Show password');
  });

  $('lg-login-form').addEventListener('submit', async e => {
    e.preventDefault();
    const username = $('lg-user').value.trim(), password = $('lg-pass').value;
    if (!username || !password) { show('warn', 'Enter your email ID and password', ''); (username ? $('lg-pass') : $('lg-user')).focus(); return; }
    const btn = $('lg-submit');
    btn.disabled = true;
    btn.textContent = 'Signing in…';
    try {
      const r = await fetch('/auth/local/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ username, password, returnTo }) });
      const data = await r.json().catch(() => ({}));
      if (r.ok) { location.replace(data.returnTo || '/'); return; }
      show('error', r.status === 429 ? 'Too many attempts' : data.code === 'NO_ACCESS' ? 'No access yet' : 'Sign-in failed', data.error || 'Please try again.');
      $('lg-pass').value = '';
      $('lg-pass').focus();
    } catch (err) {
      show('error', 'Server unavailable', 'Check your connection and try again.');
    }
    btn.disabled = false;
    btn.textContent = 'Sign in';
  });

  $('lg-theme').addEventListener('click', () => {
    const dark = document.documentElement.getAttribute('data-theme') !== 'dark';
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    try { localStorage.setItem('it-control-lens-theme', dark ? 'dark' : 'light'); } catch (e) {}
  });

  $('lg-user').focus();
})();

// flip cards also flip on tap (touch screens have no hover)
document.querySelectorAll('.lg-flip').forEach(c => c.addEventListener('click', () => c.classList.toggle('on')));

// 3D visual tilts gently with the pointer
(function () {
  const sc = document.querySelector('.lv-scene');
  if (!sc || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  window.addEventListener('pointermove', e => {
    const x = e.clientX / innerWidth - .5, y = e.clientY / innerHeight - .5;
    sc.style.transform = `rotateX(${-y * 14}deg) rotateY(${x * 20}deg)`;
  });
})();
