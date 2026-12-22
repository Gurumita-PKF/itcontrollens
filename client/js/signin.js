/* IT ControlLens login page: explains the last sign-in attempt, shows server status, starts Microsoft sign-in. */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const q = new URLSearchParams(location.search);
  const button = $('signin-button'), label = $('signin-button-text'), guest = $('lg-guest');

  const returnTo = (() => {
    const r = q.get('returnTo') || '/';
    return r.startsWith('/') && !r.startsWith('//') && !/^\/(signin|login)/.test(r) ? r : '/';
  })();
  button.href = '/auth/login?' + new URLSearchParams({ returnTo });
  guest.href = '/auth/guest?' + new URLSearchParams({ returnTo });

  function show(kind, title, text) {
    $('lg-message').className = 'lg-msg lg-' + kind;
    $('lg-message-title').textContent = title;
    $('lg-message-text').textContent = text || '';
  }

  const account = q.get('account') || '';
  switch (q.get('error')) {
    case 'domain':
      show('error', 'This account is not allowed', (account ? account + ' is not a PKF account. ' : '') + 'Use your @pkfindia.in or @pkf.co.in account.');
      label.textContent = 'Use a different account'; break;
    case 'tenant':
      show('error', 'Organisation not allowed', (account ? account + ': ' : '') + 'only PKF Sridhar & Santhanam LLP and PKF Consulting Services LLP accounts can sign in.');
      label.textContent = 'Use a different account'; break;
    case 'consent':
      show('warn', 'Administrator approval needed', 'Your Microsoft 365 administrator needs to approve IT ControlLens once.'); break;
    case 'expired':
      show('warn', 'Sign-in timed out', 'Please try again.'); break;
    case 'microsoft': case 'failed':
      show('error', 'Sign-in did not complete', q.get('detail') || 'Please try again. If it keeps failing, contact your admin.'); break;
    case 'not_configured': break;
    default:
      if (q.has('signedout')) show('ok', 'You have been signed out', 'Sign in again to continue.');
      if (q.has('signedin')) { show('ok', 'You are signed in again', 'You can close this tab and continue where you left off.'); label.textContent = 'Continue to IT ControlLens'; button.href = '/'; }
  }

  // Theme toggle (same preference key as the app; light by default)
  $('lg-theme').addEventListener('click', () => {
    const dark = document.documentElement.getAttribute('data-theme') !== 'dark';
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    try { localStorage.setItem('it-control-lens-theme', dark ? 'dark' : 'light'); } catch (e) {}
  });

  // Live status + whether Microsoft sign-in is active yet
  const online = $('lg-online');
  fetch('/api/config', { headers: { Accept: 'application/json' } })
    .then(r => r.json())
    .then(cfg => {
      online.innerHTML = '<i class="lg-dot on"></i>Online';
      if (!cfg.ssoEnabled) {
        if (!q.get('error')) show('warn', 'Microsoft sign-in is being enabled', 'Until your administrator activates it, you can continue without signing in. Saving is off until then.');
        button.classList.add('lg-disabled');
        button.setAttribute('aria-disabled', 'true');
        guest.classList.remove('hidden');
      }
    })
    .catch(() => { online.innerHTML = '<i class="lg-dot off"></i>Offline'; });
})();
