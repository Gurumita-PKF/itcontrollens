/* IT ControlLens home page: fills the "live" numbers from the server, with a short count-up. */
(function () {
  'use strict';
  const api = window.ITCLApi;
  const $ = id => document.getElementById(id);
  if (!api || !$('ld-obs')) return;

  function countUp(el, to) {
    if (to == null) { el.textContent = '–'; return; }
    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce || to < 10) { el.textContent = to.toLocaleString('en-IN'); return; }
    const start = performance.now(), ms = 900;
    const tick = now => {
      const t = Math.min(1, (now - start) / ms);
      el.textContent = Math.round(to * (1 - Math.pow(1 - t, 3))).toLocaleString('en-IN');
      if (t < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  let busy = false;
  async function refresh() {
    if (busy || $('view-landing').classList.contains('hidden')) return;
    busy = true;
    const quiet = { interactive: false };
    const [stats, libRows] = await Promise.all([
      api.observationStats({}, quiet).catch(() => null),
      api.listKnowledge({}, quiet).catch(() => null),
    ]);
    countUp($('ld-obs'), stats ? stats.total : null);
    const ofKind = k => (libRows ? libRows.filter(x => x.kind === k).length : null);
    countUp($('ld-case'), ofKind('case'));
    countUp($('ld-prop'), ofKind('proposal'));
    countUp($('ld-deliv'), ofKind('deliverable'));
    busy = false;
  }

  // Refresh whenever the home page is shown again (numbers change as people work).
  new MutationObserver(refresh).observe($('view-landing'), { attributes: true, attributeFilter: ['class'] });
  refresh();
})();

/* 3D cube on the home page: turns towards the mouse cursor (auto-spins until the mouse moves, and on touch screens). */
(function () {
  'use strict';
  const cube = document.querySelector('.ld3-cube');
  if (!cube || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches)) return;
  let tx = -24, ty = -35, x = -24, y = -35, running = false;
  function frame() {
    x += (tx - x) * 0.08;
    y += (ty - y) * 0.08;
    cube.style.transform = `rotateX(${x.toFixed(2)}deg) rotateY(${y.toFixed(2)}deg)`;
    if (Math.abs(tx - x) > 0.05 || Math.abs(ty - y) > 0.05) requestAnimationFrame(frame); else running = false;
  }
  window.addEventListener('pointermove', e => {
    if (e.pointerType !== 'mouse' || document.getElementById('view-landing').classList.contains('hidden')) return;
    const r = cube.getBoundingClientRect();
    const dx = (e.clientX - (r.left + r.width / 2)) / window.innerWidth;   // -1 … 1
    const dy = (e.clientY - (r.top + r.height / 2)) / window.innerHeight;
    if (!cube.classList.contains('ld3-follow')) {
      // take over from the CSS spin without a jump
      const m = new DOMMatrixReadOnly(getComputedStyle(cube).transform);
      y = Math.atan2(m.m31, m.m11) * 180 / Math.PI;
      x = Math.atan2(m.m23, m.m22) * 180 / Math.PI;
      cube.classList.add('ld3-follow');
    }
    ty = -35 + dx * 160;
    // mouse above the cube shows its bottom side, below shows its top side
    const mid = (r.top + r.height / 2) / window.innerHeight;
    tx = dy < 0 ? -8 + 46 * Math.min(1, dy / -Math.max(mid, .1)) : -8 - 38 * Math.min(1, dy / Math.max(1 - mid, .1));
    if (!running) { running = true; requestAnimationFrame(frame); }
  }, { passive: true });
})();

/* Repository cards: spotlight, tilt and parallax follow the cursor. */
(function () {
  'use strict';
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  document.querySelectorAll('.ld3-repo').forEach(card => {
    card.addEventListener('pointermove', e => {
      if (e.pointerType !== 'mouse') return;
      const r = card.getBoundingClientRect();
      const px = (e.clientX - r.left) / r.width, py = (e.clientY - r.top) / r.height; // 0 … 1
      card.style.setProperty('--mx', (px * 100).toFixed(1) + '%');
      card.style.setProperty('--my', (py * 100).toFixed(1) + '%');
      card.style.setProperty('--ry', ((px - 0.5) * 7).toFixed(2) + 'deg');
      card.style.setProperty('--rx', ((0.5 - py) * 7).toFixed(2) + 'deg');
      card.style.setProperty('--px', ((px - 0.5) * 2).toFixed(3));
      card.style.setProperty('--py', ((py - 0.5) * 2).toFixed(3));
    });
    card.addEventListener('pointerleave', () => ['--rx', '--ry', '--px', '--py'].forEach(p => card.style.setProperty(p, p.startsWith('--r') ? '0deg' : '0')));
  });
})();
