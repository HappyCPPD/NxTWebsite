/* Writeup pages: spoiler level, attack path, hint ladder, flag reveal, TOC spy.
   Without this script the page is a plain document: every section and hint is
   readable and the flag sits inside a <details>. */
(() => {
  const wu = document.getElementById('wu');
  if (!wu) return;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ----- Flag ----- */
  const rev = document.getElementById('reveal');
  const fv = document.getElementById('flagval');
  const cp = document.getElementById('copy');
  const flagText = fv ? fv.textContent : '';
  function setFlag(show, focus) {
    if (!rev || !fv || !cp) return;
    fv.hidden = !show; cp.hidden = !show; rev.hidden = show;
    if (show && focus) cp.focus();
  }
  if (rev) {
    rev.addEventListener('click', () => setFlag(true, true));
    cp.addEventListener('click', () => {
      const ok = () => { cp.textContent = 'Copied'; setTimeout(() => { cp.textContent = 'Copy flag'; }, 1600); };
      const fallback = () => {
        const r = document.createRange(); r.selectNodeContents(fv);
        const s = getSelection(); s.removeAllRanges(); s.addRange(r);
        cp.textContent = 'Press Ctrl+C to copy';
      };
      try { navigator.clipboard.writeText(flagText).then(ok, fallback); } catch (e) { fallback(); }
    });
  }

  /* ----- Hint ladders: hint N+1 waits for hint N ----- */
  document.querySelectorAll('.hints').forEach((ladder) => {
    const items = Array.from(ladder.querySelectorAll(':scope > .wu-hint'));
    const lock = (i) => {
      items.forEach((d, k) => {
        const wait = k > 0 && !items[k - 1].dataset.seen;
        d.classList.toggle('wait', wait);
        d.querySelector('.act').setAttribute('data-wait', 'Opens after hint ' + k);
        d.querySelector('summary').setAttribute('aria-disabled', wait ? 'true' : 'false');
      });
    };
    items.forEach((d) => {
      d.querySelector('summary').addEventListener('click', (e) => { if (d.classList.contains('wait')) e.preventDefault(); });
      d.addEventListener('toggle', () => { if (d.open) { d.dataset.seen = '1'; lock(); } });
    });
    lock();
  });

  /* ----- Spoiler level ----- */
  const help = {
    none: 'Challenge mode. Only the brief and what you will learn are shown.',
    hints: 'Hints and the walkthrough are open. The flag stays hidden until you reveal it.',
    all: 'Everything is open, flag included.',
  };
  const lockCard = document.getElementById('wuLock');
  const helpEl = document.getElementById('lvlHelp');
  const radios = document.querySelectorAll('input[name=lvl]');
  function setLevel(v) {
    wu.dataset.level = v;
    document.querySelectorAll('[data-spoil]').forEach((el) => {
      const kind = el.dataset.spoil;
      el.hidden = v === 'none' && (kind === 'solution' || kind === 'hints');
    });
    if (lockCard) lockCard.hidden = v !== 'none';
    setFlag(v === 'all', false);
    if (helpEl) helpEl.textContent = help[v];
    try { localStorage.setItem('nxt-spoil', v); } catch (e) {}
  }
  radios.forEach((r) => r.addEventListener('change', () => { if (r.checked) setLevel(r.value); }));
  if (lockCard) lockCard.querySelector('button').addEventListener('click', () => {
    const r = document.querySelector('input[name=lvl][value=hints]'); if (r) r.click();
  });
  let saved = 'hints';
  try { saved = localStorage.getItem('nxt-spoil') || 'hints'; } catch (e) {}
  if (!help[saved]) saved = 'hints';
  const sr = document.querySelector('input[name=lvl][value="' + saved + '"]');
  if (sr) sr.checked = true;
  setLevel(saved);
  /* A deep link into a hidden section should still land: open the walkthrough. */
  if (saved === 'none' && location.hash.length > 1) {
    const t = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (t && t.closest('[hidden]') && sr) document.querySelector('input[name=lvl][value=hints]').click();
  }

  /* ----- Attack path + TOC scroll-spy ----- */
  const stops = Array.from(document.querySelectorAll('.route a.stop'));
  const tocLinks = Array.from(document.querySelectorAll('.toc a[href^="#"]'));
  const heads = new Map();
  [...stops, ...tocLinks].forEach((a) => {
    const el = document.getElementById(decodeURIComponent(a.getAttribute('href').slice(1)));
    if (el) { if (!heads.has(el)) heads.set(el, []); heads.get(el).push(a); }
  });
  const order = Array.from(heads.keys()).sort((a, b) => (a.compareDocumentPosition(b) & 4 ? -1 : 1));
  function paint(current) {
    const idx = order.indexOf(current);
    stops.forEach((s) => {
      const el = document.getElementById(decodeURIComponent(s.getAttribute('href').slice(1)));
      const i = order.indexOf(el);
      const state = idx < 0 ? 'next' : i < idx ? 'visited' : i === idx ? 'current' : 'next';
      s.dataset.state = state;
      s.parentElement.classList.toggle('reached', state === 'visited' || state === 'current');
      if (state === 'current') s.setAttribute('aria-current', 'step'); else s.removeAttribute('aria-current');
    });
    tocLinks.forEach((a) => {
      const on = heads.get(current) && heads.get(current).includes(a);
      if (on) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
    });
  }
  if (order.length && 'IntersectionObserver' in window) {
    let cur = null;
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        cur = e.target; paint(cur);
      });
    }, { rootMargin: '0px 0px -75% 0px' });
    order.forEach((h) => io.observe(h));
    addEventListener('scroll', () => {
      if (scrollY < 40) { cur = null; paint(null); }
    }, { passive: true });
  }
  stops.forEach((s) => s.addEventListener('click', (e) => {
    const el = document.getElementById(decodeURIComponent(s.getAttribute('href').slice(1)));
    if (!el) return;
    e.preventDefault();
    el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
    try { history.replaceState(null, '', s.getAttribute('href')); } catch (er) {}
    el.setAttribute('tabindex', '-1'); el.focus({ preventScroll: true });
  }));
})();
