/* Site-wide behavior for NxT_CTFs. Everything is progressive enhancement. */

/* ---------- Home: join form ---------- */
const joinForm = document.getElementById('joinForm');
const formStatus = document.getElementById('formStatus');

if (joinForm) {
const submitBtn = joinForm.querySelector('button[type="submit"]');

joinForm.addEventListener('submit', async (e) => {
  e.preventDefault();

  const honeypot = joinForm.querySelector('#_gotcha');
  if (honeypot && honeypot.value) {
    joinForm.reset();
    return;
  }

  submitBtn.disabled = true;
  submitBtn.classList.add('is-sending');
  submitBtn.querySelector('.btn-label').textContent = 'Sending';
  formStatus.textContent = '';
  formStatus.classList.remove('is-ok');

  try {
    const response = await fetch(joinForm.action, {
      method: 'POST',
      body: new FormData(joinForm),
      headers: { Accept: 'application/json' },
    });

    if (response.ok) {
      formStatus.textContent = 'Application sent. Expect a reply within a week.';
      formStatus.classList.add('is-ok');
      joinForm.reset();
    } else {
      formStatus.textContent = 'That did not send. Try again, or reach us on Discord.';
    }
  } catch (err) {
    formStatus.textContent = 'That did not send. Try again, or reach us on Discord.';
  } finally {
    submitBtn.disabled = false;
    submitBtn.classList.remove('is-sending');
    submitBtn.querySelector('.btn-label').textContent = 'Send application';
  }
});
}

/* ---------- Home: lazy-load the "Try a box" game when it nears the viewport ---------- */
(() => {
  const shell = document.getElementById('shell');
  const gameOut = document.getElementById('gameOut');
  if (!shell || !gameOut) return;
  let loaded = false;
  const load = () => {
    if (loaded) return;
    loaded = true;
    const s = document.createElement('script');
    s.src = shell.getAttribute('data-src') || 'js/try-a-box.js';
    s.onload = () => document.getElementById('gameLoad')?.remove();
    s.onerror = () => { loaded = false; const l = document.getElementById('gameLoad'); if (l) l.textContent = 'The game did not load. Reload the page to try again.'; };
    document.body.appendChild(s);
  };
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) { io.disconnect(); load(); }
    }, { rootMargin: '400px 0px' });
    io.observe(shell);
  } else {
    load();
  }
  if (location.hash === '#shell') load();
})();

console.log(
  '%cNxT_CTFs%c you found the console. the flag is one decode away. check data-x on #term.',
  'background:#d41a33;color:#fff;font-weight:600;padding:2px 6px;border-radius:3px',
  'color:#a29ca8'
);

/* ---------- Writeup pages: copy-flag buttons ---------- */
document.querySelectorAll('.wu-copy[data-copy]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const target = document.querySelector(btn.getAttribute('data-copy'));
    if (!target) return;
    const text = target.textContent.trim();
    try {
      await navigator.clipboard.writeText(text);
    } catch (err) {
      const r = document.createRange();
      r.selectNodeContents(target);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(r);
      try { document.execCommand('copy'); } catch (e) {}
      sel.removeAllRanges();
    }
    const original = btn.textContent;
    btn.textContent = 'Copied';
    btn.classList.add('is-done');
    setTimeout(() => {
      btn.textContent = original;
      btn.classList.remove('is-done');
    }, 1600);
  });
});

/* ---------- Writeup pages: collapsible long code blocks ---------- */
document.querySelectorAll('.wu-code.is-collapsible').forEach((figure) => {
  const btn = figure.querySelector('.wu-code-more');
  if (!btn) return;
  btn.addEventListener('click', () => {
    const expanded = figure.classList.toggle('is-expanded');
    btn.setAttribute('aria-expanded', String(expanded));
    btn.textContent = expanded ? btn.dataset.less : btn.dataset.more;
  });
});

/* ---------- Writeup pages: ::: annotate line <-> note sync ---------- */
document.querySelectorAll('.wu-annotate').forEach((block) => {
  const notes = Array.from(block.querySelectorAll('.wu-annotate-note'));
  const lines = new Map();
  block.querySelectorAll('.wu-line[data-line]').forEach((el) => lines.set(el.getAttribute('data-line'), el));

  const focusLine = (n, scrollLine) => {
    block.querySelectorAll('.is-focused').forEach((el) => el.classList.remove('is-focused'));
    const note = notes.find((el) => el.getAttribute('data-line') === n);
    const line = lines.get(n);
    if (note) note.classList.add('is-focused');
    if (line) {
      line.classList.add('is-focused');
      if (scrollLine) line.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  };

  notes.forEach((note) => {
    note.addEventListener('click', () => focusLine(note.getAttribute('data-line'), true));
  });
  lines.forEach((line, n) => {
    line.addEventListener('click', () => focusLine(n, false));
  });
});

/* ---------- Writeup pages: ::: steps stepper ---------- */
document.querySelectorAll('.wu-steps').forEach((steps) => {
  const panels = Array.from(steps.querySelectorAll(':scope > .wu-steps-body > .wu-step'));
  const dots = Array.from(steps.querySelectorAll(':scope > .wu-steps-nav > .wu-step-dot'));
  const prevBtn = steps.querySelector('.wu-step-prev');
  const nextBtn = steps.querySelector('.wu-step-next');
  const allBtn = steps.querySelector('.wu-step-showall');
  if (!panels.length) return;
  steps.classList.add('is-enhanced');

  let current = 0;
  const render = () => {
    panels.forEach((p, i) => p.classList.toggle('is-current', i === current));
    dots.forEach((d, i) => d.setAttribute('aria-selected', String(i === current)));
    if (prevBtn) prevBtn.disabled = current === 0;
    if (nextBtn) nextBtn.disabled = current === panels.length - 1;
  };
  const goTo = (i) => {
    current = Math.min(panels.length - 1, Math.max(0, i));
    steps.classList.remove('is-all');
    render();
  };

  dots.forEach((dot, i) => dot.addEventListener('click', () => goTo(i)));
  if (prevBtn) prevBtn.addEventListener('click', () => goTo(current - 1));
  if (nextBtn) nextBtn.addEventListener('click', () => goTo(current + 1));
  if (allBtn) {
    allBtn.addEventListener('click', () => {
      const showingAll = steps.classList.toggle('is-all');
      allBtn.textContent = showingAll ? 'Step through' : 'Show all';
    });
  }
  steps.addEventListener('keydown', (e) => {
    if (steps.classList.contains('is-all')) return;
    if (e.key === 'ArrowRight') goTo(current + 1);
    else if (e.key === 'ArrowLeft') goTo(current - 1);
    else return;
    e.preventDefault();
  });

  render();
});

/* ---------- Writeup pages: ::: tabs ---------- */
document.querySelectorAll('.wu-tabs').forEach((tabs) => {
  const buttons = Array.from(tabs.querySelectorAll(':scope > .wu-tabs-nav > .wu-tab'));
  const panels = Array.from(tabs.querySelectorAll(':scope > .wu-tabs-body > .wu-tabpanel'));
  if (!buttons.length) return;
  tabs.classList.add('is-enhanced');

  const select = (i) => {
    buttons.forEach((b, idx) => {
      b.classList.toggle('is-current', idx === i);
      b.setAttribute('aria-selected', String(idx === i));
      b.tabIndex = idx === i ? 0 : -1;
    });
    panels.forEach((p, idx) => p.classList.toggle('is-current', idx === i));
  };

  buttons.forEach((btn, i) => {
    btn.addEventListener('click', () => select(i));
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') { select((i + 1) % buttons.length); buttons[(i + 1) % buttons.length].focus(); }
      else if (e.key === 'ArrowLeft') { select((i - 1 + buttons.length) % buttons.length); buttons[(i - 1 + buttons.length) % buttons.length].focus(); }
      else return;
      e.preventDefault();
    });
  });

  select(0);
});

/* ---------- Writeup pages: ```session replayable terminal ---------- */
document.querySelectorAll('.wu-session').forEach((session) => {
  const btn = session.querySelector('.wu-session-replay');
  const body = session.querySelector('.wu-session-body');
  if (!btn || !body) return;
  const original = Array.from(body.querySelectorAll('.wu-term-line')).map((el) => ({
    kind: el.getAttribute('data-kind'),
    html: el.innerHTML,
  }));
  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let playing = false;
  btn.addEventListener('click', async () => {
    if (playing) return;
    playing = true;
    session.classList.add('is-replaying');
    btn.disabled = true;
    body.textContent = '';

    if (reduceMotion) {
      original.forEach((row) => {
        const line = document.createElement('span');
        line.className = 'wu-term-line';
        line.setAttribute('data-kind', row.kind);
        line.innerHTML = row.html;
        body.appendChild(line);
      });
    } else {
      for (const row of original) {
        const line = document.createElement('span');
        line.className = 'wu-term-line';
        line.setAttribute('data-kind', row.kind);
        body.appendChild(line);
        if (row.kind === 'cmd') {
          const tmp = document.createElement('div');
          tmp.innerHTML = row.html;
          const prompt = tmp.querySelector('.wu-term-prompt');
          const cmdText = tmp.querySelector('.wu-term-cmd') ? tmp.querySelector('.wu-term-cmd').textContent : '';
          if (prompt) line.appendChild(prompt);
          const cmdEl = document.createElement('span');
          cmdEl.className = 'wu-term-cmd';
          line.appendChild(cmdEl);
          for (let i = 0; i < cmdText.length; i++) {
            cmdEl.textContent += cmdText[i];
            // eslint-disable-next-line no-await-in-loop
            await new Promise((r) => setTimeout(r, 14));
          }
        } else {
          line.innerHTML = row.html;
          // eslint-disable-next-line no-await-in-loop
          await new Promise((r) => setTimeout(r, 40));
        }
      }
    }

    session.classList.remove('is-replaying');
    btn.disabled = false;
    playing = false;
  });
});

/* ---------- Writeup pages: glossary tooltips (tap-to-open on touch) ---------- */
document.querySelectorAll('.wu-gloss').forEach((term) => {
  const pop = document.createElement('span');
  pop.className = 'wu-gloss-pop';
  pop.setAttribute('role', 'tooltip');
  pop.textContent = term.getAttribute('data-def') || '';
  term.appendChild(pop);

  term.addEventListener('click', (e) => {
    e.stopPropagation();
    const isOpen = term.getAttribute('data-open') === 'true';
    document.querySelectorAll('.wu-gloss[data-open="true"]').forEach((el) => el.removeAttribute('data-open'));
    if (!isOpen) term.setAttribute('data-open', 'true');
  });
});
document.addEventListener('click', () => {
  document.querySelectorAll('.wu-gloss[data-open="true"]').forEach((el) => el.removeAttribute('data-open'));
});
/* ---------- Member pages: certificate lightbox (native <dialog>) ---------- */
const lightbox = document.getElementById('lightbox');

if (lightbox && typeof lightbox.showModal === 'function') {
  const lightboxImg = lightbox.querySelector('.lightbox-img');
  let opener = null;

  document.querySelectorAll('a[data-lightbox]').forEach((link) => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      opener = link;
      const thumb = link.querySelector('img');
      lightboxImg.src = link.getAttribute('href');
      lightboxImg.alt = thumb ? thumb.alt : '';
      lightbox.showModal();
    });
  });

  lightbox.querySelector('.lightbox-close').addEventListener('click', () => lightbox.close());
  lightbox.addEventListener('click', (e) => {
    if (e.target === lightbox) lightbox.close();
  });
  lightbox.addEventListener('close', () => {
    if (opener) opener.focus();
  });
}
