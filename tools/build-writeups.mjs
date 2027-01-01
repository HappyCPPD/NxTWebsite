/* Build the on-site writeups from writeups/src/*.md + writeups.config.json.
 *
 *   node tools/build-writeups.mjs
 *
 * Produces writeups.html (all writeups), events/index.html + events/<id>.html,
 * writeups/<slug>.html (one per challenge, flat across events) and
 * members/<slug>.html, and fills the marker regions in index.html and verify.html.
 * The only dependency is the vendored marked (tools/vendor/marked.esm.js),
 * used at build time only. The published pages ship as static HTML with no
 * third-party requests.
 */
import { readFileSync, writeFileSync, readdirSync, mkdirSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { renderBody, splitFrontMatter, esc } from './lib/renderer.mjs';
import { applyGlossary } from './lib/glossary.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const cfg = JSON.parse(readFileSync(join(root, 'tools/writeups.config.json'), 'utf8'));
const glossary = JSON.parse(readFileSync(join(root, 'tools/glossary.json'), 'utf8'));
/* Original challenge info as the CTF platform showed it (description, author, files). Optional. */
const challengesPath = join(root, 'tools/challenges.json');
const challenges = existsSync(challengesPath) ? JSON.parse(readFileSync(challengesPath, 'utf8')) : {};

const SITE = 'NxT_CTFs';
const TAGLINE = 'Break things. Capture flags.';

import { ogTags as ogTagsRaw, SITE_URL, loadDifficulty, relatedFor, buildSearchIndex, writeSitemap } from './lib/data.mjs';

/* Link previews: absolute URLs for canonical/og:url and the share image. */
const OG_IMAGE = 'images/brand/logo-v2.png';
const ogTags = ({ title, desc, url = '' }) =>
  ogTagsRaw({ title, desc, url: SITE_URL + url, image: SITE_URL + OG_IMAGE });

/* Difficulty (AI-rated, team overrides win) and related writeups, attached to each challenge. */
const difficulty = loadDifficulty(root);
for (const ev of cfg.events) {
  for (const c of ev.challenges) {
    c.difficulty = difficulty.get(c.slug) || null;
    c.related = relatedFor(cfg, c.slug, 3);
  }
}

/* Cache-busting: every CSS/JS file gets a short content hash in its ?v= query,
 * so a browser refetches exactly when the file changes. */
const CSS_FILES = ['css/fonts.css', 'css/base.css', 'css/components.css', 'css/pages.css'];
const hashOf = (rel) => createHash('sha1').update(readFileSync(join(root, rel))).digest('hex').slice(0, 8);
const versioned = (prefix, rel) => `${prefix}${rel}${existsSync(join(root, rel)) ? `?v=${hashOf(rel)}` : ''}`;
const cssLinks = (prefix) =>
  CSS_FILES.map((f) => `<link rel="stylesheet" href="${versioned(prefix, f)}" />`).join('\n');
const jsTags = (prefix, extra = []) =>
  ['js/script.js', ...extra].map((f) => `<script src="${versioned(prefix, f)}" defer></script>`).join('\n');

const catName = {
  ai: 'AI', pwn: 'Pwn', rev: 'Rev', crypto: 'Crypto', misc: 'Misc', web: 'Web', forensics: 'Forensics', osint: 'OSINT',
  blockchain: 'Blockchain', ad: 'AD', android: 'Android', hardware: 'Hardware', dfir: 'DFIR', malware: 'Malware',
};
const catLabel = (k) => catName[k] || k;
const plural = (n, word) => `${n} ${n === 1 ? word : `${word}s`}`;
const placementFor = (ev, member) => (member && ev.placements?.[member.slug]) || ev.result.placement;
const eventsNewestFirst = () =>
  [...cfg.events].sort((a, b) => Date.parse(b.result.date) - Date.parse(a.result.date));
const eventById = new Map(cfg.events.map((e) => [e.id, e]));
const totalWriteups = cfg.events.reduce((n, e) => n + e.challenges.length, 0);

/* "50th" of "of 544" -> share of the field we beat. Null when not numeric. */
function fieldShare(ev) {
  const place = /^(\d+)/.exec(String(ev.result.placement));
  const size = /of\s+([\d,]+)/.exec(String(ev.result.field || ''));
  if (!place || !size) return null;
  const p = Number(place[1]);
  const n = Number(size[1].replace(/,/g, ''));
  if (!n || p > n) return null;
  return { place: p, size: n, pct: Math.round(((n - p) / n) * 1000) / 10 };
}
const pctBar = (share) =>
  `<span class="pct"><span class="pct-bar" aria-hidden="true"><span style="width:${share.pct}%"></span></span>${share.pct.toFixed(1)}%</span>`;

/* Who played an event: the members whose list includes it, else the team string. */
function playedBy(ev) {
  const names = cfg.members.filter((m) => (m.events || []).includes(ev.id)).map((m) => m.handle);
  return (names.length ? names : [ev.team]).join(', ');
}

/* ---------- shell ---------- */
function navHtml(prefix, active = 'writeups') {
  const cur = (name) => (name === active ? ' aria-current="page"' : '');
  return `<header class="top">
  <div class="wrap">
    <a class="brand" href="${prefix}index.html"><img src="${prefix}images/brand/logo-96.webp" alt="" width="34" height="34" />${SITE}</a>
    <nav aria-label="Main">
      <ul>
        <li><a href="${prefix}writeups.html"${cur('writeups')}>Writeups</a></li>
        <li><a href="${prefix}events/index.html"${cur('events')}>Events</a></li>
        <li><a href="${prefix}index.html#team"${cur('team')}>Team</a></li>
      </ul>
    </nav>
  </div>
</header>`;
}

function footerHtml(prefix, hint = false) {
  return `<footer class="foot">
  <div class="wrap">
    <div>
      <a href="${prefix}index.html" class="foot-brand"><img src="${prefix}images/brand/logo-96.webp" alt="" width="28" height="28" />${SITE}</a>
      <p>A team built around curiosity, persistence, and the occasional 3am breakthrough.</p>
    </div>
    <div class="foot-links">
      <a href="https://discord.gg/AnmfSNMvS" target="_blank" rel="noopener noreferrer">Discord</a>
      <a href="https://github.com/HappyCPPD/NxT-s-Team-Library" target="_blank" rel="noopener noreferrer">GitHub</a>
      <a href="https://ctftime.org/team/442864" target="_blank" rel="noopener noreferrer">CTFtime</a>
    </div>
    <div class="foot-bottom">
      <span>&copy; 2026 ${SITE}. ${TAGLINE}</span>
      ${hint ? '<span>Two flags on this page. One is in the sandbox.</span>' : ''}
    </div>
  </div>
</footer>`;
}

/* Breadcrumb + title + optional meta/description/extras on one left edge.
 * `h1Html` is the full <h1>; `lead` is an optional avatar beside the title block. */
function crumbsHtml(items) {
  const parts = items.map((it, i) =>
    it.href && i < items.length - 1 ? `<a href="${it.href}">${it.label}</a>` : `<span>${it.label}</span>`);
  return `<nav class="crumbs" aria-label="Breadcrumb">${parts.join('<span aria-hidden="true">&nbsp;/&nbsp;</span>')}</nav>`;
}

function pageHeader({ crumbs, title, meta = '', desc = '', extra = '', lead = '' }) {
  return `${crumbsHtml(crumbs)}

  <header class="page-head${lead ? ' has-lead' : ''}">
    ${lead}
    <div class="page-head-body">
      <h1>${title}</h1>
      ${meta ? `<div class="page-meta">${meta}</div>` : ''}
      ${desc ? `<p class="page-desc">${desc}</p>` : ''}
      ${extra}
    </div>
  </header>`;
}

function page({ prefix, title, desc, body, navActive = 'writeups', scripts = [], url = '', head = '' }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${esc(title)}</title>
<meta name="description" content="${esc(desc)}" />
<meta name="color-scheme" content="light dark" />
<link rel="icon" href="${prefix}images/brand/logo-96.webp" type="image/webp" />
${ogTags({ title, desc, url, image: 'images/brand/logo-320.webp' })}
<link rel="preload" href="${prefix}fonts/atkinson-next-400-latin.woff2" as="font" type="font/woff2" crossorigin />
${cssLinks(prefix)}
<script>document.documentElement.classList.add('js');</script>
${head}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>

${navHtml(prefix, navActive)}

${body}

${footerHtml(prefix)}

${jsTags(prefix, scripts)}
</body>
</html>
`;
}

/* ---------- marker regions (index.html, verify.html) ---------- */
function injectMarkers(file, blocks, indent = '    ') {
  const path = join(root, file);
  let html = readFileSync(path, 'utf8');
  for (const [name, inner] of Object.entries(blocks)) {
    const re = new RegExp(String.raw`<!-- build:${name} -->[\s\S]*?<!-- /build:${name} -->`);
    if (!re.test(html)) throw new Error(`${file} is missing <!-- build:${name} --> markers`);
    html = html.replace(re, () => `<!-- build:${name} -->
${indent}${inner}
${indent}<!-- /build:${name} -->`);
  }
  writeFileSync(path, html);
  console.log(`updated ${file}`);
}

/* ---------- home ---------- */
function resultRows() {
  return eventsNewestFirst()
    .filter((ev) => fieldShare(ev))
    .slice(0, 5)
    .map((ev) => {
      const s = fieldShare(ev);
      return `<tr><td><a href="events/${esc(ev.id)}.html">${esc(ev.event)}</a></td><td class="num"><span class="place">${esc(ev.result.placement)}</span> <span class="of">of ${s.size.toLocaleString('en-US')}</span></td><td class="num">${pctBar(s)}</td></tr>`;
    })
    .join('\n            ');
}

function resultsTable() {
  return `<div class="frame">
        <table class="results">
          <caption class="sr-only">Latest results, newest first</caption>
          <thead><tr><th scope="col">Event</th><th scope="col" class="num">Placed</th><th scope="col" class="num">Share of the field we beat</th></tr></thead>
          <tbody>
            ${resultRows()}
          </tbody>
        </table>
      </div>`;
}

const initials = (s) => esc(String(s).slice(0, 3));
function memberSub(m) {
  return [m.role, (m.focus || []).join(', ')].filter(Boolean).join('. ');
}

function teamCards() {
  const cards = [...cfg.members]
    .sort((a, b) => (a.order ?? 99) - (b.order ?? 99))
    .map((m) => {
      const n = (m.events || []).filter((id) => eventById.has(id)).length;
      return `<li>
        <span class="hexav" aria-hidden="true"><img src="${esc(m.avatar)}" alt="" width="56" height="56" loading="lazy" /></span>
        <div><b><a href="members/${esc(m.slug)}.html">${esc(m.handle)}</a></b>${memberSub(m) ? `<span class="role">${esc(memberSub(m))}</span>` : ''}<span class="tm-meta"><a href="members/${esc(m.slug)}.html">${n ? plural(n, 'event') + ' played' : 'View page'}</a></span></div>
      </li>`;
    })
    .join('\n        ');
  return `<ul class="team">
        ${cards}
      </ul>`;
}

function buildHome() {
  injectMarkers('index.html', {
    og: ogTags({ title: `${SITE}: ${TAGLINE}`, desc: homeDesc, url: '', image: 'images/brand/logo-320.webp' }),
    nav: navHtml('', ''),
    results: resultsTable(),
    team: teamCards(),
    footer: footerHtml('', true),
  });
  injectMarkers('index.html', { css: cssLinks(''), js: jsTags('') }, '');
}
const homeDesc = `${SITE} is a CTF team. We write up every challenge we solve, so you can learn how it was broken.`;

/* ---------- shared bits ---------- */
/* Every list row shows the writeup's summary (its config blurb, flag removed), as the old listings did. */
const bySlug = new Map(cfg.events.flatMap((ev) => ev.challenges.map((c) => [c.slug, c])));
const blurbOf = (slug) => {
  const c = bySlug.get(slug);
  return c && c.blurb ? redactFlags(c.blurb, c) : '';
};
const row = (href, name, sub, meta, blurb = '') =>
  `<li><a href="${href}"><span class="wt">${esc(name)}</span><span class="ws">${esc(sub)}</span>${blurb ? `<span class="wb">${esc(blurb)}</span>` : ''}<span class="wm">${meta}</span></a></li>`;

/* CTFtime rating weight. 0 means listed but unrated; no weight means CTFtime doesn't list the event. */
const weightText = (r) => (r.weight == null ? 'Not on CTFtime' : r.weight === 0 ? '0 (unrated)' : r.weight.toFixed(2));

function statsHtml(ev, member) {
  const r = ev.result;
  const s = fieldShare(ev);
  const rest = r.field || r.league || '';
  const items = [
    `<div><dt>Placed</dt><dd><span class="place">${esc(placementFor(ev, member))}</span>${rest ? ` <span class="of">${esc(rest)}</span>` : ''}</dd></div>`,
    s && !member ? `<div><dt>Share of the field we beat</dt><dd>${pctBar(s)}</dd></div>` : '',
    `<div><dt>Solves</dt><dd>${esc(r.solves)}</dd></div>`,
    r.points != null ? `<div><dt>Points</dt><dd>${esc(r.points)}</dd></div>` : '',
    `<div><dt>CTFtime weight</dt><dd>${weightText(r)}</dd></div>`,
    member ? '' : `<div><dt>Played by</dt><dd>${esc(playedBy(ev))}${ev.org ? `, ${esc(ev.org)}` : ''}</dd></div>`,
  ].filter(Boolean);
  return `<dl class="stats">
      ${items.join('\n      ')}
    </dl>`;
}

/* ---------- writeups.html: every writeup, rendered server-side ---------- */
function buildAllWriteups() {
  const cats = {};
  const rows = [];
  const anyDiff = cfg.events.some((e) => e.challenges.some((c) => c.difficulty));
  for (const ev of eventsNewestFirst()) {
    for (const c of ev.challenges) {
      cats[c.category] = (cats[c.category] || 0) + 1;
      const k = [c.name, c.subtitle, c.blurb, catLabel(c.category), c.category, ev.event].join(' ').toLowerCase();
      rows.push(`<li class="wl-item" data-s="${esc(c.slug)}" data-c="${esc(c.category)}" data-d="${c.difficulty ? c.difficulty.level : ''}" data-k="${esc(k)}"><a href="writeups/${esc(c.slug)}.html"><span class="wt">${esc(c.name)}</span><span class="ws">${esc(c.subtitle)}</span>${blurbOf(c.slug) ? `<span class="wb">${esc(blurbOf(c.slug))}</span>` : ''}<span class="wm">${esc(catLabel(c.category))}, ${esc(ev.event)}</span></a></li>`);
    }
  }
  const catButtons = Object.keys(cats)
    .sort((a, b) => catLabel(a).localeCompare(catLabel(b)))
    .map((k) => `<button type="button" data-cat="${esc(k)}" aria-pressed="false">${esc(catLabel(k))} <span>${cats[k]}</span></button>`)
    .join('\n          ');
  const diffLabels = ['Easy', 'Medium', 'Hard', 'Insane'];
  const diffButtons = diffLabels
    .map((l, i) => `<button type="button" data-diff="${i + 1}" aria-pressed="false">${l} for us</button>`)
    .join('\n          ');
  const evIds = JSON.stringify(cfg.events.map((e) => e.id));

  const body = `<main class="page-main" id="main">
  <div class="wrap">
  ${pageHeader({
    crumbs: [{ href: 'index.html', label: SITE }, { label: 'Writeups' }],
    title: 'Writeups',
    desc: `${totalWriteups} solves across ${cfg.events.length} events. Each one explains the root cause first, then the exploit. Search by name, technique or event.`,
  })}

  <div class="browse">
    <div class="search">
      <label for="wuSearch">Search writeups</label>
      <input id="wuSearch" type="search" autocomplete="off" placeholder="e.g. steghide, SSTI, L3m0n">
    </div>
    <div class="filter-row">
      <span class="filter-label" id="wuCatLabel">Category</span>
      <div class="cats" id="wuCats" role="group" aria-labelledby="wuCatLabel">
          ${catButtons}
      </div>
    </div>
    <div class="filter-row"${anyDiff ? '' : ' hidden'}>
      <span class="filter-label" id="wuDiffLabel">Difficulty for us <span class="meta">(rated by team)</span></span>
      <div class="cats" id="wuDiff" role="group" aria-labelledby="wuDiffLabel">
          ${diffButtons}
      </div>
    </div>
    <p class="meta" id="wuCount" aria-live="polite">${totalWriteups} writeups</p>
    <div class="frame">
      <ul class="wlist" id="wuList">
${rows.join('\n')}
      </ul>
      <div class="empty" id="wuEmpty" hidden><p>No writeups match. Try a shorter search or fewer filters.</p><button class="btn btn-ghost btn-sm" type="button" id="wuClear">Clear search and filters</button></div>
    </div>
    <nav id="wuPager" aria-label="Pages"></nav>
  </div>
  <p class="page-note" style="margin-top:28px">Solve scripts and challenge archives are not published here. Ask in <a href="https://discord.gg/AnmfSNMvS" target="_blank" rel="noopener noreferrer">Discord</a>.</p>
  </div>
</main>`;

  writeFileSync(
    join(root, 'writeups.html'),
    page({
      prefix: '',
      title: `Writeups · ${SITE}`,
      desc: `All ${totalWriteups} ${SITE} challenge writeups, searchable by name, technique, category and event.`,
      url: 'writeups.html',
      scripts: ['js/search.js'],
      /* Old links were writeups.html#<event-id>; send them to the event page even if search.js fails. */
      head: `<script>(function(){var h=location.hash.slice(1);if(${evIds}.indexOf(h)>-1)location.replace('events/'+h+'.html');})();</script>`,
      body,
    })
  );
  console.log('wrote writeups.html');
}

/* ---------- events ---------- */
function buildEventsIndex() {
  const items = eventsNewestFirst()
    .map((ev) => {
      const r = ev.result;
      const s = fieldShare(ev);
      const rest = r.field || r.league || '';
      return `<li class="tl-item">
      <p class="tl-date">${esc(r.date)}</p>
      <h2><a href="${esc(ev.id)}.html">${esc(ev.event)}</a></h2>
      <p class="tl-sub">${plural(ev.challenges.length, 'writeup')} &middot; Played by ${esc(playedBy(ev))} &middot; ${r.weight == null ? '' : 'CTFtime weight '}${weightText(r)}</p>
      <div class="tl-res"><span><span class="place">${esc(r.placement)}</span>${rest ? ` <span class="of">${esc(rest)}</span>` : ''}</span>${s ? pctBar(s) : ''}</div>
    </li>`;
    })
    .join('\n    ');
  const body = `<main class="page-main" id="main">
  <div class="wrap">
  ${pageHeader({
    crumbs: [{ href: '../index.html', label: SITE }, { label: 'Events' }],
    title: 'Events',
    desc: `The ${cfg.events.length} competitions we played in 2026, newest first. Each bar shows the share of the field we beat.`,
  })}
  <ol class="timeline">
    ${items}
  </ol>
  </div>
</main>`;
  writeFileSync(
    join(root, 'events', 'index.html'),
    page({ prefix: '../', title: `Events · ${SITE}`, desc: `Every CTF ${SITE} played in 2026, with placements and writeups.`, url: 'events/index.html', body, navActive: 'events' })
  );
  console.log('wrote events/index.html');
}

function buildEvent(ev) {
  const rows = ev.challenges
    .map((c) => row(`../writeups/${esc(c.slug)}.html`, c.name, c.subtitle, esc(catLabel(c.category)), blurbOf(c.slug)))
    .join('\n        ');
  const body = `<main class="page-main" id="main">
  <div class="wrap">
  ${pageHeader({
    crumbs: [{ href: '../index.html', label: SITE }, { href: 'index.html', label: 'Events' }, { label: esc(ev.event) }],
    title: esc(ev.event),
    meta: ev.result.date ? `<span>${esc(ev.result.date)}</span>` : '',
    extra: statsHtml(ev),
  })}
  <div class="frame">
    <ul class="wlist">
        ${rows}
    </ul>
  </div>
  <p class="page-note"><a href="index.html">All events</a> &middot; <a href="../writeups.html">All writeups</a></p>
  </div>
</main>`;
  writeFileSync(
    join(root, 'events', `${ev.id}.html`),
    page({
      prefix: '../',
      title: `${ev.event} writeups · ${SITE}`,
      desc: `${SITE} writeups for ${ev.event}: ${plural(ev.challenges.length, 'challenge')}.`,
      url: `events/${ev.id}.html`,
      body,
      navActive: 'events',
    })
  );
  console.log(`wrote events/${ev.id}.html`);
}

/* ---------- writeup detail pages ---------- */

/* The flag must never render in the page body: drop a "## Flag" section that holds
 * nothing but the flag, and mask any other occurrence (solver output, prose). */
function maskFlag(flag) {
  const m = /^([^{]*)\{[\s\S]*\}$/.exec(flag);
  return m ? `${m[1]}{…}` : '[flag]';
}
function redactFlag(md, flag) {
  if (!flag || flag.length < 6) return md;
  const lines = md.split('\n');
  const out = [];
  let fence = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (fence) { if (line.trim().startsWith(fence)) fence = null; out.push(line); continue; }
    const fm = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fm) { fence = fm[1]; out.push(line); continue; }
    if (/^##\s+Flag(\(s\))?\s*$/i.test(line)) {
      let j = i + 1;
      let f2 = null;
      for (; j < lines.length; j++) {
        const l = lines[j];
        if (f2) { if (l.trim().startsWith(f2)) f2 = null; continue; }
        const g = /^\s*(`{3,}|~{3,})/.exec(l);
        if (g) { f2 = g[1]; continue; }
        if (/^##\s/.test(l)) break;
      }
      const section = lines.slice(i + 1, j).join('\n');
      const rest = section.split(flag).join('').replace(/`{3,}[^\n]*|~{3,}/g, '').replace(/\s+/g, ' ').trim();
      if (rest.length < 120) { i = j - 1; continue; }
    }
    out.push(line);
  }
  return out.join('\n').split(flag).join(maskFlag(flag));
}

/* A challenge may carry a second flag (e.g. user + root). Both are shown in the
 * flag box and masked everywhere in the body. */
const flagsOf = (c) => [c.flag, c.flag2].filter(Boolean);
const redactFlags = (md, c) => flagsOf(c).reduce((acc, f) => redactFlag(acc, f), md);
const flagDisplay = (c) => flagsOf(c).join('   \u00b7   ');

/* A leading blockquote is the challenge brief. */
function splitBrief(md) {
  const lines = md.replace(/^\s+/, '').split('\n');
  let n = 0;
  while (n < lines.length && /^>/.test(lines[n])) n++;
  if (!n) return { brief: '', rest: md };
  const brief = lines.slice(0, n).map((l) => l.replace(/^>\s?/, '')).join('\n').trim();
  return { brief, rest: lines.slice(n).join('\n') };
}

const EXCLUDED_STOPS = /^(\d+\.\s*)?(flags?\b.*|summary|tl;?dr|notes?|files|artifacts?\b.*|takeaways?|lessons?\b.*|references?|post-?mortem|notes?\s*\/\s*pitfalls?)$/i;
const hexSvg = (n) =>
  `<svg class="hx" viewBox="0 0 58 58" aria-hidden="true"><polygon class="bg" points="29,3 52,16 52,42 29,55 6,42 6,16"/><polygon class="lo" points="29,3 6,16 6,42 29,55"/><polygon class="hi" points="29,3 52,16 52,42 29,55"/><polygon class="edge" points="29,3 52,16 52,42 29,55 6,42 6,16"/><text x="29" y="36" text-anchor="middle">${n}</text></svg>`;

function attackPath(toc) {
  const stops = toc
    .filter((t) => t.level === 2 && !EXCLUDED_STOPS.test(t.text.replace(/^\s*\d+[.)]\s*/, '').trim()))
    .map((t) => ({ id: t.id, text: t.text.replace(/^\s*\d+[.)]\s*/, '') }));
  if (stops.length < 3) return '';
  const items = stops
    .map((s, i) => `<li><a class="stop" href="#${s.id}" data-state="next">${hexSvg(i + 1)}<span class="lbl">${s.text}</span></a></li>`)
    .join('\n          ');
  const horizontal = stops.length <= 6;
  return `<section id="path" data-spoil="solution">
        <div class="path-h"><h2 class="sech">Attack path</h2><p class="muted small">Follow the route from first look to the flag. Select a stop to jump to that section.</p></div>
        <ol class="route${horizontal ? ' route-h' : ''}" style="--n:${stops.length}">
          ${items}
        </ol>
      </section>`;
}

function renderToc(toc) {
  /* The flag gets its own entry below, so skip the writeup's own "## Flag" heading. */
  const items = toc
    .filter((t) => t.level === 2 && !/^flags?$/i.test(t.text.replace(/<[^>]+>/g, '').trim()))
    .map((t) => `<li><a href="#${t.id}">${t.text}</a></li>`);
  return `<ul class="toc">
            <li><a href="#tldr">TL;DR</a></li>
            ${items.join('\n            ')}
            <li><a href="#flag-sec">Flag</a></li>
          </ul>`;
}

/* The challenge as the CTF platform showed it: description, author, files.
 * Source text is untrusted (copied from platform dumps), so tags are stripped before
 * rendering as markdown, and the writeup's own flag is masked. */
const fmtBytes = (n) =>
  n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`;
function challengeCard(c, briefHtml) {
  const info = challenges[c.slug] || {};
  const desc = info.description
    ? renderBody(redactFlags(String(info.description).replace(/<[^>]*>/g, ''), c), { frontMatter: false }).html
    : briefHtml;
  const files = Array.isArray(info.files) ? info.files.filter((f) => f && f.name) : [];
  const facts = [
    info.author ? `<div><dt>Author</dt><dd>${esc(info.author)}</dd></div>` : '',
    files.length
      ? `<div class="chall-files"><dt>${files.length === 1 ? 'File' : 'Files'}</dt><dd><ul>${files
          .map((f) => `<li><code>${esc(f.name)}</code>${Number.isInteger(f.size) ? `<span class="meta">${fmtBytes(f.size)}</span>` : ''}</li>`)
          .join('')}</ul></dd></div>`
      : '',
    info.instance ? `<div><dt>Instance</dt><dd>Live instance<span class="meta">Offline since the event ended</span></dd></div>` : '',
  ].filter(Boolean);
  if (!desc && !facts.length) return '';
  return `<section class="chall" aria-labelledby="chall-h">
          <h2 class="sech" id="chall-h">The challenge</h2>
          ${desc ? `<div class="chall-desc">${desc}</div>` : ''}
          ${facts.length ? `<dl class="chall-facts">${facts.join('')}</dl>` : ''}
        </section>`;
}

function buildDetail(ev, c, i) {
  const md = readFileSync(join(root, 'writeups/src', `${c.slug}.md`), 'utf8');
  const { brief, rest } = splitBrief(redactFlags(splitFrontMatter(md), c));
  /* A "brief" that is only the masked flag is not a brief. */
  const briefText = brief.split(maskFlag(c.flag)).join('').replace(/[\s`>*_]/g, '');
  const briefHtml = briefText.length > 20 ? renderBody(brief, { frontMatter: false }).html : '';
  const { html: rendered, toc } = renderBody(rest, { frontMatter: false });
  const html = applyGlossary(rendered, glossary);
  const prev = ev.challenges[i - 1];
  const next = ev.challenges[i + 1];
  const evHref = `../events/${ev.id}.html`;
  const blurb = redactFlags(c.blurb, c);

  const pn = (it, dir, fallbackLabel) =>
    it
      ? `<a href="${it.slug}.html"><span>${dir}</span><b>${esc(it.name)}</b></a>`
      : `<a href="${evHref}"><span>${fallbackLabel}</span><b>${esc(ev.event)}</b></a>`;
  const pager = `<nav class="pn" aria-label="More from ${esc(ev.event)}">
          ${pn(prev, 'Previous', 'Event')}
          ${pn(next, 'Next', 'Event')}
        </nav>`;

  const diff = c.difficulty
    ? `<div><dt>Difficulty</dt><dd>${esc(c.difficulty.label)} for us<span class="meta" title="${esc(c.difficulty.reason || '')}">Rated by team</span></dd></div>`
    : '';
  const solver = c.author
    ? `<div><dt>Solved by</dt><dd><span class="solver"><span class="hexav" aria-hidden="true">${initials(c.author)}</span>${esc(c.author)}</span></dd></div>`
    : '';

  const related = (c.related || []).length
    ? `<section class="related" aria-labelledby="rel-h">
          <h2 class="sech" id="rel-h">Related writeups</h2>
          <div class="frame"><ul class="wlist">
            ${c.related.map((r) => row(`${esc(r.slug)}.html`, r.name, r.subtitle, `${esc(catLabel(r.category))}, ${esc(r.event)}`, blurbOf(r.slug))).join('\n            ')}
          </ul></div>
        </section>`
    : '';

  const body = `<main class="page-main" id="main">
  <div class="wrap">
  ${crumbsHtml([{ href: '../writeups.html', label: 'Writeups' }, { href: evHref, label: esc(ev.event) }, { label: esc(c.name) }])}
  <div class="wu" id="wu" data-level="hints" style="margin-top:20px">
    <article class="wu-main">
      <header class="wu-head">
        <h1>${esc(c.name)}</h1>
        ${c.subtitle ? `<p class="wu-deck">${esc(c.subtitle)}</p>` : ''}
        <dl class="facts">
          <div><dt>Event</dt><dd><a href="${evHref}">${esc(ev.event)}</a></dd></div>
          <div><dt>Category</dt><dd>${esc(catLabel(c.category))}</dd></div>
          ${diff}
          ${solver}
        </dl>
        ${challengeCard(c, briefHtml)}
      </header>

      ${blurb ? `<section class="tldr" id="tldr" aria-labelledby="tldr-h" data-spoil="solution">
        <h2 class="sech" id="tldr-h">TL;DR</h2>
        <p>${esc(blurb)}</p>
      </section>` : ''}

      <div class="locked" id="wuLock" hidden><span>The walkthrough is hidden in challenge mode.</span><button class="btn btn-ghost btn-sm" type="button">Show the walkthrough</button></div>

      ${attackPath(toc)}

      <div class="prose" id="wuBody" data-spoil="solution">
${html}
      </div>

      <section class="flagbox" id="flag-sec" aria-labelledby="flag-h">
        <h2 class="sech" id="flag-h">${c.flag2 ? 'Flags' : 'Flag'}</h2>
        <p class="muted small">Hidden until you ask for it, so reading the writeup does not spoil the answer.</p>
        <div class="flagrow">
          <button class="btn btn-primary" type="button" id="reveal">Reveal flag${c.flag2 ? 's' : ''}</button>
          <code class="flagval" id="flagval" hidden>${esc(flagDisplay(c))}</code>
          <button class="btn btn-ghost" type="button" id="copy" hidden>Copy flag</button>
        </div>
        <details class="flag-fallback"><summary>Show the flag${c.flag2 ? 's' : ''}</summary><code class="flagval">${esc(flagDisplay(c))}</code></details>
      </section>

      ${related}
      ${pager}
    </article>

    <aside class="rail" aria-label="Writeup tools">
      <div class="rail-box spoil-box">
        <fieldset class="spoil">
          <legend>How much to show</legend>
          <div class="seg">
            <label><input type="radio" name="lvl" value="none">None</label>
            <label><input type="radio" name="lvl" value="hints" checked>Hints</label>
            <label><input type="radio" name="lvl" value="all">Everything</label>
          </div>
          <p class="meta" id="lvlHelp" aria-live="polite"></p>
        </fieldset>
      </div>
      <nav class="rail-box tocbox" aria-labelledby="toc-h">
        <h2 id="toc-h">On this page</h2>
        ${renderToc(toc)}
      </nav>
    </aside>
  </div>
  </div>
</main>`;

  writeFileSync(
    join(root, 'writeups', `${c.slug}.html`),
    page({
      prefix: '../',
      title: `${c.name} · ${ev.event} writeup · ${SITE}`,
      desc: blurb,
      url: `writeups/${c.slug}.html`,
      scripts: ['js/writeup.js'],
      body,
    })
  );
  console.log(`wrote writeups/${c.slug}.html`);
}

/* ---------- member pages ---------- */
function memberEventBlock(ev, m) {
  const hasWhen = ev.challenges.some((c) => c.solved);
  const rows = ev.challenges
    .map((c) => `          <tr>
            <th scope="row" class="solve-chal"><a href="../writeups/${c.slug}.html">${esc(c.name)}</a></th>
            <td class="solve-cat">${esc(catLabel(c.category))}</td>
            ${hasWhen ? `<td class="solve-when">${c.solved ? esc(c.solved) : ''}</td>` : ''}
          </tr>`)
    .join('\n');

  const certDims = ev.certW && ev.certH ? ` width="${ev.certW}" height="${ev.certH}"` : '';
  const cert = ev.cert
    ? `<figure class="cert-thumb">
          <a href="../${esc(ev.cert)}" data-lightbox aria-label="View certificate full size">
            <img src="../${esc(ev.cert)}"${certDims} alt="${esc(ev.certAlt || ev.event + ' certificate')}" loading="lazy" />
          </a>
          <figcaption>Certificate of participation</figcaption>
        </figure>`
    : '';

  return `    <article class="mp-event">
      <div class="mp-event-head">
        <h2><a href="../events/${esc(ev.id)}.html">${esc(ev.event)}</a></h2>
        ${ev.result.date ? `<p class="meta">${esc(ev.result.date)}</p>` : ''}
      </div>
      <div class="mp-event-summary">
        ${statsHtml(ev, m)}
        ${cert}
      </div>
      <div class="table-scroll">
        <table class="data-table solve-table">
          <caption class="sr-only">Challenges solved at ${esc(ev.event)}</caption>
          <thead>
            <tr>
              <th scope="col">Challenge</th>
              <th scope="col">Category</th>
              ${hasWhen ? '<th scope="col">Solved</th>' : ''}
            </tr>
          </thead>
          <tbody>
${rows}
          </tbody>
        </table>
      </div>
    </article>`;
}

function buildMembers() {
  mkdirSync(join(root, 'members'), { recursive: true });

  for (const m of cfg.members) {
    const events = (m.events || []).map((id) => eventById.get(id)).filter(Boolean);
    const focus = (m.focus || []).length
      ? `<ul class="tags">${m.focus.map((f) => `<li class="tag">${esc(f)}</li>`).join('')}</ul>`
      : '';
    const linkedin = m.linkedin
      ? `<p class="mp-links"><a href="${esc(m.linkedin)}" target="_blank" rel="noopener noreferrer">LinkedIn</a></p>`
      : '';
    const eventsHtml = events.length
      ? events.map((ev) => memberEventBlock(ev, m)).join('\n\n')
      : '    <p class="muted">No events logged yet.</p>';

    const header = pageHeader({
      crumbs: [{ href: '../index.html', label: SITE }, { href: '../index.html#team', label: 'Team' }, { label: esc(m.handle) }],
      title: `${esc(m.handle)}${m.role ? ` <span class="page-sub">${esc(m.role)}</span>` : ''}`,
      meta: focus,
      desc: m.bio ? esc(m.bio) : '',
      extra: linkedin,
      lead: `<img class="mp-avatar" src="../${esc(m.avatar)}" alt="${esc(m.handle)}" width="96" height="96" />`,
    });

    const lightbox = `<dialog class="lightbox" id="lightbox" aria-label="Certificate">
  <button type="button" class="lightbox-close" aria-label="Close">&times;</button>
  <img class="lightbox-img" alt="" />
</dialog>`;

    const body = `<main class="page-main" id="main">
  <div class="wrap">
  ${header}

  <section aria-label="Events played">
${eventsHtml}
  </section>
  ${lightbox}
  </div>
</main>`;

    writeFileSync(
      join(root, 'members', `${m.slug}.html`),
      page({
        prefix: '../',
        title: `${m.handle} · ${SITE}`,
        desc: `${m.handle}, ${SITE}. ${m.bio || ''}`.trim(),
        url: `members/${m.slug}.html`,
        body,
        navActive: 'team',
      })
    );
    console.log(`wrote members/${m.slug}.html`);
  }
}

/* ---------- run ---------- */
buildHome();
injectMarkers('verify.html', { css: cssLinks(''), nav: navHtml('', ''), footer: footerHtml('') });
buildAllWriteups();
mkdirSync(join(root, 'events'), { recursive: true });
buildEventsIndex();
cfg.events.forEach(buildEvent);
cfg.events.forEach((ev) => ev.challenges.forEach((c, i) => buildDetail(ev, c, i)));
buildMembers();
console.log(`wrote writeups/index.json (${buildSearchIndex(cfg, root, difficulty)} entries)`);
writeSitemap(cfg, root, SITE_URL);
console.log('wrote sitemap.xml, robots.txt');

/* sanity: warn on stray src files not in any event */
const known = new Set(cfg.events.flatMap((ev) => ev.challenges.map((c) => `${c.slug}.md`)));
for (const f of readdirSync(join(root, 'writeups/src'))) {
  if (f.endsWith('.md') && !known.has(f)) console.warn(`! ${f} in writeups/src has no config entry`);
}
