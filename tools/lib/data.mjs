// Build data: search index, difficulty, related, sitemap, OG tags. Pure Node, no deps.
import fs from 'node:fs';
import path from 'node:path';

export const SITE_URL = 'https://happycppd.github.io/NxTWebsite/'; // from git remote HappyCPPD/NxTWebsite

const FLAG_RE = /\w+\{[^}]*\}/g;
const LABELS = ['', 'Easy', 'Medium', 'Hard', 'Insane'];

function* allChallenges(cfg) {
  for (const ev of cfg.events) for (const c of ev.challenges) yield { c, ev };
}
function stripFlags(text, flag) {
  let s = String(text || '');
  if (flag) s = s.split(flag).join('');
  return s.replace(FLAG_RE, '').replace(/\s+/g, ' ').trim();
}
function headings(md) {
  const out = [];
  let fence = false;
  for (const line of md.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) { fence = !fence; continue; }
    if (fence) continue;
    const m = /^#{2,3}\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) out.push(m[1].replace(/[`*_]/g, ''));
  }
  return out;
}

export function loadDifficulty(root) {
  // AI ratings (difficulty.json) first, then hand-edited team overrides on top.
  const map = new Map();
  const apply = (file, source) => {
    const f = path.join(root, 'tools', file);
    if (!fs.existsSync(f)) return;
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    for (const [slug, v] of Object.entries(j)) {
      const level = Number(v && v.level);
      if (!(level >= 1 && level <= 4)) continue;
      const prev = map.get(slug);
      const reason = v.reason != null ? String(v.reason) : (prev ? prev.reason : '');
      map.set(slug, { level, label: LABELS[level], reason, source });
    }
  };
  apply('difficulty.json', 'ai');
  apply('difficulty-overrides.json', 'team');
  return map;
}

export function buildSearchIndex(cfg, root, difficulty) {
  const out = [];
  for (const { c, ev } of allChallenges(cfg)) {
    let md = '';
    try { md = fs.readFileSync(path.join(root, 'writeups', 'src', c.slug + '.md'), 'utf8'); } catch {}
    const blurb = stripFlags(c.blurb, c.flag);
    const name = stripFlags(c.name, c.flag);
    const sub = stripFlags(c.subtitle, c.flag);
    const heads = stripFlags(headings(md).join(' '), c.flag);
    const d = difficulty && difficulty.get ? difficulty.get(c.slug) : null;
    const k = [name, sub, blurb, c.category, ev.event, heads].join(' ').toLowerCase().replace(/\s+/g, ' ');
    out.push({ s: c.slug, n: name, t: sub, c: c.category, e: ev.event, ei: ev.id, d: d ? d.level : null, b: blurb, k });
  }
  fs.mkdirSync(path.join(root, 'writeups'), { recursive: true });
  fs.writeFileSync(path.join(root, 'writeups', 'index.json'), JSON.stringify(out));
  return out.length;
}

export function relatedFor(cfg, slug, n = 3) {
  const all = [...allChallenges(cfg)];
  const me = all.find((x) => x.c.slug === slug);
  if (!me) return [];
  const hash = (s) => { let h = 0; for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return h; };
  const scored = all.filter((x) => x.c.slug !== slug).map((x) => ({
    x, score: (x.c.category === me.c.category ? 0 : 2) + (x.ev.id === me.ev.id ? 1 : 0), h: hash(slug + '|' + x.c.slug),
  }));
  scored.sort((a, b) => a.score - b.score || a.h - b.h);
  return scored.slice(0, n).map(({ x }) => ({ slug: x.c.slug, name: x.c.name, subtitle: x.c.subtitle, category: x.c.category, event: x.ev.event }));
}

export function writeSitemap(cfg, root, baseUrl = SITE_URL) {
  const base = baseUrl.endsWith('/') ? baseUrl : baseUrl + '/';
  const urls = ['', 'writeups.html', 'verify.html'];
  for (const ev of cfg.events) urls.push(`events/${ev.id}.html`);
  for (const m of cfg.members || []) if (m.slug) urls.push(`members/${m.slug}.html`);
  for (const { c } of allChallenges(cfg)) urls.push(`writeups/${c.slug}.html`);
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
  const xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    urls.map((u) => `  <url><loc>${esc(base + u)}</loc></url>`).join('\n') + '\n</urlset>\n';
  fs.writeFileSync(path.join(root, 'sitemap.xml'), xml);
  fs.writeFileSync(path.join(root, 'robots.txt'), `User-agent: *\nAllow: /\n\nSitemap: ${base}sitemap.xml\n`);
  return urls.length;
}

export function ogTags({ title, desc, url, image }) {
  const e = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
  const t = [
    `<link rel="canonical" href="${e(url)}">`,
    `<meta property="og:site_name" content="NxT_CTFs">`,
    `<meta property="og:type" content="website">`,
    `<meta property="og:title" content="${e(title)}">`,
    `<meta property="og:description" content="${e(desc)}">`,
    `<meta property="og:url" content="${e(url)}">`,
  ];
  if (image) t.push(`<meta property="og:image" content="${e(image)}">`);
  t.push(`<meta name="twitter:card" content="${image ? 'summary_large_image' : 'summary'}">`);
  return t.join('\n');
}
