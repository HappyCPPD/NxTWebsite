import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import { buildSearchIndex, loadDifficulty, relatedFor, writeSitemap, ogTags } from '../lib/data.mjs';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const cfg = JSON.parse(fs.readFileSync(path.join(root, 'tools/writeups.config.json'), 'utf8'));
// Build into a temp root so the test never touches real outputs.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nxt-data-'));
fs.mkdirSync(path.join(tmp, 'writeups'));
fs.symlinkSync(path.join(root, 'writeups/src'), path.join(tmp, 'writeups/src'));
const diff = loadDifficulty(root);
assert.equal(diff.size, 355, 'difficulty covers 355');
const ov = JSON.parse(fs.readFileSync(path.join(root, 'tools/difficulty-overrides.json'), 'utf8'));
for (const [slug, v] of Object.entries(ov)) {
  const d = diff.get(slug);
  assert.equal(d.level, v.level, 'override wins: ' + slug);
  assert.equal(d.source, 'team');
  assert.equal(d.label, ['', 'Easy', 'Medium', 'Hard', 'Insane'][v.level]);
}
const ai = JSON.parse(fs.readFileSync(path.join(root, 'tools/difficulty.json'), 'utf8'));
const aiOnly = Object.keys(ai).find((s) => !ov[s]);
assert.equal(diff.get(aiOnly).source, 'ai');
const n = buildSearchIndex(cfg, tmp, diff);
assert.equal(n, 355);
const file = path.join(tmp, 'writeups/index.json');
const raw = fs.readFileSync(file, 'utf8');
assert.ok(raw.length < 400 * 1024, 'index < 400KB, got ' + raw.length);
const idx = JSON.parse(raw);
assert.equal(idx.length, 355);
for (const ev of cfg.events) for (const c of ev.challenges) {
  if (c.flag) assert.ok(!raw.includes(c.flag), 'flag leaked: ' + c.slug);
}
assert.ok(!/\w+\{[^}\s"]{4,}\}/.test(raw.replace(/\\"/g, '"')), 'generic flag pattern leaked');
assert.ok(idx.every((e) => e.d >= 1 && e.d <= 4));
const rel = relatedFor(cfg, idx[0].s);
assert.equal(rel.length, 3);
assert.deepEqual(rel, relatedFor(cfg, idx[0].s));
assert.ok(ogTags({ title: 'a"b', desc: 'x', url: 'u' }).includes('canonical'));
fs.rmSync(tmp, { recursive: true, force: true });
console.log('ok: 355 entries,', (raw.length / 1024).toFixed(1) + 'KB, no flags');
