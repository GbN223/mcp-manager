// What an update would change in the protected copy, for the owner to read before it is installed. The checkout is
// captured once, in memory; what was shown is exactly what gets installed.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AGENT_ROOT, ROOT } from './boundary-meta.mjs';
import { runAsUser } from './boundary-run.mjs';
import { isCodePath, readCode } from './code-files.mjs';
import { lockedPackages } from './packages.mjs';

const CONTEXT = 3;
const MAX_CELLS = 40_000_000;

/** Line diff as [{ from, to, lines: [[sign, text]] }] (1-based first lines; sign " ", "-" or "+"). Nothing is left out. */
export function lineDiff(a, b) {
  a = a.split('\n'); b = b.split('\n');
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let ea = a.length, eb = b.length;
  while (ea > start && eb > start && a[ea - 1] === b[eb - 1]) { ea--; eb--; }
  const n = ea - start, m = eb - start;
  const ops = a.slice(0, start).map((l) => [' ', l]);
  if (n * m > MAX_CELLS) ops.push(...a.slice(start, ea).map((l) => ['-', l]), ...b.slice(start, eb).map((l) => ['+', l]));
  else {
    const w = m + 1, lcs = new Uint32Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i * w + j] = a[start + i] === b[start + j] ? lcs[(i + 1) * w + j + 1] + 1 : Math.max(lcs[(i + 1) * w + j], lcs[i * w + j + 1]);
    for (let i = 0, j = 0; i < n || j < m;) {
      if (i < n && j < m && a[start + i] === b[start + j]) { ops.push([' ', a[start + i]]); i++; j++; }
      else if (i < n && (j >= m || lcs[(i + 1) * w + j] >= lcs[i * w + j + 1])) ops.push(['-', a[start + i++]]);
      else ops.push(['+', b[start + j++]]);
    }
  }
  for (const l of a.slice(ea)) ops.push([' ', l]);
  const hunks = [];
  let from = 1, to = 1, last = -Infinity, hunk = null;
  ops.forEach(([sign, text], i) => {
    if (sign !== ' ') {
      const first = Math.max(i - CONTEXT, hunk ? last + 1 : 0);
      if (!hunk || first > last + 1) { const back = i - first; hunks.push(hunk = { from: from - back, to: to - back, lines: [] }); last = first - 1; }
      for (let k = Math.max(last + 1, first); k <= i; k++) hunk.lines.push(ops[k]);
      last = i;
    } else if (hunk && i - last <= CONTEXT && last === i - 1 && trailing(hunk) < CONTEXT) { hunk.lines.push(ops[i]); last = i; }
    if (sign !== '+') from++;
    if (sign !== '-') to++;
  });
  return hunks;
}
const trailing = (h) => { let n = 0; for (let i = h.lines.length - 1; i >= 0 && h.lines[i][0] === ' '; i--) n++; return n; };

/** Characters that hide or reorder code on screen, written out. */
export const visible = (s) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb]|[\u{e0000}-\u{e0fff}]/gu, (c) => `⟦U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟧`);

const text = (buf) => { if (!buf) return ''; const s = buf.toString('utf8'); return s.includes('\0') || !Buffer.from(s, 'utf8').equals(buf) ? null : s; };
const parse = (buf) => { try { return JSON.parse(buf.toString('utf8')); } catch { return null; } };
const entries = (p) => (p || '').split(';').map((x) => x.trim()).filter(Boolean);
const same = (x) => x.replace(/[\\/]+$/, '').toLowerCase();

/** Differences between two code maps (path -> Buffer): { files, packages }. */
export function compareCode(old, next) {
  const files = [];
  for (const f of [...new Set([...old.keys(), ...next.keys()])].sort()) {
    const a = old.get(f), b = next.get(f);
    if (a && b && a.equals(b)) continue;
    const change = !a ? 'added' : !b ? 'removed' : 'changed';
    const [ta, tb] = [text(a), text(b)];
    if (ta === null || tb === null) { files.push({ path: f, change, binary: `${a?.length ?? 0} → ${b?.length ?? 0} bytes` }); continue; }
    // Line ends only (a checkout with other git settings) are said, not shown as a whole new file.
    const hunks = lineDiff(ta.replace(/\r\n/g, '\n'), tb.replace(/\r\n/g, '\n')).map((h) => ({ ...h, lines: h.lines.map(([s, l]) => [s, visible(l)]) }));
    files.push({ path: f, change, hunks, ...(hunks.length ? {} : { note: 'line ends only' }) });
  }
  const list = (m) => new Map((m.get('package-lock.json') ? lockedPackages(parse(m.get('package-lock.json'))) : []).map((p) => [p.place, p]));
  const [pa, pb] = [list(old), list(next)];
  const packages = [...new Set([...pa.keys(), ...pb.keys()])].sort().filter((k) => pa.get(k)?.integrity !== pb.get(k)?.integrity)
    .map((k) => ({ name: k.replace(/^node_modules\//, '').replaceAll('/node_modules/', ' › '), from: pa.get(k)?.version ?? null, to: pb.get(k)?.version ?? null }));
  return { files, packages };
}

/** Capture the checkout: { code: Map, path }. Its answer comes from a process the agent could influence, so it is checked. */
export function captureCheckout(source = AGENT_ROOT) {
  const r = runAsUser(process.execPath, [path.join(ROOT, 'code-files.mjs'), source], { maxBuffer: 64 * 1024 * 1024, timeout: 60_000 });
  if (r.status !== 0) throw new Error(`cannot read ${source}: ${(r.stderr || r.error?.message || `exit ${r.status}`).trim()}`);
  const got = JSON.parse(r.stdout);
  const code = new Map();
  for (const [f, b] of Object.entries(got.files ?? {})) {
    if (!isCodePath(f) || typeof b !== 'string') throw new Error(`unexpected file in ${source}: ${visible(f)}`);
    code.set(f, Buffer.from(b, 'base64'));
  }
  for (const f of ['dashboard.mjs', 'package-lock.json', 'boundary-launcher.cs']) if (!code.has(f)) throw new Error(`${source} is not a PeterGuard folder: ${f} is missing`);
  return { code, path: typeof got.path === 'string' ? got.path : '' };
}

/**
 * The checkout against the installed copy `app`. Returns { shown, code, addPath }: `shown` is for the owner, with a `digest`
 * that names this very content; `addPath` are PATH folders of the user that MCP servers do not have yet.
 */
export function review({ source = AGENT_ROOT, app = ROOT, serverPath = '' } = {}) {
  const { code, path: userPath } = captureCheckout(source);
  const have = new Set(entries(serverPath).map(same));
  const addPath = [...new Set(entries(userPath))].filter((x) => !have.has(same(x)));
  const h = crypto.createHash('sha256');
  for (const [f, b] of [...code].sort(([a], [b]) => (a < b ? -1 : 1))) h.update(`${f}\0${b.length}\0`).update(b);
  h.update(JSON.stringify(addPath));
  const shown = { source, digest: h.digest('hex'), ...compareCode(readCode(app), code), addPath: addPath.map(visible) };
  return { shown, code, addPath };
}

/** True when the checkout has other code than the installed copy. */
export function appOutdated(app = ROOT, source = AGENT_ROOT) {
  try {
    const [a, b] = [readCode(app), readCode(source)];
    return a.size !== b.size || [...a].some(([f, x]) => !b.get(f)?.equals(x));
  } catch { return false; } // the checkout was moved: nothing to update from
}
