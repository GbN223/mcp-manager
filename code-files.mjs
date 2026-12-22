// The files of a PeterGuard folder that make up its code (node_modules come from package-lock.json, see packages.mjs).
// Run as a program it prints them, for an elevated PeterGuard that wants to look at the checkout: the reading happens with
// the user's ordinary rights, so a link planted there cannot bring in a file only administrators may read.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const NOT_COPIED = new Set(['pack.mjs']);
const FOLDERS = ['public', 'servers', 'skills'];
const SINGLE = ['boundary-launcher.cs', 'package.json', 'package-lock.json'];
/** A path this module can return; what comes from the printed list is checked with it. */
export const isCodePath = (f) => typeof f === 'string' && f.length < 200 && !f.split('/').some((x) => !/^[\w@-][\w@. -]*$/.test(x) || x.endsWith('.') || x.endsWith(' '))
  && (f.includes('/') ? FOLDERS.includes(f.split('/')[0]) : SINGLE.includes(f) || (/^[\w-]+\.mjs$/.test(f) && !NOT_COPIED.has(f)));

/** Relative paths ("/"-separated, sorted). Links are left out. */
export function codeFiles(root) {
  const out = [];
  const walk = (dir, prefix, wanted) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const rel = prefix + e.name;
      if (e.isDirectory() && (prefix || FOLDERS.includes(e.name))) walk(path.join(dir, e.name), `${rel}/`, true);
      else if (e.isFile() && isCodePath(rel)) out.push(rel);
      else if (e.isFile() && wanted) throw new Error(`unexpected file name: ${rel}`);
    }
  };
  walk(root, '', false);
  return out.sort();
}

/** Map of path -> Buffer. */
export const readCode = (root) => new Map(codeFiles(root).map((f) => [f, fs.readFileSync(path.join(root, f))]));

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const files = Object.fromEntries([...readCode(process.argv[2])].map(([f, b]) => [f, b.toString('base64')]));
    const ps = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const r = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-Command', "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')"], { encoding: 'utf8', windowsHide: true });
    process.stdout.write(JSON.stringify({ files, path: (r.stdout || '').trim() }));
  } catch (e) { process.stderr.write(e.message); process.exitCode = 1; }
}
