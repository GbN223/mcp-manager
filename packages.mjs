// Installs node_modules for the protected copy from package-lock.json alone: each package is downloaded from the npm
// registry, checked against its sha512 and unpacked. Nothing is taken from the checkout's node_modules (git does not show
// changes there), no install script runs and no npm setting of the user is read.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { systemRoot } from './boundary-meta.mjs';

const REGISTRY = 'https://registry.npmjs.org/';
const PLACE = /^node_modules\/(?:@[\w-][\w.-]*\/)?[\w-][\w.-]*(?:\/node_modules\/(?:@[\w-][\w.-]*\/)?[\w-][\w.-]*)*$/;
const PARALLEL = 8;

/** [{ place, version, url, integrity }] this computer needs; throws on anything but plain registry packages with a sha512. */
export function lockedPackages(lock) {
  if (lock?.lockfileVersion !== 3 || !lock.packages) throw new Error('package-lock.json: unsupported format');
  const out = [];
  const fits = (list, own) => !list || (list.includes(own) || list.some((x) => x.startsWith('!'))) && !list.includes(`!${own}`);
  for (const [place, p] of Object.entries(lock.packages)) {
    if (!place || p.dev) continue;
    if (!PLACE.test(place)) throw new Error(`package-lock.json: unexpected entry "${place}"`);
    if (p.link || p.inBundle || typeof p.resolved !== 'string' || !p.resolved.startsWith(REGISTRY)) throw new Error(`package-lock.json: ${place} does not come from ${REGISTRY}`);
    const integrity = /(?:^| )(sha512-[A-Za-z0-9+/]{86}==)/.exec(p.integrity || '')?.[1];
    if (!integrity) throw new Error(`package-lock.json: ${place} has no sha512`);
    if (fits(p.os, process.platform) && fits(p.cpu, process.arch)) out.push({ place, version: String(p.version), url: p.resolved, integrity });
  }
  return out;
}

async function download(url) {
  for (let left = 3; ; left--) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(60_000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return Buffer.from(await r.arrayBuffer());
    } catch (e) { if (left <= 1) throw new Error(`cannot download ${url}: ${e.cause?.message || e.message}`); }
  }
}

/** Hard links instead of copies: both folders can only be changed by administrators. */
function linkTree(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const e of fs.readdirSync(from, { withFileTypes: true })) {
    if (e.name === 'node_modules') continue; // packages of their own
    const a = path.join(from, e.name), b = path.join(to, e.name);
    if (e.isDirectory()) linkTree(a, b); else if (e.isFile()) try { fs.linkSync(a, b); } catch { fs.copyFileSync(a, b); } // another volume, or too many links
  }
}

/**
 * Put the locked packages into `dir`\node_modules. `reuse` = { dir, lock } of an installed protected copy whose identical
 * packages are taken over; `tmp` must be out of other programs' reach.
 */
export async function installPackages(lock, dir, { tmp, reuse, get = download, onStep } = {}) {
  const want = lockedPackages(lock);
  const have = new Map(reuse ? lockedPackages(reuse.lock).map((p) => [p.place, p.integrity]) : []);
  // Company networks often re-sign https with a certificate only Windows knows; the sha512 is what counts.
  tls.setDefaultCACertificates?.([...tls.getCACertificates('default'), ...tls.getCACertificates('system')]);
  fs.mkdirSync(tmp, { recursive: true });
  let done = 0;
  const one = async (p) => {
    const to = path.join(dir, p.place);
    if (have.get(p.place) === p.integrity && fs.existsSync(path.join(reuse.dir, p.place, 'package.json'))) linkTree(path.join(reuse.dir, p.place), to);
    else {
      const tgz = await get(p.url);
      if (`sha512-${crypto.createHash('sha512').update(tgz).digest('base64')}` !== p.integrity) throw new Error(`${p.place}@${p.version}: the download does not match package-lock.json`);
      const file = path.join(tmp, `${crypto.randomUUID()}.tgz`);
      fs.writeFileSync(file, tgz);
      fs.mkdirSync(to, { recursive: true });
      try {
        // Types, source maps and docs are not needed to run, and virus scanning makes many small files slow.
        await promisify(execFile)(path.join(systemRoot, 'System32', 'tar.exe'), ['-xf', file, '-C', to, '--strip-components=1', ...['*.map', '*.ts', '*.mts', '*.cts', '*.md'].flatMap((x) => ['--exclude', x])], { windowsHide: true });
      } catch (e) { throw new Error(`cannot unpack ${p.place}@${p.version}: ${(e.stderr || e.message).trim()}`); }
      finally { fs.rmSync(file, { force: true }); }
    }
    onStep?.(++done, want.length);
  };
  const queue = [...want];
  await Promise.all(Array.from({ length: PARALLEL }, async () => { for (let p; (p = queue.shift());) await one(p).catch((e) => { queue.length = 0; throw e; }); }));
}
