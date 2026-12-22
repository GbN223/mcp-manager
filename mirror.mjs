// Boundary Mode: the config and vault in force are in the protected state folder. After every change they are copied to
// the user's data folder, so turning Boundary Mode off leaves everything in place and moves nothing. PeterGuard never
// reads those copies while Boundary Mode is on: changing or deleting them has no effect.
import fs from 'node:fs';
import path from 'node:path';
import { DEPLOYED, resolveDataDir, resolveStateDir } from './boundary-meta.mjs';
import { changeUserFiles } from './user-files.mjs';

/** Files kept in both folders. */
export const MIRRORED = ['secrets.enc', 'config.trusted.json', 'config.json'];

/** Copy them now; throws when the user's folder cannot be written. */
export function mirrorNow() {
  dirty = false;
  const changes = MIRRORED.map((f) => [f, path.join(resolveStateDir(), f)]).filter(([, from]) => fs.existsSync(from))
    .map(([f, from]) => ({ file: path.join(resolveDataDir(), f), text: fs.readFileSync(from, 'utf8'), mode: 0o600 }));
  if (changes.length) changeUserFiles(changes);
}

let dirty = false;
let timer = null;
const flush = () => {
  timer = null;
  if (!dirty) return;
  try { mirrorNow(); } catch (e) { process.stderr.write(`[boundary] ${e.message}\n`); }
};
/** Copy them shortly, once for a burst of changes, at the latest when this process exits. */
export function mirrorSoon() {
  if (!DEPLOYED) return;
  if (!dirty) process.once('exit', flush);
  dirty = true;
  timer ??= setTimeout(() => { process.removeListener('exit', flush); flush(); }, 300).unref();
}
