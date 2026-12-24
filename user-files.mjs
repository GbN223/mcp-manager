// Writes to files in the user's own folders (agent configs, hooks, skills, ~/.mcp-manager). In Boundary Mode PeterGuard
// is elevated while an agent controls those folders and could turn one into a link to a system file, so the write itself
// runs with the user's ordinary rights.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEPLOYED } from './boundary-meta.mjs';
import { runAsUser } from './boundary-run.mjs';

const SELF = fileURLToPath(import.meta.url);

function apply({ file, text, backup, mode, encoding }) {
  if (text === null) return fs.rmSync(file, { force: true, recursive: true });
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (backup && fs.existsSync(file)) fs.copyFileSync(file, `${file}.bak-${Date.now()}`);
  // tmp + rename, so an agent reading its config never sees a half-written file.
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, { mode, encoding });
  fs.renameSync(tmp, file);
}

/** Apply several changes [{ file, text (null = delete, a folder with it), backup, mode, encoding }] in order. */
export function changeUserFiles(changes) {
  if (!DEPLOYED) return changes.forEach(apply);
  const r = runAsUser(process.execPath, [SELF], { input: JSON.stringify(changes.map((c) => ({ ...c, file: path.resolve(c.file) }))) });
  if (r.status !== 0) throw new Error(`could not write ${changes.map((c) => c.file).join(', ')}: ${(r.stderr || r.error?.message || '').trim()}`);
}

/** Replace a file; `backup` keeps the previous one as <file>.bak-<ts>. */
export const writeUserFile = (file, text, { backup = false, mode } = {}) => changeUserFiles([{ file, text, backup, mode }]);
export const removeUserFile = (file) => changeUserFiles([{ file, text: null }]);

/**
 * Append to a log below the user's home. Too frequent for a process of its own, so an elevated PeterGuard writes it
 * itself, but only once the open file is known to be the one at this very path and not something a link leads to.
 */
export function appendUserFile(file, text, { mode, dirMode } = {}) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: dirMode });
  if (!DEPLOYED) return fs.appendFileSync(file, text, { mode });
  const fd = fs.openSync(file, 'a', mode);
  try {
    const open = fs.fstatSync(fd, { bigint: true });
    const real = path.join(fs.realpathSync.native(os.homedir()), path.relative(os.homedir(), file));
    const there = fs.lstatSync(real, { bigint: true });
    if (!open.isFile() || open.nlink !== 1n || open.ino !== there.ino || open.dev !== there.dev
      || fs.realpathSync.native(file).toLowerCase() !== real.toLowerCase()) throw new Error(`${file} is reached through a link; not written`);
    fs.appendFileSync(fd, text);
  } finally { fs.closeSync(fd); }
}

if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  try { JSON.parse(fs.readFileSync(0, 'utf8')).forEach(apply); } catch (e) { process.stderr.write(e.message); process.exit(1); }
}
