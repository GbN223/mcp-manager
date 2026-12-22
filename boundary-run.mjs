// Boundary Mode, inside the protected app folder: start programs that are not PeterGuard's own through the
// launcher (boundary-launcher.cs), without administrator rights.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { AGENT_ROOT, LAUNCHER_EXE, ROOT, resolveStateDir } from './boundary-meta.mjs';

/** Above the agent (its memory and env stay unreadable to it), below PeterGuard. */
export const LEVEL_SERVER = 8448;
/** The user's ordinary programs. */
export const LEVEL_USER = 8192;

/** One argument quoted the way Windows programs parse their command line. */
export const quoteArg = (a) => {
  const s = String(a);
  return s && !/[\s"]/.test(s) ? s : `"${s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
};

/** Environment for the launcher: its own clean one, plus the request. */
export function launcherEnv(cmdline, env, level) {
  const out = { ...process.env, MCPM_RUN_CMDLINE: cmdline, MCPM_RUN_LEVEL: String(level) };
  for (const [k, v] of Object.entries(env)) if (v !== undefined) out[`MCPMENV_${k}`] = v;
  return out;
}

export const SERVER_ENV = 'server-env.json';
/** The user's environment as recorded when the protected copy was installed (PATH for npx, uv, ...), with `extra` on top. */
function serverEnvironment(extra) {
  const out = new Map(Object.entries(JSON.parse(fs.readFileSync(path.join(resolveStateDir(), SERVER_ENV), 'utf8'))).map(([k, v]) => [k.toUpperCase(), [k, v]]));
  // Callers pass { ...process.env, ...env }: only what they added is meant for the program.
  for (const [k, v] of Object.entries(extra ?? {})) if (process.env[k] !== v) out.set(k.toUpperCase(), [k, v]);
  return Object.fromEntries(out.values());
}

const BUILT_IN = ['remote.mjs', 'servers/sql-server/main.mjs'];
/** PeterGuard's own server a command line stands for (they need the vault, so they run as PeterGuard), or null. */
export function builtInScript(command, args) {
  if (!/^(?:.*[\\/])?node(?:\.exe)?$/i.test(command) || typeof args[0] !== 'string') return null;
  const wanted = path.resolve(args[0]).toLowerCase();
  const rel = BUILT_IN.find((r) => [ROOT, AGENT_ROOT].some((root) => path.resolve(root, r).toLowerCase() === wanted));
  return rel ? path.join(ROOT, rel) : null;
}

/** `spawn` for a configured server or action; `shellLine` is its command line for cmd.exe. */
export function spawnRestricted(command, args, shellLine, opts) {
  const script = builtInScript(command, args);
  if (script) return spawn(process.execPath, [script, ...args.slice(1)], opts);
  // Only an absolute .exe is started directly: other names are looked up in the server's PATH, not PeterGuard's.
  const direct = path.win32.isAbsolute(command) && /\.(exe|com)$/i.test(command);
  const cmdline = direct ? [command, ...args].map(quoteArg).join(' ') : `"${process.env.ComSpec}" /d /s /c "${shellLine}"`;
  return spawn(LAUNCHER_EXE, [], { ...opts, cwd: opts.cwd || os.homedir(), env: launcherEnv(cmdline, serverEnvironment(opts.env), LEVEL_SERVER) });
}

/** Run a program to its end with the user's ordinary rights; for work on files the user (and so the agent) controls. */
export const runAsUser = (exe, args, opts = {}) =>
  spawnSync(LAUNCHER_EXE, [], { encoding: 'utf8', windowsHide: true, ...opts, env: launcherEnv([exe, ...args].map(quoteArg).join(' '), process.env, opts.level ?? LEVEL_USER) });
