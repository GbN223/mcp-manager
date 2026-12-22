// Boundary Mode, shared metadata and Windows helpers. No dependency on lib.mjs, so lib.mjs
// can use it to choose DATA_DIR and proxy.mjs can bridge before touching any data file.
//
// Boundary Mode (Windows only) puts PeterGuard's trusted side behind the UAC integrity boundary. The user's data stays
// in ~/.mcp-manager. %ProgramData%\MCP-Manager\<id>, which only administrators can change, holds:
// - app-<version>\  copies of this code, node.exe and node_modules; everything elevated runs from the one `current` names;
// - state\          readable by administrators only: the config and vault in force (copied back to ~/.mcp-manager after
//                   every change), held calls, tokens. Nothing in it is needed once Boundary Mode is off;
// - enabled         the switch: Boundary Mode is on exactly while this file exists.
// Agent-facing proxy.mjs becomes a thin stdio bridge to an elevated broker (named pipe); the broker runs the real proxy,
// guard and approval popups. MCP servers other than PeterGuard's own run without admin rights. Dashboard and CLI
// commands hand over to the protected copy, through the broker or UAC.
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ROOT = path.dirname(fileURLToPath(import.meta.url));
const EXPLICIT_HOME = process.env.MCP_MANAGER_HOME;
const WINDOWS = process.platform === 'win32';

/** Written into the protected copy: { source, node, deployedAt, env }; null when this code is an ordinary checkout. */
export const APP_INFO = (() => {
  if (!WINDOWS) return null;
  try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'boundary-app.json'), 'utf8')); } catch { return null; }
})();
/** This process runs the protected copy. */
export const DEPLOYED = !!APP_INFO;
/** The checkout agents are pointed at (proxy.mjs, hooks); it stays where the user installed it. */
export const AGENT_ROOT = APP_INFO?.source ?? ROOT;
export const LAUNCHER_EXE = path.join(ROOT, 'boundary-launcher.exe');

export const BOUNDARY_APPLICABLE = WINDOWS && !EXPLICIT_HOME;
export const BOUNDARY_POINTER = path.join(os.homedir(), '.mcp-manager-boundary.json');
export const boundaryId = crypto.createHash('sha256').update(path.resolve(os.homedir()).toLowerCase()).digest('hex').slice(0, 12);
const programData = process.env.ProgramData || 'C:\\ProgramData';
export const boundaryRoot = path.resolve(path.join(programData, 'MCP-Manager', boundaryId));
export const boundaryState = path.join(boundaryRoot, 'state');
export const boundaryNormalHome = path.resolve(path.join(os.homedir(), '.mcp-manager'));
export const ENABLED_MARK = 'enabled';
export const PIPE_NAME = `\\\\.\\pipe\\mcp-manager-boundary-${boundaryId}`;
export const TASK_NAME = `PeterGuard Boundary ${boundaryId}`;

let groupsCache;
/**
 * Pointer file in the user's home: tells agent-facing proxy.mjs that Boundary Mode is on. `key` keeps other Windows
 * users off the broker's pipe; every program of this user may read it, and the guard decides their calls as usual.
 */
export function readBoundaryPointer() {
  try {
    const p = JSON.parse(fs.readFileSync(BOUNDARY_POINTER, 'utf8'));
    return p && p.v === 1 && p.enabled === true ? p : null;
  } catch { return null; }
}

export function writeBoundaryPointer(key) {
  const body = { v: 1, enabled: true, pipe: PIPE_NAME, key, enabledAt: new Date().toISOString() };
  fs.writeFileSync(BOUNDARY_POINTER, JSON.stringify(body, null, 2), { mode: 0o600 });
  return body;
}

export function removeBoundaryPointer() {
  fs.rmSync(BOUNDARY_POINTER, { force: true });
}

/** Boundary Mode is on for this user. Only administrators can create or remove the marker. */
export function boundaryEnabled() {
  if (!BOUNDARY_APPLICABLE) return false;
  try { return fs.readdirSync(boundaryRoot).includes(ENABLED_MARK); } catch { return false; }
}

/** Folder of the protected copy in use, or null when none is installed. */
export function currentApp(root = boundaryRoot) {
  try {
    const name = fs.readFileSync(path.join(root, 'current'), 'utf8').trim();
    return /^app-[\w-]+$/.test(name) ? path.join(root, name) : null;
  } catch { return null; }
}

/** The user's data: explicit MCP_MANAGER_HOME, else ~/.mcp-manager. An agent can write here. */
export const resolveDataDir = () => (EXPLICIT_HOME && !DEPLOYED ? path.resolve(EXPLICIT_HOME) : boundaryNormalHome);
/** What PeterGuard relies on (config and vault in force, held calls, tokens): the data dir, or in Boundary Mode the protected one. */
export const resolveStateDir = () => (DEPLOYED ? path.resolve(ROOT, '..', 'state') : resolveDataDir());

export const BOUNDARY_ACTIVE = WINDOWS && (DEPLOYED || process.env.MCPM_BOUNDARY === '1');

/** `whoami /groups` of this process's token (Windows), cached. */
function tokenGroups() {
  if (groupsCache !== undefined) return groupsCache;
  try {
    const r = spawnSync('whoami.exe', ['/groups'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
    groupsCache = `${r.stdout || ''}\n${r.stderr || ''}`;
  } catch { groupsCache = ''; }
  return groupsCache;
}

/** True when this process runs with an elevated (High/System integrity) token. */
export function tokenElevated() {
  if (!WINDOWS) return process.getuid?.() === 0;
  const out = tokenGroups();
  return /S-1-16-(?:12288|16384)\b/.test(out) || /High Mandatory Level|System Mandatory Level/i.test(out);
}

export const isElevated = tokenElevated;

/**
 * The Windows account is in the local Administrators group: listed in its token whether enabled (elevated)
 * or deny-only (UAC-filtered medium token), so the account can raise itself to High integrity.
 */
export function isAdminAccount() {
  return WINDOWS && /\bS-1-5-32-544\b/.test(tokenGroups());
}

/**
 * UAC settings that decide how hard elevation is: EnableLUA (0 = UAC off), ConsentPromptBehaviorAdmin
 * (0 no prompt, 1/3 credentials, 2/4 consent, 5 consent for non-Windows binaries = default) and
 * PromptOnSecureDesktop. Missing values take Windows defaults. null off Windows or when unreadable.
 */
export function readUacPolicy() {
  if (!WINDOWS) return null;
  const r = spawnSync('reg.exe', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  if (r.status !== 0 || !r.stdout) return null;
  const val = (name, def) => {
    const m = new RegExp(`^\\s*${name}\\s+REG_DWORD\\s+0x([0-9a-f]+)`, 'im').exec(r.stdout);
    return m ? parseInt(m[1], 16) : def;
  };
  return { enableLUA: val('EnableLUA', 1), consentAdmin: val('ConsentPromptBehaviorAdmin', 5), secureDesktop: val('PromptOnSecureDesktop', 1) };
}

/** Ask the boundary broker one thing (`ping`, or `open` the dashboard); true when it answers ok. */
export function askBroker(op, pipe = PIPE_NAME, timeoutMs = 1500) {
  if (!WINDOWS) return Promise.resolve(false);
  return new Promise((resolve) => {
    const sock = net.connect(pipe);
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    let buf = '';
    sock.on('connect', () => sock.write(JSON.stringify({ op, key: readBoundaryPointer()?.key }) + '\n'));
    sock.on('data', (d) => {
      buf += d.toString('utf8');
      const i = buf.indexOf('\n');
      if (i < 0) return;
      try { finish(JSON.parse(buf.slice(0, i)).ok === true); } catch { finish(false); }
    });
    sock.on('error', () => finish(false));
    sock.on('close', () => finish(false));
  });
}

export const pingBroker = (pipe, timeoutMs) => askBroker('ping', pipe, timeoutMs);

const psQuote = (s) => `'${String(s).replaceAll("'", "''")}'`;
const cmdQuote = (a) => (/[\s"&|<>^()]/.test(a) ? `"${String(a).replaceAll('"', '\\"')}"` : String(a));
export const systemRoot = process.env.SystemRoot || 'C:\\Windows';
export const cmdExe = path.join(systemRoot, 'System32', 'cmd.exe');
/** cmd.exe arguments that run `file` (an .exe or .cmd) with `args`, then `after`. */
export const cmdLine = (file, args, after = '') => `/d /s /c "${[`"${file}"`, ...args.map(cmdQuote)].join(' ')}${after}"`;

/**
 * Run `file args` elevated through UAC in its own console window. With `wait` the window stays open until a key is
 * pressed, so the output can be read, and the exit code is 0 or 1; otherwise it stays only after a failure.
 */
export function relaunchElevated({ file, args = [], wait = true, hidden = false }) {
  if (!WINDOWS) throw new Error('Boundary Mode needs Windows');
  const line = cmdLine(file, args, wait ? ' && (pause & exit /b 0) || (pause & exit /b 1)' : hidden ? '' : ' || pause');
  const ps = `$p = Start-Process -FilePath ${psQuote(cmdExe)} -ArgumentList ${psQuote(line)} -Verb RunAs -PassThru${hidden ? ' -WindowStyle Hidden' : ''}${wait ? ' -Wait; exit $p.ExitCode' : ''}`;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', windowsHide: true });
  if (r.status !== 0 && r.stderr) process.stderr.write(r.stderr);
  return r.status ?? 1;
}
