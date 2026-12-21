// Boundary Mode, shared metadata and Windows helpers. No dependency on lib.mjs, so lib.mjs
// can use it to choose DATA_DIR and proxy.mjs can bridge before touching any data file.
//
// Boundary Mode (Windows only) puts PeterGuard's trusted side behind the UAC integrity boundary:
// - data (config, vault, secrets, guard state, logs, dashboard token) lives in
//   %ProgramData%\MCP-Manager\<id>\data, owned by Administrators/SYSTEM; a medium-integrity process
//   running as the same Windows user (the agent) cannot read or write it;
// - agent-facing proxy.mjs becomes a thin stdio bridge to an elevated broker (named pipe); the broker
//   runs the real proxy, MCP servers, guard and approval popups in its own elevated token;
// - dashboard/CLI commands that touch data require elevation (UAC) and self-relaunch elevated.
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

export const BOUNDARY_APPLICABLE = WINDOWS && !EXPLICIT_HOME;
export const BOUNDARY_POINTER = path.join(os.homedir(), '.mcp-manager-boundary.json');
export const boundaryId = crypto.createHash('sha256').update(path.resolve(os.homedir()).toLowerCase()).digest('hex').slice(0, 12);
const programData = process.env.ProgramData || 'C:\\ProgramData';
export const boundaryRoot = path.resolve(path.join(programData, 'MCP-Manager', boundaryId));
export const boundaryHome = path.resolve(path.join(boundaryRoot, 'data'));
export const boundaryNormalHome = path.resolve(path.join(os.homedir(), '.mcp-manager'));
export const PIPE_NAME = `\\\\.\\pipe\\mcp-manager-boundary-${boundaryId}`;
export const TASK_NAME = `PeterGuard Boundary ${boundaryId}`;
export const ELEVATED_ENV = 'MCPM_BOUNDARY_ELEVATED';

/** Public pointer file (contains no secrets): tells agent-facing proxy.mjs where the boundary lives. */
export function readBoundaryPointer() {
  try {
    const p = JSON.parse(fs.readFileSync(BOUNDARY_POINTER, 'utf8'));
    return p && p.v === 1 && p.enabled === true ? p : null;
  } catch { return null; }
}

export function writeBoundaryPointer() {
  const body = { v: 1, enabled: true, home: boundaryHome, pipe: PIPE_NAME, enabledAt: new Date().toISOString() };
  fs.writeFileSync(BOUNDARY_POINTER, JSON.stringify(body, null, 2), { mode: 0o600 });
  return body;
}

export function removeBoundaryPointer() {
  fs.rmSync(BOUNDARY_POINTER, { force: true });
}

/** True when the protected data directory exists. EACCES means it exists but this token may not inspect it. */
export function boundaryHomePresent() {
  try {
    return fs.statSync(boundaryHome).isDirectory();
  } catch (e) {
    return e.code === 'EACCES' || e.code === 'EPERM';
  }
}

/** Boundary Mode is on: pointer present or protected dir present (even if only readable when elevated). */
export function boundaryDetected() {
  if (!BOUNDARY_APPLICABLE) return false;
  return !!readBoundaryPointer() || boundaryHomePresent();
}

/** Data dir chosen at module load: explicit MCP_MANAGER_HOME, else boundary data dir, else ~/.mcp-manager. */
export function resolveDataDir() {
  if (EXPLICIT_HOME) return path.resolve(EXPLICIT_HOME);
  if (BOUNDARY_APPLICABLE && boundaryHomePresent()) return boundaryHome;
  return boundaryNormalHome;
}

export const BOUNDARY_ACTIVE = WINDOWS && (process.env.MCPM_BOUNDARY === '1' || (!EXPLICIT_HOME && boundaryHomePresent()));

let groupsCache;
/** `whoami /groups` of this process's token (Windows), cached. */
function tokenGroups() {
  if (groupsCache !== undefined) return groupsCache;
  try {
    const r = spawnSync('whoami.exe', ['/groups'], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
    groupsCache = `${r.stdout || ''}\n${r.stderr || ''}`;
  } catch { groupsCache = ''; }
  return groupsCache;
}

/** True when this process's own token is elevated (High/System integrity); ignores ELEVATED_ENV. */
export function tokenElevated() {
  if (!WINDOWS) return process.getuid?.() === 0;
  const out = tokenGroups();
  return /S-1-16-(?:12288|16384)\b/.test(out) || /High Mandatory Level|System Mandatory Level/i.test(out);
}

/** True when this process runs with an elevated (High/System integrity) Windows token. */
export function isElevated() {
  return process.env[ELEVATED_ENV] === '1' || tokenElevated();
}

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

/** Ping the boundary broker on its named pipe. */
export function pingBroker(pipe = PIPE_NAME, timeoutMs = 1500) {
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
    sock.on('connect', () => sock.write(JSON.stringify({ op: 'ping' }) + '\n'));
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

const psQuote = (s) => `'${String(s).replaceAll("'", "''")}'`;

/**
 * Relaunch this CLI command elevated through UAC. With wait=true the elevated process's stdout/stderr
 * are captured to a temp file (new console) and reprinted here, so the user sees the result.
 * Returns the child exit code (or 0 when started without waiting).
 */
export function relaunchElevated({ wait = true, args = process.argv.slice(2) } = {}) {
  if (!WINDOWS) throw new Error('Boundary Mode needs elevation; run this command with sudo/root');
  const exe = process.execPath;
  const script = path.resolve(process.argv[1] || '');
  const quoteArg = (a) => (/[\s"&|<>^]/.test(a) ? `"${String(a).replaceAll('"', '\\"')}"` : String(a));
  const argLine = [script, ...args].map(quoteArg).join(' ');
  const tmp = path.join(os.tmpdir(), `mcp-manager-elevated-${process.pid}-${Date.now()}.log`);
  const ps = wait
    ? `$p = Start-Process -FilePath ${psQuote(exe)} -ArgumentList ${psQuote(argLine)} -Verb RunAs -PassThru -Wait -RedirectStandardOutput ${psQuote(tmp)} -RedirectStandardError ${psQuote(tmp + '.err')}; exit $p.ExitCode`
    : `Start-Process -FilePath ${psQuote(exe)} -ArgumentList ${psQuote(argLine)} -Verb RunAs`;
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', windowsHide: true });
  if (!wait) return r.status ?? 0;
  for (const f of [tmp, tmp + '.err']) {
    try {
      const t = fs.readFileSync(f, 'utf8');
      if (t) process.stdout.write(t);
      fs.rmSync(f, { force: true });
    } catch {}
  }
  if (r.status === 0 && !fs.existsSync(tmp)) {
    // Elevation cancelled (UAC declined) or PowerShell failed before launch.
    if (/canceled|cancelled|The operation was canceled/i.test(`${r.stderr || ''}`)) return 1;
  }
  return r.status ?? 1;
}
