// Boundary Mode lifecycle and status (enable / update / disable / remove / status); boundary-meta.mjs has the layout.
// The user's data is never moved: enabling copies the config and vault into the protected folder, every later change is
// copied back at once (mirror.mjs), so disabling only removes the marker file and stops the broker.
// The first enable installs the code of the checkout: whoever approves that UAC prompt vouches for it. Later code gets in
// only through an update the owner has read and approved in the protected window (boundary-review.mjs).
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import {
  AGENT_ROOT, APP_INFO, BOUNDARY_ACTIVE, BOUNDARY_APPLICABLE, DEPLOYED, ENABLED_MARK, PIPE_NAME, TASK_NAME, askBroker, boundaryEnabled,
  boundaryRoot, boundaryState, cmdExe, cmdLine, currentApp, isElevated, pingBroker, relaunchElevated, removeBoundaryPointer,
  resolveDataDir, resolveStateDir, systemRoot, writeBoundaryPointer,
} from './boundary-meta.mjs';
import { SERVER_ENV } from './boundary-run.mjs';
import { readCode } from './code-files.mjs';
import { ROOT } from './lib.mjs';
import { MIRRORED, mirrorNow } from './mirror.mjs';
import { installPackages } from './packages.mjs';

const KEY_FILE = 'pipe.key';
const APP_CMD = 'peterguard.cmd';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sys = (exe) => path.join(systemRoot, 'System32', exe);
const POWERSHELL = sys('WindowsPowerShell\\v1.0\\powershell.exe');

function run(exe, args, what, opts = {}) {
  const r = spawnSync(exe, args, { encoding: 'utf8', windowsHide: true, ...opts });
  if (r.status !== 0) throw new Error(`${what || exe} failed (${r.status ?? (r.error?.message || 'no exit code')}): ${(r.stderr || r.stdout || '').trim()}`);
  return r.stdout || '';
}

const currentUser = () => (process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}` : os.userInfo().username);
const psq = (s) => `'${String(s).replaceAll("'", "''")}'`;

// ---------- who may change a folder ----------
const READ_RIGHTS = new Set(['0x1200a9', 'FR', 'FRFX', 'GR', 'GRGX', 'GXGR']);
/**
 * Why a folder with this SDDL could be changed by someone other than Administrators/SYSTEM (or, without
 * `usersRead`, read by them); null when it cannot. `inherited`: it may take its permissions from a checked folder.
 */
export function aclProblem(sddl, { usersRead = false, inherited = false } = {}) {
  const m = /^O:(.+?)G:.+?D:([A-Z]*)((?:\([^)]*\))*)/.exec(sddl || '');
  if (!m) return 'its permissions cannot be read';
  const [, owner, flags, aces] = m;
  if (owner !== 'BA' && owner !== 'SY') return `its owner is ${owner}, not Administrators`;
  if (!inherited && !flags.includes('P')) return 'it inherits permissions';
  const list = [...aces.matchAll(/\(([^)]*)\)/g)].map((x) => x[1].split(';'));
  if (!list.length) return 'it has no access list';
  for (const [type, , rights, , , who] of list) {
    if (type === 'D' || who === 'BA' || who === 'SY') continue;
    if (type === 'A' && usersRead && who === 'BU' && READ_RIGHTS.has(rights)) continue;
    return `${who} has access (${rights})`;
  }
  return null;
}

export function sddlOf(dir) {
  const r = spawnSync(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', `(Get-Acl -LiteralPath ${psq(dir)}).Sddl`], { encoding: 'utf8', windowsHide: true });
  return r.status === 0 ? r.stdout.trim() : '';
}

/** A folder of Boundary Mode that somebody else could change, as text, or null. */
export function folderProblem(dir, opts) {
  let st;
  try { st = fs.lstatSync(dir); } catch (e) { return `${dir}: ${e.code}`; }
  if (st.isSymbolicLink() || !st.isDirectory()) return `${dir} is a link, not a folder`;
  const why = aclProblem(sddlOf(dir), opts);
  return why && `${dir}: ${why}`;
}
/** Problems of the folders elevated code comes from; with `state` (elevated only) also of the one that holds the data in force. */
export const layoutProblems = ({ app = currentApp(), state = false } = {}) => [
  folderProblem(path.dirname(boundaryRoot), { usersRead: true }), folderProblem(boundaryRoot, { usersRead: true }),
  app ? folderProblem(app, { usersRead: true, inherited: true }) : 'the protected copy is missing', state && folderProblem(boundaryState),
].filter(Boolean);

/** Access list with full access for SYSTEM and Administrators only, plus reading for Users: of the folder alone ("list") or its content ("read"). */
export const aclFor = (users) => `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)${users ? `(A;${users === 'read' ? 'OICI' : ''};0x1200a9;;;BU)` : ''}`;
/** Replaces owner and access list as a whole: icacls /inheritance:r /grant:r leaves other accounts' entries in place. */
export function setAcl(dir, sddl) {
  run(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command',
    `$a = New-Object System.Security.AccessControl.DirectorySecurity; $a.SetSecurityDescriptorSddlForm(${psq(sddl)}, '${sddl.startsWith('O:') ? 'Owner, Group, Access' : 'Access'}'); [System.IO.Directory]::SetAccessControl(${psq(dir)}, $a)`], `protect ${dir}`);
}
function protect(dir, users) {
  setAcl(dir, `O:BAG:BA${aclFor(users)}`);
  const why = folderProblem(dir, { usersRead: !!users });
  if (why) throw new Error(`cannot protect ${why}`);
}

/** The protected root, created here: any user can create folders in ProgramData, so one that is not already protected is refused. */
function createRoot() {
  const parent = path.dirname(boundaryRoot);
  for (const dir of [parent, boundaryRoot]) {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir);
    else {
      const why = folderProblem(dir, { usersRead: true });
      if (why) throw new Error(`${why}. It was not created by PeterGuard: delete it as administrator, then try again`);
      if (dir === boundaryRoot) {
        // An earlier version moved the user's data here: never delete that, set it aside.
        if (['config.json', 'secrets.enc'].some((f) => fs.existsSync(path.join(dir, 'data', f)))) fs.renameSync(dir, `${dir}.old-${Date.now()}`);
        else fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        fs.mkdirSync(dir);
      }
    }
    protect(dir, dir === boundaryRoot ? 'read' : 'list');
  }
}

// ---------- the protected copy of the code ----------
const KEEP_ENV = ['USERPROFILE', 'USERNAME', 'USERDOMAIN', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA', 'ProgramData', 'ALLUSERSPROFILE',
  'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'CommonProgramFiles', 'CommonProgramFiles(x86)', 'CommonProgramW6432', 'PUBLIC',
  'COMPUTERNAME', 'OS', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'PROCESSOR_IDENTIFIER', 'SystemDrive'];
/** Environment of PeterGuard's elevated processes: no NODE_OPTIONS, .NET profiler or user PATH entry gets in. */
function appEnv(state) {
  const s32 = path.join(systemRoot, 'System32');
  const env = { SystemRoot: systemRoot, windir: systemRoot, ComSpec: cmdExe, PATHEXT: '.COM;.EXE;.BAT;.CMD',
    Path: [s32, systemRoot, path.join(s32, 'Wbem'), path.join(s32, 'WindowsPowerShell', 'v1.0')].join(';'),
    PSModulePath: path.join(s32, 'WindowsPowerShell', 'v1.0', 'Modules'), TEMP: path.join(state, 'tmp'), TMP: path.join(state, 'tmp') };
  for (const k of KEEP_ENV) if (process.env[k]) env[k] = process.env[k];
  return env;
}
// Read by node.exe itself, before boundary-launch.mjs can replace the environment.
const NODE_ENV = ['NODE_OPTIONS', 'NODE_PATH', 'NODE_EXTRA_CA_CERTS', 'NODE_COMPILE_CACHE', 'NODE_V8_COVERAGE', 'NODE_ICU_DATA', 'NODE_REDIRECT_WARNINGS',
  'NODE_REPL_EXTERNAL_MODULE', 'NODE_TLS_REJECT_UNAUTHORIZED', 'NODE_USE_ENV_PROXY', 'NODE_DEBUG', 'NODE_DEBUG_NATIVE', 'NODE_CHANNEL_FD', 'NODE_UNIQUE_ID',
  'OPENSSL_CONF', 'OPENSSL_MODULES', 'OPENSSL_ENGINES', 'SSL_CERT_DIR', 'SSL_CERT_FILE', 'ICU_DATA'];

/**
 * Build a copy of `code` (path -> Buffer) in the empty folder `app`. `node` is the node.exe to copy, `source` the checkout
 * agents use; `packages` goes to installPackages.
 */
export async function buildApp(app, state, { code, source, node, sourceNode = node, ...packages }) {
  for (const [f, buf] of code) {
    fs.mkdirSync(path.dirname(path.join(app, f)), { recursive: true });
    fs.writeFileSync(path.join(app, f), buf);
  }
  const env = appEnv(state);
  fs.mkdirSync(env.TEMP, { recursive: true });
  await installPackages(JSON.parse(code.get('package-lock.json')), app, { tmp: env.TEMP, ...packages });
  fs.copyFileSync(node, path.join(app, 'node.exe'));
  const csc = ['Framework64', 'Framework'].map((d) => path.join(systemRoot, 'Microsoft.NET', d, 'v4.0.30319', 'csc.exe')).find((f) => fs.existsSync(f));
  if (!csc) throw new Error('.NET Framework 4 (part of Windows) is missing: cannot build the server launcher');
  run(csc, ['/nologo', '/optimize+', '/target:exe', `/out:${path.join(app, 'boundary-launcher.exe')}`, path.join(app, 'boundary-launcher.cs')], 'compile launcher', { env });
  fs.writeFileSync(path.join(app, APP_CMD), ['@echo off', ...NODE_ENV.map((k) => `set "${k}="`), '"%~dp0node.exe" "%~dp0boundary-launch.mjs" %*', ''].join('\r\n'));
  fs.writeFileSync(path.join(app, 'boundary-app.json'), JSON.stringify({ source, node: sourceNode, deployedAt: new Date().toISOString(), env }, null, 2));
}

/** The environment MCP servers get: the user's, as it is in this process. */
export function saveServerEnv(state, env = process.env) {
  const user = Object.fromEntries(Object.entries(env).filter(([k]) => !/^(MCPM_|MCP_MANAGER_|npm_)/i.test(k)));
  fs.writeFileSync(path.join(state, SERVER_ENV), JSON.stringify(user));
}
export function serverPath(state = resolveStateDir()) {
  const e = JSON.parse(fs.readFileSync(path.join(state, SERVER_ENV), 'utf8'));
  return e[Object.keys(e).find((k) => /^path$/i.test(k))] ?? '';
}
function setServerPath(state, value) {
  const file = path.join(state, SERVER_ENV);
  const e = JSON.parse(fs.readFileSync(file, 'utf8'));
  e[Object.keys(e).find((k) => /^path$/i.test(k)) ?? 'Path'] = value;
  fs.writeFileSync(file, JSON.stringify(e));
}

/** Why a freshly built copy does not work, or null. */
export function appProblem(app) {
  const r = spawnSync(cmdExe, [cmdLine(path.join(app, APP_CMD), ['boundary', 'selfcheck'])], { encoding: 'utf8', timeout: 60_000, cwd: systemRoot, windowsHide: true, windowsVerbatimArguments: true });
  if (r.status !== 0 || !r.stdout.includes('selfcheck ok')) return (r.stderr || r.error?.message || `exit ${r.status}`).trim().slice(0, 600);
  for (const f of ['proxy.mjs', 'remote.mjs', 'servers/sql-server/main.mjs']) {
    const c = spawnSync(path.join(app, 'node.exe'), ['--check', path.join(app, f)], { encoding: 'utf8', timeout: 30_000, windowsHide: true });
    if (c.status !== 0) return `${f}: ${(c.stderr || '').trim().slice(0, 600)}`;
  }
  return null;
}

/** Install a copy next to the others and return its folder; nothing uses it yet. */
async function installApp(options) {
  const app = path.join(boundaryRoot, `app-${Date.now().toString(36)}`);
  fs.mkdirSync(app);
  try {
    await buildApp(app, boundaryState, options);
    // Whoever owns a file can change its permissions: all of them belong to Administrators.
    run(sys('icacls.exe'), [app, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q'], 'icacls owner');
    const why = appProblem(app);
    if (why) throw new Error(`the new version does not start: ${why}`);
    return app;
  } catch (e) { fs.rmSync(app, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 }); throw e; }
}
/** Make `app` the copy that everything elevated starts from. */
function useApp(app) {
  const file = path.join(boundaryRoot, 'current');
  fs.writeFileSync(`${file}.tmp`, path.basename(app));
  fs.renameSync(`${file}.tmp`, file);
}
/** Delete copies other than the current one and the one before it; one still in use stays until next time. */
export function pruneApps() {
  const current = path.basename(currentApp() ?? '');
  const old = fs.readdirSync(boundaryRoot).filter((n) => /^app-/.test(n) && n !== current).sort((a, b) => fs.statSync(path.join(boundaryRoot, b)).mtimeMs - fs.statSync(path.join(boundaryRoot, a)).mtimeMs);
  for (const n of old.slice(1)) try { fs.rmSync(path.join(boundaryRoot, n), { recursive: true, force: true }); } catch {}
}

// ---------- starting it ----------
/** Start the protected copy from this elevated process, detached and without a window. */
export function spawnApp(args, app = currentApp()) {
  const env = { ...process.env };
  delete env.MCP_MANAGER_HOME;
  spawn(cmdExe, [cmdLine(path.join(app, APP_CMD), args)], { env, cwd: systemRoot, detached: true, stdio: 'ignore', windowsHide: true, windowsVerbatimArguments: true }).unref();
}

/** Run a command in the protected copy, through UAC when this process is not elevated; returns the exit code. */
export async function runInApp(args, { wait = !['open', 'serve'].includes(args[0]) } = {}) {
  const window = ['open', 'serve'].includes(args[0]);
  // The broker is elevated already: no prompt, and no elevation asked for by code the agent can edit.
  if (window && !isElevated() && await askBroker('open')) return 0;
  const app = currentApp();
  const why = layoutProblems({ app });
  if (why.length) throw new Error(`${why.join('; ')}. Delete ${boundaryRoot} as administrator, then enable Boundary Mode again; your data is in ${resolveDataDir()}`);
  if (!isElevated()) return relaunchElevated({ file: path.join(app, APP_CMD), args, wait, hidden: window });
  if (!wait) { spawnApp(args); return 0; }
  return spawnSync(cmdExe, [cmdLine(path.join(app, APP_CMD), args)], { stdio: 'inherit', windowsVerbatimArguments: true }).status ?? 1;
}

async function stopOldDashboard(home) {
  let port = null;
  try {
    const c = JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8'));
    port = Number(c.dashboardPort) || 4500;
    const token = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    if (!token) return null;
    await fetch(`http://127.0.0.1:${port}/api/shutdown`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      signal: AbortSignal.timeout(1200),
    }).catch(() => {});
    await sleep(200);
    // Wait until it has released its port: it may still be saving.
    const until = Date.now() + 4000;
    while (Date.now() < until) {
      const open = await new Promise((resolve) => {
        const s = net.connect(port, '127.0.0.1');
        const done = (v) => { try { s.destroy(); } catch {} resolve(v); };
        s.once('connect', () => done(true));
        s.once('error', () => done(false));
        setTimeout(() => done(false), 300);
      });
      if (!open) break;
      await sleep(100);
    }
  } catch {}
  return port;
}

/** Start the ordinary dashboard with the user's rights through the desktop shell: used right after disabling Boundary Mode. */
export function openDashboardMedium() {
  const script = path.join(AGENT_ROOT, 'dashboard.mjs');
  // Shell.Application lives in the medium-integrity explorer.exe, so ShellExecute does not inherit this elevated token.
  const ps = `$sh = New-Object -ComObject Shell.Application; $sh.ShellExecute(${psq(APP_INFO?.node ?? process.execPath)}, ${psq(`"${script}" open`)}, ${psq(AGENT_ROOT)}, 'open', 0)`;
  spawnSync(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true, stdio: 'ignore', timeout: 15_000 });
}

/** Open a web page in the user's normal browser from this elevated process. */
export function openUrlMedium(url) {
  if (!/^https?:$/.test(new URL(url).protocol)) throw new Error('not a web address');
  spawn(path.join(systemRoot, 'explorer.exe'), [url], { detached: true, stdio: 'ignore' }).unref();
}

/**
 * Show the dashboard in an elevated browser window with its own profile in the protected data dir. A normal browser
 * belongs to the user, so an agent could read the access token from it or click in it. The window reaches only this
 * dashboard; the token goes through a protected file, because command lines are visible to every program.
 */
export function openProtectedBrowser(url, data = resolveStateDir()) {
  const exe = [['ProgramFiles(x86)', 'Microsoft\\Edge\\Application\\msedge.exe'], ['ProgramFiles', 'Microsoft\\Edge\\Application\\msedge.exe'], ['ProgramFiles', 'Google\\Chrome\\Application\\chrome.exe']]
    .map(([v, f]) => path.join(process.env[v] || '', f)).find((f) => path.isAbsolute(f) && fs.existsSync(f));
  if (!exe) throw new Error('Boundary Mode shows the dashboard in Microsoft Edge or Google Chrome installed for all users; neither was found');
  const page = path.join(data, 'open.html');
  fs.writeFileSync(page, `<!doctype html><meta charset="utf-8"><title>PeterGuard</title><script>location.replace(${JSON.stringify(url)})</script>`);
  spawn(exe, [`--app=${pathToFileURL(page).href}`, `--user-data-dir=${path.join(data, 'browser')}`, '--do-not-de-elevate', '--no-first-run', '--no-default-browser-check',
    '--disable-extensions', '--disable-sync', '--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1'],
  { cwd: systemRoot, detached: true, stdio: 'ignore' }).unref();
}

/** Close that window: without its dashboard it is dead, and it keeps files of its profile in `data` locked. */
export function closeProtectedBrowser(data) {
  const ps = `Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { "$($_.CommandLine)".Contains(${psq(`--user-data-dir=${path.join(data, 'browser')}`)}) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
  spawnSync(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true, stdio: 'ignore', timeout: 30_000 });
}

// ---------- broker ----------
/** Broker options read from the protected folder. */
export const brokerOptions = () => ({ key: fs.readFileSync(path.join(boundaryState, KEY_FILE), 'utf8').trim(), openDashboard: () => spawnApp(['open']) });

function registerTask(app = currentApp()) {
  const user = currentUser();
  const ps = `
$action = New-ScheduledTaskAction -Execute ${psq(cmdExe)} -Argument ${psq(cmdLine(path.join(app, APP_CMD), ['boundary', 'start']))}
$trigger = New-ScheduledTaskTrigger -AtLogOn -User ${psq(user)}
$principal = New-ScheduledTaskPrincipal -UserId ${psq(user)} -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Hidden
Register-ScheduledTask -TaskName ${psq(TASK_NAME)} -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
`;
  run(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', ps], 'Register-ScheduledTask');
}

function unregisterTask() {
  const ps = `
try { Stop-ScheduledTask -TaskName ${psq(TASK_NAME)} -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName ${psq(TASK_NAME)} -Confirm:$false -ErrorAction SilentlyContinue } catch {}
`;
  try { run(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command', ps], 'Unregister-ScheduledTask'); } catch {}
}

/** Start the broker unless one answers; true when it is up. */
export async function ensureBroker() {
  if (await pingBroker()) return true;
  spawnApp(['boundary', 'broker']);
  return waitBroker(true, 15_000);
}

async function waitBroker(up = true, ms = 6000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if ((await pingBroker()) === up) return true;
    await sleep(100);
  }
  return false;
}

/** End the broker; its workers end with their pipes. Not the whole process tree: the dashboard it opened may be running this. */
async function stopBroker() {
  const file = path.join(boundaryState, 'broker.pid');
  let pid = 0;
  try { pid = Number(fs.readFileSync(file, 'utf8').trim()); } catch {}
  if (pid) spawnSync(sys('taskkill.exe'), ['/PID', String(pid), '/F'], { windowsHide: true, stdio: 'ignore' });
  await waitBroker(false, 3000);
  fs.rmSync(file, { force: true });
}

// ---------- enable / update / disable ----------
const needElevated = () => { if (!isElevated()) throw new Error('this needs an elevated terminal (Run as administrator)'); };

/** Empty the state folder except the servers' environment; what is still open stays and is removed the next time. */
function clearState() {
  let left = 0;
  try { for (const f of fs.readdirSync(boundaryState)) if (f !== SERVER_ENV) try { fs.rmSync(path.join(boundaryState, f), { recursive: true, force: true, maxRetries: 3, retryDelay: 200 }); } catch { left++; } } catch {}
  return left;
}

/** Vault format of a data dir, without this process's own paths (which may be the protected ones). */
export function hasPassphrase(home) {
  try { return JSON.parse(fs.readFileSync(path.join(home, 'secrets.enc'), 'utf8')).v === 2; } catch { return false; }
}
export const PASSPHRASE_NEEDED = 'Boundary Mode protects the key of the vault, so the vault needs a passphrase: set one in the Vault tab first';

/** Copy config and vault from the user's folder; they are what counts from now on. */
export function seedState(home, state) {
  for (const f of MIRRORED) if (fs.existsSync(path.join(home, f))) fs.writeFileSync(path.join(state, f), fs.readFileSync(path.join(home, f)));
  fs.writeFileSync(path.join(state, 'rekey'), ''); // REKEY_MARK in vault.mjs
  fs.writeFileSync(path.join(state, KEY_FILE), crypto.randomBytes(32).toString('base64url'));
  fs.mkdirSync(path.join(state, 'tmp'), { recursive: true });
}

/** Turn Boundary Mode on; from the checkout the first time (installs the protected copy), later from that copy. */
export async function enableBoundary({ onStep = () => {} } = {}) {
  if (!BOUNDARY_APPLICABLE) throw new Error('Boundary Mode is only available on Windows without MCP_MANAGER_HOME');
  needElevated();
  if (boundaryEnabled()) throw new Error('Boundary Mode is already enabled (run: node dashboard.mjs boundary status)');
  const home = resolveDataDir();
  if (!hasPassphrase(home)) throw new Error(PASSPHRASE_NEEDED);
  if (!DEPLOYED) {
    createRoot();
    fs.mkdirSync(boundaryState);
    protect(boundaryState, null);
    onStep('Installing the protected copy (downloads the packages in package-lock.json)…');
    useApp(await installApp({ code: readCode(ROOT), source: ROOT, node: process.execPath }));
    saveServerEnv(boundaryState);
  }
  const why = layoutProblems({ state: true });
  if (why.length) throw new Error(why.join('; '));
  if (clearState()) closeProtectedBrowser(boundaryState), clearState();
  // The dashboard first: its last save must be in the copy.
  await stopOldDashboard(home);
  seedState(home, boundaryState);
  // A cache the agent could read; the protected one is filled again from the database.
  try { fs.rmSync(path.join(home, 'schema-names'), { recursive: true, force: true }); } catch {}
  registerTask();
  fs.writeFileSync(path.join(boundaryRoot, ENABLED_MARK), new Date().toISOString());
  writeBoundaryPointer(brokerOptions().key);
  return { broker: await ensureBroker() };
}

/** Turn Boundary Mode off. The user's folder is up to date already; if it cannot be written, nothing changes. */
export async function disableBoundary() {
  needElevated();
  if (!DEPLOYED) throw new Error('run this through the protected copy');
  if (!boundaryEnabled()) throw new Error('Boundary Mode is not enabled');
  await stopOldDashboard(boundaryState);
  mirrorNow();
  fs.rmSync(path.join(boundaryRoot, ENABLED_MARK)); // from here on it is off, whatever happens below
  removeBoundaryPointer();
  unregisterTask();
  await stopBroker();
  closeProtectedBrowser(boundaryState);
  try { new (createRequire(import.meta.url)('@napi-rs/keyring').Entry)('mcp-manager', `session-key:${boundaryState}`).deletePassword(); } catch {}
  clearState();
  return { home: resolveDataDir() };
}

/** Delete the protected folder; the next enable installs the code of the checkout again. */
export function removeProtected() {
  needElevated();
  if (boundaryEnabled()) throw new Error('Boundary Mode is on: disable it first');
  // This process may run from there: the folder can go once it has ended.
  const line = `/d /s /c "for /l %i in (1,1,60) do @if exist "${boundaryRoot}" (rmdir /s /q "${boundaryRoot}" 2>nul & ping -n 2 127.0.0.1 >nul)"`;
  spawn(cmdExe, [line], { cwd: systemRoot, detached: true, stdio: 'ignore', windowsHide: true, windowsVerbatimArguments: true }).unref();
}

/**
 * Install what the owner approved (`approved` = the result of `review`) and switch to it. The version in use stays
 * untouched until the new one has passed its self-check, and comes back when the new broker or dashboard does not start.
 * Runs in the dashboard, which the new dashboard ends.
 */
export async function applyUpdate(approved, { onStep = () => {}, reopen = () => {} } = {}) {
  needElevated();
  if (!DEPLOYED || !boundaryEnabled()) throw new Error('Boundary Mode is not enabled');
  onStep('Downloading and checking packages…');
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
  const next = await installApp({ code: approved.code, source: AGENT_ROOT, node: process.execPath, sourceNode: APP_INFO.node, reuse: { dir: ROOT, lock } });
  const oldPath = serverPath();
  const start = async (app) => {
    useApp(app);
    registerTask(app);
    await stopBroker();
    return ensureBroker();
  };
  onStep('Starting the new version…');
  let why;
  try {
    if (approved.addPath.length) setServerPath(boundaryState, [oldPath, ...approved.addPath].join(';'));
    if (await start(next)) {
      closeProtectedBrowser(boundaryState);
      spawnApp(['open'], next);
      await sleep(45_000); // the new dashboard ends this process
      why = 'its dashboard did not start';
    } else why = 'its broker did not start';
  } catch (e) { why = e.message; }
  setServerPath(boundaryState, oldPath);
  await start(ROOT);
  reopen();
  throw new Error(`the new version was not kept: ${why}. The previous one is running again`);
}

export async function boundaryStatus() {
  const enabled = boundaryEnabled();
  return {
    supported: BOUNDARY_APPLICABLE,
    enabled,
    elevated: isElevated(),
    broker: enabled ? await pingBroker() : false,
    pipe: enabled ? PIPE_NAME : null,
    app: currentApp(),
    dataDir: resolveDataDir(),
    securityMode: enabled || BOUNDARY_ACTIVE ? 'boundary' : 'local',
  };
}
