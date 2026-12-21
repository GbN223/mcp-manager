// Boundary Mode lifecycle and status (enable / disable / status / broker).
// enable/disable change NTFS ownership/ACLs and register a logon task, so they need an elevated process.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import {
  BOUNDARY_ACTIVE, BOUNDARY_APPLICABLE, PIPE_NAME, TASK_NAME, boundaryDetected, boundaryHome, boundaryHomePresent,
  boundaryNormalHome, boundaryRoot, isElevated, pingBroker, readBoundaryPointer, removeBoundaryPointer, resolveDataDir,
  writeBoundaryPointer,
} from './boundary-meta.mjs';
import { CONFIG_PATH, ROOT, loadConfig } from './lib.mjs';
import { saveConfig } from './integrity.mjs';

const SERVICE = 'mcp-manager';
const SID_SYSTEM = '*S-1-5-18';
const SID_ADMINS = '*S-1-5-32-544';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(exe, args, what) {
  const r = spawnSync(exe, args, { encoding: 'utf8', windowsHide: true });
  if (r.status !== 0) throw new Error(`${what || exe} failed (${r.status ?? (r.error?.message || 'no exit code')}): ${(r.stderr || r.stdout || '').trim()}`);
  return r.stdout || '';
}

/** Lock a dir/file tree to SYSTEM + Administrators only (owner Administrators). Medium user tokens cannot read/write it. */
function lockTree(dir) {
  // First reset every explicit ACE to inherited, then strip inheritance, then grant only SYSTEM/Administrators.
  // takeown /A makes Administrators the owner, so the medium-integrity owner token cannot rewrite the DACL.
  run('icacls.exe', [dir, '/reset', '/T', '/C', '/Q'], 'icacls reset');
  run('takeown.exe', ['/F', dir, '/R', '/A', '/D', 'Y'], 'takeown');
  run('icacls.exe', [dir, '/inheritance:r', '/T', '/C', '/Q'], 'icacls strip');
  run('icacls.exe', [dir, '/grant:r', `${SID_SYSTEM}:(OI)(CI)F`, `${SID_ADMINS}:(OI)(CI)F`, '/T', '/C', '/Q'], 'icacls lock');
}

/** Restore normal user ownership and inherited permissions, for Boundary Mode off. */
function unlockTree(dir) {
  run('icacls.exe', [dir, '/reset', '/T', '/C', '/Q'], 'icacls reset');
  run('takeown.exe', ['/F', dir, '/R', '/D', 'Y'], 'takeown restore');
  run('icacls.exe', [dir, '/setowner', currentUser(), '/T', '/C', '/Q'], 'icacls owner');
}

const currentUser = () => (process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}` : os.userInfo().username);
const psq = (s) => `'${String(s).replaceAll("'", "''")}'`;

/** Copy/remove vault keyring entries when the data dir path changes (credential-store account includes data dir). */
function moveKeyring(fromHome, toHome, { reverse = false } = {}) {
  let Entry;
  try { ({ Entry } = createRequire(import.meta.url)('@napi-rs/keyring')); } catch { return; }
  const move = (prefix) => {
    try {
      const from = new Entry(SERVICE, `${prefix}:${path.resolve(fromHome)}`);
      const to = new Entry(SERVICE, `${prefix}:${path.resolve(toHome)}`);
      const val = from.getPassword();
      if (val && (reverse || !to.getPassword())) {
        to.setPassword(val);
        from.deletePassword();
      } else if (val && !reverse) {
        to.setPassword(val);
        from.deletePassword();
      }
    } catch {}
  };
  move('master-key');
  // Session keys are tied to a live dashboard pid and expiry: drop the old one instead of moving it.
  try { new Entry(SERVICE, `session-key:${path.resolve(fromHome)}`).deletePassword(); } catch {}
  try { if (reverse) new Entry(SERVICE, `session-key:${path.resolve(toHome)}`).deletePassword(); } catch {}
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
    // Wait until the old dashboard releases its port so a moved data dir is not written to during the move.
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

/** Start the dashboard in this (elevated) process's token: used right after enabling Boundary Mode. */
export function openDashboardElevated() {
  const script = path.join(ROOT, 'dashboard.mjs');
  const env = { ...process.env };
  delete env.MCP_MANAGER_HOME;
  const child = spawn(process.execPath, [script, 'open'], { env, detached: true, stdio: 'ignore', windowsHide: true });
  child.unref();
}

/** Start the dashboard at medium integrity through the desktop shell: used right after disabling Boundary Mode. */
export function openDashboardMedium() {
  const script = path.join(ROOT, 'dashboard.mjs');
  if (process.platform !== 'win32') {
    spawn(process.execPath, [script, 'open'], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    return;
  }
  // Shell.Application lives in the medium-integrity explorer.exe, so ShellExecute does not inherit this elevated token.
  const ps = `$sh = New-Object -ComObject Shell.Application; $sh.ShellExecute(${psq(process.execPath)}, ${psq(`"${script}" open`)}, ${psq(ROOT)}, 'open', 0)`;
  try {
    spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  } catch {}
}

function registerTask() {
  const user = currentUser();
  const script = path.join(ROOT, 'dashboard.mjs');
  const ps = `
$action = New-ScheduledTaskAction -Execute ${psq(process.execPath)} -Argument ${psq(`"${script}" boundary broker`)}
$trigger = New-ScheduledTaskTrigger -AtLogOn -User ${psq(user)}
$principal = New-ScheduledTaskPrincipal -UserId ${psq(user)} -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName ${psq(TASK_NAME)} -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
`;
  run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], 'Register-ScheduledTask');
}

function unregisterTask() {
  const ps = `
try { Stop-ScheduledTask -TaskName ${psq(TASK_NAME)} -ErrorAction SilentlyContinue } catch {}
try { Unregister-ScheduledTask -TaskName ${psq(TASK_NAME)} -Confirm:$false -ErrorAction SilentlyContinue } catch {}
`;
  try { run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], 'Unregister-ScheduledTask'); } catch {}
}

function spawnBroker() {
  const script = path.join(ROOT, 'dashboard.mjs');
  const child = spawn(process.execPath, [script, 'boundary', 'broker'], {
    env: { ...process.env, MCP_MANAGER_HOME: boundaryHome, MCPM_BOUNDARY: '1' },
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });
  child.unref();
}

async function waitBroker(up = true, ms = 6000) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    if ((await pingBroker()) === up) return true;
    await sleep(100);
  }
  return false;
}

function brokerPid() {
  try { return Number(fs.readFileSync(path.join(boundaryHome, 'broker.pid'), 'utf8').trim()) || null; } catch { return null; }
}

function killBroker() {
  const pid = brokerPid();
  if (!pid) return;
  try {
    if (process.platform === 'win32') spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
    else process.kill(pid);
  } catch {}
  try { fs.rmSync(path.join(boundaryHome, 'broker.pid'), { force: true }); } catch {}
}

/** Turn Boundary Mode on: migrate data into the protected dir, lock it, register the logon task, start broker. */
export async function enableBoundary() {
  if (!BOUNDARY_APPLICABLE) throw new Error('Boundary Mode is only available on Windows without MCP_MANAGER_HOME');
  if (!isElevated()) throw new Error('Boundary Mode setup needs an elevated terminal (Run as administrator)');
  if (readBoundaryPointer() || boundaryHomePresent()) throw new Error('Boundary Mode is already enabled (run: node dashboard.mjs boundary status)');
  const oldHome = path.resolve(boundaryNormalHome);

  // Set policy.securityMode before migrating (modules in this process still point at the old data dir).
  // Do this before stopping the running dashboard so a vault/config problem leaves the user's UI alive.
  if (fs.existsSync(CONFIG_PATH)) {
    const c = loadConfig();
    c.policy = { ...c.policy, securityMode: 'boundary', yolo: false, quarantine: false };
    try { saveConfig(c); } catch (e) {
      throw new Error(`cannot sign the config before enabling Boundary Mode (${e.message}). Unlock the vault and resolve any config tamper first.`);
    }
  }
  await stopOldDashboard(oldHome);

  // Move the vault keyring entries to the new data-dir account name before the data moves.
  moveKeyring(oldHome, boundaryHome);

  fs.mkdirSync(boundaryRoot, { recursive: true });
  // Lock the shared container and this user's container before moving data into it.
  for (const d of [path.dirname(boundaryRoot), boundaryRoot]) {
    run('icacls.exe', [d, '/inheritance:r', '/grant:r', `${SID_SYSTEM}:(OI)(CI)F`, `${SID_ADMINS}:(OI)(CI)F`, '/Q'], 'icacls root');
  }
  if (fs.existsSync(oldHome)) {
    try { fs.renameSync(oldHome, boundaryHome); }
    catch (e) {
      if (e.code !== 'EXDEV' && e.code !== 'EPERM' && e.code !== 'EBUSY') throw e;
      fs.cpSync(oldHome, boundaryHome, { recursive: true });
      fs.rmSync(oldHome, { recursive: true, force: true });
    }
  } else {
    fs.mkdirSync(boundaryHome, { recursive: true });
  }
  lockTree(boundaryRoot);
  writeBoundaryPointer();
  registerTask();
  spawnBroker();
  const up = await waitBroker(true, 6000);
  return { enabled: true, home: boundaryHome, pipe: PIPE_NAME, broker: up };
}

/** Turn Boundary Mode off: stop broker/task, move data back to ~/.mcp-manager and restore its ACLs. */
export async function disableBoundary() {
  if (!BOUNDARY_APPLICABLE) throw new Error('Boundary Mode is not active on this platform/session');
  if (!isElevated()) throw new Error('Disabling Boundary Mode needs an elevated terminal (Run as administrator)');
  if (!boundaryHomePresent() && !readBoundaryPointer()) throw new Error('Boundary Mode is not enabled');

  // Set securityMode back to local while this process still points at the boundary data dir.
  // Do this before stopping the dashboard/broker so a locked vault leaves the current UI alive.
  if (fs.existsSync(CONFIG_PATH)) {
    try {
      const c = loadConfig();
      c.policy = { ...c.policy, securityMode: 'local' };
      saveConfig(c);
    } catch (e) {
      throw new Error(`cannot save the config before disabling Boundary Mode (${e.message}). Unlock the vault first.`);
    }
  }
  await stopOldDashboard(boundaryHome);
  unregisterTask();
  killBroker();
  await waitBroker(false, 3000);
  killBroker(); // in case a worker wrote a pid file after the first check
  if (fs.existsSync(boundaryNormalHome)) {
    const aside = `${boundaryNormalHome}.pre-boundary-${Date.now()}`;
    fs.renameSync(boundaryNormalHome, aside);
  }
  fs.mkdirSync(path.dirname(boundaryNormalHome), { recursive: true });
  fs.renameSync(boundaryHome, boundaryNormalHome);
  unlockTree(boundaryNormalHome);
  moveKeyring(boundaryHome, boundaryNormalHome, { reverse: true });
  removeBoundaryPointer();
  try { fs.rmSync(boundaryRoot, { recursive: true, force: true }); } catch {}
  try { if (!fs.readdirSync(path.dirname(boundaryRoot)).length) fs.rmdirSync(path.dirname(boundaryRoot)); } catch {}
  return { enabled: false, home: boundaryNormalHome };
}

export async function boundaryStatus() {
  const enabled = boundaryDetected();
  const broker = enabled ? await pingBroker() : false;
  return {
    supported: BOUNDARY_APPLICABLE,
    enabled,
    elevated: isElevated(),
    broker,
    pipe: enabled ? PIPE_NAME : null,
    home: enabled ? boundaryHome : null,
    dataDir: resolveDataDir(),
    securityMode: BOUNDARY_ACTIVE ? 'boundary' : (() => { try { return loadConfig().policy?.securityMode || 'local'; } catch { return null; } })(),
  };
}
