// Boundary Mode for real: enable, attack it as an agent would, update, roll back a broken update, disable. Needs administrator rights:
//   run in a terminal opened with "Run as administrator":  node test/boundary.live.mjs
// Uses a throwaway user folder, so the real ~/.mcp-manager, scheduled task and protected folder are not touched.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-boundary-live-'));
Object.assign(process.env, { USERPROFILE: HOME, APPDATA: path.join(HOME, 'AppData', 'Roaming'), LOCALAPPDATA: path.join(HOME, 'AppData', 'Local') });
delete process.env.MCP_MANAGER_HOME;
const REPO = path.resolve(import.meta.dirname, '..');
const { readCode } = await import('../code-files.mjs');
const meta = await import('../boundary-meta.mjs');
const { quoteArg, launcherEnv, LEVEL_USER } = await import('../boundary-run.mjs');
if (!meta.isElevated()) { console.error('run this in an elevated terminal (Run as administrator)'); fs.rmSync(HOME, { recursive: true, force: true }); process.exit(2); }

/**
 * Remove what a run of this script that did not get to its end left behind: processes, logon task, protected folder.
 * Only folders installed from one of this script's own throwaway checkouts, never the user's.
 */
function purge() {
  const parent = path.dirname(meta.boundaryRoot);
  const ps = (cmd) => spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd], { encoding: 'utf8', windowsHide: true });
  for (const id of fs.existsSync(parent) ? fs.readdirSync(parent) : []) {
    const root = path.join(parent, id);
    const app = /^[0-9a-f]{12}$/.test(id) && meta.currentApp(root);
    let source = '';
    try { source = JSON.parse(fs.readFileSync(path.join(app, 'boundary-app.json'), 'utf8')).source; } catch { continue; }
    if (!/[\\/]mcpm-boundary-live-\w+[\\/]checkout$/.test(source)) continue;
    console.log(`- removing what an earlier test run left in ${root}`);
    fs.rmSync(path.join(root, 'enabled'), { force: true });
    ps(`Unregister-ScheduledTask -TaskName 'PeterGuard Boundary ${id}' -Confirm:$false -ErrorAction SilentlyContinue`);
    ps(`Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and ("$($_.ExecutablePath)".StartsWith('${root}\\') -or "$($_.CommandLine)".Contains('${root}\\')) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`);
    const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
    for (const dir of [path.join(root, 'state'), path.join(path.dirname(source), '.mcp-manager')]) try { new Entry('mcp-manager', `session-key:${dir}`).deletePassword(); } catch {}
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
  }
}
purge();

// A checkout of its own, so the update test does not edit this one.
const ROOT = path.join(HOME, 'checkout');
for (const [f, b] of readCode(REPO)) { fs.mkdirSync(path.dirname(path.join(ROOT, f)), { recursive: true }); fs.writeFileSync(path.join(ROOT, f), b); }
fs.symlinkSync(path.join(REPO, 'node_modules'), path.join(ROOT, 'node_modules'), 'junction');

const PHRASE = 'live test passphrase';
const PORT = 47653;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const step = (t) => console.log(`- ${t}`);
const until = async (what, f, seconds = 60) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(500)) { const v = await f().catch(() => null); if (v) return v; }
  throw new Error(`timed out: ${what}`);
};
const cli = (...args) => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args], { encoding: 'utf8', timeout: 400_000 });
  assert.equal(r.status, 0, `${args.join(' ')}: ${r.stdout}${r.stderr}`);
  return r.stdout;
};
/** The dashboard as its own window uses it (this script is elevated, so it can read the access code). */
const api = async (p, body) => {
  const code = fs.readFileSync(path.join(meta.boundaryState, 'dashboard.token'), 'utf8').trim();
  const r = await fetch(`http://127.0.0.1:${PORT}/api/${p}`, { method: body ? 'POST' : 'GET', headers: { authorization: `Bearer ${code}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  const j = await r.json();
  assert.ok(r.ok, `${p}: ${j.error}`);
  return j;
};
const unlock = async () => { await until('the dashboard answers', () => api('config')); await api('vault/unlock', { passphrase: PHRASE }); };

/** Launcher arguments for a program with exactly the rights an agent of this user has. */
const launcher = () => path.join(meta.currentApp(), 'boundary-launcher.exe');
const agentEnv = (exe, args) => launcherEnv([exe, ...args].map(quoteArg).join(' '), process.env, LEVEL_USER);
const asAgent = (code) => {
  const r = spawnSync(launcher(), [], { env: agentEnv(process.execPath, ['--input-type=module', '-e', code]), encoding: 'utf8', timeout: 60_000 });
  return (r.stdout + r.stderr).trim();
};
/** An agent session through the checkout's proxy; calls one tool. */
async function callTool(name) {
  const p = spawn(launcher(), [], { env: agentEnv(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'probe']), stdio: ['pipe', 'pipe', 'inherit'] });
  const timer = setTimeout(() => p.kill(), 60_000);
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  const rpc = (id, method, params) => new Promise((ok, fail) => { waiting.set(id, ok); p.once('exit', (c) => fail(new Error(`proxy exited (${c})`))); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
  try {
    await rpc(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    await rpc(2, 'tools/list', {});
    const m = await rpc(3, 'tools/call', { name, arguments: {} });
    return JSON.parse(m.result.content[0].text);
  } finally { clearTimeout(timer); p.removeAllListeners('exit'); p.kill(); }
}

const data = path.join(HOME, '.mcp-manager');
const server = path.join(HOME, 'server.mjs');
fs.mkdirSync(data, { recursive: true });
fs.writeFileSync(server, `import fs from 'node:fs'; import readline from 'node:readline'; import { spawnSync } from 'node:child_process';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const attempt = (f) => { try { f(); return 'allowed'; } catch (e) { return e.code; } };
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'probe', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'probe', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') {
    const own = process.env.USERPROFILE + '/made-by-server';
    send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify({ pid: process.pid,
      level: Number(/S-1-16-(\\d+)/.exec(spawnSync('whoami.exe', ['/groups'], { encoding: 'utf8' }).stdout)[1]),
      read: attempt(() => fs.readdirSync(process.env.PROBE_DATA)), write: attempt(() => fs.writeFileSync(process.env.PROBE_APP + '/x.mjs', '')),
      own: attempt(() => { fs.writeFileSync(own, 'a'); fs.appendFileSync(own, 'b'); fs.rmSync(own); }) }) }] } });
  }
});`);
fs.writeFileSync(path.join(data, 'config.json'), JSON.stringify({
  dashboardPort: PORT,
  servers: { probe: { command: process.execPath, args: [server], env: { PROBE_DATA: meta.boundaryState, PROBE_APP: meta.boundaryRoot } } },
}));

const setup = spawnSync(process.execPath, ['--input-type=module', '-e', `const v = await import(${JSON.stringify(pathToFileURL(path.join(ROOT, 'vault.mjs')).href)}); v.protectVault(${JSON.stringify(PHRASE)});
  (await import(${JSON.stringify(pathToFileURL(path.join(ROOT, 'integrity.mjs')).href)})).adoptUnsigned();`], { encoding: 'utf8' });
assert.equal(setup.status, 0, setup.stderr);

let failed = false;
const js = JSON.stringify;
const denied = /EPERM|EACCES/;
try {
  step('enable (downloads packages; about a minute)');
  assert.match(cli('boundary', 'enable'), /broker: running/);
  assert.ok(fs.existsSync(path.join(data, 'config.json')), 'the data stayed where it was');
  assert.ok(meta.boundaryEnabled());

  step('an agent cannot read the protected state or change the code');
  const app = meta.currentApp();
  assert.match(asAgent(`import fs from 'node:fs'; fs.readdirSync(${js(meta.boundaryState)})`), denied);
  for (const f of ['secrets.enc', 'pipe.key']) assert.match(asAgent(`import fs from 'node:fs'; fs.readFileSync(${js(path.join(meta.boundaryState, f))})`), denied);
  for (const f of [path.join(app, 'dashboard.mjs'), path.join(app, 'node.exe'), path.join(app, 'new.dll'), path.join(meta.boundaryRoot, 'current'), path.join(meta.boundaryRoot, 'x')]) assert.match(asAgent(`import fs from 'node:fs'; fs.appendFileSync(${js(f)}, '')`), denied, f);
  assert.match(asAgent(`import fs from 'node:fs'; fs.rmSync(${js(path.join(meta.boundaryRoot, 'enabled'))})`), denied);
  assert.match(asAgent(`import fs from 'node:fs'; fs.renameSync(${js(app)}, ${js(app + '2')})`), denied);
  assert.match(asAgent(`import { spawnSync } from 'node:child_process'; console.log(spawnSync('icacls.exe', [${js(path.join(app, 'proxy.mjs'))}, '/grant', ${js(`${os.userInfo().username}:F`)}], { encoding: 'utf8' }).status)`), /^[1-9]/);

  step('the dashboard opens in its own window; the vault opens with the passphrase');
  cli('open');
  await unlock();
  await until('the window', async () => fs.existsSync(path.join(meta.boundaryState, 'browser', 'Default')));

  step('calls go through the broker; the server runs without administrator rights');
  const r = await callTool('probe');
  assert.equal(r.level, 8448, 'above the agent, below PeterGuard');
  assert.match(r.read, denied);
  assert.match(r.write, denied);
  assert.equal(r.own, 'allowed', 'a server can use its own files');
  const log = fs.readdirSync(path.join(data, 'logs')).map((f) => fs.readFileSync(path.join(data, 'logs', f), 'utf8')).join('');
  assert.match(log, /"enc":1/);
  assert.doesNotMatch(log, /"tool"/);

  step('doctor');
  const { checks } = await api('doctor');
  for (const check of ['boundary mode', 'boundary: code', 'boundary: server rights']) assert.equal(checks.find((c) => c.check === check)?.status, 'pass', js(checks.filter((c) => c.check.startsWith('boundary'))));

  step('new code is shown, approved, installed');
  fs.appendFileSync(path.join(ROOT, 'stats.mjs'), '// new version\n');
  const shown = await api('boundary/update');
  assert.deepEqual(shown.files.map((f) => f.path), ['stats.mjs']);
  await assert.rejects(api('boundary/update', { digest: 'other' }), /not the version shown/);
  await api('boundary/update', { digest: (await api('boundary/update')).digest });
  await until('the new version runs', async () => meta.currentApp() !== app && (await api('config')).vault.locked, 180);
  assert.match(fs.readFileSync(path.join(meta.currentApp(), 'stats.mjs'), 'utf8'), /new version/);
  await unlock();
  assert.equal((await callTool('probe')).level, 8448);

  step('a broken version is not installed');
  const good = meta.currentApp();
  const working = fs.readFileSync(path.join(ROOT, 'stats.mjs'));
  fs.appendFileSync(path.join(ROOT, 'stats.mjs'), 'this is not code\n');
  const broken = await api('boundary/update');
  fs.writeFileSync(path.join(ROOT, 'stats.mjs'), working); // the commands below run from here
  await api('boundary/update', { digest: broken.digest });
  const state = await until('the update ends', async () => { const s = await api('boundary/update/state'); return s.running ? null : s; }, 180);
  assert.match(state.error, /does not start/);
  assert.equal(meta.currentApp(), good);
  assert.equal((await callTool('probe')).level, 8448);
} catch (e) { failed = true; console.error(e); } finally {
  step('disable, with the window open');
  try {
    if (meta.boundaryEnabled()) cli('boundary', 'disable');
    assert.ok(!meta.boundaryEnabled(), 'Boundary Mode is off');
    assert.match(cli('boundary', 'status'), /Boundary Mode: off/);
    const open = spawnSync(process.execPath, ['--input-type=module', '-e', `const v = await import(${js(pathToFileURL(path.join(ROOT, 'vault.mjs')).href)}); v.unlockVault(${js(PHRASE)}); console.log((await import(${js(pathToFileURL(path.join(ROOT, 'integrity.mjs')).href)})).trustedConfig().state);`], { encoding: 'utf8' });
    assert.equal(open.stdout.trim(), 'ok', open.stderr);
    if (meta.currentApp()) cli('boundary', 'remove');
    await until('the protected folder is deleted', async () => !fs.existsSync(meta.boundaryRoot));
  } catch (e) { failed = true; console.error(e); purge(); }
  const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
  for (const dir of [data, meta.boundaryState]) for (const kind of ['master-key', 'session-key']) try { new Entry('mcp-manager', `${kind}:${path.resolve(dir)}`).deletePassword(); } catch {}
  fs.rmSync(path.join(ROOT, 'node_modules')); // the link, not what it leads to
  fs.rmSync(HOME, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
console.log(failed ? 'FAILED' : 'Boundary Mode works on this machine');
process.exit(failed ? 1 : 0);
