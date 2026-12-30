// doctor, actions CLI and the actions API, against throwaway data dirs and a fake stdio MCP server.
// Each data dir that stores a secret gets its own master key in the OS credential store; every key is deleted.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { after, test } from 'node:test';
import { freePort } from './free-port.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const homes = [];
const newHome = () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-actions-'));
  homes.push(h);
  return h;
};
after(() => {
  for (const h of homes) {
    new Entry('mcp-manager', `master-key:${path.resolve(h)}`).deletePassword();
    fs.rmSync(h, { recursive: true, force: true });
  }
});

const ref = (id) => ['vault', id].join(':');
// The user home too: doctor reads agent configs and their backups from it.
const env = (home) => ({ ...process.env, MCP_MANAGER_HOME: home, USERPROFILE: home, HOME: home });
const writeConfig = (home, c) => fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify(c));
const storeValue = (home, id, value) => {
  const url = JSON.stringify(pathToFileURL(path.join(ROOT, 'vault.mjs')).href);
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `import { setSecret } from ${url}; setSecret(${JSON.stringify(id)}, ${JSON.stringify(value)});`], { env: env(home), encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
};
/** doctor(loadConfig(), names) in a process bound to `home` (DATA_DIR is fixed at import time). */
const runDoctor = (home, names = []) => {
  const mod = (f) => JSON.stringify(pathToFileURL(path.join(ROOT, f)).href);
  const code = `import { doctor } from ${mod('actions.mjs')}; import { loadConfig } from ${mod('lib.mjs')};
    const r = await doctor(loadConfig(), ${JSON.stringify(names)}); process.stdout.write(JSON.stringify(r)); process.exit(0);`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { env: env(home), encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  return { ...out, by: Object.fromEntries(out.checks.map((c) => [c.check, c])) };
};
const cli = (home, args) => spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args], { env: env(home), encoding: 'utf8', timeout: 60_000 });

/**
 * Fake stdio MCP server; MODE: ok (2 tools), sql (+ execute_sql_query, needs SVC_VALUE=k-1),
 * exit (dies at once), hang (reads but never answers).
 */
const fakeServer = (home) => {
  const file = path.join(home, 'fake.mjs');
  fs.writeFileSync(file, `import readline from 'node:readline';
const mode = process.env.MODE;
if (mode === 'exit') { console.error('fake: boom'); process.exit(3); }
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (mode === 'hang' || m.id === undefined) return;
  const tools = [{ name: 'a', inputSchema: { type: 'object' } }, { name: 'b', inputSchema: { type: 'object' } }];
  if (mode === 'sql') tools.push({ name: 'execute_sql_query', inputSchema: { type: 'object' } });
  const result = m.method === 'initialize' ? { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '0' } }
    : m.method === 'tools/list' ? { tools }
    : m.params.arguments.query === 'SELECT 1 AS ok' && process.env.SVC_VALUE === 'k-1' ? { content: [{ type: 'text', text: '[{"ok":1}]' }] }
    : { isError: true, content: [{ type: 'text', text: 'login failed' }] };
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n');
});`);
  return file;
};
const srv = (file, mode, extra = {}) => ({ command: 'node', args: [file], ...extra, env: { MODE: mode, ...extra.env }, enabled: true });

test('doctor passes for healthy servers: tool count, SQL probe, vault, project config', () => {
  const home = newHome();
  const fake = fakeServer(home);
  const proj = path.join(home, 'repo');
  fs.mkdirSync(proj);
  fs.writeFileSync(path.join(proj, '.mcp.json'), JSON.stringify({ mcpServers: { good: { command: 'node', args: [path.join(ROOT, 'proxy.mjs').replaceAll('\\', '/'), 'good'] } } }));
  writeConfig(home, {
    servers: { good: srv(fake, 'ok'), db: srv(fake, 'sql', { env: { SVC_VALUE: ref('servers/db/SVC_VALUE') } }), off: { ...srv(fake, 'exit'), enabled: false } },
    sql: { server: 'db', active: '', profiles: {} },
    projects: { [proj]: { hosts: ['claude'], servers: ['good'] } },
  });
  storeValue(home, 'servers/db/SVC_VALUE', 'k-1');
  const r = runDoctor(home);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(r.by.vault.status, 'pass');
  assert.deepEqual(r.by['server good'], { check: 'server good', status: 'pass', detail: '2 tools' });
  assert.deepEqual(r.by['server db'], { check: 'server db', status: 'pass', detail: '3 tools; SELECT 1 ok' });
  assert.equal(r.by['server off'], undefined); // disabled servers are not started
  assert.equal(r.by[`project ${proj} claude`].status, 'pass');
  assert.ok(!JSON.stringify(r).includes('k-1'));
});

test('doctor flags vault refs outside their scope and plaintext/stale schema-name caches', () => {
  const home = newHome();
  const fake = fakeServer(home);
  writeConfig(home, { servers: { db: srv(fake, 'ok', { env: { SVC_VALUE: ref('servers/other/SVC_VALUE') } }) }, sql: { server: 'db', active: '', profiles: {} } });
  storeValue(home, 'servers/other/SVC_VALUE', 'k-1');
  fs.mkdirSync(path.join(home, 'schema-names'));
  fs.writeFileSync(path.join(home, 'schema-names', 'old-profile.json'), JSON.stringify(['HiddenName']));
  const one = runDoctor(home, ['db']);
  assert.equal(one.by.vault.status, 'fail');
  assert.match(one.by.vault.detail, /vault reference outside its scope: servers\/db\/SVC_VALUE -> servers\/other\/SVC_VALUE/);
  assert.equal(one.ok, false);
  const full = runDoctor(home);
  assert.equal(full.by['schema names'].status, 'warn');
  assert.match(full.by['schema names'].detail, /plaintext.*old-profile\.json/);
});

test('doctor fails: missing secret, server that exits, server that never answers, SQL error, unproxied project', () => {
  const home = newHome();
  const fake = fakeServer(home);
  const proj = path.join(home, 'repo');
  fs.mkdirSync(proj);
  writeConfig(home, {
    servers: {
      unresolved: srv(fake, 'ok', { env: { SVC_VALUE: ref('servers/unresolved/SVC_VALUE') } }),
      dies: srv(fake, 'exit'),
      hangs: srv(fake, 'hang', { timeout: 1500 }),
      db: srv(fake, 'sql'),
    },
    sql: { server: 'db', active: '', profiles: {} },
    projects: { [proj]: { hosts: ['claude'], servers: ['dies'] } },
  });
  const t0 = Date.now();
  const r = runDoctor(home);
  assert.ok(Date.now() - t0 < 20_000);
  assert.equal(r.ok, false);
  assert.match(r.by.vault.detail, /missing: servers\/unresolved\/SVC_VALUE \(servers\/unresolved\/SVC_VALUE\)/);
  assert.equal(r.by['server unresolved'].status, 'fail');
  assert.match(r.by['server unresolved'].detail, /secret "servers\/unresolved\/SVC_VALUE" is not in the vault/);
  assert.equal(r.by['server dies'].status, 'fail');
  assert.match(r.by['server dies'].detail, /exited \(3\): fake: boom/);
  assert.deepEqual(r.by['server hangs'], { check: 'server hangs', status: 'fail', detail: 'no answer within 1500 ms' });
  assert.equal(r.by['server db'].status, 'fail');
  assert.match(r.by['server db'].detail, /^3 tools; SELECT 1 failed: login failed/);
  assert.match(r.by[`project ${proj} claude`].detail, /dies: missing/);
  // Named servers only; an unknown name fails; projects are not checked.
  const one = runDoctor(home, ['dies', 'nope']);
  assert.deepEqual(one.checks.map((c) => c.check), ['vault', 'server dies', 'server nope']);
  assert.equal(one.by['server nope'].detail, 'not configured');
  // CLI exit code.
  const c = cli(home, ['doctor', 'hangs']);
  assert.equal(c.status, 1);
  assert.match(c.stdout, /✗ server hangs +no answer within 1500 ms/);
});

test('action CLI injects the server env (vault secret) and passes the exit code through', () => {
  const home = newHome();
  const script = 'console.log(process.env.SVC_VALUE + "|" + process.env.REGION + "|" + (process.env.MCP_MANAGER_ROOT === process.argv[2])); process.exit(Number(process.argv[1]))';
  writeConfig(home, {
    servers: { s: { command: 'node', args: [], env: { SVC_VALUE: ref('servers/s/SVC_VALUE'), REGION: 'ap-2' } } },
    actions: { show: { label: 'Show env', server: 's', command: 'node', args: ['-e', script] } },
  });
  storeValue(home, 'servers/s/SVC_VALUE', 'v-42');
  const r = cli(home, ['action', 'show', '--', '5', ROOT]);
  assert.equal(r.status, 5, r.stderr);
  assert.equal(r.stdout.trim(), 'v-42|ap-2|true');
  assert.equal(cli(home, ['action', 'show', '--', '0', ROOT]).status, 0);
  const list = cli(home, ['actions']);
  assert.match(list.stdout, /^show +Show env {2}\[env: s\]/);
  writeConfig(home, { servers: {}, actions: { where: { command: 'node', args: ['-e', 'console.log(process.cwd())'] } } });
  assert.equal(fs.realpathSync(cli(home, ['action', 'where', '--cwd', home]).stdout.trim()), fs.realpathSync(home));
  assert.equal(cli(home, ['action', 'where', '--cwd']).status, 1);
  assert.equal(cli(home, ['action', 'where', '--cwd', path.join(home, 'missing')]).status, 1);
  const unknown = cli(home, ['action', 'nope']);
  assert.equal(unknown.status, 1);
  assert.match(unknown.stderr, /unknown action "nope"/);
});

test('API: unknown action 404, configured action runs with masked output, 409 while running', async () => {
  const home = newHome();
  const port = await freePort();
  writeConfig(home, {
    dashboardPort: port,
    servers: {},
    actions: {
      mail: { command: 'node', args: ['-e', 'console.log("contact a.b@example.com"); process.exit(2)'] },
      slow: { command: 'node', args: ['-e', 'setTimeout(() => {}, 1500)'] },
      where: { command: 'node', args: ['-e', 'console.log(process.cwd())'], cwd: ROOT },
    },
  });
  const dash = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: env(home) });
  try {
    await new Promise((ok) => dash.stdout.once('data', ok));
    const code = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const call = (p, method = 'GET', body) => fetch(`http://127.0.0.1:${port}/api/${p}`, { method, headers: { authorization: `Bearer ${code}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    assert.equal((await call('actions/nope', 'POST')).status, 404);
    assert.equal((await call('actions/toString', 'POST')).status, 404);
    const mail = await call('actions/mail', 'POST');
    assert.equal(mail.status, 200);
    const body = await mail.json();
    assert.equal(body.code, 2);
    assert.ok(!body.output.includes('a.b@example.com'), body.output);
    assert.deepEqual((await (await call('actions')).json()).map((a) => a.name), ['mail', 'slow', 'where']);
    // The body may choose the folder only: configured cwd by default, a chosen absolute folder, never a missing or relative one.
    const ranIn = async (body) => (await (await call('actions/where', 'POST', body)).json()).output.trim();
    assert.equal(fs.realpathSync(await ranIn(undefined)), fs.realpathSync(ROOT));
    assert.equal(fs.realpathSync(await ranIn({ cwd: home })), fs.realpathSync(home));
    assert.equal((await call('actions/where', 'POST', { cwd: path.join(home, 'missing') })).status, 400);
    assert.equal((await call('actions/where', 'POST', { cwd: 'test' })).status, 400);
    assert.equal((await call('actions/where', 'POST', { cwd: 42 })).status, 400);
    const first = call('actions/slow', 'POST');
    await new Promise((ok) => setTimeout(ok, 300));
    assert.equal((await call('actions/slow', 'POST')).status, 409);
    assert.equal((await first).status, 200);
  } finally {
    dash.kill();
  }
});
