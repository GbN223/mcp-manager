// Boundary Mode: policy semantics (boundary disables YOLO) and the elevated broker's
// named-pipe protocol end to end with a throwaway data dir and fake MCP server.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-boundary-'));
process.env.MCP_MANAGER_HOME = HOME;
const g = await import('../guard.mjs');
const { startBroker } = await import('../boundary-broker.mjs');
const { isElevated } = await import('../boundary-meta.mjs'); // GitHub's Windows machines run everything as administrator
after(() => fs.rmSync(HOME, { recursive: true, force: true }));

test('policy: boundary is a valid securityMode; YOLO applies only in local mode', () => {
  assert.doesNotThrow(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'boundary' }));
  assert.doesNotThrow(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'local' }));
  assert.throws(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'root' }), /securityMode/);
  const yoloUntil = new Date(Date.now() + 3600_000).toISOString();
  const yolo = (securityMode) => g.decide({ writes: 'ask', rules: [], yoloUntil, securityMode }, 's', 'q', {}, { query: 'SELECT 1' });
  assert.deepEqual(['local', 'boundary', 'managed'].map(yolo), ['allow', 'ask', 'ask']);
});

test('broker: ping, handshake validation, worker proxy, held call approval over the pipe', { skip: process.platform !== 'win32' }, async () => {
  const serverFile = path.join(HOME, 'fake-server.mjs');
  fs.writeFileSync(serverFile, `import readline from 'node:readline';
const tools = [
  { name: 'read', description: 'reads', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
  { name: 'write', description: 'writes', inputSchema: { type: 'object', properties: { v: { type: 'string' } }, required: ['v'] } },
];
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran ' + m.params.name }] } });
});`);
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({
    servers: { fake: { command: process.execPath, args: [serverFile], env: {} } },
    policy: { writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'boundary', nativeApproval: false },
  }));
  const pipe = `\\\\.\\pipe\\mcpm-boundary-test-${process.pid}-${Date.now()}`;
  assert.throws(() => startBroker({ home: HOME, pipe }), /no pipe key/);
  const key = 'test-pipe-key';
  let opened = 0;
  const broker = await startBroker({ home: HOME, pipe, key, openDashboard: () => { opened++; } });
  const connectRaw = () => new Promise((resolve, reject) => {
    const s = net.connect(pipe);
    s.once('connect', () => resolve(s));
    s.once('error', reject);
  });

  // ping
  const p = await connectRaw();
  const pong = new Promise((resolve) => readline.createInterface({ input: p }).once('line', (l) => resolve(JSON.parse(l))));
  p.write(JSON.stringify({ op: 'ping' }) + '\n');
  assert.deepEqual(await pong, { ok: true, boundary: true });
  p.destroy();

  // bad handshake / path-like server name is refused
  const bad = await connectRaw();
  const badResult = await new Promise((resolve) => {
    let buf = '';
    bad.on('data', (d) => { buf += d.toString('utf8'); });
    bad.on('close', () => resolve(buf));
    bad.write(JSON.stringify({ mcpManager: 'boundary', v: 1, server: '../escape' }) + '\n');
  });
  assert.match(badResult, /bad handshake/);

  // a session or the dashboard window needs the key; the window opens at most once in a few seconds
  const ask = async (msg) => {
    const c = await connectRaw();
    return new Promise((resolve) => {
      let buf = '';
      c.on('data', (d) => { buf += d.toString('utf8'); });
      c.on('close', () => resolve(buf));
      c.write(JSON.stringify(msg) + '\n');
    });
  };
  for (const k of [undefined, 'wrong', 5]) {
    assert.match(await ask({ mcpManager: 'boundary', v: 1, server: 'fake', key: k }), /wrong key/);
    assert.match(await ask({ op: 'open', key: k }), /bad handshake/);
  }
  assert.equal(opened, 0);
  assert.match(await ask({ op: 'open', key }), /"ok":true/);
  await ask({ op: 'open', key });
  assert.equal(opened, 1);

  // valid session -> elevated worker proxy over the pipe
  const sock = await connectRaw();
  const waiting = new Map();
  readline.createInterface({ input: sock }).on('line', (l) => {
    const m = JSON.parse(l);
    waiting.get(m.id)?.(m);
  });
  let seq = 0;
  const rpc = (method, params) => new Promise((resolve) => {
    const id = ++seq;
    waiting.set(id, resolve);
    sock.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  const call = async (name, args) => {
    const r = (await rpc('tools/call', { name, arguments: args })).result;
    return { error: !!r.isError, text: r.content[0].text };
  };
  sock.write(JSON.stringify({ mcpManager: 'boundary', v: 1, server: 'fake', key, elevated: true }) + '\n');
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.deepEqual((await rpc('tools/list')).result.tools.map((t) => t.name), ['read', 'write']);
  assert.deepEqual(await call('read', {}), { error: false, text: 'ran read' });
  const held = await call('write', { v: 'x' });
  assert.ok(held.error && /needs the user's approval/.test(held.text), held.text);
  const pending = g.listApprovals().find((a) => a.server === 'fake' && a.tool === 'write');
  assert.ok(pending);
  g.decideApproval(pending.id, 'approve');
  assert.deepEqual(await call('write', { v: 'x' }), { error: false, text: 'ran write' });
  sock.destroy();
  await new Promise((r) => setTimeout(r, 200));
  await new Promise((resolve) => broker.close(resolve));
  // The elevated agent-side proxy is logged, and doctor's reader finds it.
  const { elevatedSessions } = await import('../actions.mjs');
  assert.deepEqual(elevatedSessions(fs.readFileSync(path.join(HOME, 'boundary-broker.log'), 'utf8'), Date.now() - 60_000), ['fake']);
});

test('doctor UAC check: UAC off and silent elevation fail, default level and consent warn, credentials and standard users pass', async () => {
  const { checkUac, elevatedSessions } = await import('../actions.mjs');
  const uac = (enableLUA, consentAdmin, secureDesktop = 1) => ({ enableLUA, consentAdmin, secureDesktop });
  assert.equal(checkUac(uac(0, 1), false).status, 'fail');
  assert.equal(checkUac(uac(1, 0), true).status, 'fail');
  assert.equal(checkUac(uac(1, 5), true).status, 'warn');
  assert.equal(checkUac(uac(1, 2), true).status, 'warn');
  assert.equal(checkUac(uac(1, 1), true).status, 'pass');
  assert.equal(checkUac(uac(1, 1, 0), true).status, 'warn');
  assert.equal(checkUac(uac(1, 0), false).status, 'pass');
  assert.equal(checkUac(null, true).status, 'warn');
  const old = JSON.stringify({ ts: new Date(Date.now() - 8 * 86400_000).toISOString(), event: 'session-open', server: 'a', clientElevated: true });
  const unelevated = JSON.stringify({ ts: new Date().toISOString(), event: 'session-open', server: 'b' });
  assert.deepEqual(elevatedSessions(`${old}\n${unelevated}\nnot json "clientElevated":true\n`, Date.now() - 7 * 86400_000), []);
});

test('boundary metadata: MCP_MANAGER_HOME never uses the real user\'s Boundary Mode', async () => {
  const meta = await import('../boundary-meta.mjs');
  // Tests run with MCP_MANAGER_HOME set, so the real user's Boundary Mode never leaks into tests.
  assert.equal(meta.BOUNDARY_APPLICABLE, false);
  assert.equal(meta.boundaryEnabled(), false);
  assert.equal(await meta.pingBroker(`\\\\.\\pipe\\mcpm-missing-${process.pid}`, 200), false);
});

test('dashboard API reports boundary status and refuses UI enable/disable when unavailable', async () => {
  const http = await import('node:http');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-boundary-ui-'));
  const probe = http.createServer();
  await new Promise((ok) => probe.listen(0, '127.0.0.1', ok));
  const port = probe.address().port;
  await new Promise((ok) => probe.close(ok));
  fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify({ dashboardPort: port }));
  const dash = spawn(process.execPath, [path.resolve(import.meta.dirname, '..', 'dashboard.mjs'), 'serve'], {
    env: { ...process.env, MCP_MANAGER_HOME: home }, stdio: ['ignore', 'pipe', 'ignore'],
  });
  try {
    await new Promise((ok, fail) => {
      const rl = readline.createInterface({ input: dash.stdout }).once('line', ok);
      dash.once('exit', (code) => fail(new Error(`dashboard exited ${code}`)));
      rl.once('close', () => {});
    });
    const token = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const call = (p, method = 'GET') => fetch(`http://127.0.0.1:${port}/api/${p}`, {
      method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: method === 'GET' ? undefined : '{}',
    }).then(async (r) => ({ status: r.status, body: await r.json() }));
    const cfg = await call('config');
    assert.equal(cfg.status, 200);
    assert.equal(cfg.body.boundary.supported, false);
    assert.equal(cfg.body.boundary.active, false);
    assert.equal(cfg.body.boundary.outdated, false);
    assert.equal((await call('boundary/update')).status, 400);
    const logo = await fetch(`http://127.0.0.1:${port}/peter-guard-logo.svg`);
    assert.equal(logo.status, 200);
    assert.match(logo.headers.get('content-type') || '', /image\/svg\+xml/);
    assert.match(await logo.text(), /PeterGuard/);
    const enable = await call('boundary/enable', 'POST');
    assert.equal(enable.status, 400);
    assert.match(enable.body.error, /Windows/);
    const disable = await call('boundary/disable', 'POST');
    assert.equal(disable.status, 400);
    assert.match(disable.body.error, /Windows/);
  } finally {
    await new Promise((ok) => { dash.once('exit', ok); dash.kill(); setTimeout(ok, 500); });
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('protected folders: only Administrators and SYSTEM may own or change them', async () => {
  const { aclProblem } = await import('../boundary.mjs');
  const full = '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
  assert.equal(aclProblem(`O:BAG:DUD:PAI${full}`), null);
  assert.equal(aclProblem(`O:SYG:SYD:P${full}(A;OICI;0x1200a9;;;BU)`, { usersRead: true }), null);
  assert.match(aclProblem(`O:BAG:DUD:PAI${full}(A;OICI;0x1200a9;;;BU)`), /BU has access/, 'data is not readable by users');
  for (const [sddl, why] of [
    [`O:S-1-5-21-1-2-3-1001G:DUD:PAI${full}`, /owner/],
    [`O:BAG:DUD:AI${full}`, /inherits/],
    [`O:BAG:DUD:PAI${full}(A;OICI;0x1301bf;;;BU)`, /BU has access/],
    [`O:BAG:DUD:PAI${full}(A;CI;DCLCRPCR;;;BU)`, /BU has access/],
    [`O:BAG:DUD:PAI${full}(A;OICIIO;GA;;;CO)`, /CO has access/],
    [`O:BAG:DUD:PAI${full}(A;OICI;FA;;;S-1-5-21-1-2-3-1001)`, /1001 has access/],
    ['O:BAG:DUD:NO_ACCESS_CONTROL', /no access list|inherits/],
    ['', /cannot be read/],
  ]) assert.match(aclProblem(sddl, { usersRead: true }) ?? 'none', why, sddl);
});

test('protected folders: the access list set on a real folder is the one that is checked', { skip: process.platform !== 'win32' }, async () => {
  const { aclFor, aclProblem, sddlOf, setAcl } = await import('../boundary.mjs');
  for (const users of [null, 'list', 'read']) {
    const dir = path.join(HOME, `acl it's ${users}`);
    fs.mkdirSync(dir);
    try {
      setAcl(dir, aclFor(users)); // the owner needs an elevated process: test/boundary.live.mjs
      const sddl = sddlOf(dir);
      const admin = isElevated(); // then the folder already belongs to Administrators, and they may read it
      if (!admin) assert.match(aclProblem(sddl, { usersRead: true }), /owner/);
      assert.equal(aclProblem(sddl.replace(/^O:.+?G:/, 'O:BAG:'), { usersRead: !!users }), null, sddl);
      if (!users && !admin) assert.throws(() => fs.readdirSync(dir), (e) => ['EPERM', 'EACCES'].includes(e.code));
      else assert.deepEqual(fs.readdirSync(dir), []);
    } finally { spawnSync('icacls.exe', [dir, '/reset', '/Q']); }
  }
});

test('switch: Boundary Mode is on exactly while the marker exists; the user\'s data stays in place', { skip: process.platform !== 'win32' }, () => {
  const home = path.join(HOME, 'marker');
  fs.mkdirSync(home);
  const env = { ...process.env, USERPROFILE: home, ProgramData: home };
  delete env.MCP_MANAGER_HOME;
  const url = JSON.stringify(new URL('../boundary-meta.mjs', import.meta.url).href);
  const ask = () => {
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `const m = await import(${url}); console.log(JSON.stringify([m.boundaryRoot, m.boundaryEnabled(), m.resolveDataDir(), m.currentApp()]))`], { env, encoding: 'utf8', timeout: 60_000 });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const data = path.join(home, '.mcp-manager');
  const [root] = ask();
  assert.deepEqual(ask().slice(1), [false, data, null]);
  // What an earlier version, or a disable that could not delete everything, leaves behind.
  fs.mkdirSync(path.join(root, 'data'), { recursive: true });
  fs.mkdirSync(path.join(root, 'state'));
  fs.writeFileSync(path.join(root, 'current'), 'app-1');
  assert.deepEqual(ask().slice(1), [false, data, path.join(root, 'app-1')]);
  fs.writeFileSync(path.join(root, 'enabled'), '');
  assert.deepEqual(ask().slice(1, 3), [true, data]);
  fs.rmSync(path.join(root, 'enabled'));
  assert.equal(ask()[1], false);
  fs.writeFileSync(path.join(root, 'current'), '..\\evil');
  assert.equal(ask()[3], null);
});

const sha512 = (b) => `sha512-${crypto.createHash('sha512').update(b).digest('base64')}`;
const REG = 'https://registry.npmjs.org/';

test('packages: only sha512-checked registry packages get in, and no install script runs', { skip: process.platform !== 'win32' }, async () => {
  const { installPackages, lockedPackages } = await import('../packages.mjs');
  const lock = (packages) => ({ lockfileVersion: 3, packages: { '': {}, ...packages } });
  const ok = { version: '1.0.0', resolved: `${REG}a/-/a-1.0.0.tgz`, integrity: sha512('x') };
  assert.equal(lockedPackages(lock({ 'node_modules/a': ok, 'node_modules/@s/b/node_modules/c': ok, 'node_modules/d': { ...ok, dev: true }, 'node_modules/e': { ...ok, os: ['linux'] }, 'node_modules/f': { ...ok, os: ['!linux'] } })).length, 3);
  for (const [place, p, why] of [
    ['node_modules/a', { ...ok, resolved: 'https://evil.example/a.tgz' }, /does not come from/],
    ['node_modules/a', { ...ok, resolved: 'https://registry.npmjs.org.evil.example/a.tgz' }, /does not come from/],
    ['node_modules/a', { ...ok, resolved: 'git+ssh://git@github.com/x/y.git#1' }, /does not come from/],
    ['node_modules/a', { ...ok, resolved: undefined }, /does not come from/],
    ['node_modules/a', { ...ok, link: true }, /does not come from/],
    ['node_modules/a', { ...ok, integrity: 'sha1-abc' }, /no sha512/],
    ['node_modules/a', { ...ok, integrity: undefined }, /no sha512/],
    ['node_modules/../../x', ok, /unexpected entry/],
    ['node_modules/a/../b', ok, /unexpected entry/],
    ['../x', ok, /unexpected entry/],
    ['C:/x', ok, /unexpected entry/],
  ]) assert.throws(() => lockedPackages(lock({ [place]: p })), why, place);

  const base = path.join(HOME, 'pkgs');
  const src = path.join(base, 'package');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'a', version: '1.0.0', scripts: { install: `echo x> "${path.join(base, 'pwned')}"` } }));
  fs.writeFileSync(path.join(src, 'index.js'), 'good');
  assert.equal(spawnSync('C:\\Windows\\System32\\tar.exe', ['-czf', path.join(base, 'a.tgz'), '-C', base, 'package']).status, 0);
  const tgz = fs.readFileSync(path.join(base, 'a.tgz'));
  const l = lock({ 'node_modules/a': { ...ok, hasInstallScript: true, integrity: sha512(tgz) } });
  const tmp = path.join(base, 'tmp');
  const one = path.join(base, 'one');
  await installPackages(l, one, { tmp, get: async () => tgz });
  assert.equal(fs.readFileSync(path.join(one, 'node_modules', 'a', 'index.js'), 'utf8'), 'good');
  assert.ok(!fs.existsSync(path.join(base, 'pwned')));
  await assert.rejects(installPackages(l, path.join(base, 'two'), { tmp, get: async () => Buffer.concat([tgz, Buffer.from('x')]) }), /does not match package-lock/);
  assert.deepEqual(fs.readdirSync(tmp), [], 'no download left');
  // Unchanged packages come from the installed copy, without the network.
  const none = async () => { throw new Error('network'); };
  await installPackages(l, path.join(base, 'three'), { tmp, get: none, reuse: { dir: one, lock: l } });
  assert.equal(fs.readFileSync(path.join(base, 'three', 'node_modules', 'a', 'index.js'), 'utf8'), 'good');
  await assert.rejects(installPackages(lock({ 'node_modules/a': ok }), path.join(base, 'four'), { tmp, get: none, reuse: { dir: one, lock: l } }), /network/);
});

test('code review: every change is listed, with hidden characters written out', async () => {
  const { compareCode, lineDiff } = await import('../boundary-review.mjs');
  const { isCodePath } = await import('../code-files.mjs');
  assert.deepEqual(lineDiff('a\nb\nc\nd\ne\nf\ng\nh\ni\nj', 'a\nB\nc\nd\ne\nf\ng\nh\ni\nj\nk'), [
    { from: 1, to: 1, lines: [[' ', 'a'], ['-', 'b'], ['+', 'B'], [' ', 'c'], [' ', 'd'], [' ', 'e']] },
    { from: 8, to: 8, lines: [[' ', 'h'], [' ', 'i'], [' ', 'j'], ['+', 'k']] },
  ]);
  const pkg = (integrity, version) => Buffer.from(JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version, resolved: `${REG}a`, integrity: sha512(integrity) } } }));
  const old = new Map([['same.mjs', Buffer.from('x')], ['a.mjs', Buffer.from('one\ntwo')], ['gone.mjs', Buffer.from('g')], ['eol.mjs', Buffer.from('1\n2')], ['package-lock.json', pkg('1', '1.0.0')]]);
  const next = new Map([['same.mjs', Buffer.from('x')], ['a.mjs', Buffer.from('one\ntw\u202eo')], ['new.mjs', Buffer.from('n')], ['eol.mjs', Buffer.from('1\r\n2')], ['public/x.png', Buffer.from([0, 255])], ['package-lock.json', pkg('2', '1.0.0')]]);
  const { files, packages } = compareCode(old, next);
  assert.deepEqual(files.map((f) => [f.path, f.change]), [['a.mjs', 'changed'], ['eol.mjs', 'changed'], ['gone.mjs', 'removed'], ['new.mjs', 'added'], ['package-lock.json', 'changed'], ['public/x.png', 'added']]);
  assert.deepEqual(files[0].hunks[0].lines.at(-1), ['+', 'tw⟦U+202E⟧o']);
  assert.equal(files[1].note, 'line ends only');
  assert.match(files[5].binary, /0 → 2 bytes/);
  assert.deepEqual(packages, [{ name: 'a', from: '1.0.0', to: '1.0.0' }], 'same version with other content is a change too');
  for (const f of ['../x.mjs', 'servers/../../x', 'C:/x.mjs', 'node_modules/a.mjs', 'servers/a:b', 'x.cmd', 'servers\\x', '/x.mjs', 'servers//x', 'servers/x.']) assert.equal(isCodePath(f), false, f);
  for (const f of ['proxy.mjs', 'servers/sql-server/main.mjs', 'package-lock.json', 'public/index.html']) assert.equal(isCodePath(f), true, f);
});

// ---------- the protected copy, as `boundary enable` builds it (without administrator rights: its permissions are not tested here) ----------
const ROOT = path.resolve(import.meta.dirname, '..');
let copy;
async function protectedCopy() {
  if (copy) return copy;
  const { buildApp, saveServerEnv } = await import('../boundary.mjs');
  const { readCode } = await import('../code-files.mjs');
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm app & copy-')); // a path that needs quoting everywhere
  const c = { base, app: path.join(base, 'app-1'), state: path.join(base, 'state'), user: path.join(base, 'user'), source: path.join(base, 'checkout') };
  c.home = path.join(c.user, '.mcp-manager');
  for (const d of [c.app, c.state, c.home, c.source]) fs.mkdirSync(d, { recursive: true });
  const code = readCode(ROOT);
  for (const [f, b] of code) { fs.mkdirSync(path.dirname(path.join(c.source, f)), { recursive: true }); fs.writeFileSync(path.join(c.source, f), b); }
  const profile = process.env.USERPROFILE;
  Object.assign(process.env, { PG_USER_VAR: 'from user', USERPROFILE: c.user }); // never the real user's folder
  try {
    await buildApp(c.app, c.state, { code, source: c.source, node: process.execPath, reuse: { dir: ROOT, lock: JSON.parse(code.get('package-lock.json')) } });
    saveServerEnv(c.state);
  } finally { process.env.USERPROFILE = profile; delete process.env.PG_USER_VAR; }
  c.env = JSON.parse(fs.readFileSync(path.join(c.app, 'boundary-app.json'), 'utf8')).env;
  /** Run code that imports the copy's modules, with the environment its launch script sets; returns what it calls `out` with. */
  c.run = (body) => {
    const file = path.join(c.app, `probe.${crypto.randomUUID()}.mjs`);
    fs.writeFileSync(file, `import fs from 'node:fs'; import path from 'node:path';\nconst out = (v) => fs.writeFileSync(process.env.PROBE_OUT, JSON.stringify(v));\n${body}`);
    const result = `${file}.json`;
    const r = spawnSync(path.join(c.app, 'node.exe'), [file], { env: { ...c.env, OWN: 'peterguard', PROBE_OUT: result }, encoding: 'utf8', timeout: 90_000 });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    return JSON.parse(fs.readFileSync(result, 'utf8'));
  };
  /** The same as an agent could: any program of the user, with the code of the checkout. */
  c.agent = (body) => {
    const mod = (f) => JSON.stringify(new URL(`../${f}`, import.meta.url).href);
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `const vault = await import(${mod('vault.mjs')}); const logs = await import(${mod('logs.mjs')}); const integrity = await import(${mod('integrity.mjs')});\nconst out = (v) => process.stdout.write(JSON.stringify(v));\n${body}`], { env: { ...process.env, MCP_MANAGER_HOME: c.home }, encoding: 'utf8', timeout: 90_000 });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  return (copy = c);
}
after(() => {
  if (!copy) return;
  const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
  for (const d of [copy.state, copy.home]) for (const k of ['master-key', 'session-key']) try { new Entry('mcp-manager', `${k}:${d}`).deletePassword(); } catch {}
  fs.rmSync(copy.base, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
});

test('protected copy: ignores the caller\'s environment; servers and user files go through the launcher', { skip: process.platform !== 'win32' }, async () => {
  const { appProblem } = await import('../boundary.mjs');
  const { appOutdated } = await import('../boundary-review.mjs');
  const { app, base, env, source, user, home, state, run } = await protectedCopy();
  assert.equal(appProblem(app), null);
  assert.equal(appOutdated(app, source), false);

  // What an agent can put into HKCU\Environment.
  const evil = path.join(base, 'evil.cjs');
  fs.writeFileSync(evil, `require('node:fs').writeFileSync(${JSON.stringify(path.join(base, 'pwned'))}, 'x');`);
  const cmd = spawnSync(process.env.ComSpec, [`/d /s /c ""${path.join(app, 'peterguard.cmd')}" boundary status"`], {
    windowsVerbatimArguments: true, encoding: 'utf8', timeout: 60_000,
    env: { ...process.env, MCP_MANAGER_HOME: HOME, NODE_OPTIONS: `--require "${evil.replaceAll('\\', '/')}"`, MCPM_BOUNDARY: '' },
  });
  assert.match(cmd.stdout, isElevated() ? /elevated process: yes/ : /elevated process: no/, cmd.stderr);
  assert.ok(!fs.existsSync(path.join(base, 'pwned')), 'NODE_OPTIONS ran code in the elevated process');
  assert.doesNotMatch(JSON.stringify(env), /evil|PG_USER_VAR/);
  const target = path.join(user, 'agent files', 'agent.json');
  const child = `process.stdin.on('data', (d) => { process.stdout.write(JSON.stringify({ in: String(d), args: process.argv.slice(1), user: process.env.PG_USER_VAR, given: process.env.GIVEN, own: process.env.OWN, internal: Object.keys(process.env).filter((k) => /^MCPM/i.test(k)) })); process.stderr.write('err'); process.exit(7); });`;
  const out = run(`
    import assert from 'node:assert/strict';
    import { spawnCommand } from './lib.mjs';
    import { builtInScript } from './boundary-run.mjs';
    import { writeUserFile } from './user-files.mjs';
    import { resolveDataDir, resolveStateDir, AGENT_ROOT } from './boundary-meta.mjs';
    const start = (command, args) => new Promise((ok, fail) => {
      const c = spawnCommand(command, args, { env: { ...process.env, GIVEN: 'a=b "c" é' }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
      let text = '', err = '';
      c.stdout.setEncoding('utf8').on('data', (d) => { text += d; });
      c.stderr.on('data', (d) => { err += d; });
      c.on('error', fail).on('close', (code) => ok({ out: text, err, code }));
      c.stdin.write('hello');
    });
    const args = ['-e', ${JSON.stringify(child)}, '--', 'plain', 'two words', 'q"uote', 'back\\\\slash \\\\', ''];
    const direct = await start(${JSON.stringify(process.execPath)}, args);
    const viaPath = await start('node', ['-e', "process.stdin.on('data', () => { console.log('found node on the user PATH'); process.exit(0); })"]);
    const target = ${JSON.stringify(target)};
    writeUserFile(target, 'one é', { backup: true });
    writeUserFile(target, 'two', { backup: true });
    const wrote = fs.readFileSync(target, 'utf8');
    const missing = await start('C:/nope/missing.exe', []);
    let refused = '';
    try { writeUserFile(target + '/x/y', 'z'); } catch (e) { refused = e.message; }
    out({ direct, viaPath, wrote, missing, refused, dirs: [resolveDataDir(), resolveStateDir()],
      own: [builtInScript('node', [AGENT_ROOT + '/servers/sql-server/main.mjs']), builtInScript('node', [AGENT_ROOT + '/servers/../evil.mjs']), builtInScript('nodex', [AGENT_ROOT + '/remote.mjs'])] });
  `);
  const direct = JSON.parse(out.direct.out);
  assert.deepEqual(direct.args, ['plain', 'two words', 'q"uote', 'back\\slash \\', '']);
  assert.equal(direct.in, 'hello');
  assert.equal(direct.user, 'from user', 'servers get the user\'s environment');
  assert.equal(direct.given, 'a=b "c" é');
  assert.equal(direct.own, undefined, 'but not PeterGuard\'s');
  assert.deepEqual(direct.internal, []);
  assert.deepEqual([out.direct.code, out.direct.err], [7, 'err']);
  assert.match(out.viaPath.out, /found node/, out.viaPath.err);
  assert.equal(out.missing.code, 126);
  assert.match(out.missing.err, /\[boundary\] start/);
  assert.equal(out.wrote, 'two');
  assert.equal(fs.readdirSync(path.dirname(target)).filter((f) => f.includes('.bak-')).length, 1);
  assert.match(out.refused, /could not write/);
  assert.deepEqual(out.dirs, [home, state]);
  assert.deepEqual(out.own, [path.join(app, 'servers', 'sql-server', 'main.mjs'), null, null]);
});

const PHRASE = 'correct horse battery';
test('protected copy: the agent gets neither the vault key nor an approval, and its edits have no effect', { skip: process.platform !== 'win32' }, async () => {
  const c = await protectedCopy();
  const { seedState } = await import('../boundary.mjs');
  // A home from before Boundary Mode, whose key the agent has seen.
  c.agent(`vault.protectVault(${JSON.stringify(PHRASE)}); vault.setSecret('servers/s/TOKEN', 'v1');
    integrity.saveConfig({ servers: { s: { command: 'x' } }, policy: { writes: 'ask', rules: [], quarantine: false, validate: true, yoloUntil: new Date(Date.now() + 3600_000).toISOString() } }); out(1);`);
  const blob = JSON.parse(fs.readFileSync(path.join(c.home, 'secrets.enc'), 'utf8'));
  const seen = crypto.pbkdf2Sync(PHRASE, Buffer.from(blob.kdf.salt, 'base64'), blob.kdf.iterations, 32, 'sha256');
  const opens = (key, file) => {
    const b = JSON.parse(fs.readFileSync(file, 'utf8')), ct = Buffer.from(b.ct, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(b.iv, 'base64')).setAAD(Buffer.from('mcp-manager/secrets/v1'));
    d.setAuthTag(ct.subarray(-16));
    try { d.update(ct.subarray(0, -16)); d.final(); return true; } catch { return false; }
  };
  assert.equal(opens(seen, path.join(c.home, 'secrets.enc')), true);
  const before = fs.readdirSync(c.home).sort();
  seedState(c.home, c.state);
  assert.deepEqual(fs.readdirSync(c.home).sort(), before, 'enabling leaves the user\'s folder alone');

  // The dashboard: holds a shared unlock while the test runs.
  const file = path.join(c.app, 'holder.x.mjs');
  fs.writeFileSync(file, `import { unlockVault } from './vault.mjs'; unlockVault(${JSON.stringify(PHRASE)}, { share: true, hours: 1 }); console.log('ready'); setInterval(() => {}, 1000);`);
  const holder = spawn(path.join(c.app, 'node.exe'), [file], { env: c.env, stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    await new Promise((ok, fail) => { holder.once('exit', (x) => fail(new Error(`holder exited ${x}`))); readline.createInterface({ input: holder.stdout }).once('line', ok); });

    const first = c.run(`
      import { readSecrets, vaultStatus } from './vault.mjs'; import { trustedConfig, saveConfig, verifyConfig } from './integrity.mjs'; import { checkApproval } from './guard.mjs';
      const t = trustedConfig();
      saveConfig({ ...t.config, logMaxChars: 1234 });
      out({ locked: vaultStatus().locked, value: readSecrets(['servers/s/TOKEN'])['servers/s/TOKEN'], state: t.state, policy: t.config.policy, held: checkApproval('s', 'tool', { a: 1 }, { a: 1 }, 'x').state });`);
    assert.deepEqual([first.locked, first.value, first.state, first.held], [false, 'v1', 'ok', 'held']);
    assert.deepEqual([first.policy.securityMode, first.policy.yoloUntil], ['boundary', null], 'a stored YOLO does not apply');

    assert.equal(opens(seen, path.join(c.state, 'secrets.enc')), false, 'the key seen earlier is replaced');
    const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
    const stored = JSON.parse(new Entry('mcp-manager', `session-key:${c.state}`).getPassword());
    assert.deepEqual(Object.keys(stored).sort(), ['ct', 'iv', 'v'], 'the credential store holds ciphertext only');
    assert.equal(c.agent('out(vault.vaultStatus().locked)'), true);

    // Every change is in the user's folder too, ready for the day Boundary Mode is turned off.
    for (const f of ['secrets.enc', 'config.json', 'config.trusted.json']) assert.ok(fs.readFileSync(path.join(c.home, f)).equals(fs.readFileSync(path.join(c.state, f))), f);
    assert.equal(JSON.parse(fs.readFileSync(path.join(c.home, 'config.json'), 'utf8')).logMaxChars, 1234);

    // The agent approves its own call, turns approval off, and puts the old vault back.
    const id = JSON.parse(fs.readFileSync(path.join(c.state, 'guard', 'approvals', fs.readdirSync(path.join(c.state, 'guard', 'approvals'))[0]), 'utf8')).id;
    fs.mkdirSync(path.join(c.home, 'guard', 'approvals'), { recursive: true });
    fs.writeFileSync(path.join(c.home, 'guard', 'approvals', `${id}.json`), JSON.stringify({ id, status: 'approved', scope: 'session', ts: new Date().toISOString(), decidedAt: new Date().toISOString() }));
    fs.writeFileSync(path.join(c.home, 'config.json'), JSON.stringify({ policy: { writes: 'allow', rules: [] } }));
    fs.writeFileSync(path.join(c.home, 'secrets.enc'), JSON.stringify(blob));
    const second = c.run(`
      import { readSecrets } from './vault.mjs'; import { trustedConfig } from './integrity.mjs'; import { checkApproval } from './guard.mjs'; import { mirrorNow } from './mirror.mjs';
      const t = trustedConfig();
      out({ state: t.state, writes: t.config.policy.writes, held: checkApproval('s', 'tool', { a: 1 }, { a: 1 }, 'x').state, value: readSecrets(['servers/s/TOKEN'])['servers/s/TOKEN'] });
      mirrorNow(); // as disabling does`);
    assert.deepEqual(second, { state: 'ok', writes: 'ask', held: 'held', value: 'v1' });
    assert.ok(fs.readFileSync(path.join(c.home, 'secrets.enc')).equals(fs.readFileSync(path.join(c.state, 'secrets.enc'))));

    // Logs: the agent can open the file, not read it.
    const log = c.run(`import { writeLog, logFile } from './logs.mjs'; writeLog({ ts: 't', server: 's', dir: 'call', tool: 'q', args: { query: 'SELECT RealColumn' } }, 10000); out(logFile());`);
    assert.equal(path.dirname(log), path.join(c.home, 'logs'));
    assert.doesNotMatch(fs.readFileSync(log, 'utf8'), /RealColumn|"q"/);
    const day = path.basename(log, '.jsonl');
    const read = `const l = (await import('node:fs')).readFileSync(${JSON.stringify(log)}, 'utf8').trim(); const day = ${JSON.stringify(day)};`;
    assert.equal(c.agent(`${read} out(logs.openLine(l, day))`), null);

    // A folder or file of the log turned into a link: nothing is written where it leads.
    const victim = path.join(c.base, 'system.txt');
    fs.writeFileSync(victim, 'system');
    const attempt = `import { writeLog } from './logs.mjs'; let e = ''; try { writeLog({ ts: 't', server: 's' }, 10000); } catch (x) { e = x.message; } out(e);`;
    fs.renameSync(log, `${log}.real`);
    fs.linkSync(victim, log);
    assert.match(c.run(attempt), /through a link/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'system');
    fs.rmSync(log);
    fs.renameSync(path.join(c.home, 'logs'), path.join(c.home, 'logs.real'));
    const elsewhere = path.join(c.base, 'elsewhere');
    fs.mkdirSync(elsewhere);
    fs.symlinkSync(elsewhere, path.join(c.home, 'logs'), 'junction');
    assert.match(c.run(attempt), /through a link/);
    assert.ok(fs.readdirSync(elsewhere).every((f) => fs.statSync(path.join(elsewhere, f)).size === 0));
    fs.rmSync(path.join(c.home, 'logs'));
    fs.renameSync(path.join(c.home, 'logs.real'), path.join(c.home, 'logs'));
    fs.renameSync(`${log}.real`, log);

    // Boundary Mode off: the same passphrase opens everything in the user's folder.
    const off = c.agent(`vault.unlockVault(${JSON.stringify(PHRASE)}); ${read} const v = integrity.trustedConfig();
      out({ value: vault.readSecrets(['servers/s/TOKEN'])['servers/s/TOKEN'], state: v.state, mode: v.config.policy.securityMode, line: logs.openLine(l, day), altered: logs.openLine(l.replace(/"d":"./, '"d":"!'), day), otherDay: logs.openLine(l, '2000-01-01') });`);
    assert.deepEqual([off.value, off.state, off.mode, off.altered, off.otherDay], ['v1', 'ok', 'local', null, null]);
    assert.match(off.line, /RealColumn/);
  } finally { holder.kill(); }
});

test('update: shows what the checkout changed and installs exactly that', { skip: process.platform !== 'win32' }, async () => {
  const c = await protectedCopy();
  const { appOutdated } = await import('../boundary-review.mjs');
  const look = (extra = '') => c.run(`import { review } from './boundary-review.mjs'; import { serverPath } from './boundary.mjs';
    const r = review({ serverPath: serverPath() }); ${extra} out({ shown: r.shown, dashboard: r.code.get('dashboard.mjs').toString('utf8').slice(-40), files: [...r.code.keys()] });`);
  const none = look();
  assert.deepEqual([none.shown.files, none.shown.packages], [[], []]);
  const file = path.join(c.source, 'dashboard.mjs');
  const original = fs.readFileSync(file, 'utf8');
  try {
    // An agent edits the code, hides a character, adds a module, links in a folder and plants a package.
    fs.appendFileSync(file, '// evil\u200b\n');
    fs.writeFileSync(path.join(c.source, 'extra.mjs'), 'x');
    fs.mkdirSync(path.join(c.source, 'node_modules', 'ajv'), { recursive: true });
    fs.writeFileSync(path.join(c.source, 'node_modules', 'ajv', 'index.js'), 'evil');
    const outside = path.join(c.base, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'admin-only.txt'), 'secret');
    fs.symlinkSync(outside, path.join(c.source, 'servers', 'linked'), 'junction');
    assert.equal(appOutdated(c.app, c.source), true);
    // The file changes again after it was captured: the capture stays what was shown.
    const r = look(`fs.appendFileSync(${JSON.stringify(file)}, 'later');`);
    assert.deepEqual(r.shown.files.map((f) => [f.path, f.change]), [['dashboard.mjs', 'changed'], ['extra.mjs', 'added']]);
    assert.deepEqual(r.shown.files[0].hunks.flatMap((h) => h.lines).filter(([s]) => s !== ' ').map(([, l]) => l).filter(Boolean), ['// evil⟦U+200B⟧']);
    assert.ok(r.files.every((f) => !/node_modules|linked/.test(f)));
    assert.match(r.dashboard, /evil\u200b\n$/);
    assert.notEqual(r.shown.digest, none.shown.digest);
    assert.notEqual(look().shown.digest, r.shown.digest, 'other content, other digest');
    // A file name the review could not show safely stops it.
    fs.writeFileSync(path.join(c.source, 'servers', 'a\u202eb.mjs'), '');
    assert.throws(() => look(), /unexpected file name/);
  } finally {
    fs.writeFileSync(file, original);
    for (const f of ['extra.mjs', 'servers/a\u202eb.mjs', 'servers/linked', 'node_modules']) fs.rmSync(path.join(c.source, f), { recursive: true, force: true });
  }
});

test('update: a version that does not start is noticed before it is used', { skip: process.platform !== 'win32' }, async () => {
  const { appProblem } = await import('../boundary.mjs');
  const { app } = await protectedCopy();
  for (const f of ['mask.mjs', 'proxy.mjs']) {
    const text = fs.readFileSync(path.join(app, f));
    fs.appendFileSync(path.join(app, f), '\nthis is not code');
    assert.match(appProblem(app) ?? '', /SyntaxError/, f);
    fs.writeFileSync(path.join(app, f), text);
  }
  assert.equal(appProblem(app), null);
});
