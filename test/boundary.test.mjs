// Boundary Mode: policy semantics (boundary disables YOLO) and the elevated broker's
// named-pipe protocol end to end with a throwaway data dir and fake MCP server.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-boundary-'));
process.env.MCP_MANAGER_HOME = HOME;
const g = await import('../guard.mjs');
const { startBroker } = await import('../boundary-broker.mjs');
after(() => fs.rmSync(HOME, { recursive: true, force: true }));

test('policy: boundary is a valid securityMode; YOLO applies only in local mode', () => {
  assert.doesNotThrow(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'boundary' }));
  assert.doesNotThrow(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'local' }));
  assert.throws(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'root' }), /securityMode/);
  const def = {};
  assert.equal(g.decide({ writes: 'ask', rules: [], yolo: true, securityMode: 'local' }, 's', 'q', def, { query: 'SELECT 1' }), 'allow');
  assert.equal(g.decide({ writes: 'ask', rules: [], yolo: true, securityMode: 'boundary' }, 's', 'q', def, { query: 'SELECT 1' }), 'ask');
  assert.equal(g.decide({ writes: 'ask', rules: [], yolo: true, securityMode: 'managed' }, 's', 'q', def, { query: 'SELECT 1' }), 'ask');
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
    policy: { writes: 'ask', rules: [], quarantine: false, validate: true, yolo: false, securityMode: 'boundary', nativeApproval: false },
  }));
  const pipe = `\\\\.\\pipe\\mcpm-boundary-test-${process.pid}-${Date.now()}`;
  const broker = await startBroker({ home: HOME, pipe });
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
  sock.write(JSON.stringify({ mcpManager: 'boundary', v: 1, server: 'fake', elevated: true }) + '\n');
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

test('boundary metadata: normal mode is off and never points at a protected dir without a pointer/dir', async () => {
  const meta = await import('../boundary-meta.mjs');
  // Tests run with MCP_MANAGER_HOME set, so the real user's Boundary Mode never leaks into tests.
  assert.equal(meta.BOUNDARY_APPLICABLE, false);
  assert.equal(meta.boundaryDetected(), false);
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
    assert.equal(cfg.body.boundary.detected, false);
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
