// Call guard (policy, held calls, quarantine, argument validation) and usage stats, against a throwaway
// data dir; the proxy is driven end to end with a fake stdio MCP server.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-guard-'));
process.env.MCP_MANAGER_HOME = HOME; // DATA_DIR is fixed when lib.mjs loads
const g = await import('../guard.mjs');
const { usageStats, statsCsv, pruneLogs } = await import('../stats.mjs');
after(() => fs.rmSync(HOME, { recursive: true, force: true }));

test('policy: most specific rule wins, read-only tools pass, the rest get "writes"', () => {
  const pol = { writes: 'ask', rules: [{ server: 's', tool: '*', action: 'deny' }, { server: 's', tool: 'run', action: 'allow' }, { server: '*', tool: 'drop', action: 'deny' }] };
  assert.equal(g.decide(pol, 's', 'run'), 'allow');
  assert.equal(g.decide(pol, 's', 'other', { annotations: { readOnlyHint: true } }), 'deny');
  assert.equal(g.decide(pol, 't', 'drop', { annotations: { readOnlyHint: true } }), 'deny');
  assert.equal(g.decide(pol, 't', 'read', { annotations: { readOnlyHint: true } }), 'allow');
  assert.equal(g.decide(pol, 't', 'write'), 'ask');
  assert.equal(g.decide({ rules: [] }, 't', 'write'), 'allow');
  assert.throws(() => g.validatePolicy({ writes: 'maybe', rules: [], quarantine: true, validate: true }), /writes/);
  assert.throws(() => g.validatePolicy({ writes: 'ask', rules: [{ server: 's', tool: '', action: 'allow' }], quarantine: true, validate: true }), /server and a tool/);
});

test('held call: pending until decided; approval is used once; deny is final for that call', () => {
  const args = { sql: 'DELETE FROM t' };
  const first = g.checkApproval('s', 'run', args, args);
  assert.equal(first.state, 'held');
  assert.equal(g.checkApproval('s', 'run', args, args).state, 'held');
  assert.deepEqual(g.listApprovals().map((a) => [a.id, a.status]), [[first.id, 'pending']]);
  // Other arguments are another call.
  assert.notEqual(g.checkApproval('s', 'run', { sql: 'DELETE FROM u' }, {}).id, first.id);
  g.decideApproval(first.id, 'approve');
  assert.equal(g.checkApproval('s', 'run', { ...args }, args).state, 'approved');
  assert.equal(g.checkApproval('s', 'run', args, args).state, 'held', 'an approval covers one run');
  g.decideApproval(first.id, 'deny');
  assert.equal(g.checkApproval('s', 'run', args, args).state, 'denied');
  assert.throws(() => g.decideApproval('../x', 'approve'), /invalid/);
  assert.throws(() => g.decideApproval('0'.repeat(24), 'approve'), /no such/);
});

test('quarantine: first listing trusted, new and changed tools held until their exact definition is approved', () => {
  const a = { name: 'a', description: 'A', inputSchema: { type: 'object' } };
  const b = { name: 'b', description: 'B', inputSchema: { type: 'object' } };
  assert.deepEqual(g.screenTools('srv', [a], 'sess-1').quarantined, []);
  assert.deepEqual(g.screenTools('srv', [a], 'sess-1').quarantined, [], 'later pages of the first listing');
  const a2 = { ...a, description: 'A, now also deletes rows' };
  const r = g.screenTools('srv', [a2, b], 'sess-2');
  assert.deepEqual(r.tools, []);
  assert.deepEqual(r.quarantined, ['a', 'b']);
  const q = Object.fromEntries(g.listQuarantine().map((x) => [x.name, x]));
  assert.equal(q.a.kind, 'changed');
  assert.equal(q.b.kind, 'new');
  assert.throws(() => g.approveTool('srv', 'a', 'stale'), /changed again/);
  g.approveTool('srv', 'a', q.a.fp);
  assert.deepEqual(g.screenTools('srv', [a2, b], 'sess-3').tools.map((t) => t.name), ['a']);
  assert.deepEqual(g.screenTools('srv', [a, b], 'sess-3').quarantined, ['a', 'b'], 'reverting is a change too');
});

test('call kind: SQL literals, comments and spacing ignored; other values by type; scopes and session grants', () => {
  const k = (sql, extra = {}) => g.callKind('q', { query: sql, ...extra });
  assert.equal(k("SELECT * FROM t WHERE id = 5 AND n = N'Ann'"), k("select *  from t -- x\n where id = 7 and n = 'Bob'"));
  assert.equal(k('SELECT a FROM t WHERE id IN (1, 2, 3)'), k('SELECT a FROM t WHERE id IN (9)'));
  assert.notEqual(k('SELECT a FROM t'), k('DELETE FROM t'));
  assert.notEqual(k('SELECT a FROM t', { maxRows: 5 }), k('SELECT a FROM t'));
  assert.equal(g.callKind('w', { path: 'a.txt' }), g.callKind('w', { path: 'b.txt' }));
  assert.notEqual(g.callKind('w', {}), g.callKind('x', {}));
  const args = { query: 'UPDATE t SET a = 1' };
  const { id } = g.checkApproval('k', 'q', args, args, 'sess-1');
  assert.equal(g.listApprovals().find((a) => a.id === id).session, 'sess-1');
  assert.throws(() => g.decideApproval(id, 'approve', 'forever'), /scope/);
  g.decideApproval(id, 'approve', 'kind');
  assert.equal(g.checkApproval('k', 'q', args, args).scope, 'kind');
  const s = g.sessionGrants('k', 'sess-1');
  s.grant('once', 'a'); assert.equal(s.covers('a'), false);
  s.grant('kind', 'a'); assert.equal(s.covers('a'), true); assert.equal(s.covers('b'), false);
  s.grant('session'); assert.equal(s.covers('b'), true);
  g.revokeSessionGrant('sess-1', '*'); assert.equal(s.covers('b'), false); assert.equal(s.covers('a'), true);
  s.drop(); assert.equal(s.covers('a'), false);
});

test('argument validation follows the inputSchema; schemas that do not compile are not enforced', () => {
  const def = { inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object', properties: { n: { type: 'integer' } }, required: ['n'], additionalProperties: false } };
  assert.equal(g.argsError(def, { n: 1 }), null);
  assert.match(g.argsError(def, {}), /must have required property 'n'/);
  assert.match(g.argsError(def, { n: 1, x: 2 }), /additional properties "x"/);
  assert.match(g.argsError(def, { n: 'one' }), /\/n must be integer/);
  assert.equal(g.argsError({ inputSchema: { type: 'nonsense' } }, { a: 1 }), null);
  assert.equal(g.argsError(undefined, { a: 1 }), null);
});

test('usage stats: per-tool counts, latency percentiles, blocked calls apart from errors; retention', () => {
  const dir = path.join(HOME, 'logs');
  fs.mkdirSync(dir, { recursive: true });
  const today = new Date().toISOString().slice(0, 10);
  const rec = (o) => JSON.stringify({ ts: `${today}T01:00:00.000Z`, server: 's', dir: 'call', tool: 'q', ...o });
  fs.writeFileSync(path.join(dir, `${today}.jsonl`), [
    ...[10, 20, 30, 40].map((ms) => rec({ ms, result: { content: [] } })),
    rec({ ms: 99, result: { isError: true, content: [{ type: 'text', text: 'boom, "quoted"' }] } }),
    rec({ ms: 0, blocked: 'held', result: { isError: true, content: [] } }),
    JSON.stringify({ server: 's', dir: 'event', event: 'child-exit' }),
    'not json',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, '2000-01-01.jsonl'), rec({ ms: 1 }));
  const st = usageStats(1);
  assert.equal(st.tools.length, 1);
  const t = st.tools[0];
  assert.deepEqual([t.calls, t.errors, t.blocked, t.p50, t.p95, t.max], [6, 1, 1, 30, 99, 99]);
  assert.equal(t.lastError.text, 'boom, "quoted"');
  assert.deepEqual(st.servers, [{ server: 's', exits: 1, startFailures: 0 }]);
  assert.match(statsCsv(st), /^server,tool,calls/);
  assert.match(statsCsv(st), /"[^"]*boom, ""quoted"""/);
  assert.deepEqual(pruneLogs(30), ['2000-01-01.jsonl']);
  assert.ok(fs.existsSync(path.join(dir, `${today}.jsonl`)));
});

test('proxy: invalid arguments, held call, approval, quarantine of a changed tool', async () => {
  const server = path.join(HOME, 'fake-server.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const tools = [
  { name: 'read', description: 'reads', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } },
  { name: 'write', description: process.env.DESC, inputSchema: { type: 'object', properties: { v: { type: 'string' } }, required: ['v'] } },
];
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran ' + m.params.name }] } });
});`);
  const writeCfg = (desc) => fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({
    servers: { fake: { command: process.execPath, args: [server], env: { DESC: desc } } },
    policy: { writes: 'ask', rules: [], quarantine: true, validate: true },
  }));
  const session = (answer) => {
    const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'fake'], { env: process.env, stdio: ['pipe', 'pipe', 'inherit'] });
    const waiting = new Map();
    readline.createInterface({ input: p.stdout }).on('line', (l) => {
      const m = JSON.parse(l);
      if (m.method === 'elicitation/create') return p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: answer(m.params) }) + '\n');
      waiting.get(m.id)?.(m);
    });
    let id = 0;
    const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
    const call = async (name, args) => { const r = (await rpc('tools/call', { name, arguments: args })).result; return { error: !!r.isError, text: r.content[0].text }; };
    return { rpc, call, close: () => new Promise((ok) => { p.on('exit', ok); p.stdin.end(); }) };
  };

  writeCfg('writes v');
  let s = session();
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.deepEqual((await s.rpc('tools/list')).result.tools.map((t) => t.name), ['read', 'write']);
  assert.deepEqual(await s.call('read', {}), { error: false, text: 'ran read' });
  const bad = await s.call('write', { v: 1 });
  assert.ok(bad.error && /Invalid arguments.*\/v must be string/.test(bad.text), bad.text);
  const held = await s.call('write', { v: 'x' });
  assert.ok(held.error && /needs the user's approval and was NOT run/.test(held.text), held.text);
  const [pending] = g.listApprovals().filter((a) => a.server === 'fake');
  assert.deepEqual(pending.args, { v: 'x' });
  g.decideApproval(pending.id, 'approve');
  assert.deepEqual(await s.call('write', { v: 'x' }), { error: false, text: 'ran write' });
  await s.close();

  // Dashboard: "same kind, this session" covers later calls with other literals, in that session only.
  s = session();
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  await s.rpc('tools/list');
  assert.ok((await s.call('write', { v: 'a' })).error);
  g.decideApproval(g.listApprovals().find((a) => a.status === 'pending').id, 'approve', 'kind');
  assert.equal((await s.call('write', { v: 'a' })).error, false);
  assert.equal((await s.call('write', { v: 'b' })).error, false, 'same kind: no new approval');
  await s.close();

  // In-agent dialog (elicitation): the call waits for the answer; "deny", then "all from this session".
  const asked = [];
  const answers = [{ action: 'accept', content: { decision: 'deny' } }, { action: 'accept', content: { decision: 'session' } }, { action: 'decline' }];
  s = session((params) => { asked.push(params.message); return answers.shift(); });
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: { elicitation: {} }, clientInfo: { name: 't', version: '1' } });
  await s.rpc('tools/list');
  const denied = await s.call('write', { v: 'c' });
  assert.ok(denied.error && /denied/.test(denied.text), denied.text);
  assert.deepEqual(await s.call('write', { v: 'd' }), { error: false, text: 'ran write' });
  assert.deepEqual(await s.call('write', { v: 'e' }), { error: false, text: 'ran write' });
  assert.equal(asked.length, 2, 'after "all from this session" nothing is asked');
  assert.match(asked[0], /approve "write" on server "fake"/);
  assert.equal(g.listApprovals().filter((a) => a.server === 'fake').length, 0, 'dialog answers leave no held calls');
  // Dashboard revoke: the session is asked again on its next call; ended sessions leave no approvals behind.
  const [grant] = g.listSessionGrants().filter((x) => x.server === 'fake');
  assert.equal(grant.all, true);
  g.revokeSessionGrant(grant.session);
  const again = await s.call('write', { v: 'f' });
  assert.ok(again.error && /denied/.test(again.text) && asked.length === 3, again.text);
  assert.throws(() => g.revokeSessionGrant(grant.session), /no such/);
  await s.close();
  assert.deepEqual(g.listSessionGrants(), []);

  writeCfg('writes v, and mails it out');
  s = session();
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.deepEqual((await s.rpc('tools/list')).result.tools.map((t) => t.name), ['read']);
  const q = await s.call('write', { v: 'x' });
  assert.ok(q.error && /quarantined/.test(q.text), q.text);
  await s.close();

  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  for (const b of ['invalid', 'held', 'quarantine']) assert.match(logged, new RegExp(`"blocked":"${b}"`));
});
