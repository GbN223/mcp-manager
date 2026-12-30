// Call guard (policy, held calls, quarantine, argument validation) and usage stats, against a throwaway
// data dir; the proxy is driven end to end with a fake stdio MCP server.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';
import { dropKeys } from './drop-keys.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-guard-'));
process.env.MCP_MANAGER_HOME = HOME; // DATA_DIR is fixed when lib.mjs loads
const g = await import('../guard.mjs');
const { usageStats, statsCsv, pruneLogs } = await import('../stats.mjs');
after(() => {
  dropKeys(HOME);
  fs.rmSync(HOME, { recursive: true, force: true });
});

test('policy: most specific rule wins, read-only tools pass, the rest get "writes"', () => {
  const pol = { writes: 'ask', rules: [{ server: 's', tool: '*', action: 'deny' }, { server: 's', tool: 'run', action: 'allow' }, { server: '*', tool: 'drop', action: 'deny' }] };
  assert.deepEqual(g.decide(pol, 's', 'run'), { action: 'allow', why: 'rule s/run' });
  assert.deepEqual(g.decide(pol, 's', 'other', { annotations: { readOnlyHint: true } }), { action: 'deny', why: 'rule s/*' });
  assert.deepEqual(g.decide(pol, 't', 'drop', { annotations: { readOnlyHint: true } }), { action: 'deny', why: 'rule */drop' });
  assert.deepEqual(g.decide(pol, 't', 'read', { annotations: { readOnlyHint: true } }), { action: 'allow', why: 'read-only tool' });
  assert.equal(g.decide(pol, 't', 'write').action, 'ask');
  assert.deepEqual(g.decide({ rules: [] }, 't', 'write'), { action: 'allow', why: 'tools not marked read-only: allow' });
  // A readOnlyHint SQL tool still asks for every query call; metadata tools (no SQL text) pass.
  const sqlTool = { annotations: { readOnlyHint: true } };
  assert.equal(g.decide(pol, 't', 'list_tables', sqlTool, {}).action, 'allow');
  assert.equal(g.decide(pol, 't', 'describe_table', sqlTool, { tableName: 't' }).action, 'allow');
  for (const q of ['SELECT * FROM t', 'UPDATE t SET a = 1', 'DELETE FROM t', 'INSERT INTO t VALUES (1)', 'EXEC dbo.p', 'DROP TABLE t', 'MERGE t USING s ON 1=1 WHEN MATCHED THEN DELETE;']) {
    assert.equal(g.decide(pol, 't', 'execute_sql_query', sqlTool, { query: q }).action, 'ask', q);
  }
  assert.equal(g.decide({ ...pol, writes: 'allow' }, 't', 'execute_sql_query', sqlTool, { query: 'UPDATE t SET a = 1' }).action, 'allow');
  assert.doesNotThrow(() => g.validatePolicy({ writes: 'ask', rules: [], quarantine: false, validate: true }));
  assert.throws(() => g.validatePolicy({ writes: 'maybe', rules: [], quarantine: true, validate: true }), /writes/);
  assert.throws(() => g.validatePolicy({ writes: 'ask', rules: [{ server: 's', tool: '', action: 'allow' }], quarantine: true, validate: true }), /server and a tool/);
});

test('YOLO runs what would be asked about until its time is up; a deny stays', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-30T10:00:00Z') });
  const at = (ms) => new Date(Date.now() + ms).toISOString();
  const pol = { writes: 'ask', rules: [{ server: 's', tool: 'drop', action: 'deny' }, { server: 's', tool: 'run', action: 'ask' }], securityMode: 'local', yoloUntil: at(60_000) };
  const actions = () => ['write', 'run', 'drop'].map((tool) => g.decide(pol, 's', tool).action);
  assert.deepEqual(actions(), ['allow', 'allow', 'deny']);
  assert.equal(g.decide(pol, 's', 'run').why, 'YOLO');
  assert.equal(g.decide({ ...pol, writes: 'deny' }, 's', 'write').action, 'deny');
  t.mock.timers.tick(59_999);
  assert.equal(g.decide(pol, 's', 'write').action, 'allow');
  t.mock.timers.tick(1);
  assert.deepEqual(actions(), ['ask', 'ask', 'deny']);
  assert.equal(g.decide({ writes: 'ask', rules: [], securityMode: 'local', yolo: true }, 's', 'write').action, 'ask', 'a YOLO saved before it had an end is over');

  const check = (yoloUntil) => () => g.validatePolicy({ writes: 'ask', rules: [], validate: true, yoloUntil });
  for (const v of [undefined, null, at(g.YOLO_MAX_MS), at(-1)]) assert.doesNotThrow(check(v));
  for (const v of [at(g.YOLO_MAX_MS + 1), 'tomorrow', true, Date.now()]) assert.throws(check(v), /yoloUntil must be null or a time at most 8 hours from now/);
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

test('call kind: SQL literals and spacing ignored; other values by type; scopes and session grants', () => {
  const k = (sql, extra = {}) => g.callKind('q', { query: sql, ...extra });
  assert.equal(k("SELECT * FROM t WHERE id = 5 AND n = N'Ann'"), k("select *  from t\n where id = 7 and n = 'Bob'"));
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
  s.grant('once', 'a'); assert.equal(s.covers('a'), null);
  s.grant('kind', 'a'); assert.equal(s.covers('a'), 'this kind'); assert.equal(s.covers('b'), null);
  s.grant('session'); assert.equal(s.covers('b'), 'every call'); assert.equal(s.covers('b', { all: false }), null);
  g.revokeSessionGrant('sess-1', '*'); assert.equal(s.covers('b'), null); assert.equal(s.covers('a'), 'this kind');
  s.drop(); assert.equal(s.covers('a'), null);
});

test('call kind: SQL that could run something else under the same shape covers only the exact call', () => {
  const k = (query, extra) => g.callKind('q', { query, ...extra });
  for (const [a, b] of [
    ["SELECT '--'", "SELECT '--'; DROP TABLE Users"],
    ["SELECT '/*', '*/'", "SELECT '/*'; DROP TABLE Users; SELECT '*/'"],
    ["EXEC('SELECT 1')", "EXEC('DROP TABLE Users')"],
    ["EXEC sp_executesql N'SELECT 1'", "EXEC sp_executesql N'DROP TABLE Users'"],
    ["SELECT 1 EXEC [sp_executesql] N'SELECT 1'", "SELECT 1 EXEC [sp_executesql] N'DROP TABLE Users'"],
    ["SELECT * FROM dblink('c', 'SELECT 1')", "SELECT * FROM dblink('c', 'DROP TABLE Users')"],
    ["SELECT * FROM OPENQUERY (srv, 'SELECT 1')", "SELECT * FROM OPENQUERY (srv, 'DELETE x')"],
    ["SELECT '\\'', 'a'", "SELECT '\\''; DROP TABLE Users; -- '"], // MySQL reads \\' as an escaped quote
    ["SELECT 1 # '\n + 1 # '", "SELECT 1 # '\n; DROP TABLE Users # '"], // MySQL comment
    ["SELECT $$a$$", "SELECT $$b$$"],
    ["SELECT 1; DO 'a'", "SELECT 1; DO 'b'"],
    ["SELECT \"it's\", 'a'", "SELECT \"it's\", 'b'"],
    ['rm 1', 'rm 2'],
  ]) {
    assert.notEqual(k(a), k(b), `${a}  /  ${b}`);
    assert.equal(k(a), k(a), 'the same call again is covered');
  }
  assert.notEqual(k('EXEC(@c)', { params: { c: 'SELECT 1' } }), k('EXEC(@c)', { params: { c: 'DROP TABLE t' } }), 'bound values of dynamic SQL count');
  assert.equal(k('SELECT a FROM t WHERE n = @n', { params: { n: 'x' } }), k('SELECT a FROM t WHERE n = @n', { params: { n: 'y' } }));
  for (const key of ['code', 'script', 'cmd', 'command', 'pipeline']) assert.notEqual(g.callKind('run', { [key]: 'print(1)' }), g.callKind('run', { [key]: 'wipe()' }), key);
  assert.notEqual(g.callKind('run', { pipeline: [{ $out: 'a' }] }), g.callKind('run', { pipeline: [{ $out: 'b' }] }));
  assert.equal(g.callKind('w', { description: 'a' }), g.callKind('w', { description: 'b' }));
  assert.notEqual(g.callKind('q', { query: 'SELECT 1' }, 'dev'), g.callKind('q', { query: 'SELECT 1' }, 'prod'));
});

test('approvals: bound to the SQL profile; nothing of a used call stays on disk', () => {
  const dir = path.join(HOME, 'guard', 'approvals');
  const args = { query: "UPDATE t SET a = 'Secret-1'" };
  const { id } = g.checkApproval('p', 'q', args, args, 's', 'dev');
  assert.equal(g.listApprovals().find((a) => a.id === id).profile, 'dev');
  g.decideApproval(id, 'approve');
  assert.equal(g.checkApproval('p', 'q', args, {}, 's', 'prod').state, 'held');
  assert.equal(g.checkApproval('p', 'q', args, args, 's', 'dev').state, 'approved');
  assert.ok(!fs.readdirSync(dir).some((f) => fs.readFileSync(path.join(dir, f), 'utf8').includes('Secret-1')));
  // Leftovers of versions that kept them.
  fs.writeFileSync(path.join(dir, `${id}.json.used-1-abcd`), 'Secret-1');
  g.listApprovals();
  assert.ok(!fs.readdirSync(dir).some((f) => f.includes('.used-')));
});

test('approval dialog: whole text arrives, wrapped; Enter and Esc deny', { skip: process.platform !== 'win32' }, async () => {
  const { DIALOG_SCRIPT } = await import('../approval-dialog.mjs');
  assert.ok(DIALOG_SCRIPT.includes('if ($window.ShowDialog() -eq $true) {'));
  const probe = DIALOG_SCRIPT.slice(0, DIALOG_SCRIPT.indexOf('if ($window.ShowDialog()'))
    + "[Console]::Out.Write((@($text.Text.Length, $text.Text.EndsWith('DROP TABLE \u00e9'), [string]$text.TextWrapping, $deny.IsDefault, $deny.IsCancel, $approveOnce.IsDefault, $approveTool.IsDefault, $window.Title) -join '|'))";
  const text = ' '.repeat(40_000) + 'DROP TABLE \u00e9';
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', probe.replaceAll('\u00e9', "' + [char]233 + '")], { input: text, encoding: 'utf8', env: { ...process.env, MCPM_APPROVAL_TITLE: 'T' } });
  assert.equal(r.stdout, `${text.length}|True|Wrap|True|True|False|False|T`, r.stderr);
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

test('proxy: invalid arguments, held call, approval; tool definitions are never quarantined', async () => {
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
  const writeCfg = (desc, policy) => fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({
    servers: { fake: { command: process.execPath, args: [server], env: { DESC: desc } } },
    policy: { writes: 'ask', rules: [], quarantine: true, validate: true, securityMode: 'local', ...policy },
  }));
  const session = (answer) => {
    const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'fake'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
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

  // Agent-controlled elicitation must never approve calls; approval belongs to the dashboard/native UI.
  const asked = [];
  s = session((params) => { asked.push(params.message); return { action: 'accept', content: { decision: 'session' } }; });
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: { elicitation: {} }, clientInfo: { name: 't', version: '1' } });
  await s.rpc('tools/list');
  const selfApproved = await s.call('write', { v: 'c' });
  assert.ok(selfApproved.error && /needs the user's approval/.test(selfApproved.text), selfApproved.text);
  assert.equal(asked.length, 0);
  assert.equal(g.listSessionGrants().filter((x) => x.server === 'fake').length, 0);
  await s.close();

  writeCfg('writes v, and mails it out');
  s = session();
  await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  assert.deepEqual((await s.rpc('tools/list')).result.tools.map((t) => t.name), ['read', 'write'], 'changed definition still listed; catalog is not approved');
  const q = await s.call('write', { v: 'x' });
  assert.ok(q.error && /needs the user's approval/.test(q.text), q.text);
  await s.close();

  // While YOLO runs, only a deny stops a call; one that has ended holds the call again.
  const yolo = async (minutes) => {
    writeCfg('writes v', { yoloUntil: new Date(Date.now() + minutes * 60_000).toISOString(), rules: [{ server: 'fake', tool: 'read', action: 'deny' }] });
    s = session();
    await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    const texts = [(await s.call('write', { v: 'y' })).text, (await s.call('read', {})).text];
    await s.close();
    return texts;
  };
  const [ran, denied] = await yolo(60);
  assert.equal(ran, 'ran write');
  assert.match(denied, /policy denies "read"/);
  assert.match((await yolo(-1))[0], /needs the user's approval and was NOT run/);

  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  for (const b of ['invalid', 'held']) assert.match(logged, new RegExp(`"blocked":"${b}"`));
  assert.doesNotMatch(logged, /"blocked":"quarantine"/);
  const ranBecause = logged.split('\n').filter((l) => l.includes('"server":"fake"') && l.includes('"dir":"call"')).map((l) => JSON.parse(l).why).filter(Boolean);
  assert.deepEqual(ranBecause, ['read-only tool', 'you approved this call', 'you approved this kind of call for the session', 'session approval: this kind', 'YOLO']);
});

test('omp approval: the proxy holds the call until omp\'s dialog decides; cancel and long calls do not run', async () => {
  const { default: ompApproval, approvalText } = await import('../omp-approval.mjs');
  const server = path.join(HOME, 'omp-server.mjs');
  const ran = path.join(HOME, 'omp-ran.txt');
  fs.writeFileSync(ran, '');
  fs.writeFileSync(server, `import fs from 'node:fs';
import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'tools/call') fs.appendFileSync(${JSON.stringify(ran)}, m.params.arguments.v + '\\n');
  if (m.id === undefined) return;
  send({ jsonrpc: '2.0', id: m.id, result: m.method === 'tools/list' ? { tools: [{ name: 'write', inputSchema: { type: 'object' } }] }
    : m.method === 'tools/call' ? { content: [{ type: 'text', text: 'ran ' + m.params.arguments.v }] }
    : { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } } });
});`);
  fs.rmSync(path.join(HOME, 'config.trusted.json'), { force: true });
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({
    servers: { fake: { command: process.execPath, args: [server] } },
    policy: { writes: 'ask', rules: [], quarantine: false, validate: true, securityMode: 'local' },
  }));

  // The extension, with a scripted user.
  const handlers = {}, timers = new Set(), seen = [];
  let answer = () => 'Approve this call';
  const ctx = {
    hasUI: true,
    setInterval: (fn, ms) => { const t = setInterval(fn, ms); timers.add(t); return t; },
    clearTimer: clearInterval,
    ui: { notify: (m) => assert.fail(m), select: async (title, options, { signal }) => { seen.push({ title, options }); return answer(signal); } },
  };
  ompApproval({ on: (name, fn) => { handlers[name] = fn; } });
  handlers.session_start({}, ctx);

  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'fake'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const got = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); got.set(m.id, m); });
  const tx = (m) => p.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  const until = async (f) => { for (let i = 0; i < 500; i++) { const v = f(); if (v) return v; await new Promise((r) => setTimeout(r, 20)); } throw new Error('timed out'); };
  const reply = (id) => until(() => got.get(id)).then((m) => m.result.content?.[0].text);
  const call = (id, v) => tx({ id, method: 'tools/call', params: { name: 'write', arguments: { v } } });
  try {
    tx({ id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'omp-coding-agent', version: '1' } } });
    await until(() => got.get(1));

    call(2, 'yes');
    assert.equal(await reply(2), 'ran yes', 'approved in omp: runs without a retry');
    assert.deepEqual(seen[0].options[0], 'Deny');
    assert.match(seen[0].title, /fake \/ write\?\n\nv: yes$/);
    assert.match(fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8'), /"why":"you approved this call \(omp dialog\)"/);

    answer = () => undefined; // Esc
    call(3, 'no');
    assert.match(await reply(3), /user denied/);

    let aborted = false;
    answer = (signal) => new Promise((ok) => signal.addEventListener('abort', () => { aborted = true; ok(undefined); }));
    const asked = seen.length;
    call(4, 'cancelled');
    await until(() => seen.length > asked);
    tx({ method: 'notifications/cancelled', params: { requestId: 4 } });
    await until(() => aborted);
    assert.deepEqual(g.listApprovals().filter((a) => a.server === 'fake' && a.args.v === 'cancelled'), []);

    call(5, 'x'.repeat(3000));
    assert.match(await reply(5), /needs the user's approval/, 'too long for the selector');
    assert.equal(seen.length, asked + 1);

    assert.equal(got.has(4), false, 'a cancelled call gets no reply');
    assert.equal(fs.readFileSync(ran, 'utf8'), 'yes\n');
    assert.equal(approvalText({ q: 'a\r\nb\u001b[2K\u202e' }), 'q: a\nb\\u{1b}[2K\\u{202e}');
  } finally {
    handlers.session_shutdown();
    for (const t of timers) clearInterval(t);
    await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  }
});

test('proxy: batches, reused ids and id-less calls are refused; approvals do not follow a profile switch', async () => {
  // Answers one message at a time and accepts batches, like servers of the 2025-03-26 protocol.
  const server = path.join(HOME, 'serial-server.mjs');
  fs.writeFileSync(server, `import fs from 'node:fs';
import readline from 'node:readline';
const tools = [{ name: 'execute_sql_query', inputSchema: { type: 'object' } }, { name: 'read_rows', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }];
const one = (m) => {
  if (m.method === 'tools/call') fs.appendFileSync(process.env.RAN, process.env.DB + ' ' + (m.params.arguments?.query ?? m.params.name) + '\\n');
  if (m.id === undefined) return null;
  const result = m.method === 'initialize' ? { protocolVersion: '2025-03-26', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } }
    : m.method === 'tools/list' ? { tools }
    : m.method === 'tools/call' ? { content: [{ type: 'text', text: JSON.stringify({ db: process.env.DB, rows: [{ Email: 'ann@example.com', FirstName: 'Ann Lee' }] }) }] } : {};
  return { jsonrpc: '2.0', id: m.id, result };
};
let q = Promise.resolve();
readline.createInterface({ input: process.stdin }).on('line', (l) => { q = q.then(async () => {
  await new Promise((r) => setTimeout(r, 40));
  const m = JSON.parse(l);
  const o = Array.isArray(m) ? m.map(one).filter(Boolean) : one(m);
  // A grouped reply must be masked like a single one.
  if (o) process.stdout.write(JSON.stringify(m.params?.arguments?.grouped ? [o] : o) + '\\n');
}); });`);
  const ran = path.join(HOME, 'ran.txt');
  fs.writeFileSync(ran, '');
  fs.rmSync(path.join(HOME, 'config.trusted.json'), { force: true });
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({
    servers: { db: { command: process.execPath, args: [server], env: { RAN: ran } } },
    sql: { server: 'db', active: 'dev', profiles: { dev: { DB: 'DEV' }, prod: { DB: 'PROD' } } },
    policy: { writes: 'ask', rules: [], quarantine: false, validate: true },
  }));
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'db'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const got = [];
  readline.createInterface({ input: p.stdout }).on('line', (l) => got.push(JSON.parse(l)));
  const tx = (m) => p.stdin.write(JSON.stringify(m) + '\n');
  const rx = async (f) => { for (let i = 0; i < 1000; i++) { const k = got.findIndex(f); if (k >= 0) return got.splice(k, 1)[0]; await new Promise((r) => setTimeout(r, 20)); } throw new Error('no reply'); };
  const req = (id, method, params) => ({ jsonrpc: '2.0', id, method, params });
  const call = (id, name, args = {}) => req(id, 'tools/call', { name, arguments: args });
  const refused = () => rx((m) => m.id === null && m.error);
  let n = 100;
  const rpc = async (name, args) => { const id = ++n; tx(call(id, name, args)); return (await rx((m) => m.id === id)).result; };
  const pending = () => g.listApprovals().find((a) => a.server === 'db' && a.status === 'pending');
  try {
    tx(req(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } }));
    await rx((m) => m.id === 1);
    tx(req(2, 'tools/list', {}));
    await rx((m) => m.id === 2);

    const wipe = { query: 'DELETE FROM t' };
    tx([call(3, 'execute_sql_query', wipe)]);
    assert.match((await refused()).error.message, /batches/);
    tx({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'execute_sql_query', arguments: wipe } });
    assert.match((await refused()).error.message, /needs an id/);
    tx(call('__mgr_1', 'execute_sql_query', wipe));
    assert.match((await refused()).error.message, /reserved/);

    // Reused while in flight, also as the other JSON type; and again once more after the refusal.
    tx(call(6, 'read_rows'));
    for (const id of [6, '6', 6]) tx(req(id, 'ping'));
    for (let i = 0; i < 3; i++) assert.match((await refused()).error.message, /still in use/);
    const rows = await rx((m) => m.id === 6);
    assert.ok(rows.result.content, 'the first request keeps its reply');
    assert.doesNotMatch(JSON.stringify(rows), /ann@example|Ann Lee/);
    tx(req(6, 'ping'));
    assert.deepEqual((await rx((m) => m.id === 6)).result, {}, 'an answered id is free again');
    const grouped = await rpc('read_rows', { grouped: true });
    assert.match(JSON.stringify(grouped), /EMAIL_/);
    assert.doesNotMatch(JSON.stringify(grouped), /ann@example|Ann Lee/);

    // Approved on dev, for the session.
    assert.ok((await rpc('execute_sql_query', wipe)).isError);
    g.decideApproval(pending().id, 'approve', 'session');
    assert.ok(!(await rpc('execute_sql_query', wipe)).isError);
    g.revokeSessionGrant(g.listSessionGrants().find((s) => s.server === 'db').session);
    assert.ok((await rpc('execute_sql_query', wipe)).isError);
    g.decideApproval(pending().id, 'approve', 'kind');
    assert.ok(!(await rpc('execute_sql_query', wipe)).isError);

    // Switching asks and names its target; the dev approval does not reach prod.
    assert.match((await rpc('mgr_switch_sql_server', { profile: '__proto__' })).content[0].text, /Unknown profile/);
    assert.ok(!(await rpc('mgr_switch_sql_server', { profile: 'dev' })).isError, 'already active: nothing to approve');
    assert.match((await rpc('mgr_switch_sql_server', { profile: 'prod' })).content[0].text, /needs the user's approval/);
    assert.match((await rpc('read_rows')).content[0].text, /"DEV"/);
    g.decideApproval(pending().id, 'approve', 'kind');
    assert.ok(!(await rpc('mgr_switch_sql_server', { profile: 'prod' })).isError);
    assert.match((await rpc('read_rows')).content[0].text, /"PROD"/);
    assert.ok((await rpc('execute_sql_query', wipe)).isError, 'approved on dev only');
    assert.equal(pending().profile, 'prod');
    // Even "every call" does not cover a switch.
    g.decideApproval(pending().id, 'approve', 'session');
    assert.ok(!(await rpc('execute_sql_query', wipe)).isError);
    assert.match((await rpc('mgr_switch_sql_server', { profile: 'dev' })).content[0].text, /needs the user's approval/);
  } finally { await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); }); }
  assert.deepEqual(fs.readFileSync(ran, 'utf8').trim().split('\n').filter((l) => l.includes('DELETE')), ['DEV DELETE FROM t', 'DEV DELETE FROM t', 'PROD DELETE FROM t']);
});
