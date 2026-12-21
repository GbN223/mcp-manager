// Hidden schema names: aliases towards the AI, real names towards the server, the log and the user.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-rename-'));
process.env.MCP_MANAGER_HOME = HOME; // DATA_DIR is fixed when lib.mjs loads
const r = await import('../rename.mjs');
const { validateMask } = await import('../mask.mjs');
after(async () => {
  try { const { Entry } = await import('@napi-rs/keyring'); new Entry('mcp-manager', 'master-key:' + path.resolve(HOME)).deletePassword(); } catch {}
  fs.rmSync(HOME, { recursive: true, force: true });
});

const mask = { enabled: false, columns: [], keep: [], patterns: [], hide: ['Customer.Salary', 'Customer.Phone:text', '.CreatedDate', 'Contract'] };

test('names become typed aliases everywhere (text, keys, JSON in strings) and come back exactly', () => {
  const n = r.renamerFor(mask);
  const alias = Object.fromEntries(n.names);
  assert.match(alias.Customer, /^t_[0-9a-f]{6}$/);
  assert.match(alias.Salary, /^c_money_[0-9a-f]{6}$/);
  assert.match(alias.Phone, /^c_text_[0-9a-f]{6}$/);
  assert.match(alias.CreatedDate, /^c_date_[0-9a-f]{6}$/);
  const data = { rows: [{ Salary: 5, CustomerName: 'x' }], text: 'SELECT [Salary], c.phone FROM dbo.Customer c JOIN Contract', json: '{"CreatedDate":"2024"}' };
  const hidden = r.hideNames(data, mask);
  const s = JSON.stringify(hidden);
  assert.ok(!/Salary|phone|Customer\b|Contract|CreatedDate/i.test(s.replace('CustomerName', '')), s);
  assert.ok(s.includes('CustomerName'), 'only whole names are replaced');
  assert.equal(hidden.text, `SELECT [${alias.Salary}], c.${alias.Phone} FROM dbo.${alias.Customer} c JOIN ${alias.Contract}`);
  assert.deepEqual(r.revealNames(hidden, mask), { ...data, text: data.text.replace('phone', 'Phone') });
  assert.deepEqual(r.realNamesIn({ sql: `SELECT salary, ${alias.Phone} FROM Customer WHERE CustomerName = 1` }, mask).sort(), ['Customer', 'Salary']);
  assert.deepEqual(r.realNamesIn({ sql: `SELECT ${alias.Salary} FROM ${alias.Customer}` }, mask), []);
  assert.equal(r.hideNames('x', { ...mask, hide: [] }), 'x');
  assert.throws(() => validateMask({ ...mask, hide: ['a.b.c'] }), /hidden name/);
});

test('proxy: a "hide all" SQL profile hides every table/column name, read from the database once', async () => {
  const server = path.join(HOME, 'sql.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const reply = (m, o) => send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(o) }] } });
let schemaReads = 0;
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'mssql_query', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') {
    const q = m.params.arguments.query;
    if (q.includes('sys.databases')) return reply(m, { rows: [{ name: 'Db1' }, { name: 'Db2' }] });
    if (q.includes('[Db1].INFORMATION_SCHEMA') && q.includes('[Db2].INFORMATION_SCHEMA')) { schemaReads++; return reply(m, { rows: [{ t: 'Invoice|Id', c: 'Amount|DueDate|Id|Status' }] }); }
    reply(m, { got: q, reads: schemaReads, rows: [{ Amount: 1, Status: 'ok' }] });
  }
});`);
  const cfgBase = { servers: { sql: { command: process.execPath, args: [server] } }, sql: { server: 'sql', active: 'p', profiles: { p: { MSSQL_SERVER: 'x' } }, hideAll: ['p'] }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } };
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify(cfgBase));
  const all = { ...mask, hide: [...mask.hide, 'Invoice', '.Amount', '.DueDate'] };
  const alias = Object.fromEntries(r.renamerFor(all).names);
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'sql'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  const q = async (sql) => JSON.parse((await rpc('tools/call', { name: 'mssql_query', arguments: { query: sql } })).result.content[0].text);
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  await rpc('tools/list');
  const a = await q(`SELECT ${alias.Amount}, Status FROM ${alias.Invoice} WHERE Id = 1`);
  const b = await q(`SELECT ${alias.DueDate} FROM ${alias.Invoice}`);
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  assert.equal(a.got, `SELECT ${alias.Amount}, Status FROM ${alias.Invoice} WHERE Id = 1`, 'the AI only ever sees aliases');
  assert.deepEqual(a.rows, [{ [alias.Amount]: 1, Status: 'ok' }], 'keywords and short names (Status, Id) stay');
  assert.match(alias.DueDate, /^c_date_/);
  assert.equal(b.reads, 1, 'names are read once per session and profile');
  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  assert.match(logged, /SELECT Amount, Status FROM Invoice WHERE Id = 1/);
  const d = spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'decode'], { env: process.env, input: `${alias.Invoice}.${alias.DueDate}`, encoding: 'utf8' });
  assert.equal(d.stdout, 'Invoice.DueDate', 'decode knows the names of "hide all" profiles');
});

test('proxy: the AI sees aliases, the server gets real names, the log keeps real names; decode CLI', async () => {
  const server = path.join(HOME, 'srv.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'q', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify({ got: m.params.arguments.sql, rows: [{ Salary: 9 }] }) }] } });
});`);
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({ servers: { f: { command: process.execPath, args: [server] } }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } }));
  const alias = Object.fromEntries(r.renamerFor(mask).names);
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'f'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  await rpc('tools/list');
  const res = await rpc('tools/call', { name: 'q', arguments: { sql: `SELECT ${alias.Salary} FROM ${alias.Customer}` } });
  const out = JSON.parse(res.result.content[0].text);
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  assert.equal(out.got, `SELECT ${alias.Salary} FROM ${alias.Customer}`, 'echo of the real SQL is re-aliased for the AI');
  assert.deepEqual(out.rows, [{ [alias.Salary]: 9 }]);
  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  assert.match(logged, /SELECT Salary FROM Customer/);
  const call = logged.split('\n').filter(Boolean).map((l) => JSON.parse(l)).findLast((x) => x.dir === 'call' && x.server === 'f');
  assert.equal(call.args.sql, 'SELECT Salary FROM Customer', 'the log shows the arguments in real names');
  assert.equal(call.aiArgs.sql, `SELECT ${alias.Salary} FROM ${alias.Customer}`, 'and what the AI wrote');
  assert.equal(call.leaked, undefined);
  assert.deepEqual(JSON.parse(call.result.content[0].text).rows, [{ [alias.Salary]: 9 }], 'and the result exactly as the AI got it');
  const d = spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'decode'], { env: process.env, input: `Top earners: ${alias.Customer}.${alias.Salary}`, encoding: 'utf8' });
  assert.equal(d.status, 0, d.stderr);
  assert.equal(d.stdout, 'Top earners: Customer.Salary');
});
