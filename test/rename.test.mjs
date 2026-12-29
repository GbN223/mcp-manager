// Hidden schema names: aliases towards the AI, real names towards the server, the log and the user.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';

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
  assert.match(alias.Customer, /^t_[0-9a-f]{10}$/);
  assert.match(alias.Salary, /^c_money_[0-9a-f]{10}$/);
  assert.match(alias.Phone, /^c_text_[0-9a-f]{10}$/);
  assert.match(alias.CreatedDate, /^c_date_[0-9a-f]{10}$/);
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

  const spaced = { ...mask, hide: r.hideAllLines(['KhachHang'], ['Họ tên']) };
  validateMask(spaced);
  const bare = r.hideNames('[Họ tên]', spaced).slice(1, -1);
  assert.match(bare, /^c_[\w]+$/);
  assert.equal(r.revealArgs({ query: `SELECT [${bare}], ${bare} FROM t` }, spaced).query, 'SELECT [Họ tên], [Họ tên] FROM t');
});

test('logged SQL arguments hide string literals and bound values; other text stays', () => {
  const out = r.redactSqlLiterals({
    query: "UPDATE Users SET Password = N'hunter2', Note = 'it''s secret' WHERE Id = 1",
    params: { x: 'plain', n: 7, list: ['a'], on: true },
    note: "don't touch",
  });
  assert.equal(out.query, "UPDATE Users SET Password = N'?', Note = '?' WHERE Id = 1");
  assert.deepEqual(out.params, { x: '?', n: '?', list: ['?'], on: true });
  assert.equal(out.note, "don't touch");
  const q = (query) => r.redactSqlLiterals({ query }).query;
  for (const sql of ["IF 1=1 SELECT * FROM T WHERE n = 'Secret'", ";WITH c AS (SELECT 1 a) SELECT 'Secret'", "PRINT 'Secret'", "-- don't\nSELECT 1 WHERE n = 'Secret'", "SELECT 1 WHERE n = 'Secret", "SELECT ARRAY['Secret']"]) assert.doesNotMatch(q(sql), /Secret/, sql);
  assert.equal(q("-- don't\nSELECT 'x'"), "-- don't\nSELECT '?'");
  assert.deepEqual(r.redactSqlLiterals({ params: { x: 'plain' }, path: 'a' }), { params: { x: 'plain' }, path: 'a' }, 'no query: not bound values');
});

test('SQL-aware rename: results keep literals, the AI\'s calls get real names in literals and params too; every alias is unique', () => {
  const many = { hide: Array.from({ length: 400 }, (_, i) => `Table_${i}`), columns: [], keep: [], patterns: [] };
  const aliases = r.renamerFor(many).names.map(([, a]) => a);
  assert.equal(new Set(aliases).size, aliases.length, 'no alias overwrites another');
  const n = r.renamerFor(mask);
  const alias = Object.fromEntries(n.names);
  const sql = `SELECT ${alias.Salary} FROM ${alias.Customer} WHERE Note = '${alias.Customer}' -- ${alias.Salary}\n/* ${alias.Customer} */`;
  assert.equal(r.revealNames(sql, mask), `SELECT Salary FROM Customer WHERE Note = '${alias.Customer}' -- ${alias.Salary}\n/* ${alias.Customer} */`);
  assert.equal(r.hideNames('SELECT Salary FROM Customer WHERE Note = \'Customer\'', mask), `SELECT ${alias.Salary} FROM ${alias.Customer} WHERE Note = '${alias.Customer}'`);
  assert.deepEqual(r.revealArgs({
    query: sql,
    params: { note: alias.Customer, Customer: alias.Salary },
    tableName: alias.Customer,
    nested: { [alias.Salary]: 'value' },
  }, mask), {
    query: `SELECT Salary FROM Customer WHERE Note = 'Customer' -- Salary\n/* Customer */`,
    params: { note: 'Customer', Customer: 'Salary' },
    tableName: 'Customer',
    nested: { Salary: 'value' },
  });
  // A hidden name in a literal gets no brackets and cannot end the literal; masked values are never turned back.
  const odd = { ...mask, hide: ["O'Brien Sales"] };
  const word = r.renamerFor(odd).names[0][1];
  assert.equal(r.revealArgs({ query: `SELECT ${word} FROM x WHERE s = N'${word}' AND n = 'NAME_0123456789abcdef'` }, odd).query,
    `SELECT [O'Brien Sales] FROM x WHERE s = N'O''Brien Sales' AND n = 'NAME_0123456789abcdef'`);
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

test('proxy: session tokens match between server and proxy, and change with the connection', async () => {
  const server = path.join(HOME, 'masking.mjs');
  const mask = { enabled: true, columns: [], keep: [], patterns: [], tokens: 'session' };
  // Masks one copy itself, as the built-in SQL server does, and leaves the other for the proxy.
  fs.writeFileSync(server, `import readline from 'node:readline';
import { maskData } from ${JSON.stringify(pathToFileURL(path.join(ROOT, 'mask.mjs')).href)};
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'q', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify({ server: maskData({ Email: 'jane@x.com' }, ${JSON.stringify(mask)}).Email, Email: 'jane@x.com' }) }] } });
});`);
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({ servers: { m: { command: process.execPath, args: [server] } }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } }));
  const connect = async () => {
    const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'm'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
    const waiting = new Map();
    readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
    let id = 0;
    const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
    await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    await rpc('tools/list');
    const out = JSON.parse((await rpc('tools/call', { name: 'q', arguments: {} })).result.content[0].text);
    await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
    return out;
  };
  const first = await connect(), second = await connect();
  for (const out of [first, second]) {
    assert.match(out.Email, /^EMAIL_[0-9a-f]{16}$/);
    assert.equal(out.server, out.Email);
  }
  assert.notEqual(first.Email, second.Email);
});

test('proxy: the AI sees aliases, the server gets real names, the log keeps real names; decode CLI', async () => {
  const server = path.join(HOME, 'srv.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'f', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'q', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') {
    const sql = m.params.arguments.sql, message = "Invalid object name 'customer'. Column Salary.";
    if (sql.includes('broken')) send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: message }], isError: true } });
    else if (sql.includes('crash')) send({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message } });
    else send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify({ got: sql, rows: [{ Salary: 9 }] }) }] } });
  }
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
  // The AI types a real name right after a line break.
  const failed = await rpc('tools/call', { name: 'q', arguments: { sql: 'SELECT broken FROM\nCustomer' } });
  const crashed = await rpc('tools/call', { name: 'q', arguments: { sql: 'SELECT crash FROM\nCustomer' } });
  const succeeded = await rpc('tools/call', { name: 'q', arguments: { sql: 'SELECT Salary FROM Customer' } });
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  const kept = `Invalid object name 'customer'. Column ${alias.Salary}.`;
  assert.equal(failed.result.content[0].text, kept, 'an error keeps the name the AI wrote, and only that one');
  assert.equal(crashed.error.message, kept);
  assert.deepEqual(JSON.parse(succeeded.result.content[0].text).rows, [{ [alias.Salary]: 9 }], 'a successful result stays aliased');
  assert.equal(out.got, `SELECT ${alias.Salary} FROM ${alias.Customer}`, 'echo of the real SQL is re-aliased for the AI');
  assert.deepEqual(out.rows, [{ [alias.Salary]: 9 }]);
  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  assert.match(logged, /SELECT Salary FROM Customer/);
  const call = logged.split('\n').filter(Boolean).map((l) => JSON.parse(l)).find((x) => x.dir === 'call' && x.server === 'f');
  assert.equal(call.args.sql, 'SELECT Salary FROM Customer', 'the log shows the arguments in real names');
  assert.equal(call.aiArgs.sql, `SELECT ${alias.Salary} FROM ${alias.Customer}`, 'and what the AI wrote');
  assert.equal(call.leaked, undefined);
  assert.deepEqual(JSON.parse(call.result.content[0].text).rows, [{ [alias.Salary]: 9 }], 'and the result exactly as the AI got it');
  const d = spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'decode'], { env: process.env, input: `Top earners: ${alias.Customer}.${alias.Salary}`, encoding: 'utf8' });
  assert.equal(d.status, 0, d.stderr);
  assert.equal(d.stdout, 'Top earners: Customer.Salary');
});

test('proxy: hide-all works with the built-in execute_sql_query schema (limit/format)', async () => {
  const server = path.join(HOME, 'builtin-sql.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const reply = (m, o) => send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(o) }] } });
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'builtin', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'execute_sql_query', inputSchema: { type: 'object', properties: { query: { type: 'string' }, params: { type: 'object' }, limit: { type: 'number' }, format: { type: 'string' } } }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') {
    const a = m.params.arguments || {};
    if (a.maxRows !== undefined || a.response_format !== undefined) return send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'unexpected plugin fields' }], isError: true } });
    if (a.query.includes('sys.databases')) return reply(m, { rows: [{ name: 'Db1' }] });
    if (a.query.includes('INFORMATION_SCHEMA')) return reply(m, { rows: [{ t: 'Invoice', c: 'Amount|Id' }] });
    if (a.format !== 'json') return send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'table: Amount | Id' }] } });
    reply(m, { rowCount: 1, shown: 1, rows: [{ Amount: 1 }], got: a.query });
  }
});`);
  const cfg = { servers: { 'sql-server': { command: process.execPath, args: [server] } }, sql: { server: 'sql-server', active: 'p', profiles: { p: { DB_SERVER: 'x' } }, hideAll: ['p'] }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } };
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify(cfg));
  const all = { ...mask, hide: [...mask.hide, 'Invoice', '.Amount'] };
  const alias = Object.fromEntries(r.renamerFor(all).names);
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'sql-server'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  await rpc('tools/list');
  const res = await rpc('tools/call', { name: 'execute_sql_query', arguments: { query: `SELECT ${alias.Amount} FROM ${alias.Invoice}`, format: 'json' } });
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  assert.ok(!res.result.isError, JSON.stringify(res.result));
  const data = JSON.parse(res.result.content[0].text);
  assert.equal(data.got, `SELECT ${alias.Amount} FROM ${alias.Invoice}`);
  assert.deepEqual(data.rows, [{ [alias.Amount]: 1 }]);
});

test('proxy: hidden names are aliased in tools, prompts and resources; calls map aliases back', async () => {
  const server = path.join(HOME, 'defs.mjs');
  const received = path.join(HOME, 'received.jsonl');
  fs.appendFileSync(received, '');
  fs.writeFileSync(server, `import fs from 'node:fs';
import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const reply = (m, o) => send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(o) }] } });
const log = (kind, v) => fs.appendFileSync(${JSON.stringify(received)}, JSON.stringify({ kind, v }) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {}, prompts: {}, resources: {} }, serverInfo: { name: 'defs', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'q', description: 'Reads Customer Salary rows', inputSchema: { type: 'object', properties: { sql: { type: 'string', description: 'query on Customer' } } }, annotations: { readOnlyHint: true } }] } });
  else if (m.method === 'tools/call') {
    log('tool', m.params.arguments);
    if (m.params.arguments.sql === 'boom') return send({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'Customer Salary failed' } });
    reply(m, { got: m.params.arguments.sql, rows: [{ Salary: 9 }] });
  }
  else if (m.method === 'prompts/list') send({ jsonrpc: '2.0', id: m.id, result: { prompts: [{ name: 'report', description: 'Customer Salary report', arguments: [{ name: 'Customer', description: 'Customer name' }] }] } });
  else if (m.method === 'prompts/get') { log('prompt', m.params); send({ jsonrpc: '2.0', id: m.id, result: { description: 'Customer Salary', messages: [{ role: 'user', content: { type: 'text', text: 'Customer Salary details' } }] } }); }
  else if (m.method === 'resources/list') send({ jsonrpc: '2.0', id: m.id, result: { resources: [{ uri: 'db://Customer', name: 'Customer', description: 'Customer Salary' }] } });
  else if (m.method === 'resources/templates/list') send({ jsonrpc: '2.0', id: m.id, result: { resourceTemplates: [{ uriTemplate: 'db://{Customer}', name: 'Customer template', description: 'Salary by Customer' }] } });
  else if (m.method === 'resources/read') { log('resource', m.params); send({ jsonrpc: '2.0', id: m.id, result: { contents: [{ uri: m.params.uri, mimeType: 'text/plain', text: 'Customer Salary' }] } }); }
});`);
  const cfg = { servers: { d: { command: process.execPath, args: [server] } }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } };
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify(cfg));
  const alias = Object.fromEntries(r.renamerFor(mask).names);
  const hidden = /(?<![A-Za-z0-9_])(Customer|Salary)(?![A-Za-z0-9_])/;
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'd'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  const tools = await rpc('tools/list');
  assert.ok(!hidden.test(JSON.stringify(tools.result.tools)), 'tool definitions must not leak hidden names');
  assert.equal(tools.result.tools[0].name, 'q');
  const prompts = await rpc('prompts/list');
  assert.ok(!hidden.test(JSON.stringify(prompts.result.prompts)), 'prompt definitions must not leak hidden names');
  assert.equal(prompts.result.prompts[0].name, 'report');
  const resources = await rpc('resources/list');
  assert.ok(!hidden.test(JSON.stringify(resources.result.resources)), 'resources must not leak hidden names');
  const templates = await rpc('resources/templates/list');
  assert.ok(!hidden.test(JSON.stringify(templates.result.resourceTemplates)), 'resource templates must not leak hidden names');
  const uri = `db://${alias.Customer}`;
  const read = await rpc('resources/read', { uri });
  assert.ok(!hidden.test(JSON.stringify(read.result)), 'resource content must not leak hidden names');
  assert.equal(read.result.contents[0].uri, uri, 'the AI sees the aliased uri');
  const pg = await rpc('prompts/get', { name: 'report', arguments: { [alias.Customer]: 'plain' } });
  assert.ok(!hidden.test(JSON.stringify(pg.result)), 'prompt content must not leak hidden names');
  const qa = await rpc('tools/call', { name: 'q', arguments: { sql: `SELECT ${alias.Salary} FROM ${alias.Customer} WHERE x = '${alias.Customer}'` } });
  const qout = JSON.parse(qa.result.content[0].text);
  assert.equal(qout.got, `SELECT ${alias.Salary} FROM ${alias.Customer} WHERE x = '${alias.Customer}'`, 'echo is aliased again, the literal too');
  const err = await rpc('tools/call', { name: 'q', arguments: { sql: 'boom' } });
  assert.ok(!hidden.test(JSON.stringify(err.error)), 'error text must not leak hidden names');
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  const lines = fs.readFileSync(received, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const toolCall = lines.find((l) => l.kind === 'tool');
  assert.equal(toolCall.v.sql, `SELECT Salary FROM Customer WHERE x = 'Customer'`, 'the server gets real names, in literals too');
  assert.equal(lines.find((l) => l.kind === 'resource').v.uri, 'db://Customer', 'resource uri revealed for the server');
  assert.deepEqual(lines.find((l) => l.kind === 'prompt').v, { name: 'report', arguments: { Customer: 'plain' } }, 'prompt argument name revealed, value untouched');
});

test('proxy: hide-all discovers the SQL tool when the client calls with a cached tool list (no tools/list)', async () => {
  const server = path.join(HOME, 'cached-tools.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
const reply = (m, o) => send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(o) }] } });
let listed = 0;
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'builtin', version: '1' } } });
  else if (m.method === 'tools/list') { listed++; send({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'execute_sql_query', inputSchema: { type: 'object', properties: { query: { type: 'string' }, limit: { type: 'number' }, format: { type: 'string' } } }, annotations: { readOnlyHint: true } }] } }); }
  else if (m.method === 'tools/call') {
    const a = m.params.arguments || {};
    if (a.maxRows !== undefined || a.response_format !== undefined) return send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'unexpected plugin fields' }], isError: true } });
    if (a.query.includes('sys.databases')) return reply(m, { rows: [{ name: 'Db1' }] });
    if (a.query.includes('INFORMATION_SCHEMA')) return reply(m, { rows: [{ t: 'Invoice', c: 'Amount|Id' }] });
    reply(m, { got: a.query, rows: [{ Amount: 1 }], listed });
  }
});`);
  const cfg = { servers: { 'sql-server': { command: process.execPath, args: [server] } }, sql: { server: 'sql-server', active: 'p', profiles: { p: { DB_SERVER: 'x' } }, hideAll: ['p'] }, mask, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } };
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify(cfg));
  const all = { ...mask, hide: [...mask.hide, 'Invoice', '.Amount'] };
  const alias = Object.fromEntries(r.renamerFor(all).names);
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'sql-server'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
  // No tools/list: the agent already has the server's tool definitions cached.
  const res = await rpc('tools/call', { name: 'execute_sql_query', arguments: { query: `SELECT ${alias.Amount} FROM ${alias.Invoice}`, format: 'json' } });
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
  assert.ok(!res.result.isError, JSON.stringify(res.result));
  const data = JSON.parse(res.result.content[0].text);
  assert.equal(data.got, `SELECT ${alias.Amount} FROM ${alias.Invoice}`);
  assert.deepEqual(data.rows, [{ [alias.Amount]: 1 }]);
  assert.equal(data.listed >= 1, true, 'the proxy discovered the tool list internally');
});

test('persisted hidden names are removed when a profile stops hiding all', () => {
  fs.mkdirSync(path.join(HOME, 'schema-names'), { recursive: true });
  r.saveProfileNames('cleanup-p1', ['Alpha']);
  r.saveProfileNames('cleanup-p2', ['Beta']);
  const keep = fs.readdirSync(path.join(HOME, 'schema-names')).map((f) => f.replace(/\.json$/, '')).filter((p) => p !== 'cleanup-p1');
  r.pruneProfileNames(new Set(keep));
  assert.equal(fs.existsSync(path.join(HOME, 'schema-names', 'cleanup-p1.json')), false);
  assert.equal(fs.existsSync(path.join(HOME, 'schema-names', 'cleanup-p2.json')), true);
  r.removeProfileNames('cleanup-p2');
  assert.equal(fs.existsSync(path.join(HOME, 'schema-names', 'cleanup-p2.json')), false);
});
