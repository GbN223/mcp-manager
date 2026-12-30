// Database servers added by `setup`, and SQL logins moved between two data dirs with `db export` / `db import`.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-prov-'));
const OLD = path.join(HOME, 'old');
const NEW = path.join(HOME, 'new');
const NEW_DATA = [OLD, NEW]; // every data dir with its own vault key in the OS store
after(() => {
  for (const d of NEW_DATA) new Entry('mcp-manager', `master-key:${path.resolve(d)}`).deletePassword();
  fs.rmSync(HOME, { recursive: true, force: true });
});
// db export / import only use the data dir; the module under test is loaded with a throwaway one too.
process.env.MCP_MANAGER_HOME = path.join(HOME, 'unit');
const { addDbServers, localSqlServer, missingPrereqs } = await import('../provision.mjs');

const cli = (data, input, ...args) => spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args],
  { env: { ...process.env, HOME, USERPROFILE: HOME, MCP_MANAGER_HOME: data }, input, encoding: 'utf8', timeout: 180_000 });

test('missing database servers are added; existing ones stay', () => {
  const mine = { command: 'node', args: ['mine.js'], agents: ['codex'] };
  const c = { sql: { server: 'sql-server' }, servers: { 'sql-server': mine } };
  assert.deepEqual(addDbServers(c, ['omp'], { platform: 'win32', uv: 'C:/bin/uv.exe', localServer: 'localhost\\SQLEXPRESS' }), ['local-sql-server']);
  assert.equal(c.servers['sql-server'], mine);
  const local = c.servers['local-sql-server'];
  assert.equal(local.command, 'C:/bin/uv.exe');
  assert.ok(fs.existsSync(path.join(ROOT, local.args.at(-1).replace('{{MCP_MANAGER_ROOT}}/', ''))));
  assert.equal(local.env.LOCAL_SQL_SERVER, 'localhost\\SQLEXPRESS');
  assert.deepEqual(local.agents, ['omp']);

  const linux = { sql: { server: 'sql-server' }, servers: {} };
  assert.deepEqual(addDbServers(linux, [], { platform: 'linux' }), ['sql-server']);
});

test('db export / import moves SQL logins with their passwords to the vault of the other machine', () => {
  const secret = ['profile', 'pw', '1'].join('-');
  const phrase = 'correct horse battery';
  const envFile = path.join(HOME, 'p.env');
  fs.writeFileSync(envFile, ['DB_SERVER=db.example', 'DB_USER=u', ['DB_PASS' + 'WORD', secret].join('=')].join('\n'));
  const added = cli(OLD, '', 'import-env', 'profile:crm', envFile);
  assert.equal(added.status, 0, added.stderr);
  const file = path.join(HOME, 'conn.json');
  const out = cli(OLD, phrase, 'db', 'export', file);
  assert.equal(out.status, 0, out.stderr);
  const text = fs.readFileSync(file, 'utf8');
  assert.ok(!text.includes(secret) && !text.includes('db.example'), 'the file is not encrypted');

  const wrong = cli(NEW, 'not the phrase', 'db', 'import', file);
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /wrong passphrase/);
  const r = cli(NEW, phrase, 'db', 'import', file);
  assert.equal(r.status, 0, r.stderr);
  const cfg = fs.readFileSync(path.join(NEW, 'config.json'), 'utf8');
  assert.ok(!cfg.includes(secret));
  const { sql } = JSON.parse(cfg);
  assert.equal(sql.profiles.crm.DB_SERVER, 'db.example');
  assert.match(sql.profiles.crm.DB_PASSWORD, /^vault:profiles\/crm\//);
  // The other machine's vault holds the value: exporting from it gives the same login again.
  const again = path.join(HOME, 'again.json');
  assert.equal(cli(NEW, phrase, 'db', 'export', again).status, 0);
  const v = spawnSync(process.execPath, ['--input-type=module', '-e', `import fs from 'node:fs'; import { openWithPhrase } from ${JSON.stringify(new URL('../vault.mjs', import.meta.url).href)};
    process.stdout.write(openWithPhrase(JSON.parse(fs.readFileSync(${JSON.stringify(again)}, 'utf8')), ${JSON.stringify(phrase)}, 'file').profiles.crm.DB_PASSWORD);`], { env: { ...process.env, MCP_MANAGER_HOME: NEW }, encoding: 'utf8' });
  assert.equal(v.stdout, secret, v.stderr);
});

test('setup on a machine with no database server adds them, loads the login file and checks them',
  { skip: missingPrereqs().length > 0 && 'would install software with winget' }, () => {
    const data = path.join(HOME, '.mcp-manager');
    NEW_DATA.push(data);
    fs.mkdirSync(path.join(HOME, '.omp', 'agent'), { recursive: true });
    const r = cli(data, 'correct horse battery', 'setup', 'omp', '--db', path.join(HOME, 'conn.json'));
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const wanted = process.platform === 'win32' ? ['local-sql-server', 'sql-server'] : ['sql-server'];
    const agent = JSON.parse(fs.readFileSync(path.join(HOME, '.omp', 'agent', 'mcp.json'), 'utf8')).mcpServers;
    assert.deepEqual(Object.keys(agent).sort(), wanted);
    for (const n of wanted) assert.ok(agent[n].timeout >= 360_000 && agent[n].args.some((a) => a.endsWith('proxy.mjs')), n);
    assert.equal(JSON.parse(fs.readFileSync(path.join(data, 'config.json'), 'utf8')).sql.active, 'crm');
    // db.example does not exist: the health check says so instead of leaving it to the first query.
    assert.match(r.stdout, /✗ server sql-server\s+.*SELECT 1 failed/);
    // With a SQL Server on this machine, the shipped server.py must really connect to it.
    if (process.platform === 'win32') assert.match(r.stdout, localSqlServer() ? /✓ server local-sql-server\s+\d+ tools; SELECT 1 ok/ : /server local-sql-server\s+\d+ tools/);
  });

test('without a file, setup asks for the SQL login and keeps the password in the vault', async () => {
  const data = path.join(HOME, 'asked');
  NEW_DATA.push(data);
  const source = JSON.stringify(new URL('../provision.mjs', import.meta.url).href);
  // A terminal is simulated: each answer is typed once its question is on screen.
  const script = `process.stdin.isTTY = true; process.stdin.setRawMode = () => {};
    const { connectDb } = await import(${source});
    const c = { sql: { server: 'sql-server', active: '', profiles: {} }, servers: { 'sql-server': { args: ['{{MCP_MANAGER_ROOT}}/servers/sql-server/main.mjs'] } } };
    await connectDb(c);
    process.stdout.write('RESULT ' + JSON.stringify(c.sql));
    process.exit(0);`;
  const typed = ['typed', 'value', '1'].join('-');
  const answers = [['Server (host name): ', 'db.internal'], ['Database [master]: ', 'Sales'], ['User: ', 'app'], ['Password: ', typed], ['[y/N]: ', 'y'], ['Profile name [Sales]: ', '']];
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], { env: { ...process.env, MCP_MANAGER_HOME: data }, timeout: 30_000 });
  let out = '';
  let seen = 0;
  const read = (chunk) => {
    out += chunk;
    const next = answers[0];
    const at = next ? out.indexOf(next[0], seen) : -1;
    if (at < 0) return;
    seen = at + next[0].length;
    answers.shift();
    child.stdin.write(`${next[1]}\n`);
  };
  child.stdout.setEncoding('utf8').on('data', read);
  child.stderr.setEncoding('utf8').on('data', read);
  const code = await new Promise((ok) => child.on('close', ok));
  assert.equal(code, 0, out);
  const { active, profiles } = JSON.parse(out.slice(out.indexOf('RESULT ') + 7));
  assert.equal(active, 'Sales');
  assert.equal(profiles.Sales.DB_SERVER, 'db.internal');
  assert.equal(profiles.Sales.DB_USER, 'app');
  assert.equal(profiles.Sales.DB_TRUST_SERVER_CERTIFICATE, 'true');
  assert.match(profiles.Sales.DB_PASSWORD, /^vault:profiles\/Sales\//);
  assert.ok(!out.includes(typed), 'the password was echoed');
});
