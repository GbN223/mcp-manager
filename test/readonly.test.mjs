// Read only means read only: the built-in SQL server refuses anything that could write and rolls back what it runs;
// a database package without a switch of its own gets only its reading tools through the proxy.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';
import mssql from 'mssql';
import { buildDbServer } from '../databases.mjs';
import { schemaNamesSql, DATABASES_SQL } from '../rename.mjs';
import { describeTable, executeQuery, listTables } from '../servers/sql-server/database.mjs';
import { refuseWrite } from '../servers/sql-server/read-only.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-ro-'));
after(async () => {
  const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
  try { new Entry('mcp-manager', 'master-key:' + path.resolve(HOME)).deletePassword(); } catch {}
  fs.rmSync(HOME, { recursive: true, force: true });
});

test('queries pass, also with write words inside names, strings and comments', () => {
  for (const sql of [
    'SELECT TOP 10 * FROM dbo.Service',
    ';WITH x AS (SELECT 1 AS n) SELECT * FROM x',
    "SELECT [delete], \"update\", 'DROP TABLE t; --' FROM t -- delete later\n/* exec /* nested */ sp_who */",
    'SELECT UpdatedAt, IsDeleted, LastUpdate, CreatedBy, SendDate, Address FROM dbo.Update_Log FOR XML PATH',
    "DECLARE @from date = '2026-01-01'; SET NOCOUNT ON; SELECT @from, 0x1F, 1.5e3",
    DATABASES_SQL,
    schemaNamesSql(['Crm', 'Other']),
    schemaNamesSql([]),
  ]) assert.equal(refuseWrite(sql), null, sql);
});

test('anything that can write or run other code is refused', () => {
  for (const sql of [
    'DELETE FROM t', 'UPDATE t SET a = 1', 'INSERT t VALUES (1)', 'MERGE t USING s ON 1=1 WHEN MATCHED THEN DELETE;', 'TRUNCATE TABLE t', 'DROP TABLE t', 'ALTER TABLE t ADD c int', 'CREATE TABLE t (a int)',
    'SELECT * INTO backup_t FROM t', 'SELECT 1; DELETE FROM t', 'select 1\nDeLeTe t', 'SELECT 1DELETE FROM t', 'SELECT 1eDELETE FROM t', 'SELECT 1.5DROP TABLE t', 'SELECT $DELETE FROM t',
    'EXEC dbo.purge', 'sp_executesql @q', 'SELECT 1; EXECUTE(@q)', 'dbo.PurgeAll', '[dbo].[PurgeAll]', 'BEGIN dbo.PurgeAll END', 'IF 1=1 xp_cmdshell',
    "SELECT * FROM OPENQUERY(link, 'delete from t')", 'DISABLE TRIGGER ALL ON t', 'GRANT SELECT ON t TO x', 'BACKUP DATABASE d TO DISK = 1', 'DBCC CHECKIDENT(t, RESEED, 1)',
    'SELECT 1; COMMIT; SELECT 2', 'BEGIN TRAN', 'SELECT NEXT VALUE FOR dbo.seq', "SELECT '/*'; DELETE FROM t --*/", "SELECT 1 -- '\nDELETE FROM t", '/* a */ DEL/**/ETE FROM t',
    "SELECT 'open", 'SELECT 1 /* open', 'SELECT [open',
  ]) assert.ok(refuseWrite(sql), sql);
});

test('a read-only profile refuses before connecting and rolls back what it does run', async () => {
  const events = [];
  const request = (kind) => ({ input() {}, async query(q) { events.push(kind); return { recordsets: [q.includes('INFORMATION_SCHEMA.TABLES') ? [] : [{ ok: 1 }]], rowsAffected: [1] }; } });
  const real = { connect: mssql.connect, Transaction: mssql.Transaction, Request: mssql.Request };
  mssql.connect = async () => { events.push('connect'); return { request: () => request('plain') }; };
  mssql.Transaction = class { async begin() { events.push('begin'); } async rollback() { events.push('rollback'); } };
  mssql.Request = function () { return request('in-transaction'); };
  process.env.DB_SERVER = 'x';
  try {
    process.env.MSSQL_READ_ONLY = 'true';
    await assert.rejects(executeQuery('DELETE FROM t'), /read only, so the batch was not run/);
    assert.deepEqual(events, []);
    await executeQuery('SELECT 1 AS ok');
    assert.deepEqual(events, ['connect', 'begin', 'in-transaction', 'rollback']);
    await listTables();
    await describeTable('t'); // the server's own catalog queries pass the check
    events.length = 0;
    process.env.MSSQL_READ_ONLY = 'false';
    await executeQuery('DELETE FROM t');
    assert.deepEqual(events, ['plain']);
  } finally {
    Object.assign(mssql, real);
    delete process.env.DB_SERVER;
    delete process.env.MSSQL_READ_ONLY;
  }
});

test('proxy: a read-only SQLite server gets only its reading tools', async () => {
  const server = path.join(HOME, 'fake.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.id !== undefined) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran ' + m.params?.name }] } }) + '\\n');
});`);
  const sqlite = buildDbServer('sqlite', { path: 'a.db' });
  assert.equal(sqlite.env.SQLITE_READ_ONLY, 'true'); // the default for a new one
  // The package name stays in the arguments, so the type is recognised; node runs the stand-in.
  const s = { ...sqlite, command: process.execPath, args: [server, ...sqlite.args] };
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({ servers: { lite: s }, policy: { writes: 'allow', rules: [], quarantine: false, validate: false } }));
  const proxy = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'lite'], { env: { ...process.env, MCP_MANAGER_HOME: HOME }, stdio: ['pipe', 'pipe', 'pipe'] });
  const waiting = new Map();
  readline.createInterface({ input: proxy.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  const call = (id, name) => new Promise((ok) => {
    waiting.set(id, (m) => ok(m.result));
    proxy.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: {} } }) + '\n');
  });
  try {
    assert.equal((await call(1, 'read_query')).content[0].text, 'ran read_query');
    for (const [id, tool] of [[2, 'write_query'], [3, 'create_table'], [4, 'a_tool_added_later']]) {
      const r = await call(id, tool);
      assert.ok(r.isError && /read only/.test(r.content[0].text), `${tool}: ${r.content[0].text}`);
    }
  } finally {
    proxy.stdin.end();
    await new Promise((ok) => proxy.once('exit', ok));
  }
});
