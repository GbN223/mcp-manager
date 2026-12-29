import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accessOf, buildDbServer, connectionOf, dbTypeOf, profileWithAccess, withAccess, withConnection } from '../databases.mjs';

test('an added server lists its connection without the access switches, and saving it keeps them', () => {
  const my = buildDbServer('mysql', { MYSQL_HOST: 'h', MYSQL_USER: 'u', MYSQL_PASS: 'p' }, 'write');
  const shown = connectionOf(my);
  assert.deepEqual(shown.values, { MYSQL_HOST: 'h', MYSQL_PORT: '3306', MYSQL_USER: 'u', MYSQL_PASS: 'p' });
  const saved = withConnection(my, { ...shown.values, MYSQL_HOST: 'other', ALLOW_INSERT_OPERATION: 'false', TZ: 'UTC' });
  assert.equal(saved.env.MYSQL_HOST, 'other');
  assert.equal(saved.env.TZ, 'UTC');
  assert.equal(accessOf(saved).level, 'write'); // access is not a connection value
  assert.equal(withConnection(my, { MYSQL_USER: '' }).env.MYSQL_USER, 'root'); // an emptied field takes its default again
  assert.throws(() => withConnection(buildDbServer('mssql', { MSSQL_SERVER: 'db', MSSQL_USER: 'u', ['MSSQL_PASS' + 'WORD']: 'p' }), { MSSQL_SERVER: 'db' }), /User is required/);

  const lite = buildDbServer('sqlite', { path: 'a.db' });
  assert.deepEqual(connectionOf(lite).values, { path: 'a.db' });
  const moved = withConnection(lite, { path: 'b.db' });
  assert.deepEqual(moved.args, [...lite.args.slice(0, -1), 'b.db']);
  assert.deepEqual(moved.env, { SQLITE_READ_ONLY: 'true' });

  const pg = buildDbServer('postgres', { host: 'h', database: 'd', user: 'u' });
  assert.deepEqual(Object.keys(connectionOf(pg).values), ['DATABASE_URI']);
  assert.equal(connectionOf({ command: 'node', args: ['{{MCP_MANAGER_ROOT}}/servers/sql-server/main.mjs'] }), null);
});

test('the built-in SQL server has a read-only switch per profile', () => {
  const builtIn = { command: 'node', args: ['{{MCP_MANAGER_ROOT}}/servers/sql-server/main.mjs'] };
  assert.equal(accessOf(builtIn).level, 'write'); // unset keeps today's behaviour, and says so
  assert.equal(accessOf(builtIn, { MSSQL_READ_ONLY: 'true' }).level, 'read');
  assert.deepEqual(profileWithAccess(builtIn, { DB_SERVER: 's' }, 'read'), { DB_SERVER: 's', MSSQL_READ_ONLY: 'true' });
});

test('new SQL Server connection gets suggested defaults and is read only unless asked', () => {
  const s = buildDbServer('mssql', { MSSQL_SERVER: 'db', MSSQL_DATABASE: 'crm', MSSQL_USER: 'u', MSSQL_PASSWORD: 'p' });
  assert.deepEqual(s.args, ['-y', '@piyapat/mssql-mcp-server']);
  assert.equal(s.env.MSSQL_PORT, '1433');
  assert.equal(s.env.MSSQL_READ_ONLY, 'true');
  assert.equal(accessOf(s).level, 'read');
  const w = withAccess(s, 'confirm');
  assert.equal(w.env.MSSQL_READ_ONLY, 'false');
  assert.equal(w.env.MSSQL_WRITE_CONFIRMATION, 'elicit');
  assert.equal(accessOf(w).level, 'confirm');
});

test('required fields, options and unsupported levels are rejected', () => {
  assert.throws(() => buildDbServer('mssql', { MSSQL_SERVER: 'db' }), /User is required/);
  assert.throws(() => buildDbServer('mssql', { MSSQL_SERVER: 'd', MSSQL_DATABASE: 'x', MSSQL_USER: 'u', MSSQL_PASSWORD: 'p', MSSQL_ENCRYPT: 'yes' }), /Encrypt must be one of/);
  assert.throws(() => buildDbServer('mysql', { MYSQL_USER: 'u' }, 'confirm'), /supports access levels: read, write/);
  assert.throws(() => buildDbServer('nope'), /unknown database type/);
});

test('PostgreSQL builds an escaped URI and switches access by argument', () => {
  const s = buildDbServer('postgres', { user: 'a@b', password: 'p:w/d', database: 'app' }, 'write');
  assert.equal(s.env.DATABASE_URI, 'postgresql://a%40b:p%3Aw%2Fd@localhost:5432/app?sslmode=prefer');
  assert.deepEqual(s.args, ['postgres-mcp', '--access-mode=unrestricted']);
  const r = withAccess(s, 'read');
  assert.deepEqual(r.args, ['postgres-mcp', '--access-mode=restricted']);
  assert.equal(accessOf({ command: 'uvx', args: ['postgres-mcp'] }).level, 'write'); // package default
});

test('existing servers are detected; unset env uses the package default; hand edits show as custom', () => {
  const mongo = { command: 'npx', args: ['-y', 'mongodb-mcp-server'], env: {} };
  assert.equal(accessOf(mongo).level, 'write');
  const mysql = { command: 'npx', args: ['-y', '@benborla29/mcp-server-mysql'], env: { ALLOW_INSERT_OPERATION: 'true' } };
  assert.equal(accessOf(mysql).level, 'custom');
  assert.equal(accessOf({ command: 'node', args: ['x.js'] }), null);
  const sqlite = buildDbServer('sqlite', { path: 'a.db' });
  assert.equal(accessOf(sqlite).level, 'read');
  assert.equal(dbTypeOf(sqlite)?.id, 'sqlite'); // still recognised with the arguments ahead of the package name
});

test('SQL profile access overrides only the access keys', () => {
  const srv = { command: 'npx', args: ['-y', '@piyapat/mssql-mcp-server'], env: {} };
  const p = profileWithAccess(srv, { MSSQL_SERVER: 'h', MSSQL_READ_ONLY: 'true' }, 'write');
  assert.deepEqual(p, { MSSQL_SERVER: 'h', MSSQL_READ_ONLY: 'false', MSSQL_WRITE_CONFIRMATION: 'off' });
  assert.equal(accessOf(srv, p).level, 'write');
});
