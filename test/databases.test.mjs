import assert from 'node:assert/strict';
import { test } from 'node:test';
import { accessOf, buildDbServer, profileWithAccess, withAccess } from '../databases.mjs';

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
  assert.equal(accessOf(buildDbServer('sqlite', { path: 'a.db' })), null);
});

test('SQL profile access overrides only the access keys', () => {
  const srv = { command: 'npx', args: ['-y', '@piyapat/mssql-mcp-server'], env: {} };
  const p = profileWithAccess(srv, { MSSQL_SERVER: 'h', MSSQL_READ_ONLY: 'true' }, 'write');
  assert.deepEqual(p, { MSSQL_SERVER: 'h', MSSQL_READ_ONLY: 'false', MSSQL_WRITE_CONFIRMATION: 'off' });
  assert.equal(accessOf(srv, p).level, 'write');
});
