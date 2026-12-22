// Live check of the built-in SQL server against a real database (not part of `npm test`):
//   node dashboard.mjs run sql-server -- node test/sql-server.live.mjs
// Proves statements reach the database ungated, batches without a result set report rows affected,
// and sensitive values in rows and error text come back masked.
import assert from 'node:assert/strict';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

if (!process.env.DB_SERVER) {
  console.log('SKIP: no DB_* env; run through `node dashboard.mjs run sql-server -- node test/sql-server.live.mjs`');
  process.exit(0);
}
const entry = path.resolve(import.meta.dirname, '..', 'servers', 'sql-server', 'main.mjs');
const client = new Client({ name: 'sql-server-live', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [entry], env: process.env, stderr: 'ignore' }));
const textOf = (r) => r.content.map((b) => b.text ?? '').join('\n');
const call = async (args) => textOf(await client.callTool({ name: 'execute_sql_query', arguments: args }));
try {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ['describe_table', 'execute_sql_query', 'list_tables']);
  assert.deepEqual(Object.keys(tools.find((t) => t.name === 'execute_sql_query').inputSchema.properties).sort(), ['format', 'limit', 'params', 'query']);
  console.log('PASS tools/list');

  // The database itself rejects the DROP: proof the statement was sent ungated.
  assert.match(await call({ query: 'DROP TABLE dbo.NoSuchTable' }), /Error executing query: .*NoSuchTable/);
  console.log('PASS DDL reaches the DB without a gate');

  assert.equal(await call({ query: 'CREATE TABLE #smoke (i int); INSERT #smoke VALUES (1), (2); UPDATE #smoke SET i = i + 1' }), 'No result set. Rows affected: 2, 2.');
  console.log('PASS DML without a result set reports rows affected');

  assert.match(await call({ query: 'SELECT TOP 0 name FROM sys.objects' }), /^Returned 0 row\(s\)/);
  console.log('PASS empty SELECT is still a result set');

  const multi = JSON.parse(await call({
    format: 'json',
    query: "CREATE TABLE #m (i int); INSERT #m VALUES (1); SELECT i FROM #m; SELECT 'jane.doe@example.com' AS Email; SELECT TOP 0 i FROM #m",
  }));
  assert.equal(multi.resultSetCount, 3);
  assert.deepEqual(multi.resultSets.map((s) => s.rowCount), [1, 1, 0]);
  assert.match(multi.resultSets[1].rows[0].Email, /^EMAIL_[0-9a-f]{16}$/);
  assert.match(await call({ query: 'SELECT 1 AS a; SELECT 2 AS b' }), /### Result set 2 of 2: Returned 1 row/);
  assert.match(await call({ query: "SELECT 1 AS a; RAISERROR('late failure', 16, 1)" }), /^Error executing query: .*late failure/);
  console.log('PASS every result set comes back, masked; a later error is reported');

  const masked = await call({
    format: 'json',
    query: "SELECT 'Jane.Doe@Example.com' AS Email, 'ping jane.doe@example.com / 0412 345 678' AS Notes, " +
      "'hunter2' AS PasswordHash, 42 AS CustomerId, CAST(1 AS bit) AS EmailVerified",
  });
  assert.doesNotMatch(masked, /jane\.doe|0412 345 678|hunter2/i);
  const [row] = JSON.parse(masked).rows;
  assert.match(row.Email, /^EMAIL_[0-9a-f]{16}$/);
  assert.ok(row.Notes.includes(row.Email), 'same address gives the same token in a column and in free text');
  assert.match(row.Notes, /PHONE_[0-9a-f]{16}/);
  assert.equal(row.PasswordHash, '[REDACTED]');
  assert.equal(row.CustomerId, 42);
  assert.equal(row.EmailVerified, true);
  console.log('PASS result rows are masked');

  const err = await call({ query: "SELECT CAST('jane.doe@example.com' AS int)" });
  assert.match(err, /^Error executing query: .*EMAIL_[0-9a-f]{16}/);
  assert.doesNotMatch(err, /jane\.doe/i);
  console.log('PASS error text is masked');
} finally {
  await client.close();
}
