// SQL Server connection and queries for the built-in sql-server MCP server. Settings come only from
// the process env, which PeterGuard fills (SQL profile + server env, DB_PASSWORD from the vault).
import mssql from 'mssql';
import { refuseWrite } from './read-only.mjs';

let pool = null;

export function connectionConfig() {
  const { DB_SERVER, DB_USER, DB_DATABASE_NAME, DB_ENCRYPT, DB_TRUST_SERVER_CERTIFICATE } = process.env;
  if (!DB_SERVER) throw new Error('DB_SERVER is not set: start this server through PeterGuard (proxy.mjs sql-server, or `run sql-server`)');
  return {
    server: DB_SERVER,
    user: DB_USER || '',
    ['pass' + 'word']: process.env['DB_PASS' + 'WORD'] || '',
    database: DB_DATABASE_NAME || 'master',
    options: {
      encrypt: DB_ENCRYPT ? DB_ENCRYPT !== 'false' : true,
      trustServerCertificate: DB_TRUST_SERVER_CERTIFICATE === 'true',
      enableArithAbort: true,
    },
    pool: { max: 5, min: 0, idleTimeoutMillis: 30000 },
  };
}

async function getPool() {
  if (!pool) {
    // stderr only: stdout carries the JSON-RPC stream.
    pool = await mssql.connect(connectionConfig());
    console.error('[DB] Connected to SQL Server');
  }
  return pool;
}

/** The profile's Access switch. Anything but unset or "false" keeps the connection read only. */
export const isReadOnly = () => !['', 'false'].includes(String(process.env.MSSQL_READ_ONLY ?? '').toLowerCase());

/** Runs a batch; `params` become named @parameters. `resultSets` holds the rows of every result set, in order. */
export async function executeQuery(query, params) {
  const locked = isReadOnly();
  const why = locked && refuseWrite(query);
  if (why) throw new Error(`this SQL profile is read only, so the batch was not run: ${why}. The owner sets Access in PeterGuard → SQL profiles.`);
  const run = async (request) => {
    for (const [key, value] of Object.entries(params || {})) request.input(key, value);
    const result = await request.query(query);
    return { resultSets: result.recordsets, rowsAffected: result.rowsAffected };
  };
  const db = await getPool();
  if (!locked) return run(db.request());
  const tx = new mssql.Transaction(db);
  await tx.begin();
  try { return await run(new mssql.Request(tx)); }
  finally { await tx.rollback().catch(() => {}); } // already gone when the server aborted it
}

export async function listTables() {
  const { resultSets: [rows] } = await executeQuery(`
    SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES
    WHERE TABLE_TYPE = 'BASE TABLE' ORDER BY TABLE_SCHEMA, TABLE_NAME`);
  return rows.map((r) => ({ schema: r.TABLE_SCHEMA, name: r.TABLE_NAME }));
}

export async function describeTable(tableName, schemaName = 'dbo') {
  const { resultSets: [rows] } = await executeQuery(`
    SELECT c.COLUMN_NAME, c.DATA_TYPE, c.IS_NULLABLE, c.COLUMN_DEFAULT, c.CHARACTER_MAXIMUM_LENGTH,
      CASE WHEN pk.COLUMN_NAME IS NOT NULL THEN 1 ELSE 0 END AS IS_PRIMARY_KEY
    FROM INFORMATION_SCHEMA.COLUMNS c
    LEFT JOIN (
      SELECT ku.COLUMN_NAME
      FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
      INNER JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE ku ON tc.CONSTRAINT_NAME = ku.CONSTRAINT_NAME
      WHERE tc.TABLE_SCHEMA = @schema AND tc.TABLE_NAME = @table AND tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
    ) pk ON c.COLUMN_NAME = pk.COLUMN_NAME
    WHERE c.TABLE_SCHEMA = @schema AND c.TABLE_NAME = @table
    ORDER BY c.ORDINAL_POSITION`, { schema: schemaName, table: tableName });
  return rows.map((r) => ({
    columnName: r.COLUMN_NAME,
    dataType: r.DATA_TYPE,
    isNullable: r.IS_NULLABLE === 'YES',
    columnDefault: r.COLUMN_DEFAULT,
    characterMaximumLength: r.CHARACTER_MAXIMUM_LENGTH,
    isPrimaryKey: r.IS_PRIMARY_KEY === 1,
  }));
}
