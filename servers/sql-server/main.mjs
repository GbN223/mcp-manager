#!/usr/bin/env node
// Built-in SQL Server MCP server (formerly the dba-workflow plugin). `execute_sql_query` runs the batch
// as given; the connected login's grants are the only limit. Result rows and error text are masked here
// with PeterGuard's engine and mask settings (exact columns, before formatting); the proxy masks again,
// which leaves tokens unchanged.
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { DEFAULT_CONFIG } from '../../lib.mjs';
import { trustedConfig } from '../../integrity.mjs';
import { describeReport, maskerFor } from '../../mask.mjs';
import { describeTable, executeQuery, listTables } from './database.mjs';

const MAX_ROWS_DISPLAY = 100;
const CHARACTER_LIMIT = 25000;
const JSON_CHARACTER_LIMIT = 8_000_000;

const ExecuteQuerySchema = z.object({
  query: z.string(),
  params: z.record(z.string(), z.unknown()).optional(),
  limit: z.number().int().positive().max(50000).optional(),
  format: z.enum(['table', 'json']).optional(),
});
const ListTablesSchema = z.object({ schema: z.string().optional() });
const DescribeTableSchema = z.object({ tableName: z.string(), schema: z.string().optional() });

/** Fail-closed error result: mask the error text, or withhold it when the masker itself cannot run. */
function failSafe(prefix, error) {
  try {
    const m = masker();
    return fail(`${prefix}: ${m ? m.maskText(message(error)) : message(error)}`);
  } catch (maskError) {
    return fail(`${prefix} (unmasked text withheld): ${message(maskError)}`);
  }
}

/** Read per call: dashboard edits to the mask settings apply without a restart; an outside edit cannot turn masking off. */
const masker = () => maskerFor((trustedConfig().config ?? DEFAULT_CONFIG).mask);
const message = (e) => (e instanceof Error ? e.message : String(e));
const truncate = (text, limit) => (text.length <= limit ? text : `${text.substring(0, limit - 100)}\n... [TRUNCATED]`);
const fail = (text) => ({ content: [{ type: 'text', text }], isError: true });

function formatAsTable(rows) {
  if (!rows.length) return 'No results found.';
  const headers = Object.keys(rows[0]);
  const widths = headers.map((h) => Math.max(h.length, 15));
  for (const row of rows) headers.forEach((h, i) => { widths[i] = Math.min(Math.max(widths[i], String(row[h] ?? '').length), 30); });
  const cell = (v, w) => (v.length > w ? `${v.substring(0, w - 3)}...` : v.padEnd(w));
  const head = headers.map((h, i) => h.padEnd(widths[i])).join(' | ');
  const sep = widths.map((w) => '-'.repeat(w)).join('-+-');
  const body = rows.slice(0, MAX_ROWS_DISPLAY).map((row) => headers.map((h, i) => cell(String(row[h] ?? ''), widths[i])).join(' | '));
  return `${head}\n${sep}\n${body.join('\n')}`;
}

const server = new McpServer({ name: 'sql-server-mcp', version: '2.0.0' });

server.registerTool('execute_sql_query', {
  description:
    'Execute a T-SQL batch on the SQL Server database (any statement: SELECT, DML, DDL, EXEC). ' +
    'Returns the first result set; statements without one report rows affected. ' +
    'Pass literals through `params` (named @parameters). ' +
    'Sensitive values (emails, phones, names, addresses, IDs, card numbers, secrets) come back as tokens such as ' +
    '`EMAIL_1a2b3c4d5e6f7a8b`: equal input gives an equal token, so compare and group on them, and filter on raw values in SQL.',
  inputSchema: ExecuteQuerySchema,
}, async (args) => {
  let m = null;
  try {
    m = masker();
    const { query, params, limit, format } = ExecuteQuerySchema.parse(args);
    const asJson = format === 'json';
    const result = await executeQuery(query, params);
    const shown = result.rows.slice(0, limit || (asJson ? 50000 : MAX_ROWS_DISPLAY));
    const masked = m?.maskRows(shown);
    const rows = masked?.rows ?? shown;
    const note = masked ? describeReport(masked.report) : '';
    if (asJson) {
      const payload = JSON.stringify({ rowCount: result.rowCount, shown: rows.length, rowsAffected: result.rowsAffected, ...(note && { masked: note }), rows });
      return { content: [{ type: 'text', text: truncate(payload, JSON_CHARACTER_LIMIT) }] };
    }
    if (!result.hasResultSet) return { content: [{ type: 'text', text: `No result set. Rows affected: ${result.rowsAffected.join(', ') || 0}.` }] };
    const header = `Returned ${result.rowCount} row(s). Showing ${rows.length} row(s).`;
    return {
      content: [
        { type: 'text', text: truncate(`${note ? `${header}\n${note}` : header}\n\n${formatAsTable(rows)}`, CHARACTER_LIMIT) },
        { type: 'text', text: `## JSON Output (${rows.length} rows)\n\`\`\`json\n${JSON.stringify(rows, null, 2)}\n\`\`\`` },
      ],
    };
  } catch (error) {
    // SQL errors quote values (duplicate keys, failed conversions); stderr and the reply both go through
    // the masker, and a broken mask config reports itself, never the raw error.
    const reply = failSafe('Error executing query', error);
    console.error('[DB]', reply.content[0].text);
    return reply;
  }
});

server.registerTool('list_tables', {
  description: 'List all tables in the SQL Server database. Use this to discover available tables and their schemas. Returns table names with their schema prefixes (e.g., "dbo.TableName").',
  inputSchema: ListTablesSchema,
  annotations: { readOnlyHint: true },
}, async (args) => {
  try {
    const { schema } = ListTablesSchema.parse(args);
    const tables = (await listTables()).filter((t) => !schema || t.schema === schema);
    return { content: [{ type: 'text', text: `## Tables (${tables.length})\n\n${tables.map((t) => `- ${t.schema}.${t.name}`).join('\n') || 'No tables found.'}` }] };
  } catch (error) {
    return failSafe('Error listing tables', error);
  }
});

server.registerTool('describe_table', {
  description: 'Get detailed schema information for a specific table. Returns column names, data types, nullability, defaults, and primary key info. Use this before executing queries to understand table structure.',
  inputSchema: DescribeTableSchema,
  annotations: { readOnlyHint: true },
}, async (args) => {
  try {
    const { tableName, schema = 'dbo' } = DescribeTableSchema.parse(args);
    const columns = await describeTable(tableName, schema);
    if (!columns.length) return { content: [{ type: 'text', text: `Table "${schema}.${tableName}" not found.` }] };
    const rows = columns.map((c) =>
      `| ${c.columnName} | ${c.dataType}${c.characterMaximumLength ? `(${c.characterMaximumLength})` : ''} | ${c.isNullable ? 'YES' : 'NO'} | ${c.columnDefault || '-'} | ${c.isPrimaryKey ? '✓' : '-'} |`);
    return { content: [{ type: 'text', text: `## ${schema}.${tableName} Schema\n\n| Column | Type | Nullable | Default | PK |\n|---|---|---|---|---|\n${rows.join('\n')}\n\n**Total columns:** ${columns.length}` }] };
  } catch (error) {
    return failSafe('Error describing table', error);
  }
});

await server.connect(new StdioServerTransport());
console.error('[MCP] SQL Server MCP Server started');
