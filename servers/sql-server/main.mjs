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
import { describeTable, executeQuery, isReadOnly, listTables } from './database.mjs';

const MAX_ROWS_DISPLAY = 100;
const MAX_RESULT_SETS = 20;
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

/** Cuts each result set to the row limit and masks it on its own columns; `note` covers all of them. */
function prepare(resultSets, limit, m) {
  const report = { columns: {}, valueHits: 0 };
  const sets = resultSets.slice(0, MAX_RESULT_SETS).map((all) => {
    const shown = all.slice(0, limit);
    const masked = m?.maskRows(shown);
    if (masked) {
      Object.assign(report.columns, masked.report.columns);
      report.valueHits += masked.report.valueHits;
    }
    const rows = masked?.rows ?? shown;
    return { rowCount: all.length, shown: rows.length, rows };
  });
  return { sets, note: m ? describeReport(report, m.tokens) : '' };
}

const server = new McpServer({ name: 'sql-server-mcp', version: '2.0.0' });

server.registerTool('execute_sql_query', {
  description:
    (isReadOnly()
      ? 'Execute a read-only T-SQL batch on the SQL Server database: queries only; DML, DDL, EXEC and SELECT INTO are refused. '
      : 'Execute a T-SQL batch on the SQL Server database (any statement: SELECT, DML, DDL, EXEC). ') +
    `Returns every result set of the batch, in order (at most ${MAX_RESULT_SETS}); a batch without one reports rows affected. ` +
    'Pass literals through `params` (named @parameters). ' +
    'Sensitive values (emails, phones, names, addresses, IDs, card and bank numbers, number plates, sensitive personal data, secrets) come back as tokens such as ' +
    '`EMAIL_1a2b3c4d5e6f7a8b` (equal input gives an equal token, so compare and group on them) or, when the owner removes values, ' +
    'as `[EMAIL_REDACTED]`; filter on raw values in SQL.',
  inputSchema: ExecuteQuerySchema,
}, async (args) => {
  let m = null;
  try {
    m = masker();
    const { query, params, limit, format } = ExecuteQuerySchema.parse(args);
    const asJson = format === 'json';
    const result = await executeQuery(query, params);
    const total = result.resultSets.length;
    const { sets, note } = prepare(result.resultSets, limit || (asJson ? 50000 : MAX_ROWS_DISPLAY), m && m.forSql(query));
    const omitted = total > sets.length ? `${total - sets.length} more result set(s) not shown.` : '';
    if (asJson) {
      // One result set (or none) keeps the flat shape that callers read `rows` from.
      const { rowCount = 0, shown = 0, rows = [] } = sets[0] ?? {};
      const payload = JSON.stringify({
        ...(total > 1 ? { resultSetCount: total } : { rowCount, shown }),
        rowsAffected: result.rowsAffected,
        ...(note && { masked: note }),
        ...(total > 1 ? { resultSets: sets } : { rows }),
      });
      return { content: [{ type: 'text', text: truncate(payload, JSON_CHARACTER_LIMIT) }] };
    }
    if (!total) return { content: [{ type: 'text', text: `No result set. Rows affected: ${result.rowsAffected.join(', ') || 0}.` }] };
    const count = (s) => `Returned ${s.rowCount} row(s). Showing ${s.shown} row(s).`;
    const header = total > 1 ? [`Returned ${total} result sets.`, omitted, note] : [count(sets[0]), note];
    // Each set gets its own share of the text budget, so a large one cannot push the later ones out.
    const budget = Math.floor(CHARACTER_LIMIT / sets.length);
    const tables = sets.map((s, i) => truncate(`${total > 1 ? `### Result set ${i + 1} of ${total}: ${count(s)}\n` : ''}${formatAsTable(s.rows)}`, budget));
    const json = total > 1 ? sets.map((s) => s.rows) : sets[0].rows;
    const size = sets.reduce((n, s) => n + s.shown, 0);
    return {
      content: [
        { type: 'text', text: `${header.filter(Boolean).join('\n')}\n\n${tables.join('\n\n')}` },
        { type: 'text', text: `## JSON Output (${size} rows)\n\`\`\`json\n${JSON.stringify(json, null, 2)}\n\`\`\`` },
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
