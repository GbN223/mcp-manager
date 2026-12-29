// Hidden schema names: tables and columns listed in mask.hide reach the AI as keyed aliases
// (t_3fa1c2d4e5, c_date_91bc07a1b2) and the AI's calls are mapped back to the real names before the server runs them.
// Aliases are HMAC-derived (mask key), so they stay stable across sessions and servers.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DIR_MODE, FILE_MODE, STATE_DIR } from './lib.mjs';
import { maskKey } from './mask.mjs';

const NAMES_DIR = path.join(STATE_DIR, 'schema-names');

const HINTS = [
  ['date', /date|time|ngay|_at$|^at$|day|month|year/i],
  ['money', /amount|price|total|money|salary|cost|fee|tien|balance|revenue/i],
  ['flag', /^(is|has|can)[A-Z_]|flag|active|enabled|deleted/],
  ['id', /id$|_id|code|key|number|no$/i],
];
const hintOf = (name) => HINTS.find(([, re]) => re.test(name))?.[0];
const WORD = '[\\p{L}\\p{N}_]';
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const ALIAS_HEX = 10; // 40 bits of HMAC per alias; collisions extend the digest instead of overwriting

/**
 * Parse mask.hide lines: `Table`, `Table.Column` (hides both), `.Column` (a column of any table),
 * each optionally `:hint` (date, money, flag, id, text…). Columns without a hint get one guessed from the name.
 */
export function hiddenNames(hide = []) {
  const out = new Map(); // lower real name -> { real, kind, hint }
  const add = (real, kind, hint) => { if (real && !out.has(real.toLowerCase())) out.set(real.toLowerCase(), { real, kind, hint }); };
  for (const line of hide) {
    const [name, hint] = line.trim().split(':');
    const [a, b] = name.split('.');
    if (b === undefined) add(a, 'table');
    else { add(a, 'table'); add(b, 'column', hint || hintOf(b)); }
  }
  return [...out.values()];
}

// SQL text. String literals and comments: everything towards the AI is aliased there too (an alias it wrote in a
// literal must not come back as the name), while showing the owner a result leaves them as they were.
const SQL_START = /^\s*(?:(?:--[^\r\n]*(?:\r?\n|$))|(?:\/\*[\s\S]*?\*\/)|\s)*(?:SELECT|WITH|INSERT|UPDATE|DELETE|MERGE|EXEC(?:UTE)?|CREATE|ALTER|DROP|TRUNCATE|DECLARE|SET|USE|BEGIN|COMMIT|ROLLBACK|GRANT|REVOKE|DENY)\b/i;
const SQL_PRESERVE = /('(?:''|[^'])*'|--[^\r\n]*|\/\*[\s\S]*?\*\/)/g;
// Comments are matched so an apostrophe in one does not shift the pairing; an unterminated string runs to the end.
const SQL_STRING = /--[^\r\n]*|\/\*[\s\S]*?\*\/|(N?)'(?:''|[^'])*(?:'|$)/gi;
const SQL_WORD = /\b(?:select|insert|update|delete|merge|exec|execute|call|create|alter|drop|declare|set|values|where|print|raiserror|throw)\b/i;
const BOUND_VALUES = /^(?:params|parameters|values|binds|bindings|variables)$/i;
const looksSql = (s) => SQL_START.test(s);
const isSqlArg = (key, s) => looksSql(s) || /sql|statement/i.test(key) || (/query/i.test(key) && SQL_WORD.test(s));
/** Every value a query binds, replaced; names and structure stay. */
const redactBound = (v) => {
  if (Array.isArray(v)) return v.map(redactBound);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactBound(x)]));
  return v === null || typeof v === 'boolean' ? v : '?';
};
/** Hide SQL string literals and bound parameter values in logged arguments, keeping query structure and identifiers. */
export function redactSqlLiterals(value, key = '') {
  if (typeof value === 'string') return isSqlArg(key, value) ? value.replace(SQL_STRING, (m, n) => (n === undefined ? m : `${n}'?'`)) : value;
  if (Array.isArray(value)) return value.map((x) => redactSqlLiterals(x, key));
  if (value && typeof value === 'object' && !(value instanceof Date) && !Buffer.isBuffer(value)) {
    const entries = Object.entries(value);
    const hasSql = entries.some(([k, x]) => typeof x === 'string' && isSqlArg(k, x));
    return Object.fromEntries(entries.map(([k, x]) => [k, hasSql && BOUND_VALUES.test(k) ? redactBound(x) : redactSqlLiterals(x, k)]));
  }
  return value;
}
/** `code` on the SQL text around literals and comments, `literal` on those (the odd parts of the split). */
const sqlSwap = (code, literal = (x) => x) => (s) => s.split(SQL_PRESERVE).map((part, i) => (i % 2 ? literal(part) : code(part))).join('');

const isJsonish = (s) => {
  const t = s.trim();
  return (t.startsWith('{') || t.startsWith('[')) && t.length > 1;
};
function transformString(s, swap, swapSql = swap) {
  if (looksSql(s)) return swapSql(s);
  if (isJsonish(s)) {
    try {
      const parsed = JSON.parse(s);
      if (parsed && typeof parsed === 'object') return JSON.stringify(walkValue(parsed, swap, swapSql));
    } catch {}
  }
  return swap(s);
}
function walkValue(v, swap, swapSql) {
  if (typeof v === 'string') return transformString(v, swap, swapSql);
  if (Array.isArray(v)) return v.map((x) => walkValue(x, swap, swapSql));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [swap(k), walkValue(x, swap, swapSql)]));
  return v;
}
// Names SQL takes unquoted; others ("Họ tên") need brackets where the AI wrote the alias bare.
const PLAIN_NAME = /^[\p{L}_#@][\p{L}\p{N}_#@$]*$/u;

const cache = new WeakMap(); // hide list (by reference) -> renamer
/** { hide, reveal, names, revealArgs } for a mask config (cached per hide list), or null when no names are hidden. */
export function renamerFor(mask) {
  if (!mask?.hide?.length) return null;
  if (cache.has(mask.hide)) return cache.get(mask.hide);
  const key = maskKey();
  const toAlias = new Map(), toReal = new Map(), used = new Set();
  for (const n of hiddenNames(mask.hide)) {
    const lower = n.real.toLowerCase();
    if (toAlias.has(lower)) continue;
    let alias;
    for (let attempt = 0; !alias; attempt++) {
      const digest = crypto.createHmac('sha256', key).update(attempt ? `${lower}\0${attempt}` : lower).digest('hex');
      const suffix = digest.slice(0, ALIAS_HEX);
      const cand = n.kind === 'table' ? `t_${suffix}` : `c_${n.hint ? `${n.hint}_` : ''}${suffix}`;
      if (!used.has(cand.toLowerCase())) alias = cand;
    }
    used.add(alias.toLowerCase());
    toAlias.set(lower, alias);
    toReal.set(alias.toLowerCase(), n.real);
  }
  const rx = (words) => new RegExp(`(?<!${WORD})(${[...words].sort((x, y) => y.length - x.length).map(escape).join('|')})(?!${WORD})`, 'giu');
  const realRe = rx(toAlias.keys());
  const makeSwap = (map, re, kept) => (s) => (typeof s === 'string' ? s.replace(re, (m) => (kept?.has(m.toLowerCase()) ? m : map.get(m.toLowerCase()) ?? m)) : s);
  const hideWord = makeSwap(toAlias, realRe);
  const revealWord = makeSwap(toReal, rx(toReal.keys()));
  const revealRe = rx(toReal.keys());
  const revealCode = (s) => s.replace(revealRe, (m, _, at) => {
    const real = toReal.get(m.toLowerCase());
    if (real === undefined) return m;
    return PLAIN_NAME.test(real) || s[at - 1] === '[' || s[at - 1] === '"' ? real : `[${real.replaceAll(']', ']]')}]`;
  });
  // An alias in a literal is a hidden name the AI saw as data (a status, a make): the filter needs the real one.
  // No brackets there, and a quote stays inside the literal.
  const revealLiteral = (s) => s.replace(revealRe, (m) => toReal.get(m.toLowerCase())?.replaceAll("'", "''") ?? m);
  const revealSql = sqlSwap(revealCode, revealLiteral);
  // Every string of a value (SQL-aware for SQL, JSON-aware for JSON text), keys included.
  const swapValue = (swap, swapSql) => (v) => walkValue(v, swap, swapSql ?? swap);
  const hideAll = swapValue(hideWord);
  const revealAll = swapValue(revealWord, sqlSwap(revealWord));
  // Each string on its own: in JSON text "FROM\nCustomer" reads as the one word "nCustomer".
  const find = (v) => {
    const out = new Set();
    const scan = (s) => {
      for (const [m] of s.matchAll(realRe)) {
        const a = toAlias.get(m.toLowerCase());
        if (a) out.add(toReal.get(a.toLowerCase()));
      }
    };
    const walk = (x) => {
      if (typeof x === 'string') scan(x);
      else if (Array.isArray(x)) x.forEach(walk);
      else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) { scan(k); walk(y); }
    };
    walk(v);
    return [...out];
  };
  // The AI's tool arguments, bound parameter values included. Masked-value tokens are not names and stay as written:
  // turning them back would let a query hand a personal value to the AI.
  const revealArgs = (v) => {
    if (typeof v === 'string') return transformString(v, revealWord, revealSql);
    if (Array.isArray(v)) return v.map(revealArgs);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [revealWord(k), revealArgs(x)]));
    return v;
  };
  const r = {
    find,
    hide: (v, keep) => (keep?.length ? swapValue(makeSwap(toAlias, realRe, new Set(keep.map((n) => n.toLowerCase()))))(v) : hideAll(v)),
    reveal: revealAll,
    revealArgs,
    names: [...toAlias].map(([, a]) => [toReal.get(a.toLowerCase()), a]),
  };
  cache.set(mask.hide, r);
  return r;
}

/** Real names into aliases (data heading to the AI), except those in `keep`; the value itself when nothing is hidden. */
export const hideNames = (value, mask, keep) => renamerFor(mask)?.hide(value, keep) ?? value;
/** Aliases back into real names (text the AI wrote, results shown to the owner). */
export const revealNames = (value, mask) => renamerFor(mask)?.reveal(value) ?? value;
/** Aliases in tool arguments back into real names, in SQL literals and bound values too. */
export const revealArgs = (value, mask) => renamerFor(mask)?.revealArgs(value) ?? value;
/** Real hidden names written in `value` (by the AI, which should only know their aliases). */
export const realNamesIn = (value, mask) => renamerFor(mask)?.find(value) ?? [];

// ---------- "hide all" SQL profiles ----------
// Keywords and very short names stay readable: hiding them gains nothing and garbles every SQL text.
const KEEP = new Set('add all alter and any as asc between by case check column constraint create cross current database date default delete desc distinct drop else end exec execute exists from full function group having identity in index inner insert into is join key left like not null of on or order outer percent primary procedure proc right rowcount schema select set table then time to top union unique update user values view when where with year month day name type value status content text rows columns data result results message error total count offset limit page size mode server version edition login database databases login host port agent limits description title note notes comment source target level kind category label code'.split(' '));
/** `mask.hide` lines for every table and column name of a database, minus keywords and names under 3 chars. */
export function hideAllLines(tables, columns) {
  const ok = (n) => typeof n === 'string' && n.length >= 3 && n === n.trim() && !/[.:\r\n]/.test(n) && !KEEP.has(n.toLowerCase());
  return [...new Set(tables.filter(ok))].concat([...new Set(columns.filter(ok))].map((c) => '.' + c));
}
const namesFile = (profile) => path.join(NAMES_DIR, `${encodeURIComponent(profile)}.json`);
// Column lists the owner loaded from the dashboard: only shown there, so turning "hide all" off keeps them.
const COLUMNS_DIR = path.join(STATE_DIR, 'column-names');
const columnsFile = (profile) => path.join(COLUMNS_DIR, `${encodeURIComponent(profile)}.json`);
export function saveProfileColumns(profile, columns, databases) {
  fs.mkdirSync(COLUMNS_DIR, { recursive: true, mode: DIR_MODE });
  fs.writeFileSync(columnsFile(profile), JSON.stringify({ columns, databases }), { mode: FILE_MODE });
}
/** Forget a loaded column list (profile deleted or its connection changed). */
export function removeProfileColumns(profile) {
  try { fs.unlinkSync(columnsFile(profile)); } catch {}
}
/** Keep a "hide all" profile's lines (and the databases they came from) so the dashboard can decode and list them. */
export function saveProfileNames(profile, lines, databases = []) {
  fs.mkdirSync(NAMES_DIR, { recursive: true, mode: DIR_MODE });
  fs.writeFileSync(namesFile(profile), JSON.stringify({ lines, databases }), { mode: FILE_MODE });
}
/** A names file; older ones hold the bare list of lines. */
function readNames(file) {
  const saved = JSON.parse(fs.readFileSync(path.join(NAMES_DIR, file), 'utf8'));
  return Array.isArray(saved) ? { lines: saved, databases: [] } : saved;
}
/** Remove one profile's persisted hidden names (profile deleted, hide-all off, connection changed). */
export function removeProfileNames(profile) {
  try { fs.unlinkSync(namesFile(profile)); } catch {}
}
/** Remove persisted names for profiles no longer in `keep` (iterable of profile names with hide-all on). */
export function pruneProfileNames(keep) {
  const allowed = keep instanceof Set ? keep : new Set(keep);
  let files;
  try { files = fs.readdirSync(NAMES_DIR); } catch { return; }
  for (const f of files) {
    if (!f.endsWith('.json')) continue;
    let name;
    try { name = decodeURIComponent(f.slice(0, -5)); } catch { continue; }
    if (!allowed.has(name)) try { fs.unlinkSync(path.join(NAMES_DIR, f)); } catch {}
  }
}
const jsonFiles = (dir) => { try { return fs.readdirSync(dir).filter((f) => f.endsWith('.json')); } catch { return []; } };
/**
 * The column names known for each SQL profile: every one, when loaded on request; else what "hide all" cached
 * (no keywords or names under 3 characters).
 */
export function profileColumns() {
  const out = new Map();
  const add = (file, columns, databases) => out.set(decodeURIComponent(file.slice(0, -5)), { columns, databases });
  for (const f of jsonFiles(NAMES_DIR)) {
    try {
      const { lines, databases } = readNames(f);
      add(f, lines.filter((l) => l.startsWith('.')).map((l) => l.slice(1)).sort(), databases);
    } catch {}
  }
  for (const f of jsonFiles(COLUMNS_DIR)) {
    try {
      const { columns, databases } = JSON.parse(fs.readFileSync(path.join(COLUMNS_DIR, f), 'utf8'));
      add(f, columns, databases);
    } catch {}
  }
  return [...out].map(([profile, p]) => ({ profile, ...p }));
}
/** `mask` plus the names of every "hide all" profile seen so far (for decoding on the dashboard). */
export function decodeMask(mask) {
  let extra = [];
  try {
    for (const f of fs.readdirSync(NAMES_DIR)) {
      if (!f.endsWith('.json')) continue;
      try { extra = extra.concat(readNames(f).lines); } catch {}
    }
  } catch {}
  return extra.length ? { ...mask, hide: [...(mask.hide ?? []), ...extra] } : mask;
}
/** SQL listing the databases the login can open (one row each, column `name`). */
export const DATABASES_SQL = 'SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 AND HAS_DBACCESS(name) = 1';
/**
 * Table and column names the SQL server's query `tool` can see, over the `allowed` databases (comma separated) or,
 * without one, every database the login can open. `run(args)` calls the tool and resolves with its result.
 */
export async function readSchema(tool, run, allowed) {
  // Each SQL server tool has its own schema: the built-in execute_sql_query takes `limit`/`format`,
  // the mssql plugin takes `maxRows`/`response_format`. Send only the fields the tool actually declares.
  const props = tool?.inputSchema?.properties ?? {};
  const rows = async (query) => {
    const args = { query };
    if (Object.hasOwn(props, 'limit')) args.limit = 1000; else args.maxRows = 1000;
    if (Object.hasOwn(props, 'format')) args.format = 'json'; else args.response_format = 'json';
    const r = await run(args);
    if (r?.isError) throw new Error(r.content?.[0]?.text ?? 'query failed');
    const data = JSON.parse(r.content.find((x) => x.type === 'text').text);
    return data.rows ?? data.recordset ?? data;
  };
  const list = String(allowed ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const databases = list.length ? list : (await rows(DATABASES_SQL)).map((x) => x.name).filter(Boolean);
  const row = (await rows(schemaNamesSql(databases)))[0] ?? {};
  const split = (s) => String(s ?? '').split('|').filter(Boolean);
  return { tables: split(row.t), columns: split(row.c), databases };
}
/** SQL returning every table and column name of `dbs` (all of them) in one row (t, c: '|'-joined). */
export function schemaNamesSql(dbs) {
  const q = (d) => `[${d.replace(/]/g, ']]')}]`;
  const from = (view, col) => (dbs.length ? dbs.map((d) => `SELECT ${col} n FROM ${q(d)}.INFORMATION_SCHEMA.${view}`) : [`SELECT ${col} n FROM INFORMATION_SCHEMA.${view}`]).join(' UNION ');
  return `SELECT (SELECT STRING_AGG(CAST(n AS nvarchar(max)), '|') FROM (${from('TABLES', 'TABLE_NAME')}) x) AS t,
 (SELECT STRING_AGG(CAST(n AS nvarchar(max)), '|') FROM (${from('COLUMNS', 'COLUMN_NAME')}) x) AS c`;
}
