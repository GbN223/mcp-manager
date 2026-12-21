// Hidden schema names: tables and columns listed in mask.hide reach the AI as keyed aliases
// (t_3fa1c2, c_date_91bc07) and the AI's calls are mapped back to the real names before the server runs them.
// Aliases are HMAC-derived (mask key), so they stay stable across sessions and servers.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR, DIR_MODE, FILE_MODE } from './lib.mjs';
import { maskKey } from './mask.mjs';

const NAMES_DIR = path.join(DATA_DIR, 'schema-names');

const HINTS = [
  ['date', /date|time|ngay|_at$|^at$|day|month|year/i],
  ['money', /amount|price|total|money|salary|cost|fee|tien|balance|revenue/i],
  ['flag', /^(is|has|can)[A-Z_]|flag|active|enabled|deleted/],
  ['id', /id$|_id|code|key|number|no$/i],
];
const hintOf = (name) => HINTS.find(([, re]) => re.test(name))?.[0];
const WORD = '[\\p{L}\\p{N}_]';
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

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

const cache = new WeakMap(); // hide list (by reference) -> renamer
/** { hide, reveal, names } for a mask config (cached per hide list), or null when no names are hidden. */
export function renamerFor(mask) {
  if (!mask?.hide?.length) return null;
  if (cache.has(mask.hide)) return cache.get(mask.hide);
  const key = maskKey();
  const toAlias = new Map(), toReal = new Map();
  for (const n of hiddenNames(mask.hide)) {
    const h = crypto.createHmac('sha256', key).update(n.real.toLowerCase()).digest('hex').slice(0, 6);
    const alias = n.kind === 'table' ? `t_${h}` : `c_${n.hint ? n.hint + '_' : ''}${h}`;
    toAlias.set(n.real.toLowerCase(), alias);
    toReal.set(alias.toLowerCase(), n.real);
  }
  const rx = (words) => new RegExp(`(?<!${WORD})(${[...words].sort((x, y) => y.length - x.length).map(escape).join('|')})(?!${WORD})`, 'giu');
  const swap = (re, map) => {
    const str = (s) => s.replace(re, (m) => map.get(m.toLowerCase()) ?? m);
    const walk = (v) => {
      if (typeof v === 'string') return str(v);
      if (Array.isArray(v)) return v.map(walk);
      if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [str(k), walk(x)]));
      return v;
    };
    return walk;
  };
  const realRe = rx(toAlias.keys());
  const find = (v) => { const out = new Set(); JSON.stringify(v ?? '').replace(realRe, (m) => { out.add(toReal.get(toAlias.get(m.toLowerCase()).toLowerCase())); return m; }); return [...out]; };
  const r = { find, hide: swap(rx(toAlias.keys()), toAlias), reveal: swap(rx(toReal.keys()), toReal), names: [...toAlias].map(([, a]) => [toReal.get(a.toLowerCase()), a]) };
  cache.set(mask.hide, r);
  return r;
}

/** Real names into aliases (data heading to the AI); the value itself when nothing is hidden. */
export const hideNames = (value, mask) => renamerFor(mask)?.hide(value) ?? value;
/** Aliases back into real names (the AI's calls, text the AI wrote). */
export const revealNames = (value, mask) => renamerFor(mask)?.reveal(value) ?? value;
/** Real hidden names written in `value` (by the AI, which should only know their aliases). */
export const realNamesIn = (value, mask) => renamerFor(mask)?.find(value) ?? [];

// ---------- "hide all" SQL profiles ----------
// Keywords and very short names stay readable: hiding them gains nothing and garbles every SQL text.
const KEEP = new Set('add all alter and any as asc between by case check column constraint create cross current database date default delete desc distinct drop else end exec execute exists from full function group having identity in index inner insert into is join key left like not null of on or order outer percent primary procedure proc right rowcount schema select set table then time to top union unique update user values view when where with year month day name type value status content text rows columns data result results message error total count offset limit page size mode server version edition login database databases login host port agent limits description title note notes comment source target level kind category label code'.split(' '));
/** `mask.hide` lines for every table and column name of a database, minus keywords and names under 3 chars. */
export function hideAllLines(tables, columns) {
  const ok = (n) => typeof n === 'string' && n.length >= 3 && !/[.:\s]/.test(n) && !KEEP.has(n.toLowerCase());
  return [...new Set(tables.filter(ok))].concat([...new Set(columns.filter(ok))].map((c) => '.' + c));
}
/** Keep a "hide all" profile's lines so the dashboard can decode its aliases. */
export function saveProfileNames(profile, lines) {
  fs.mkdirSync(NAMES_DIR, { recursive: true, mode: DIR_MODE });
  fs.writeFileSync(path.join(NAMES_DIR, `${encodeURIComponent(profile)}.json`), JSON.stringify(lines), { mode: FILE_MODE });
}
/** `mask` plus the names of every "hide all" profile seen so far (for decoding on the dashboard). */
export function decodeMask(mask) {
  let extra = [];
  try { for (const f of fs.readdirSync(NAMES_DIR)) extra = extra.concat(JSON.parse(fs.readFileSync(path.join(NAMES_DIR, f), 'utf8'))); } catch {}
  return extra.length ? { ...mask, hide: [...(mask.hide ?? []), ...extra] } : mask;
}
/** SQL listing the databases the login can open (one row each, column `name`). */
export const DATABASES_SQL = 'SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 AND HAS_DBACCESS(name) = 1';
/** SQL returning every table and column name of `dbs` (all of them) in one row (t, c: '|'-joined). */
export function schemaNamesSql(dbs) {
  const q = (d) => `[${d.replace(/]/g, ']]')}]`;
  const from = (view, col) => (dbs.length ? dbs.map((d) => `SELECT ${col} n FROM ${q(d)}.INFORMATION_SCHEMA.${view}`) : [`SELECT ${col} n FROM INFORMATION_SCHEMA.${view}`]).join(' UNION ');
  return `SELECT (SELECT STRING_AGG(CAST(n AS nvarchar(max)), '|') FROM (${from('TABLES', 'TABLE_NAME')}) x) AS t,
 (SELECT STRING_AGG(CAST(n AS nvarchar(max)), '|') FROM (${from('COLUMNS', 'COLUMN_NAME')}) x) AS c`;
}
