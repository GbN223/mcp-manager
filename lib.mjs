import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

export const ROOT = path.dirname(fileURLToPath(import.meta.url));
// User data lives outside the code folder so git pull / plugin updates never touch it.
export const DATA_DIR = process.env.MCP_MANAGER_HOME || path.join(os.homedir(), '.mcp-manager');
export const CONFIG_PATH = path.join(DATA_DIR, 'config.json');
export const LOG_DIR = path.join(DATA_DIR, 'logs');
export const SECRET_RE = /(PASS|PWD|SECRET|TOKEN|KEY|AUTH|CREDENTIAL|CONN)/i;
// Owner-only permissions on POSIX for config (passwords), logs and the dashboard token; Windows uses the profile ACL.
export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;
// Names that would reach Object.prototype when used as object keys.
export const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const DEFAULT_CONFIG = {
  dashboardPort: 4500,
  logMaxChars: 200000,
  servers: {},
  sql: { server: 'sqlserver', active: '', profiles: {} },
  mask: {
    enabled: true,
    columns: ['phone', 'mobile', 'sdt', 'email', 'cmnd', 'cccd', 'password', 'address'],
    patterns: [
      { name: 'email', regex: '[\\w.+-]+@[\\w-]+\\.[\\w.]+', replace: '***@***' },
      { name: 'phone-vn', regex: '(?<!\\d)(\\+?84|0)\\d{9,10}(?!\\d)', replace: '0*********' },
    ],
  },
};

export function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return structuredClone(DEFAULT_CONFIG);
  const c = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
  return { ...structuredClone(DEFAULT_CONFIG), ...c, sql: { ...DEFAULT_CONFIG.sql, ...c.sql }, mask: { ...DEFAULT_CONFIG.mask, ...c.mask } };
}

export function saveConfig(c) {
  fs.mkdirSync(DATA_DIR, { recursive: true, mode: DIR_MODE });
  const tmp = CONFIG_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2), { mode: FILE_MODE });
  fs.chmodSync(tmp, FILE_MODE); // mode is ignored when tmp already existed
  fs.renameSync(tmp, CONFIG_PATH);
}

/** Effective spawn spec for a server, applying the active SQL profile. */
export function serverSpec(c, name, active = c.sql.active) {
  const s = c.servers[name];
  if (!s) throw new Error(`server "${name}" not in ${CONFIG_PATH}`);
  let env = { ...(s.env || {}) };
  if (name === c.sql.server && active && c.sql.profiles[active]) env = { ...env, ...c.sql.profiles[active] };
  return { ...s, env };
}

// ---------- masking ----------
/** Throws when mask rules are malformed; a bad rule must not be saved, because every proxy compiles it. */
export function validateMask(mask) {
  if (typeof mask?.enabled !== 'boolean') throw new Error('mask.enabled must be true or false');
  if (!Array.isArray(mask.columns) || !mask.columns.every((x) => typeof x === 'string' && x.trim())) throw new Error('mask.columns must be a list of names');
  if (!Array.isArray(mask.patterns)) throw new Error('mask.patterns must be a list');
  for (const p of mask.patterns) {
    if (typeof p?.regex !== 'string' || !p.regex || typeof p.replace !== 'string') throw new Error(`pattern "${p?.name ?? ''}" needs "name | regex | replacement"`);
    new RegExp(p.regex, 'g');
  }
}
function compile(mask) {
  const cols = mask.columns.map((x) => x.toLowerCase());
  const pats = mask.patterns.map((p) => ({ re: new RegExp(p.regex, 'g'), replace: p.replace }));
  return { cols, pats };
}
const isCol = (name, m) => { const n = String(name).trim().toLowerCase(); return !!n && m.cols.some((c) => n.includes(c)); };

/** Splits one table row on `delim`, keeping each cell's raw text; quotes protect delimiters (CSV). */
function splitRow(line, delim) {
  const cells = [];
  let cur = '';
  let quoted = false;
  for (const ch of line) {
    if (ch === '"' && delim !== '|') quoted = !quoted;
    if (ch === delim && !quoted) { cells.push(cur); cur = ''; } else cur += ch;
  }
  cells.push(cur);
  return cells;
}
const unquote = (s) => s.trim().replace(/^"(.*)"$/, '$1');
const MD_SEP = /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/;

/** Masks cells of markdown / CSV / TSV tables whose header names a masked column. */
function maskTables(text, m) {
  if (!m.cols.length) return text;
  const lines = text.split('\n');
  const maskRow = (line, delim, hit) => splitRow(line, delim).map((cell, i) => (hit.has(i) && cell.trim() ? cell.replace(/\S.*\S|\S/, '***') : cell)).join(delim);
  // Markdown: header row, separator row, then rows starting with "|".
  for (let i = 0; i + 1 < lines.length; i++) {
    if (!lines[i].includes('|') || !MD_SEP.test(lines[i + 1])) continue;
    const hit = new Set(splitRow(lines[i], '|').flatMap((h, j) => (isCol(h, m) ? [j] : [])));
    let j = i + 2;
    for (; j < lines.length && lines[j].includes('|'); j++) if (hit.size) lines[j] = maskRow(lines[j], '|', hit);
    i = j - 1;
  }
  // CSV/TSV: the whole text is one table whose first line is the header.
  const rows = lines.filter((l) => l.trim());
  const delim = rows[0]?.includes('\t') ? '\t' : ',';
  const header = rows[0] ? splitRow(rows[0], delim) : [];
  if (header.length > 1 && rows.length > 1 && rows.every((l) => splitRow(l, delim).length === header.length)) {
    const hit = new Set(header.flatMap((h, j) => (isCol(unquote(h), m) ? [j] : [])));
    if (hit.size) {
      let seenHeader = false;
      return lines.map((l) => (!l.trim() || !seenHeader ? ((seenHeader ||= !!l.trim()), l) : maskRow(l, delim, hit))).join('\n');
    }
  }
  return lines.join('\n');
}
function maskString(s, m) {
  // Tool output is often JSON or a table serialized into a string: mask it by structure first.
  const t = s.trim();
  if ((t.startsWith('{') || t.startsWith('[')) && t.length > 1) {
    try {
      const parsed = JSON.parse(t);
      const masked = maskValue(parsed, m);
      if (JSON.stringify(masked) !== JSON.stringify(parsed)) return JSON.stringify(masked, null, 2);
    } catch {}
  }
  s = maskTables(s, m);
  for (const p of m.pats) s = s.replace(p.re, p.replace);
  return s;
}
function maskValue(v, m) {
  if (typeof v === 'string') return maskString(v, m);
  if (Array.isArray(v)) return v.map((x) => maskValue(x, m));
  // fromEntries defines own properties, so a "__proto__" key from server JSON stays data.
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, x != null && typeof x !== 'object' && isCol(k, m) ? '***' : maskValue(x, m)]));
  return v;
}
/**
 * Masks any JSON value (tool results and errors, args, log payloads) into a copy: every nested
 * string, including JSON and tables serialized inside strings. Returns the input when masking is off.
 */
export function maskData(value, mask) {
  if (!mask.enabled || value === undefined) return value;
  return maskValue(value, compile(mask));
}

// ---------- logging ----------
export function logFile(d = new Date()) {
  return path.join(LOG_DIR, `${d.toISOString().slice(0, 10)}.jsonl`);
}
const LOG_FIELDS = ['args', 'result', 'error', 'raw', 'tool', 'line'];
export function writeLog(rec, maxChars) {
  fs.mkdirSync(LOG_DIR, { recursive: true, mode: DIR_MODE });
  let line = JSON.stringify(rec);
  if (line.length > maxChars) {
    // Every field a server or client controls is cut, so one record stays near maxChars.
    const each = Math.floor(maxChars / (LOG_FIELDS.length + 1));
    for (const k of LOG_FIELDS) if (rec[k] !== undefined) rec[k] = String(typeof rec[k] === 'string' ? rec[k] : JSON.stringify(rec[k])).slice(0, each) + ' …[truncated]';
    line = JSON.stringify(rec);
  }
  fs.appendFileSync(logFile(), line + '\n', { mode: FILE_MODE });
}

export function redactEnv(env = {}) {
  const o = {};
  for (const [k, v] of Object.entries(env)) o[k] = SECRET_RE.test(k) && v ? '***' : v;
  return o;
}
