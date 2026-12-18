// The one masking engine. Callers: the proxy (everything any server sends towards the AI, and the
// call log) and the built-in SQL server (result rows before formatting, so columns are exact).
// A masked value becomes a keyed, deterministic token (EMAIL_1a2b3c4d5e): equal input gives an equal
// token, so the agent can still compare, join and group on it; the HMAC key stays in the vault.
// - column rules: a result column, JSON key or table header picks a kind (built-in rules, then the
//   configured `columns` words as `pii`); keys, flags, metadata and configured `keep` words are left alone;
// - value scan: emails, AU/VN phone numbers and Luhn-valid card numbers inside every other string;
// - configured `patterns` (regex -> replacement) last.
// Tokens and [REDACTED] are never masked again, so a value masked by the SQL server and then by the
// proxy keeps its token. Limits: an alias the rules do not know, or an unnamed expression, only gets
// the value scan, which does not detect names or addresses.
import crypto from 'node:crypto';
import { readSecrets, setSecret } from './vault.mjs';

const PREFIX = { email: 'EMAIL', phone: 'PHONE', name: 'NAME', address: 'ADDR', dob: 'DOB', idno: 'IDNO', card: 'CARD', vin: 'VIN', pii: 'PII' };
const REDACTED = '[REDACTED]';
const TOKEN_HEX = 10; // 40 bits: ~0.5% chance of any collision across 100k distinct values
const MASKED = new RegExp(`^(?:(?:${Object.values(PREFIX).join('|')})_[0-9a-f]{${TOKEN_HEX}}|\\[REDACTED\\])$`);

// Checked before the metadata exclusions: a birth date column ends in "Date".
const DOB_RULE = /^dob$|birth_?(date|day)|date_?of_?birth/i;
// Keys, flags and metadata about a sensitive field rather than the field itself.
const ID_COLUMN = /(?:Id|ID)$|_id$|^id$/;
const META_COLUMN = /(type|status|count|date|time|flag|sent|verified|valid|template|enabled|consent|opt_?in|opt_?out|format|source|code|length)$/i;
const FLAG_COLUMN = /^(is|has|Is|Has)(_|[A-Z])/;
const COLUMN_RULES = [
  ['secret', /password|passwd|^pwd$|secret|token|api_?key|private_?key|salt$/i],
  ['email', /e_?mail/i],
  ['phone', /phone|mobile|^tel$|telephone|^fax$|fax_?(no|number)$/i],
  ['card', /card_?(no|num|number)|credit_?card|^pan$|cc_?num/i],
  ['idno', /ssn|tax_?file|^tfn$|^abn$|tax_?id|national_?id|passport|driver_?licen[cs]e|licen[cs]e_?(no|num|number)|medicare|bank_?account|^bsb$|iban|account_?(no|number)/i],
  ['vin', /vin(_?no|_?number)?$/i],
  ['name', /(first|last|middle|full|given|family|preferred|nick|maiden|sur)_?name$|^(customer|contact|owner|driver|person|cardholder|holder|recipient|sender|guardian|beneficiary|insured|patient|employee)_?name$/i],
  ['address', /address|street|addr_?line|^addr\d*$/i],
];

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const CARD_RE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
// AU/VN shapes: +61/+84 international, (0X) area code, or 0X + 8 digits.
const PHONE_RE = /(?<![\w+])(?:\+(?:61|84)[ -]?(?:\(0\)[ -]?)?[1-9](?:[ -]?\d){7,9}|\(0[2-9]\)[ -]?\d{4}[ -]?\d{4}|0[2-9](?:[ -]?\d){8})(?!\w)/g;

function luhnValid(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1 && (d *= 2) > 9) d -= 9;
    sum += d;
  }
  return sum % 10 === 0;
}

function normalize(kind, raw) {
  switch (kind) {
    case 'email': return raw.trim().toLowerCase();
    case 'phone': {
      const digits = raw.replace(/\D/g, '');
      return /^(61|84)\d{9,10}$/.test(digits) ? `0${digits.slice(2)}` : digits; // +61 412 ... and 0412 ... are one number
    }
    case 'card':
    case 'idno': return raw.replace(/[^0-9A-Za-z]/g, '').toUpperCase();
    case 'vin': return raw.trim().toUpperCase();
    default: return raw.normalize('NFC').trim().replace(/\s+/g, ' ').toLowerCase();
  }
}

function stringify(value, kind) {
  if (value instanceof Date) return kind === 'dob' ? value.toISOString().slice(0, 10) : value.toISOString();
  if (Buffer.isBuffer(value)) return value.toString('hex');
  return String(value);
}

const words = (list) => (list || []).map((w) => w.trim().toLowerCase()).filter(Boolean);

// ---------- tables inside text ----------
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

export class Masker {
  /** @param {{ key: string|Buffer, columns?: string[], keep?: string[], patterns?: {regex: string, replace: string}[] }} o */
  constructor({ key, columns, keep, patterns }) {
    this.key = Buffer.isBuffer(key) ? key : Buffer.from(key, 'utf8');
    this.columns = words(columns);
    this.keep = words(keep);
    this.patterns = (patterns || []).map((p) => ({ re: new RegExp(p.regex, 'g'), replace: p.replace }));
    this.kinds = new Map();
  }

  /** Kind a column is masked as, or null (value scan only; nothing at all for kept and ID columns). */
  classify(column) {
    let kind = this.kinds.get(column);
    if (kind === undefined) this.kinds.set(column, (kind = this.#kindOf(String(column).trim())));
    return kind;
  }

  #kindOf(column) {
    const lower = column.toLowerCase();
    if (!column || this.keep.some((w) => lower.includes(w))) return null;
    if (DOB_RULE.test(column)) return 'dob';
    if (ID_COLUMN.test(column) || META_COLUMN.test(column) || FLAG_COLUMN.test(column)) return null;
    for (const [kind, rule] of COLUMN_RULES) if (rule.test(column)) return kind;
    return this.columns.some((w) => lower.includes(w)) ? 'pii' : null;
  }

  /** Columns whose values are never scanned: configured keep words and keys. */
  #noScan(column) {
    const c = String(column).trim();
    return ID_COLUMN.test(c) || this.keep.some((w) => c.toLowerCase().includes(w));
  }

  token(kind, raw) {
    const digest = crypto.createHmac('sha256', this.key).update(`${kind}\0${normalize(kind, raw)}`).digest('hex');
    return `${PREFIX[kind]}_${digest.slice(0, TOKEN_HEX)}`;
  }

  /** Replace emails, phone numbers and card numbers inside free text, then apply the configured patterns. */
  maskText(text, hits) {
    const hit = (s) => { if (hits) hits.count++; return s; };
    let out = text
      .replace(EMAIL_RE, (m) => hit(this.token('email', m)))
      .replace(CARD_RE, (m) => { const d = m.replace(/\D/g, ''); return luhnValid(d) ? hit(this.token('card', d)) : m; })
      .replace(PHONE_RE, (m) => hit(this.token('phone', m)));
    for (const p of this.patterns) out = out.replace(p.re, p.replace);
    return out;
  }

  /** One value of a column of `kind`; blank strings, booleans and existing tokens say nothing personal. */
  #maskKind(value, kind) {
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') return value;
    if (Array.isArray(value)) return value.map((v) => this.#maskKind(v, kind));
    if (typeof value === 'string' && MASKED.test(value)) return value;
    if (kind === 'secret') return REDACTED;
    return this.token(kind, stringify(value, kind));
  }

  /**
   * Result rows from a database: the first row's columns pick the plan.
   * @returns {{ rows: object[], report: { columns: Record<string, string>, valueHits: number } }}
   */
  maskRows(rows) {
    const report = { columns: {}, valueHits: 0 };
    if (!rows.length) return { rows, report };
    const hits = { count: 0 };
    const plan = Object.keys(rows[0]).map((column) => {
      const kind = this.classify(column);
      if (kind) report.columns[column] = kind;
      return { column, kind, scan: !this.#noScan(column) };
    });
    const masked = rows.map((row) => {
      const out = {};
      for (const { column, kind, scan } of plan) {
        const v = row[column];
        if (kind) out[column] = this.#maskKind(v, kind);
        else if (scan && typeof v === 'string') out[column] = this.maskText(v, hits);
        else if (scan && Array.isArray(v)) out[column] = v.map((x) => (typeof x === 'string' ? this.maskText(x, hits) : x));
        else out[column] = v;
      }
      return out;
    });
    report.valueHits = hits.count;
    return { rows: masked, report };
  }

  /** Cells of markdown / CSV / TSV tables under a sensitive header. */
  #maskTables(text) {
    const lines = text.split('\n');
    const maskRow = (line, delim, kinds) => splitRow(line, delim).map((cell, i) => {
      const kind = kinds.get(i);
      const raw = delim === '|' ? cell.trim() : unquote(cell);
      return kind && raw ? cell.replace(raw, () => this.#maskKind(raw, kind)) : cell; // keeps padding and CSV quotes
    }).join(delim);
    const kindsOf = (header, clean) => new Map(header.flatMap((h, j) => { const k = this.classify(clean(h)); return k ? [[j, k]] : []; }));
    for (let i = 0; i + 1 < lines.length; i++) {
      if (!lines[i].includes('|') || !MD_SEP.test(lines[i + 1])) continue;
      const kinds = kindsOf(splitRow(lines[i], '|'), (h) => h.trim());
      let j = i + 2;
      for (; j < lines.length && lines[j].includes('|'); j++) if (kinds.size) lines[j] = maskRow(lines[j], '|', kinds);
      i = j - 1;
    }
    // CSV/TSV: the whole text is one table whose first line is the header.
    const rows = lines.filter((l) => l.trim());
    const delim = rows[0]?.includes('\t') ? '\t' : ',';
    const header = rows[0] ? splitRow(rows[0], delim) : [];
    if (header.length > 1 && rows.length > 1 && rows.every((l) => splitRow(l, delim).length === header.length)) {
      const kinds = kindsOf(header, unquote);
      if (kinds.size) {
        let seenHeader = false;
        return lines.map((l) => (!l.trim() || !seenHeader ? ((seenHeader ||= !!l.trim()), l) : maskRow(l, delim, kinds))).join('\n');
      }
    }
    return lines.join('\n');
  }

  #maskString(s) {
    // Tool output is often JSON or a table serialized into a string: mask it by structure first.
    const t = s.trim();
    if ((t.startsWith('{') || t.startsWith('[')) && t.length > 1) {
      try {
        const parsed = JSON.parse(t);
        const masked = this.maskData(parsed);
        if (JSON.stringify(masked) !== JSON.stringify(parsed)) return JSON.stringify(masked, null, 2);
      } catch {}
    }
    return this.maskText(this.#maskTables(s));
  }

  /** Any JSON value into a masked copy: keys pick kinds, every nested string is scanned. */
  maskData(v) {
    if (typeof v === 'string') return this.#maskString(v);
    if (Array.isArray(v)) return v.map((x) => this.maskData(x));
    if (!v || typeof v !== 'object') return v;
    // fromEntries defines own properties, so a "__proto__" key from server JSON stays data.
    return Object.fromEntries(Object.entries(v).map(([k, x]) => {
      const kind = this.classify(k);
      if (kind && (x === null || typeof x !== 'object' || (Array.isArray(x) && x.every((e) => e === null || typeof e !== 'object')))) return [k, this.#maskKind(x, kind)];
      if (!kind && this.#noScan(k) && (x === null || typeof x !== 'object')) return [k, x];
      return [k, this.maskData(x)];
    }));
  }
}

/** One-line summary for the agent, or '' when nothing was masked. */
export function describeReport(report) {
  const columns = Object.entries(report.columns).map(([c, kind]) => `${c}=${kind === 'secret' ? REDACTED : PREFIX[kind]}`);
  if (!columns.length && !report.valueHits) return '';
  const parts = [];
  if (columns.length) parts.push(`columns ${columns.join(', ')}`);
  if (report.valueHits) parts.push(`${report.valueHits} value(s) in free text`);
  return `Masked ${parts.join('; ')}. Equal input gives an equal token; filter on raw values in SQL.`;
}

/** Throws when mask rules are malformed; a bad rule must not be saved, because every proxy compiles it. */
export function validateMask(mask) {
  const wordList = (x) => x === undefined || (Array.isArray(x) && x.every((w) => typeof w === 'string' && w.trim()));
  if (typeof mask?.enabled !== 'boolean') throw new Error('mask.enabled must be true or false');
  if (!wordList(mask.columns)) throw new Error('mask.columns must be a list of words');
  if (!wordList(mask.keep)) throw new Error('mask.keep must be a list of words');
  if (!Array.isArray(mask.patterns)) throw new Error('mask.patterns must be a list');
  if (!wordList(mask.hide)) throw new Error('mask.hide must be a list of names');
  for (const h of mask.hide ?? []) if (!/^[^.:\s]+(\.[^.:\s]+)?(:[a-z]+)?$|^\.[^.:\s]+(:[a-z]+)?$/u.test(h.trim())) throw new Error(`hidden name "${h}": use Table, Table.Column, .Column, optionally :hint`);
  for (const p of mask.patterns) {
    if (typeof p?.regex !== 'string' || !p.regex || typeof p.replace !== 'string') throw new Error(`pattern "${p?.name ?? ''}" needs "name | regex | replacement"`);
    new RegExp(p.regex, 'g');
  }
}

/** Vault id of the masking HMAC key; internal, not referenced by any env. */
export const MASK_KEY_ID = 'mask/hmac-key';
let hmacKey;
/**
 * HMAC key from the vault, created on first use so tokens stay stable across sessions and servers.
 * Without a usable vault the process masks with a random key: tokens are not stable then, but
 * nothing leaves unmasked.
 */
export function maskKey() {
  if (hmacKey) return hmacKey;
  try {
    hmacKey = readSecrets([MASK_KEY_ID])[MASK_KEY_ID];
    if (!hmacKey) setSecret(MASK_KEY_ID, (hmacKey = crypto.randomBytes(32).toString('hex')));
  } catch (e) {
    hmacKey = crypto.randomBytes(32).toString('hex');
    process.stderr.write(`[mask] vault unavailable, tokens are not stable across sessions: ${e.message}\n`);
  }
  return hmacKey;
}

let cached = { json: null, masker: null };
/** Masker for a mask config (cached per config), or null when masking is off. */
export function maskerFor(mask) {
  if (!mask?.enabled) return null;
  const json = JSON.stringify(mask);
  if (cached.json !== json) cached = { json, masker: new Masker({ key: maskKey(), columns: mask.columns, keep: mask.keep, patterns: mask.patterns }) };
  return cached.masker;
}

/**
 * Masks any JSON value (tool results and errors, args, log payloads) into a copy: every nested
 * string, including JSON and tables serialized inside strings. Returns the input when masking is off.
 */
export function maskData(value, mask) {
  const m = value === undefined ? null : maskerFor(mask);
  return m ? m.maskData(value) : value;
}
