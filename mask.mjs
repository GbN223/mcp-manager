// The one masking engine. Callers: the proxy (everything any server sends towards the AI, and the
// call log) and the built-in SQL server (result rows before formatting, so columns are exact).
// A masked value becomes a keyed, deterministic token (EMAIL_1a2b3c4d5e6f7a8b): equal input gives an equal
// token, so the agent can still compare, join and group on it; the HMAC key stays in the vault. `tokens` can
// narrow that: `session` derives a new key per MCP connection, `redact` leaves only [EMAIL_REDACTED].
// Masked data is pseudonymised, not de-identified, in every mode (docs/REFERENCE.md).
// - column rules: a result column, JSON key or table header picks a kind (built-in rules, then the
//   configured `columns` words as `pii`); only configured `keep` words are left alone entirely;
// - value scan: emails, AU/VN phone numbers, Luhn-valid card numbers, Vietnamese identifiers and full names
//   (mask-vn.mjs) inside every other value, keys, flags and metadata included: whoever writes the SQL picks the
//   column name (`SELECT Email AS xId`);
// - configured `patterns` (regex -> replacement) last.
// Column rules cover the personal data of Vietnam's Decree 356/2025 in English and Vietnamese names; the SQL text
// of a call gives its aliases the kind of the columns behind them (mask-sql.mjs).
// Tokens and [REDACTED] are never masked again, so a value masked by the SQL server and then by the
// proxy keeps its token. Limits: an alias neither can trace, or a stored procedure's own column names, only gets
// the value scan, which misses most names and addresses. With `strict` on, such a column becomes a PII
// token, and one named like a key, flag or metadata shows only values that say nothing by themselves.
import crypto from 'node:crypto';
import { aliasKinds } from './mask-sql.mjs';
import { BIRTH_WORDS, IDENTIFIER_RULES, TEXT_PATTERNS, WORD_RULES, columnWords } from './mask-vn.mjs';
import { rememberToken, resetSeenTokens } from './token-store.mjs';
import { onVaultChange, readSecrets, setSecret } from './vault.mjs';

const PREFIX = { email: 'EMAIL', phone: 'PHONE', name: 'NAME', address: 'ADDR', dob: 'DOB', idno: 'IDNO', card: 'CARD', vin: 'VIN', bank: 'BANK', plate: 'PLATE', account: 'ACCT', sensitive: 'SENS', pii: 'PII' };
const REDACTED = '[REDACTED]';
const TOKEN_HEX = 16; // 64 bits per token; the MASKED pattern below also accepts old 10-hex tokens
const MASKED = new RegExp(`^(?:(?:${Object.values(PREFIX).join('|')})_(?:[0-9a-f]{10}|[0-9a-f]{${TOKEN_HEX}})|\\[(?:(?:${Object.values(PREFIX).join('|')})_)?REDACTED\\])$`);
export const TOKEN_MODES = ['stable', 'session', 'redact'];
// Parsing huge JSON payloads just to re-serialize them doubles memory use; bigger strings get the
// text and table scanners instead.
const MAX_JSON_PARSE = 2_000_000;
const MAX_PATTERN_LEN = 200;

/**
 * Reject regexes whose backtracking can stall a proxy: backreferences, overly long patterns and a
 * quantifier on a group that already contains a quantifier (e.g. `(a+)+`, `(?:a|aa){2,}` needs more,
 * but nested quantifiers cover the classic ReDoS shapes). Syntax itself is checked by RegExp first.
 */
export function assertSafeRegex(source) {
  if (typeof source !== 'string' || !source) throw new Error('mask pattern regex must be a non-empty string');
  if (source.length > MAX_PATTERN_LEN) throw new Error(`mask pattern regex is too long (max ${MAX_PATTERN_LEN} characters)`);
  if (/\\[1-9]/.test(source) || /\\k</.test(source)) throw new Error('mask pattern regex must not use backreferences');
  const unsafe = (why) => { throw new Error(`unsafe mask pattern regex (${why}): ${source}`); };
  const stack = [{ quantified: false }];
  let prev = null;
  let lastWasQuant = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === '\\') { i++; prev = { kind: 'atom', quantified: false }; lastWasQuant = false; continue; }
    if (ch === '[') {
      i++;
      if (source[i] === '^') i++;
      if (source[i] === ']') i++;
      for (; i < source.length && source[i] !== ']'; i++) if (source[i] === '\\') i++;
      prev = { kind: 'atom', quantified: false };
      lastWasQuant = false;
      continue;
    }
    if (ch === '(') {
      if (source[i + 1] === '?') {
        if (source[i + 2] === '<' && source[i + 3] !== '=' && source[i + 3] !== '!') {
          const end = source.indexOf('>', i + 3);
          if (end === -1) unsafe('unclosed group name');
          i = end;
        } else if (source[i + 2] === ':' || source[i + 2] === '=' || source[i + 2] === '!') i += 2;
        else if (source[i + 2] === '<' && (source[i + 3] === '=' || source[i + 3] === '!')) i += 3;
      }
      stack.push({ quantified: false });
      prev = null;
      lastWasQuant = false;
      continue;
    }
    if (ch === ')') {
      if (stack.length === 1) unsafe('unbalanced parenthesis');
      const group = stack.pop();
      prev = { kind: 'group', quantified: false, hasQuant: group.quantified };
      lastWasQuant = false;
      continue;
    }
    if (ch === '|') { prev = null; lastWasQuant = false; continue; }
    const braced = ch === '{' ? /^\{\d+(?:,\d*)?\}/.exec(source.slice(i)) : null;
    if (ch === '*' || ch === '+' || ch === '?' || braced) {
      if (ch === '?' && lastWasQuant) { lastWasQuant = false; continue; } // lazy quantifier modifier
      if (!prev) unsafe('quantifier without an atom');
      if (prev.quantified) unsafe('nested quantifier');
      if (prev.kind === 'group' && prev.hasQuant) unsafe('nested quantifier');
      if (braced) i += braced[0].length - 1;
      prev.quantified = true;
      stack[stack.length - 1].quantified = true;
      lastWasQuant = true;
      continue;
    }
    prev = { kind: 'atom', quantified: false };
    lastWasQuant = false;
  }
  if (stack.length > 1) unsafe('unclosed parenthesis');
}

// Checked before the metadata exclusions: a birth date column ends in "Date".
const DOB_RULE = /^dob$|birth_?(date|day)|date_?of_?birth/i;
// Likewise a secret that ends in "Code" (PasswordResetCode); PasswordFormat and TokenType stay metadata.
const SECRET_CODE_RULE = /(password|passwd|secret|token|otp)\w*code$/i;
// Keys, flags and metadata about a sensitive field rather than the field itself.
const ID_COLUMN = /(?:Id|ID)$|_id$|^id$/;
// `(?<!ac)`: a `BankAccount` is not a count.
const META_COLUMN = /(type|status|(?<!ac)count|date|time|flag|sent|verified|valid|template|enabled|consent|opt_?in|opt_?out|format|source|code|length)$/i;
const FLAG_COLUMN = /^(is|has|Is|Has)(_|[A-Z])/;
const isMeta = (c) => ID_COLUMN.test(c) || META_COLUMN.test(c) || FLAG_COLUMN.test(c);

/** Column names the dashboard shows for each built-in kind (a test keeps them true to the rules). */
export const COLUMN_EXAMPLES = {
  email: ['Email', 'CustEmail', 'ThuDienTu'],
  phone: ['Phone', 'Mobile', 'MobNo', 'SDT', 'SoDienThoai'],
  name: ['CustomerName', 'CustName', 'FirstName', 'HoTen', 'TenKhachHang'],
  address: ['Address', 'Suburb', 'Postcode', 'DiaChi'],
  dob: ['DOB', 'DateOfBirth', 'NgaySinh'],
  idno: ['TFN', 'ABN', 'Medicare_ID', 'Passport', 'CCCD', 'MaSoThue'],
  bank: ['BankAccount', 'SoTK', 'STK'],
  card: ['CardNumber', 'CreditCard', 'SoThe'],
  plate: ['Rego', 'LicensePlate', 'BienSoXe'],
  vin: ['VIN', 'SoKhung'],
  account: ['UserName', 'TenDangNhap'],
  sensitive: ['Salary', 'Religion', 'Latitude', 'NhomMau'],
  pii: ['Gender', 'MaritalStatus', 'GioiTinh'],
  secret: ['Password', 'ApiKey', 'Token'],
};

/** Plan of a key/flag/metadata column in strict mode: its name is no proof, so each value has to be harmless. */
const GUARDED = 'guarded';
const MAX_HARMLESS_INT = 1e8; // from 9 digits on a number can be a phone, card or national ID
const HARMLESS_TEXT = new RegExp(`^(?:${[
  '[^\\p{L}\\p{N}]*', // punctuation only
  '-?\\d{1,8}',
  '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',
  '\\d{4}-\\d\\d-\\d\\d(?:[T ]\\d\\d:\\d\\d(?::\\d\\d(?:\\.\\d{1,9})?)?(?: ?(?:Z|[+-]\\d\\d:?\\d\\d))?)?',
  'y|n|yes|no|true|false|on|off|null|none|unknown|other|ok|error|success|failed|new|open|closed|draft|pending|processing',
  'active|inactive|enabled|disabled|approved|rejected|completed?|cancell?ed|deleted|archived|expired|sent|delivered|paid|unpaid',
  'valid|invalid|verified|unverified|mobile|home|work|business|email|sms|phone|fax',
].join('|')})$`, 'iu');
function harmless(v) {
  if (v === null || v === undefined || typeof v === 'boolean' || v instanceof Date) return true;
  if (typeof v === 'number') return Number.isInteger(v) && Math.abs(v) < MAX_HARMLESS_INT;
  if (Array.isArray(v)) return v.every(harmless);
  return typeof v === 'string' && HARMLESS_TEXT.test(v.trim());
}
const COLUMN_RULES = [
  ['secret', /password|passwd|^pwd$|secret|token|api_?key|private_?key|salt$/i],
  // Settings about mail and devices are left alone; subjects, bodies and domains can name a person and are not.
  ['email', /e_?mail(?!_?(?:(?:enable|confirmed|notification|preference|frequency|priority)s?|template(?:_?(?:id|url|name))?)$)/i],
  ['phone', /(?<!micro|head|ear)phone(?!_?(?:model|brand)$)|mobile(?!_?(?:platform|os|app_?version)$)|^tel$|^fax$|fax_?(no|number)$/i],
  ['card', /card_?(no|num|number)|credit_?card|^pan$|cc_?num/i],
  ['idno', /tax_?file|^tfn$|^abn$|tax_?id|national_?id|passport|driver_?licen[cs]e|licen[cs]e_?(no|num|number)|medicare|bank_?account|^bsb$|iban|account_?(no|number)/i],
  ['vin', /vin(_?no|_?number)?$/i],
  ['name', /(first|last|middle|full|given|family|preferred|nick|maiden|sur)_?name$|^(customer|contact|owner|driver|person|cardholder|holder|recipient|sender|guardian|beneficiary|insured|patient|employee)_?name$/i],
  ['address', /address|street|addr_?line|^addr\d*$/i],
];

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const CARD_RE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;
// AU/VN shapes: +61/+84 international, (0X) area code, VN landlines (02X + 8 digits), dotted, or 0X + 8 digits.
const PHONE_RE = /(?<![\w+])(?:\+(?:61|84)[ .-]?(?:\(0\)[ .-]?)?[1-9](?:[ .-]?\d){7,9}|\(0[2-9]\d?\)[ .-]?\d{3,4}[ .-]?\d{4}|02\d(?:[ .-]?\d){8}|0[2-9]\d{1,2}\.\d{3}\.\d{3,4}|0[2-9](?:[ -]?\d){8})(?!\w)/g;

// String keys of many APIs are long digit runs, one in ten of them Luhn-valid by chance, and a masked key is
// useless: there (and for plain numbers) only the length and first digit of real cards count.
const cardLike = (digits) => /^[3-6]\d{13,15}$/.test(digits) && luhnValid(digits);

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
    case 'bank':
    case 'plate': // 51F-123.45 and 51F12345 are one plate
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
  /** @param {{ key: string|Buffer, columns?: string[], keep?: string[], unmask?: string[], patterns?: {regex: string, replace: string}[], strict?: boolean, tokens?: 'stable'|'session'|'redact' }} o */
  constructor(o) {
    const { key, columns, keep, unmask, patterns, strict, tokens = 'stable', remember } = o;
    this.tokens = tokens;
    this.remember = remember; // (masked, raw): keeps the way back, when asked to
    this.options = o;
    this.aliases = null; // output name of a SQL text -> kind, see forSql
    this.key = Buffer.isBuffer(key) ? key : Buffer.from(key, 'utf8');
    this.columns = words(columns);
    this.keep = words(keep);
    this.unmask = new Set(words(unmask)); // whole column names the owner unticked: values still scanned
    this.strict = strict === true;
    this.patterns = (patterns || []).map((p) => {
      const re = new RegExp(p.regex, 'g');
      assertSafeRegex(p.regex);
      return { re, replace: p.replace };
    });
    this.kinds = new Map();
  }

  /** This masker for the results of `sql`: the names it gives to personal-data columns are masked like them. */
  forSql(sql) {
    const aliases = aliasKinds(sql, (column) => this.classify(column));
    if (!aliases.size) return this;
    const masker = new Masker(this.options);
    masker.aliases = aliases;
    return masker;
  }

  /** Kind a column is masked as, or null (value scan only; nothing at all for kept columns). */
  classify(column) {
    let kind = this.kinds.get(column);
    if (kind === undefined) this.kinds.set(column, (kind = this.#kindOf(String(column).trim())));
    return kind;
  }

  #kindOf(column) {
    const lower = column.toLowerCase();
    if (this.keep.some((w) => lower.includes(w))) return null;
    const alias = this.aliases?.get(lower);
    if (alias) return alias;
    if (!column) return null;
    const kind = this.#ruleKind(column, lower);
    // A secret stays redacted whatever was unticked.
    return kind !== 'secret' && this.unmask.has(lower) ? null : kind;
  }

  #ruleKind(column, lower) {
    const words = columnWords(column);
    if (DOB_RULE.test(column) || BIRTH_WORDS.test(words)) return 'dob';
    if (SECRET_CODE_RULE.test(column)) return 'secret';
    const identifier = IDENTIFIER_RULES.find(([, rule]) => rule.test(words));
    if (identifier) return identifier[0];
    // A configured word that is the whole name also covers a key or metadata column (TaxCode).
    if (isMeta(column)) return this.columns.includes(lower) ? 'pii' : null;
    for (const [kind, rule] of COLUMN_RULES) if (rule.test(column)) return kind;
    for (const [kind, rule] of WORD_RULES) if (rule.test(words)) return kind;
    return this.columns.some((w) => lower.includes(w)) ? 'pii' : null;
  }

  /** What happens to a result column of this name: a kind, `'guarded'` (strict: plain values only) or null. */
  columnPlan(column) {
    return this.#plan(String(column));
  }

  /** The owner's `keep` words: the only columns whose values are not looked at. */
  #kept(column) {
    const c = String(column).trim().toLowerCase();
    return this.keep.some((w) => c.includes(w));
  }

  /** `classify` for a table column, where strict mode covers the names no rule knows (or that are missing). */
  #plan(column) {
    const kind = this.classify(column);
    if (kind || !this.strict || this.#kept(column) || this.unmask.has(String(column).trim().toLowerCase())) return kind;
    return isMeta(String(column).trim()) ? GUARDED : 'pii';
  }

  token(kind, raw) {
    // One word with the kind, so a hidden column of the same name does not rename it.
    if (this.tokens === 'redact') return `[${PREFIX[kind]}_REDACTED]`;
    const digest = crypto.createHmac('sha256', this.key).update(`${kind}\0${normalize(kind, raw)}`).digest('hex');
    const masked = `${PREFIX[kind]}_${digest.slice(0, TOKEN_HEX)}`;
    this.remember?.(masked, raw);
    return masked;
  }

  /** Replace emails, card and phone numbers, Vietnamese identifiers and names inside free text (`id`: a key's value), then apply the configured patterns. */
  maskText(text, hits, id = false) {
    const isCard = id ? cardLike : luhnValid;
    const hit = (s) => { if (hits) hits.count++; return s; };
    let out = text.replace(EMAIL_RE, (m) => hit(this.token('email', m)));
    // Before cards: a labelled account number or a health insurance number can be Luhn-valid by chance.
    for (const [kind, pattern] of TEXT_PATTERNS) out = out.replace(pattern, (m) => hit(this.token(kind, m)));
    out = out
      .replace(CARD_RE, (m) => { const d = m.replace(/\D/g, ''); return isCard(d) ? hit(this.token('card', d)) : m; })
      .replace(PHONE_RE, (m) => hit(this.token('phone', m)));
    for (const p of this.patterns) out = out.replace(p.re, p.replace);
    return out;
  }

  /** A number no column rule covers: a card number stored or cast as one. */
  #maskNumber(n, hits) {
    if (!(n >= 3e13) || !cardLike(String(n))) return n;
    if (hits) hits.count++;
    return this.token('card', String(n));
  }

  /** One value of a column of `kind`; blank strings, booleans and existing tokens say nothing personal. */
  #maskKind(value, kind) {
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') return value;
    if (kind === GUARDED) return harmless(value) ? value : this.#maskKind(value, 'pii');
    if (Array.isArray(value)) return value.map((v) => this.#maskKind(v, kind));
    if (typeof value === 'object' && !(value instanceof Date) && !Buffer.isBuffer(value)) return this.maskData(value, kind);
    if (typeof value === 'string' && MASKED.test(value)) return value;
    if (kind === 'secret') return REDACTED;
    return this.token(kind, stringify(value, kind));
  }

  /**
   * Result rows from a database: every column seen in any row picks the plan (covers sparse rows and
   * `SELECT` aliases/expressions). In strict mode unknown columns become PII tokens instead of only
   * being scanned for emails, phones and card numbers.
   * @returns {{ rows: object[], report: { columns: Record<string, string>, valueHits: number, unknown?: string[] } }}
   */
  maskRows(rows) {
    const report = { columns: {}, valueHits: 0 };
    if (!rows.length) return { rows, report };
    const hits = { count: 0 };
    const columns = [];
    const seen = new Set();
    for (const row of rows) if (row && typeof row === 'object') for (const column of Object.keys(row)) if (!seen.has(column)) { seen.add(column); columns.push(column); }
    const unknown = [];
    const plan = columns.map((column) => {
      const kind = this.#plan(column);
      if (kind === 'pii' && !this.classify(column)) unknown.push(column);
      if (kind && kind !== GUARDED) report.columns[column] = kind;
      return { column, kind, scan: !this.#kept(column), id: ID_COLUMN.test(column.trim()) };
    });
    if (unknown.length) report.unknown = unknown;
    const scanValue = (v, id) => (typeof v === 'string' ? this.maskText(v, hits, id) : typeof v === 'number' ? this.#maskNumber(v, hits) : v);
    const masked = rows.map((row) => {
      const out = {};
      for (const { column, kind, scan, id } of plan) {
        if (!Object.hasOwn(row, column)) continue;
        const v = row[column];
        if (kind) {
          out[column] = this.#maskKind(v, kind);
          if (kind === GUARDED && out[column] !== v && !Array.isArray(v)) report.columns[column] = 'pii';
        } else if (!scan) out[column] = v;
        else out[column] = Array.isArray(v) ? v.map((x) => scanValue(x, id)) : scanValue(v, id);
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
    const kindsOf = (header, clean) => new Map(header.flatMap((h, j) => {
      const column = clean(h);
      const k = this.#plan(column);
      return k ? [[j, k]] : [];
    }));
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

  #maskString(s, id) {
    // Tool output is often JSON or a table serialized into a string: mask it by structure first.
    const t = s.trim();
    if ((t.startsWith('{') || t.startsWith('[')) && t.length > 1 && t.length <= MAX_JSON_PARSE) {
      try {
        const parsed = JSON.parse(t);
        const masked = this.maskData(parsed, undefined, false, Array.isArray(parsed));
        if (JSON.stringify(masked) !== JSON.stringify(parsed)) return JSON.stringify(masked, null, 2);
      } catch {}
    }
    return this.maskText(this.#maskTables(s), undefined, id);
  }

  /**
   * Any JSON value into a masked copy: keys pick kinds, every nested string is scanned. A sensitive
   * key passes its kind down through nested objects and arrays, so `{customer_name: {first: ...}}`
   * and arrays of PII values are masked leaf by leaf. `id`: `v` is the value of a key like `customerId`.
   * `rows`: objects in `v` are result rows, whose unknown columns strict mode masks.
   */
  maskData(v, inheritedKind, id = false, rows = false) {
    if (typeof v === 'string') return inheritedKind ? this.#maskKind(v, inheritedKind) : this.#maskString(v, id);
    if (Array.isArray(v)) return inheritedKind ? v.map((x) => this.#maskKind(x, inheritedKind)) : v.map((x) => this.maskData(x, undefined, id, rows));
    if (v === null || v === undefined) return v;
    if (typeof v !== 'object') return inheritedKind ? this.#maskKind(v, inheritedKind) : typeof v === 'number' ? this.#maskNumber(v) : v;
    if (v instanceof Date || Buffer.isBuffer(v)) return inheritedKind ? this.#maskKind(v, inheritedKind) : v;
    // fromEntries defines own properties, so a "__proto__" key from server JSON stays data.
    // `recordsets: [{ columns, rows }]`: a wrapper of rows is not a row itself.
    const record = rows && !Array.isArray(v.rows);
    return Object.fromEntries(Object.entries(v).map(([k, x]) => {
      const kind = inheritedKind ?? (record ? this.#plan(k) : this.classify(k));
      if (kind) {
        if (x === null || x === undefined || typeof x !== 'object' || x instanceof Date || Buffer.isBuffer(x) || (Array.isArray(x) && x.every((e) => e === null || typeof e !== 'object'))) return [k, this.#maskKind(x, kind)];
        return [k, this.maskData(x, kind)];
      }
      if (this.#kept(k) && (x === null || typeof x !== 'object')) return [k, x];
      return [k, this.maskData(x, undefined, ID_COLUMN.test(k.trim()), Array.isArray(x) && ROWS_KEY.test(k))];
    }));
  }
}

// Arrays under these keys hold result rows, so strict mode covers their columns in JSON too.
const ROWS_KEY = /^(rows|records|recordsets?|data)$/i;

/** One-line summary for the agent, or '' when nothing was masked. */
export function describeReport(report, tokens = 'stable') {
  const columns = Object.entries(report.columns).map(([c, kind]) => `${c || '(unnamed)'}=${kind === 'secret' ? REDACTED : PREFIX[kind]}`);
  if (!columns.length && !report.valueHits) return '';
  const parts = [];
  if (columns.length) parts.push(`columns ${columns.join(', ')}`);
  if (report.valueHits) parts.push(`${report.valueHits} value(s) in free text`);
  const hint = tokens === 'redact' ? 'The values are removed: count, group, join and filter on them in SQL.'
    : `Equal input gives an equal token${tokens === 'session' ? ' until this session ends' : ''}; filter on raw values in SQL.`;
  const lengths = columns.length ? ' LEN(column) under a neutral alias (AS n) comes back unmasked.' : '';
  return `Masked ${parts.join('; ')}. ${hint}${lengths}`;
}

/** Throws when mask rules are malformed; a bad rule must not be saved, because every proxy compiles it. */
export function validateMask(mask) {
  const wordList = (x) => x === undefined || (Array.isArray(x) && x.every((w) => typeof w === 'string' && w.trim()));
  if (typeof mask?.enabled !== 'boolean') throw new Error('mask.enabled must be true or false');
  if (!wordList(mask.columns)) throw new Error('mask.columns must be a list of words');
  if (!wordList(mask.keep)) throw new Error('mask.keep must be a list of words');
  if (!wordList(mask.unmask)) throw new Error('mask.unmask must be a list of column names');
  if (mask.strict !== undefined && typeof mask.strict !== 'boolean') throw new Error('mask.strict must be true or false');
  if (mask.tokens !== undefined && !TOKEN_MODES.includes(mask.tokens)) throw new Error(`mask.tokens must be one of ${TOKEN_MODES.join(', ')}`);
  if (mask.reveal !== undefined && typeof mask.reveal !== 'boolean') throw new Error('mask.reveal must be true or false');
  if (!Array.isArray(mask.patterns)) throw new Error('mask.patterns must be a list');
  if (mask.patterns.length > 100) throw new Error('mask.patterns must have at most 100 entries');
  if (!wordList(mask.hide)) throw new Error('mask.hide must be a list of names');
  for (const h of mask.hide ?? []) if (!/^(?:[^.:]+(?:\.[^.:]+)?|\.[^.:]+)(?::[a-z]+)?$/u.test(h.trim())) throw new Error(`hidden name "${h}": use Table, Table.Column, .Column, optionally :hint`);
  for (const p of mask.patterns) {
    if (typeof p?.regex !== 'string' || !p.regex || typeof p.replace !== 'string') throw new Error(`pattern "${p?.name ?? ''}" needs "name | regex | replacement"`);
    if (p.replace.length > 500) throw new Error(`pattern "${p?.name ?? ''}" replacement is too long (max 500 characters)`);
    new RegExp(p.regex, 'g');
    assertSafeRegex(p.regex);
  }
}

/** Vault id of the masking HMAC key; internal, not referenced by any env. */
export const MASK_KEY_ID = 'mask/hmac-key';
let hmacKey;
let cached = { json: null, masker: null };
onVaultChange(() => { hmacKey = undefined; cached = { json: null, masker: null }; });
/**
 * HMAC key from the vault, created on first use so tokens stay stable across sessions and servers.
 * Without a usable vault the process masks with a random key: tokens are not stable then, but
 * nothing leaves unmasked.
 */
export function maskKey() {
  if (hmacKey) return hmacKey;
  try {
    const key = readSecrets([MASK_KEY_ID])[MASK_KEY_ID];
    if (key) hmacKey = key;
    else { const fresh = crypto.randomBytes(32).toString('hex'); setSecret(MASK_KEY_ID, fresh); hmacKey = fresh; }
  } catch (e) {
    hmacKey = crypto.randomBytes(32).toString('hex');
    process.stderr.write(`[mask] vault unavailable, tokens are not stable across sessions: ${e.message}\n`);
  }
  return hmacKey;
}

// Salt of the `session` tokens: the proxy makes one per connection and hands it to the server it starts, so both
// give a value the same token.
export const MASK_SESSION_ENV = 'MCPM_MASK_SESSION';
let session = process.env[MASK_SESSION_ENV];
export const maskSession = () => (session ??= crypto.randomBytes(16).toString('hex'));
/** Start a new session, whatever this process inherited: its environment must not decide the tokens. */
export function newMaskSession() {
  session = undefined;
  cached = { json: null, masker: null };
  return maskSession();
}

/** Masker for a mask config (cached per config), or null when masking is off. */
export function maskerFor(mask) {
  if (!mask?.enabled) return null;
  const json = JSON.stringify(mask);
  if (cached.json !== json) {
    const key = mask.tokens === 'session' ? crypto.createHmac('sha256', maskKey()).update(maskSession()).digest('hex') : maskKey();
    resetSeenTokens();
    const options = { key, columns: mask.columns, keep: mask.keep, unmask: mask.unmask, patterns: mask.patterns, strict: mask.strict, tokens: mask.tokens };
    if (mask.reveal === true) options.remember = rememberToken;
    cached = { json, masker: new Masker(options) };
  }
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

/** `maskData` for the result of a tool call whose arguments may carry SQL: its aliases are masked like the columns. */
export function maskResult(result, mask, args) {
  const m = maskerFor(mask);
  if (!m) return result;
  const sql = Object.values(args ?? {}).filter((v) => typeof v === 'string' && /\bselect\b/i.test(v)).join(';\n');
  const aliased = sql ? m.forSql(sql) : m;
  if (aliased === m) return m.maskData(result);
  // Aliases name the server's data, not the keys of the MCP envelope (`content`, `text`, `type`).
  const data = { ...result };
  if (Array.isArray(data.content)) data.content = data.content.map((c) => (typeof c?.text === 'string' ? { ...c, text: aliased.maskData(c.text) } : c));
  if (data.structuredContent !== undefined) data.structuredContent = aliased.maskData(data.structuredContent);
  return m.maskData(data);
}
