import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

export const ROOT = path.dirname(fileURLToPath(import.meta.url));
// User data lives outside the code folder so git pull / plugin updates never touch it.
export const DATA_DIR = process.env.MCP_MANAGER_HOME || path.join(os.homedir(), '.mcp-manager');
export const CONFIG_PATH = path.join(DATA_DIR, 'config.json');
export const LOG_DIR = path.join(DATA_DIR, 'logs');
export const SECRET_RE = /(PASS|SECRET|TOKEN|KEY)/i;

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
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = CONFIG_PATH + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2));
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
function compile(mask) {
  const cols = mask.columns.map((x) => x.toLowerCase());
  const pats = mask.patterns.map((p) => ({ re: new RegExp(p.regex, 'g'), replace: p.replace }));
  return { cols, pats };
}
function maskString(s, m) {
  for (const p of m.pats) s = s.replace(p.re, p.replace);
  return s;
}
function maskValue(v, m) {
  if (typeof v === 'string') return maskString(v, m);
  if (Array.isArray(v)) return v.map((x) => maskValue(x, m));
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, x] of Object.entries(v)) {
      const kl = k.toLowerCase();
      o[k] = x != null && typeof x !== 'object' && m.cols.some((c) => kl.includes(c)) ? '***' : maskValue(x, m);
    }
    return o;
  }
  return v;
}
/** Masks an MCP tools/call result in place-safe copy. Returns { result, changed }. */
export function maskResult(result, mask) {
  if (!mask.enabled || !result) return { result, changed: false };
  const m = compile(mask);
  const before = JSON.stringify(result);
  const out = structuredClone(result);
  if (Array.isArray(out.content)) {
    for (const part of out.content) {
      if (part.type !== 'text' || typeof part.text !== 'string') continue;
      try {
        part.text = JSON.stringify(maskValue(JSON.parse(part.text), m), null, 2);
      } catch {
        part.text = maskString(part.text, m);
      }
    }
  }
  if (out.structuredContent) out.structuredContent = maskValue(out.structuredContent, m);
  return { result: out, changed: JSON.stringify(out) !== before };
}

// ---------- logging ----------
export function logFile(d = new Date()) {
  return path.join(LOG_DIR, `${d.toISOString().slice(0, 10)}.jsonl`);
}
export function writeLog(rec, maxChars) {
  fs.mkdirSync(LOG_DIR, { recursive: true });
  let line = JSON.stringify(rec);
  if (line.length > maxChars) {
    for (const k of ['raw', 'result']) if (rec[k] !== undefined) rec[k] = String(JSON.stringify(rec[k])).slice(0, maxChars / 2) + ' …[truncated]';
    line = JSON.stringify(rec);
  }
  fs.appendFileSync(logFile(), line + '\n');
}

export function redactEnv(env = {}) {
  const o = {};
  for (const [k, v] of Object.entries(env)) o[k] = SECRET_RE.test(k) && v ? '***' : v;
  return o;
}
