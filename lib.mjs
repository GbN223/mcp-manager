import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { BOUNDARY_ACTIVE, DEPLOYED, resolveDataDir, resolveStateDir } from './boundary-meta.mjs';
import { spawnRestricted } from './boundary-run.mjs';
import { mirrorSoon } from './mirror.mjs';

export const ROOT = path.dirname(fileURLToPath(import.meta.url));
// User data lives outside the code folder so git pull / plugin updates never touch it.
export const DATA_DIR = resolveDataDir();
// Files PeterGuard relies on; the same folder except in Windows Boundary Mode (see boundary-meta.mjs).
export const STATE_DIR = resolveStateDir();
export const CONFIG_PATH = path.join(STATE_DIR, 'config.json');
export const LOG_DIR = path.join(DATA_DIR, 'logs');
// Env names whose values are secrets: kept in the vault, shown as *** (not KEYS lists or CONNECT_TIMEOUT).
// URLs/URIs/DSNs can embed credentials; cookies/sessions/certs are credentials too. TLS toggle flags such
// as DB_TRUST_SERVER_CERTIFICATE are not certificates and stay plain config.
export const SECRET_RE = new RegExp(
  '(PASS|PWD|SECRET|TOKEN|KEY(?!S)|AUTH|CREDENTIAL|CONN_?STR|CONNECTION_?STRING|DATABASE_UR[IL]' +
  '|(?:^|_)URL(?:$|_)|(?:^|_)URI(?:$|_)|(?:^|_)DSN(?:$|_)' +
  '|(?:^|_)COOKIE|(?:^|_)SESSION(?!_(?:TIMEOUT|TTL|SECONDS?|MINUTES?|HOURS?|DAYS?|COUNT|LENGTH|MAX|LIMIT))' +
  '|(?<!SERVER_)(?<![A-Za-z])CERT(?:IFICATE)?(?:$|_))', 'i');
// Owner-only permissions on POSIX for config (passwords), logs and the dashboard token; Windows uses the profile ACL.
export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;
// Names that would reach Object.prototype when used as object keys.
export const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const DEFAULT_CONFIG = {
  dashboardPort: 4500,
  logMaxChars: 200000,
  logRetentionDays: 90, // older call logs are deleted by the dashboard
  servers: {},
  sql: { server: 'sql-server', active: '', profiles: {}, hideAll: [] },
  // Built-in rules (mask.mjs) cover emails, phones, names, addresses, IDs, cards, VINs, secrets;
  // columns: extra words masked as PII; keep: words never masked; patterns: regex -> replacement;
  // strict: also turn unclassified SQL columns (aliases/expressions) into PII tokens.
  // tokens: stable (same value, same token) | session (new tokens per MCP connection) | redact (value removed).
  mask: { enabled: true, columns: [], keep: [], patterns: [], strict: false, tokens: 'stable' },
  // Tool calls: writes = what non-read-only tools get without a rule (allow | ask | deny); rules = { server, tool, action }
  // ("*" = any); quarantine = hide new/changed tool definitions until approved; validate = check arguments against inputSchema.
  // yoloUntil = calls that would be asked about run without asking until then (ISO time, null = off); local mode only.
  // Quarantine is opt-in: normal use approves calls, not every tools/list catalog entry.
  // Set true when newly discovered tool definitions must be reviewed first.
  policy: { writes: 'ask', rules: [], quarantine: false, validate: true, yoloUntil: null },
  // Passphrase vault: an unlock lasts while the dashboard runs, at most this long.
  vault: { lockAfterHours: 12 },
  // Agent configs: off | warn (doctor and dashboard flag MCP entries that bypass MCP Manager) | enforce (pulled back every minute).
  exclusive: 'off',
};

/** Config object as code uses it: stored values over the defaults. */
export function normalizeConfig(c = {}) {
  const out = { ...structuredClone(DEFAULT_CONFIG), ...c, sql: { ...DEFAULT_CONFIG.sql, ...c.sql }, mask: { ...DEFAULT_CONFIG.mask, ...c.mask }, policy: { ...structuredClone(DEFAULT_CONFIG.policy), ...c.policy }, vault: { ...DEFAULT_CONFIG.vault, ...c.vault } };
  // Configs saved under the old defaults (allow everything, quarantine tools) would never ask for a call.
  // Upgrade that untouched combination once so query calls go through approval.
  const p = c.policy || {};
  if (p.writes === 'allow' && p.quarantine === true && Array.isArray(p.rules) && p.rules.length === 0) {
    out.policy = { ...out.policy, writes: 'ask', quarantine: false };
  }
  // Boundary Mode is a fact about this process, not a setting: a stored value never turns it on or off.
  if (BOUNDARY_ACTIVE) Object.assign(out.policy, { securityMode: 'boundary', yoloUntil: null });
  else if (out.policy.securityMode === 'boundary') out.policy.securityMode = 'local';
  return out;
}

/** The config file as stored, unverified; integrity.mjs `trustedConfig` is what servers must run with. */
export function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) return structuredClone(DEFAULT_CONFIG);
  return normalizeConfig(JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8')));
}

/** Atomic owner-only write; PeterGuard's own saves go through integrity.mjs `saveConfig`, which signs. */
export function writeConfigFile(c, file = CONFIG_PATH) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: DIR_MODE });
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2), { mode: FILE_MODE });
  fs.chmodSync(tmp, FILE_MODE); // mode is ignored when tmp already existed
  fs.renameSync(tmp, file);
  mirrorSoon();
}

// Built-in servers live in this folder; config paths say {{MCP_MANAGER_ROOT}} so a moved checkout keeps working.
const ROOT_MARK = '{{MCP_MANAGER_ROOT}}';
export const expandRoot = (v) => (typeof v === 'string' ? v.replaceAll(ROOT_MARK, ROOT.replaceAll('\\', '/')) : v);

/** Effective spawn spec for a server: active SQL profile applied, {{MCP_MANAGER_ROOT}} expanded. */
export function serverSpec(c, name, active = c.sql.active) {
  const s = c.servers[name];
  if (!s) throw new Error(`server "${name}" not in ${CONFIG_PATH}`);
  let env = { ...(s.env || {}) };
  if (name === c.sql.server && active && c.sql.profiles[active]) env = { ...env, ...c.sql.profiles[active] };
  // A remote server runs as the stdio bridge remote.mjs, which reads url/headers/oauth from the config itself.
  if (s.url) return { ...s, command: process.execPath, args: [path.join(ROOT, 'remote.mjs'), name], cwd: undefined, env };
  return { ...s, command: expandRoot(s.command), args: (s.args || []).map(expandRoot), cwd: expandRoot(s.cwd), env };
}

export function redactEnv(env = {}) {
  const o = {};
  for (const [k, v] of Object.entries(env)) o[k] = SECRET_RE.test(k) && v ? '***' : v;
  return o;
}

/**
 * Spawn a server or a user command; Windows needs a shell for .cmd/.bat shims such as npx. In Boundary Mode
 * (this process is elevated) it runs without administrator rights, unless it is PeterGuard's own server.
 */
export function spawnCommand(command, args = [], opts = {}) {
  const q = (a) => (/[\s"&|<>^]/.test(a) ? `"${String(a).replaceAll('"', '\\"')}"` : a);
  const shellLine = () => [command, ...args].map(q).join(' ');
  if (DEPLOYED) return spawnRestricted(command, args, shellLine(), opts);
  const needsShell = process.platform === 'win32' && !/\.(exe|com)$/i.test(command) && !/(^|[\\/])node$/i.test(command);
  if (!needsShell) return spawn(command, args, opts);
  return spawn(shellLine(), [], { ...opts, shell: true });
}

/** Read one line from the terminal without echoing it; piped stdin is read as-is. */
export async function readHidden(prompt) {
  const stdin = process.stdin;
  if (!stdin.isTTY) {
    let data = '';
    for await (const chunk of stdin) data += chunk;
    return data.replace(/\r?\n$/, '');
  }
  process.stderr.write(prompt);
  stdin.setRawMode(true);
  stdin.setEncoding('utf8');
  stdin.resume();
  const { promise, resolve, reject } = Promise.withResolvers();
  let value = '';
  const finish = () => {
    stdin.off('data', onData);
    stdin.setRawMode(false);
    stdin.pause();
    process.stderr.write('\n');
  };
  const onData = (chunk) => {
    for (const ch of chunk) {
      if (ch === '\r' || ch === '\n') return finish(), resolve(value);
      if (ch === '\u0003') return finish(), reject(new Error('cancelled'));
      value = ch === '\u007f' || ch === '\b' ? value.slice(0, -1) : value + ch;
    }
  };
  stdin.on('data', onData);
  return promise;
}
