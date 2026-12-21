// Plaintext secrets out of files: secret-named values in config.json move to the vault (the config keeps
// "vault:<id>"), and backup copies left next to agent configs and config.json (*.bak-*) get the same
// treatment, so an old password is not readable by any program in a forgotten backup. Live agent configs
// are only reported: an agent cannot read vault references, so rewriting them would break its servers.
import fs from 'node:fs';
import path from 'node:path';
import { AGENTS, isProxied } from './agents.mjs';
import { saveConfig } from './integrity.mjs';
import { DATA_DIR, FILE_MODE, SECRET_RE, loadConfig } from './lib.mjs';
import { readSecrets, refId, setSecret, REF_PREFIX } from './vault.mjs';

/** Plaintext secret-named values still in the config, as [env, key, scope] (legacy configs, hand edits). */
export function plainSecrets(c) {
  const out = [];
  const scan = (env, scope) => { for (const [k, v] of Object.entries(env || {})) if (SECRET_RE.test(k) && v && refId(v) === null) out.push([env, k, scope]); };
  for (const [n, s] of Object.entries(c.servers || {})) { scan(s.env, `servers/${n}`); scan(s.headers, `servers/${n}/headers`); scan(s.oauth, `servers/${n}/oauth`); }
  for (const [n, p] of Object.entries(c.sql?.profiles || {})) scan(p, `profiles/${n}`);
  return out;
}

/** Move config.json's plaintext secrets into the vault; returns the vault ids written. */
export function migrateConfig() {
  const c = loadConfig();
  const found = plainSecrets(c);
  for (const [env, k, scope] of found) { setSecret(`${scope}/${k}`, env[k]); env[k] = REF_PREFIX + `${scope}/${k}`; }
  if (found.length) saveConfig(c);
  return found.map(([, k, scope]) => `${scope}/${k}`);
}

/** Backups that may hold old secrets: <agent config>.bak-* and config.json backups in the data dir. */
export function backupFiles() {
  const out = [];
  for (const file of [...AGENTS.map((a) => a.file), path.join(DATA_DIR, 'config.json')]) {
    const dir = path.dirname(file), base = path.basename(file) + '.bak';
    if (!fs.existsSync(dir)) continue;
    for (const f of fs.readdirSync(dir)) if (f.startsWith(base) && fs.statSync(path.join(dir, f)).isFile()) out.push(path.join(dir, f));
  }
  return out;
}

// One `key = "value"` (TOML) or `"key": "value"` (JSON) pair; the value is a double- or single-quoted string.
const PAIR = /(["']?)([A-Za-z0-9_.-]+)\1(\s*[:=]\s*)(?:"((?:[^"\\\n]|\\.)*)"|'([^'\n]*)')/g;

/**
 * Replace every plaintext value of a secret-named key in JSON or TOML text with "vault:<idFor(key, value)>".
 * Double-quoted escaping follows JSON; TOML literal single-quoted strings are taken verbatim.
 * Values that already are references, "***" or empty stay. Returns { text, count }.
 */
export function scrubText(text, idFor) {
  let count = 0;
  const out = text.replace(PAIR, (m, q, key, sep, quoted, literal) => {
    if (!SECRET_RE.test(key)) return m;
    let v;
    if (quoted !== undefined) {
      try { v = JSON.parse(`"${quoted}"`); } catch { return m; }
    } else v = literal;
    if (!v || v === '***' || refId(v) !== null) return m;
    count++;
    return `${q}${key}${q}${sep}${JSON.stringify(REF_PREFIX + idFor(key, v))}`;
  });
  return { text: out, count };
}

/** Backups that still hold plaintext secrets, as [{ file, count }]; reads only. */
export const plaintextBackups = () => backupFiles()
  .map((file) => ({ file, count: scrubText(fs.readFileSync(file, 'utf8'), () => '').count }))
  .filter((x) => x.count);

/**
 * Rewrite each backup with plaintext secrets: the value goes to the vault (an existing id holding the same
 * value is reused, else "backups/<file>/<KEY>") and the backup keeps the reference. Returns [{ file, count }].
 */
export function scrubBackups() {
  const todo = plaintextBackups();
  if (!todo.length) return [];
  const stored = readSecrets('*');
  const byValue = new Map(Object.entries(stored).map(([id, v]) => [v, id]));
  for (const { file } of todo) {
    const { text } = scrubText(fs.readFileSync(file, 'utf8'), (key, v) => {
      if (byValue.has(v)) return byValue.get(v);
      let id = `backups/${path.basename(file)}/${key}`;
      for (let i = 2; Object.hasOwn(stored, id); i++) id = `backups/${path.basename(file)}/${key}-${i}`;
      setSecret(id, v);
      stored[id] = v;
      byValue.set(v, id);
      return id;
    });
    const tmp = `${file}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, text, { mode: FILE_MODE });
    fs.renameSync(tmp, file);
  }
  return todo;
}

/** Plaintext secrets in live agent configs (servers that run without the proxy), as "file: server/KEY". */
export function liveAgentPlaintext() {
  const out = [];
  for (const a of AGENTS) {
    let servers;
    try { servers = a.detected() ? a.read() : {}; } catch { continue; }
    for (const [n, s] of Object.entries(servers)) {
      if (s.remote || isProxied(s)) continue;
      for (const [k, v] of Object.entries(s.env || {})) if (SECRET_RE.test(k) && v && refId(v) === null) out.push(`${a.file}: ${n}/${k}`);
    }
  }
  return out;
}

/** setup / `secrets migrate`: everything above in one pass; safe to repeat (a second run finds nothing). */
export function migrateAll() {
  return { config: migrateConfig(), backups: scrubBackups(), live: liveAgentPlaintext() };
}
