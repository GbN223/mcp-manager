// Config integrity. Every save PeterGuard makes signs config.json (HMAC-SHA256 over the canonical JSON,
// key "config/hmac-key" in the vault) and keeps the same signed copy in config.trusted.json. An edit made
// anywhere else (an agent with a shell, a script) leaves the signature wrong: proxies keep running with
// the last signed settings and log "config-tampered", a cold start falls back to config.trusted.json,
// and the dashboard shows the change for the owner to accept or revert. The dashboard refuses to save
// over an unreviewed change, so it never signs one by accident.
// The key is as safe as the vault: in OS-credential-store mode every program of this user can read it
// (doctor warns); with a passphrase it is out of reach while the vault is locked.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CONFIG_PATH, DATA_DIR, SECRET_RE, normalizeConfig, writeConfigFile } from './lib.mjs';
import { onVaultChange, readSecrets, refId, setSecret } from './vault.mjs';

export const CONFIG_KEY_ID = 'config/hmac-key';
export const TRUSTED_PATH = path.join(DATA_DIR, 'config.trusted.json');
export const TAMPERED_MESSAGE = 'config.json was changed outside PeterGuard: review the change on the dashboard (accept or revert) first';

/** JSON with sorted keys, so the signature does not depend on key order. */
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v));
const strip = ({ sig, ...rest }) => rest;
const mac = (key, body) => crypto.createHmac('sha256', key).update(canon(body)).digest('base64url');
const readRaw = (file) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null);

let cachedKey = null;
onVaultChange(() => { cachedKey = null; });
/** Signing key; null when none exists yet (and `create` is false). Throws when the vault is locked. */
function configKey(create = false) {
  if (cachedKey) return cachedKey;
  const k = readSecrets([CONFIG_KEY_ID])[CONFIG_KEY_ID];
  if (k) return (cachedKey = k);
  if (!create) return null;
  setSecret(CONFIG_KEY_ID, (cachedKey = crypto.randomBytes(32).toString('hex')));
  return cachedKey;
}

function signedBy(key, raw) {
  if (typeof raw?.sig !== 'string') return false;
  const want = Buffer.from(mac(key, strip(raw)));
  const got = Buffer.from(raw.sig);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

/**
 * State of config.json: "ok" (signed by PeterGuard), "unsigned" (no signing key yet: written before
 * this check existed), "locked" (the vault is locked, so it cannot be checked) or "tampered".
 */
export function verifyConfig() {
  const raw = readRaw(CONFIG_PATH);
  if (!raw) {
    // Fresh install (neither file) is fine; a deleted config with a signed copy left is tampering.
    return { state: fs.existsSync(TRUSTED_PATH) ? 'tampered' : 'ok', raw: null };
  }
  let key;
  try { key = configKey(); } catch (e) { return { state: 'locked', raw: null, error: e.message }; }
  // A signature without a key means the key was removed from the vault.
  if (!key) return { state: raw.sig ? 'tampered' : 'unsigned', raw };
  return { state: signedBy(key, raw) ? 'ok' : 'tampered', raw };
}

/** Last signed copy (config.trusted.json), or null when it is missing or not validly signed. */
function trustedCopy() {
  const t = readRaw(TRUSTED_PATH);
  try { const key = configKey(); return key && signedBy(key, t) ? t : null; } catch { return null; }
}

/**
 * Config a server may run with: config.json unless it was tampered with, then the last signed copy.
 * `config` is null when there is no signed copy to fall back to.
 */
export function trustedConfig() {
  const v = verifyConfig();
  if (v.state === 'locked') return { state: v.state, config: null };
  if (v.state !== 'tampered') return { state: v.state, config: normalizeConfig(v.raw ?? {}) };
  const t = trustedCopy();
  return { state: v.state, config: t && normalizeConfig(t) };
}

/** Sign and save; refuses while config.json holds an unreviewed outside change (unless `force`). */
export function saveConfig(c, { force = false } = {}) {
  if (!force && verifyConfig().state === 'tampered') throw Object.assign(new Error(TAMPERED_MESSAGE), { status: 409 });
  const body = JSON.parse(JSON.stringify(strip(c))); // exactly what reading the file back yields
  const signed = { ...body, sig: mac(configKey(true), body) };
  writeConfigFile(signed);
  writeConfigFile(signed, TRUSTED_PATH);
}

/** Sign a config written before signing existed; no-op otherwise. Needs an unlocked vault. */
export function adoptUnsigned() {
  const v = verifyConfig();
  if (v.state === 'unsigned') saveConfig(v.raw, { force: true });
  return v.state;
}

/** The owner approved the outside change: sign config.json as it is now. */
export const acceptConfig = () => saveConfig(readRaw(CONFIG_PATH) ?? {}, { force: true });

/** Put the last signed copy back. */
export function revertConfig() {
  const t = trustedCopy();
  if (!t) throw Object.assign(new Error('no signed copy to revert to'), { status: 409 });
  writeConfigFile(t);
}

/** What changed since the last signed copy, as [{ path, from, to }]; secret values show as ***. */
export function configChanges(limit = 50) {
  const t = trustedCopy();
  if (!t) return null;
  const out = [];
  const shown = (key, v) => {
    if (v === undefined) return '(none)';
    if ((SECRET_RE.test(key) || refId(v) !== null) && typeof v === 'string') return '***';
    const s = JSON.stringify(v);
    return s.length > 120 ? s.slice(0, 117) + '…' : s;
  };
  const isMap = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
  const walk = (a, b, p) => {
    if (out.length >= limit) return;
    if (isMap(a) && isMap(b)) {
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) walk(a[k], b[k], p ? `${p}.${k}` : k);
    } else if (canon(a) !== canon(b)) {
      const key = p.split('.').pop();
      out.push({ path: p, from: shown(key, a), to: shown(key, b) });
    }
  };
  walk(strip(t), strip(readRaw(CONFIG_PATH) ?? {}), '');
  return out;
}
