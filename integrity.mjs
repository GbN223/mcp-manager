// Config integrity. Every save PeterGuard makes signs config.json (HMAC-SHA256 over the canonical JSON,
// key "config/hmac-key" in the vault) and keeps the same signed copy in config.trusted.json. An edit made
// anywhere else (an agent with a shell, a script) leaves the signature wrong: proxies keep running with
// the last signed settings and log "config-tampered", a cold start falls back to config.trusted.json,
// and the dashboard shows the change for the owner to accept or revert. The dashboard refuses to save
// over an unreviewed change, so it never signs one by accident.
// The vault also holds the signature in force ("config/current-signature"): an older config put back is
// validly signed but not current, so it counts as changed too. Putting back config.json AND the secrets.enc
// of the same moment is not detectable from inside the data dir (Boundary Mode keeps the ones in force elsewhere).
// The key is as safe as the vault: in OS-credential-store mode every program of this user can read it
// (doctor warns); with a passphrase it is out of reach while the vault is locked.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CONFIG_PATH, SECRET_RE, STATE_DIR, normalizeConfig, writeConfigFile } from './lib.mjs';
import { writeLog } from './logs.mjs';
import { CONFIG_HEAD_ID, SECRETS_PATH, onVaultChange, readSecrets, refId, update } from './vault.mjs';

export const CONFIG_KEY_ID = 'config/hmac-key';
export const TRUSTED_PATH = path.join(STATE_DIR, 'config.trusted.json');
export const TAMPERED_MESSAGE = 'config.json was changed outside PeterGuard: review the change on the dashboard (accept or revert) first';

/** JSON with sorted keys, so the signature does not depend on key order. */
const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`
  : JSON.stringify(v));
const strip = ({ sig, ...rest }) => rest;
const mac = (key, body) => crypto.createHmac('sha256', key).update(canon(body)).digest('base64url');
const readRaw = (file) => (fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null);

let cached = null; // { stamp, key, head }
onVaultChange(() => { cached = null; });
/**
 * Signing key and the signature in force (each undefined when the vault has none); throws when the vault is
 * locked. Read again whenever secrets.enc changed: another process may have saved the config since.
 */
function vaultState() {
  const s = fs.statSync(SECRETS_PATH, { throwIfNoEntry: false });
  const stamp = s ? `${s.ino}:${s.size}:${s.mtimeMs}:${s.ctimeMs}` : '';
  if (cached?.stamp !== stamp) {
    const m = readSecrets([CONFIG_KEY_ID, CONFIG_HEAD_ID]);
    cached = { stamp, key: m[CONFIG_KEY_ID], head: m[CONFIG_HEAD_ID] };
  }
  return cached;
}

/** Signed with the vault's key and not superseded (configs signed by older versions have no `head`). */
function current({ key, head }, raw) {
  if (!key || typeof raw?.sig !== 'string' || (head && raw.sig !== head)) return false;
  const want = Buffer.from(mac(key, strip(raw)));
  const got = Buffer.from(raw.sig);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

/**
 * State of config.json: "ok" (the config PeterGuard saved last), "unsigned" (nothing here was ever signed:
 * written before this check existed), "locked" (the vault is locked, so it cannot be checked) or "tampered".
 */
export function verifyConfig() {
  const raw = readRaw(CONFIG_PATH);
  let v;
  try { v = vaultState(); } catch (e) { return { state: 'locked', raw: null, error: e.message }; }
  // Traces of an earlier signature: without them a missing config is a fresh install, an unsigned one is legacy.
  // With them, the config was deleted, its signature stripped or the vault swapped.
  const signedBefore = !!v.key && (!!raw || !!v.head) || !!raw?.sig || fs.existsSync(TRUSTED_PATH);
  if (!raw) return { state: signedBefore ? 'tampered' : 'ok', raw: null };
  if (current(v, raw)) return { state: 'ok', raw };
  return { state: signedBefore ? 'tampered' : 'unsigned', raw };
}

/** Last signed copy (config.trusted.json), or null when it is missing, forged or superseded. */
function trustedCopy() {
  try { const t = readRaw(TRUSTED_PATH); return current(vaultState(), t) ? t : null; } catch { return null; }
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

/**
 * Policy in force before a save: the signed copy's; where nothing was ever signed, the one in config.json (or the
 * default). null when it cannot be told.
 */
function policyInForce({ [CONFIG_KEY_ID]: key, [CONFIG_HEAD_ID]: head }) {
  try {
    const t = readRaw(TRUSTED_PATH);
    if (current({ key, head }, t)) return normalizeConfig(t).policy;
    return head ? null : normalizeConfig(readRaw(CONFIG_PATH) ?? {}).policy;
  } catch { return null; }
}

/** Put what a save changed in the policy into the call log, as "old → new" ("?": the old value cannot be told). */
function logPolicyChange(was, { policy, logMaxChars }) {
  const changes = {};
  for (const k of new Set([...Object.keys(was ?? {}), ...Object.keys(policy)])) {
    if (k !== 'rules' && canon(was?.[k]) !== canon(policy[k])) changes[k] = `${was ? was[k] ?? 'none' : '?'} → ${policy[k] ?? 'none'}`;
  }
  const [before, after] = [was, policy].map((p) => (p?.rules ?? []).map((r) => `${r.server}/${r.tool}: ${r.action}`));
  const added = after.filter((r) => !before.includes(r)), removed = before.filter((r) => !after.includes(r));
  if (added.length) changes.rulesAdded = added;
  if (removed.length) changes.rulesRemoved = removed;
  if (!Object.keys(changes).length) return;
  try {
    writeLog({ ts: new Date().toISOString(), server: 'PeterGuard', dir: 'event', event: 'policy-changed', tool: 'policy', args: changes }, logMaxChars);
  } catch (e) { process.stderr.write(`[config] the policy change was not logged: ${e.message}\n`); }
}

/** Sign and save; refuses while config.json holds an unreviewed outside change (unless `force`). */
export function saveConfig(c, { force = false } = {}) {
  if (!force && verifyConfig().state === 'tampered') throw Object.assign(new Error(TAMPERED_MESSAGE), { status: 409 });
  const body = JSON.parse(JSON.stringify(strip(c))); // exactly what reading the file back yields
  let signed, was;
  // One lock for all three writes, config.json last: an interrupted save leaves the new settings as the trusted copy.
  update((m) => {
    was = policyInForce(m);
    m[CONFIG_KEY_ID] ||= crypto.randomBytes(32).toString('hex');
    signed = { ...body, sig: mac(m[CONFIG_KEY_ID], body) };
    m[CONFIG_HEAD_ID] = signed.sig;
    writeConfigFile(signed, TRUSTED_PATH);
  }, [CONFIG_KEY_ID, CONFIG_HEAD_ID], () => writeConfigFile(signed));
  cached = null;
  logPolicyChange(was, normalizeConfig(body));
}

/** Sign a config written before signing (or the signature in force) existed; no-op otherwise. Needs an unlocked vault. */
export function adoptUnsigned() {
  const v = verifyConfig();
  if (v.state === 'unsigned' || (v.state === 'ok' && v.raw && !vaultState().head)) saveConfig(v.raw, { force: true });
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
