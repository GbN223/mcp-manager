// Encrypted secret store for server env values: ~/.mcp-manager/secrets.enc. Two modes:
// - "os" (v1): the key is 32 random bytes in the OS credential store (Windows Credential Manager, macOS
//   Keychain, Secret Service), service "mcp-manager", account "master-key:<data dir>". Any program of this
//   user can read it, so the vault opens without a prompt.
// - "passphrase" (v2): the key is PBKDF2-SHA256(passphrase, salt in the file) and is stored nowhere. Opening
//   PeterGuard and typing the passphrase unlocks it: the dashboard puts the key in the OS credential store
//   (account "session-key:<data dir>") tagged with its own pid and an expiry, and removes it when it locks or
//   exits. Proxies and CLI commands use that session; while it is absent the vault is locked and no server
//   with secrets (and, in the proxy, no server at all) starts. In Boundary Mode the session is encrypted with a key
//   only administrators can read, so an agent finds nothing usable in the credential store.
// File: { v, key: "os-credential-store" | "passphrase", kdf?, iv, ct }: AES-256-GCM over JSON { id: value },
// fresh 12-byte IV per save, ct = ciphertext || 16-byte tag.
// Backup: { v: 1, kdf, iv, ct } keyed by its own passphrase (PBKDF2-SHA256, 600 000 iterations, 16-byte salt).
// Every decryption and change is recorded in DATA_DIR/audit/vault-<date>.jsonl (ids only, never values).
// Config values "vault:<id>" are replaced by the stored value when a server or `run` starts.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { DEPLOYED } from './boundary-meta.mjs';
import { DATA_DIR, DIR_MODE, FILE_MODE, ROOT, STATE_DIR, serverSpec } from './lib.mjs';
import { mirrorSoon } from './mirror.mjs';
import { appendUserFile } from './user-files.mjs';

export const SECRETS_PATH = path.join(STATE_DIR, 'secrets.enc');
/** Signature of the config in force (integrity.mjs). It describes this data dir now, so backups leave it out. */
export const CONFIG_HEAD_ID = 'config/current-signature';
export const AUDIT_DIR = path.join(STATE_DIR, 'audit');
export const REF_PREFIX = 'vault:';
const SERVICE = 'mcp-manager';
// One key per data dir, so MCP_MANAGER_HOME instances (and tests) never share a vault key.
export const KEY_ACCOUNT = `master-key:${path.resolve(DATA_DIR)}`;
export const SESSION_ACCOUNT = `session-key:${path.resolve(STATE_DIR)}`;
const AAD = Buffer.from('mcp-manager/secrets/v1');
const ITERATIONS = 600_000; // OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
const MIN_BACKUP_ITERATIONS = 100_000;
const MAX_ITERATIONS = 5_000_000;
const MAX_PAYLOAD_BYTES = 8 * 1024 * 1024; // secrets vault/backup ciphertext limit
const MAX_PAYLOAD_B64 = Math.ceil(MAX_PAYLOAD_BYTES / 3) * 4;
const TAG = 16;
export const LOCKED_MESSAGE = 'the PeterGuard vault is locked: open PeterGuard (node dashboard.mjs open) and enter the passphrase';

// ---------- audit ----------
let actor = `${path.basename(process.argv[1] || 'node')}`;
/** Name written into audit records for this process, e.g. "proxy:sql-server". */
export const setVaultActor = (name) => { actor = name; };

/** Append one audit record; a failure to write it never blocks the operation (it is reported on stderr). */
export function audit(op, rec = {}) {
  try {
    fs.mkdirSync(AUDIT_DIR, { recursive: true, mode: DIR_MODE });
    const line = JSON.stringify({ ts: new Date().toISOString(), op, actor, pid: process.pid, ...rec }) + '\n';
    const name = `vault-${new Date().toISOString().slice(0, 10)}.jsonl`;
    fs.appendFileSync(path.join(AUDIT_DIR, name), line, { mode: FILE_MODE });
    // Boundary Mode: the protected record is the one shown; the user's copy keeps the history once the mode is off.
    if (DEPLOYED) appendUserFile(path.join(DATA_DIR, 'audit', name), line, { mode: FILE_MODE, dirMode: DIR_MODE });
  } catch (e) { process.stderr.write(`[vault] audit failed: ${e.message}\n`); }
}

/** Newest audit records of one day (default today), newest first. */
export function readAudit({ date, limit = 500 } = {}) {
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new Error('date must be YYYY-MM-DD');
  const f = path.join(AUDIT_DIR, `vault-${date || new Date().toISOString().slice(0, 10)}.jsonl`);
  if (!fs.existsSync(f)) return [];
  const out = [];
  const lines = fs.readFileSync(f, 'utf8').split('\n');
  for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) { try { if (lines[i]) out.push(JSON.parse(lines[i])); } catch {} }
  return out;
}

// ---------- lifecycle hooks ----------
// Keys cached by other modules (mask HMAC, config signature) must not outlive a locked or
// re-keyed vault. Listeners only clear memory; they never read the vault.
const changeListeners = new Set();
export function onVaultChange(fn) {
  changeListeners.add(fn);
  return () => changeListeners.delete(fn);
}
function notifyVaultChange() {
  for (const fn of changeListeners) { try { fn(); } catch {} }
}

// ---------- keys ----------
const entries = {};
/** Credential-store entries; loaded on first use so servers without secrets run without the native module. */
function credential(account) {
  if (entries[account]) return entries[account];
  let Entry;
  try {
    ({ Entry } = createRequire(import.meta.url)('@napi-rs/keyring'));
  } catch (e) {
    throw new Error(`OS credential store module missing: run "npm install" in ${ROOT} (${e.message})`);
  }
  return (entries[account] = new Entry(SERVICE, account));
}

/**
 * Read a credential, or null when it is absent. Windows Credential Manager occasionally reports an existing entry
 * as missing while other processes write to the store, so an empty read is retried before it is believed:
 * a spurious miss would otherwise read as "vault locked" or "master key not found".
 */
function readCredential(account, waitMs = 80) {
  const entry = credential(account);
  const until = Date.now() + waitMs;
  for (let delay = 10; ; delay = Math.min(delay * 2, 200)) {
    let v = null;
    try { v = entry.getPassword(); } catch {}
    if (v || Date.now() >= until) return v || null;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delay);
  }
}

// A key another process just wrote can take a while to become visible; wait longer when it must exist.
const KEY_EXPECTED_WAIT_MS = 2_000;

function masterKey({ create = false } = {}) {
  const stored = readCredential(KEY_ACCOUNT, create ? 80 : KEY_EXPECTED_WAIT_MS);
  if (stored) return Buffer.from(stored, 'base64');
  if (!create) throw new Error(`vault master key not found in the OS credential store (${SERVICE} / ${KEY_ACCOUNT}); restore with "secrets import <backup>"`);
  const key = crypto.randomBytes(32);
  credential(KEY_ACCOUNT).setPassword(key.toString('base64'));
  return key;
}

function checkKdf(kdf, minIterations = 1) {
  if (!kdf || typeof kdf !== 'object' || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256') throw new Error('unsupported vault KDF');
  if (!(Number.isInteger(kdf.iterations) && kdf.iterations >= minIterations && kdf.iterations <= MAX_ITERATIONS)) throw new Error(`vault KDF iterations must be an integer from ${minIterations} to ${MAX_ITERATIONS}`);
  if (typeof kdf.salt !== 'string' || kdf.salt.length > 64) throw new Error('unsupported vault KDF salt');
  const salt = Buffer.from(kdf.salt, 'base64');
  if (salt.length < 16 || salt.length > 64) throw new Error('unsupported vault KDF salt');
  return kdf;
}

const kdfKey = (phrase, kdf) => crypto.pbkdf2Sync(String(phrase ?? ''), Buffer.from(kdf.salt, 'base64'), kdf.iterations, 32, 'sha256');
const newKdf = () => ({ name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt: crypto.randomBytes(16).toString('base64') });

const alive = (pid) => {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
};

let memKey = null; // passphrase key held by this process (the dashboard, or a CLI command that prompted)

/**
 * Non-secret hint ({ pid, until }) that a shared session exists. The credential store stays the source of truth;
 * the hint only says how long an empty read is worth retrying, so a locked vault answers fast while a session
 * that another process just opened is not missed.
 */
const SESSION_HINT = path.join(STATE_DIR, 'vault-session.json');
/** Boundary Mode: one half of the session key; the credential store, which the agent can read, holds the other as ciphertext. */
const SESSION_WRAP = path.join(STATE_DIR, 'session.key');
function writeSession(s) {
  let stored = s;
  if (DEPLOYED) {
    const wrap = crypto.randomBytes(32);
    fs.writeFileSync(SESSION_WRAP, wrap, { mode: FILE_MODE });
    stored = seal(wrap, s);
  }
  credential(SESSION_ACCOUNT).setPassword(JSON.stringify(stored));
  try { fs.writeFileSync(SESSION_HINT, JSON.stringify({ pid: s.pid, until: s.until }), { mode: FILE_MODE }); } catch {}
}
function dropSession() {
  credential(SESSION_ACCOUNT).deletePassword();
  for (const f of [SESSION_HINT, ...(DEPLOYED ? [SESSION_WRAP] : [])]) try { fs.rmSync(f, { force: true }); } catch {}
}
function sessionExpected() {
  try {
    const h = JSON.parse(fs.readFileSync(SESSION_HINT, 'utf8'));
    return Date.now() < h.until && alive(h.pid);
  } catch { return false; }
}
const readSession = () => {
  try {
    const stored = JSON.parse(readCredential(SESSION_ACCOUNT, sessionExpected() ? KEY_EXPECTED_WAIT_MS : 80) || 'null');
    return stored && DEPLOYED ? unseal(fs.readFileSync(SESSION_WRAP), stored, 'not a session of this mode') : stored;
  } catch { return null; }
};

/** The unlocked session, or null; a session whose holder exited or that expired is removed. */
function session() {
  const s = readSession();
  if (!s) return null;
  if (!(Date.now() < s.until) || !alive(s.pid)) { dropSession(); notifyVaultChange(); return null; }
  return s;
}

const readBlob = () => {
  const blob = JSON.parse(fs.readFileSync(SECRETS_PATH, 'utf8'));
  if (blob?.v === 1 && blob.key === 'os-credential-store') return blob;
  if (blob?.v === 2 && blob.key === 'passphrase') {
    checkKdf(blob.kdf);
    if (blob.kdf.name === 'PBKDF2') return blob;
  }
  throw new Error(`${SECRETS_PATH}: unsupported format`);
};

/** "none" (no vault yet), "os" or "passphrase". */
export const vaultMode = () => (!vaultExists() ? 'none' : readBlob().v === 2 ? 'passphrase' : 'os');

/** { mode, locked, until, holder } without decrypting anything. */
export function vaultStatus() {
  const mode = vaultMode();
  if (mode !== 'passphrase') return { mode, locked: false };
  const s = memKey ? null : session();
  return { mode, locked: !memKey && !s, until: s ? new Date(s.until).toISOString() : null, holder: s?.pid ?? (memKey ? process.pid : null) };
}
export const vaultLocked = () => vaultStatus().locked;

function keyFor(blob) {
  if (blob.v === 1) return masterKey();
  if (memKey) return memKey;
  const s = session();
  if (!s) throw Object.assign(new Error(LOCKED_MESSAGE), { locked: true });
  return Buffer.from(s.key, 'base64');
}

function seal(key, data, header) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv).setAAD(AAD);
  const ct = Buffer.concat([c.update(JSON.stringify(data), 'utf8'), c.final(), c.getAuthTag()]);
  return { v: 1, ...header, iv: iv.toString('base64'), ct: ct.toString('base64') };
}

/** Throws `failure` when the key is wrong or the blob was altered (GCM authentication). */
function unseal(key, blob, failure) {
  if (!blob || typeof blob.iv !== 'string' || typeof blob.ct !== 'string') throw new Error(failure);
  if (blob.iv.length > 64 || blob.ct.length > MAX_PAYLOAD_B64) throw new Error(failure);
  const iv = Buffer.from(blob.iv, 'base64');
  const ct = Buffer.from(blob.ct, 'base64');
  if (iv.length !== 12 || ct.length <= TAG) throw new Error(failure);
  let plain;
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', key, iv).setAAD(AAD);
    d.setAuthTag(ct.subarray(ct.length - TAG));
    plain = Buffer.concat([d.update(ct.subarray(0, ct.length - TAG)), d.final()]);
  } catch {
    throw new Error(failure);
  }
  try { return JSON.parse(plain.toString('utf8')); } catch { throw new Error(failure); }
}

function checkMap(m) {
  if (!m || typeof m !== 'object' || Array.isArray(m) || !Object.values(m).every((v) => typeof v === 'string')) throw new Error('vault content must map ids to strings');
  return m;
}

export const vaultExists = () => fs.existsSync(SECRETS_PATH);

function decrypt(blob) {
  return checkMap(unseal(keyFor(blob), blob, blob.v === 1
    ? `${SECRETS_PATH} cannot be decrypted with the master key in the OS credential store`
    : `${SECRETS_PATH} cannot be decrypted with the unlocked key (vault changed since unlock?); lock and unlock again`));
}

/**
 * All stored secrets as { id: value }; {} when there is no vault yet. `ids` names what the caller needs,
 * for the audit record ("*" = everything).
 */
export function readSecrets(ids = '*') {
  if (!vaultExists()) return {};
  const all = ids === '*' || ids === undefined || ids === null;
  const requested = all ? [] : (Array.isArray(ids) ? ids : [ids]);
  try {
    const map = decrypt(readBlob());
    const out = all ? map : Object.fromEntries(requested.filter((id) => Object.hasOwn(map, id)).map((id) => [id, map[id]]));
    audit('read', { ids: all ? '*' : requested });
    return out;
  } catch (e) {
    audit('read', { ids: all ? '*' : requested, ok: false, error: e.message });
    throw e;
  }
}

function writeSecrets(map, key, header) {
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: DIR_MODE });
  const tmp = `${SECRETS_PATH}.tmp-${process.pid}`;
  const blob = seal(key, map, header);
  if (header.key === 'passphrase') blob.v = 2;
  fs.writeFileSync(tmp, JSON.stringify(blob), { mode: FILE_MODE });
  fs.chmodSync(tmp, FILE_MODE);
  fs.renameSync(tmp, SECRETS_PATH);
  mirrorSoon();
}

const LOCK_WAIT_MS = 20_000;
/** Serialize read-modify-write vault updates across processes with an exclusive lock file. */
function withVaultLock(fn) {
  fs.mkdirSync(STATE_DIR, { recursive: true, mode: DIR_MODE });
  const lock = `${SECRETS_PATH}.lock`;
  const start = Date.now();
  let fd;
  for (;;) {
    try { fd = fs.openSync(lock, 'wx', FILE_MODE); break; } catch (e) {
      // Windows reports a lock file that another process is deleting (delete pending) as EPERM/EACCES.
      const busy = e.code === 'EEXIST' || (process.platform === 'win32' && (e.code === 'EPERM' || e.code === 'EACCES'));
      if (!busy) throw e;
      if (Date.now() - start > LOCK_WAIT_MS) {
        try { if (Date.now() - fs.statSync(lock).mtimeMs > 60_000) fs.unlinkSync(lock); } catch {}
        throw new Error(`vault is busy: timed out waiting for ${lock}`);
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
  }
  try { return fn(); } finally {
    try { fs.closeSync(fd); } catch {}
    try { fs.unlinkSync(lock); } catch {}
  }
}

/**
 * Apply `fn` to the stored map and save in the same mode; creates the master key only for a brand-new vault.
 * `after` runs once the vault is written, still under the lock.
 */
export function update(fn, ids, after) {
  return withVaultLock(() => {
    if (!vaultExists()) {
      // A key in the OS credential store would be readable by the agent.
      if (DEPLOYED) throw new Error(`Boundary Mode: ${SECRETS_PATH} is missing`);
      const map = {};
      const result = fn(map);
      writeSecrets(map, masterKey({ create: true }), { key: 'os-credential-store' });
      audit('write', { ids });
      after?.();
      return result;
    }
    const blob = readBlob();
    const key = keyFor(blob);
    const map = checkMap(unseal(key, blob, `${SECRETS_PATH} cannot be decrypted`));
    const result = fn(map);
    writeSecrets(map, key, blob.v === 2 ? { key: 'passphrase', kdf: blob.kdf } : { key: 'os-credential-store' });
    audit('write', { ids });
    after?.();
    return result;
  });
}

export function setSecret(id, value) {
  if (!id || typeof value !== 'string' || !value) throw new Error('secret id and a non-empty value are required');
  update((m) => { m[id] = value; }, [id]);
}

/** True when the id existed. */
export function deleteSecret(id) {
  if (!vaultExists()) return false;
  return update((m) => (Object.hasOwn(m, id) ? (delete m[id], true) : false), [id]);
}

// ---------- passphrase mode ----------
/**
 * Switch to passphrase mode: re-encrypt with a key derived from `phrase` and delete the OS-stored master key.
 * The caller (dashboard) stays unlocked. Works on an empty data dir too (creates an empty vault).
 */
export function protectVault(phrase) {
  if (typeof phrase !== 'string' || phrase.length < 8) throw new Error('the passphrase needs at least 8 characters');
  if (vaultMode() === 'passphrase') throw new Error('the vault already uses a passphrase; change it instead');
  const map = vaultExists() ? decrypt(readBlob()) : {};
  const kdf = newKdf();
  const key = kdfKey(phrase, kdf);
  writeSecrets(map, key, { key: 'passphrase', kdf });
  credential(KEY_ACCOUNT).deletePassword();
  memKey = key;
  notifyVaultChange();
  audit('protect');
}

export function changePassphrase(oldPhrase, phrase) {
  if (typeof phrase !== 'string' || phrase.length < 8) throw new Error('the new passphrase needs at least 8 characters');
  const blob = readBlob();
  if (blob.v !== 2) throw new Error('the vault does not use a passphrase yet');
  const map = checkMap(unseal(kdfKey(String(oldPhrase), blob.kdf), blob, 'wrong passphrase'));
  const kdf = newKdf();
  const key = kdfKey(phrase, kdf);
  // Sessions hold the old key: renew this process's own one, end any other.
  const s = session();
  writeSecrets(map, key, { key: 'passphrase', kdf });
  if (memKey) memKey = key;
  if (s?.pid === process.pid) writeSession({ ...s, key: key.toString('base64') });
  else if (s) dropSession();
  notifyVaultChange();
  audit('change-passphrase');
}

/** Written when Boundary Mode is enabled: the next unlock changes the vault key. */
export const REKEY_MARK = path.join(STATE_DIR, 'rekey');

/**
 * Check `phrase` and hold the key in this process. With `share`, also open a session for other processes
 * (proxies, CLI) that lasts while this process runs, at most `hours`.
 */
export function unlockVault(phrase, { share = false, hours = 12 } = {}) {
  const blob = readBlob();
  if (blob.v !== 2) return;
  let key;
  try {
    key = kdfKey(String(phrase ?? ''), blob.kdf);
    const map = unseal(key, blob, 'wrong passphrase');
    // Any program could read the key of an earlier unlock without Boundary Mode, so the first one here replaces it.
    if (DEPLOYED && fs.existsSync(REKEY_MARK)) {
      const kdf = newKdf();
      key = kdfKey(String(phrase), kdf);
      withVaultLock(() => writeSecrets(map, key, { key: 'passphrase', kdf }));
      fs.rmSync(REKEY_MARK, { force: true });
    }
  } catch (e) {
    audit('unlock', { ok: false, error: e.message });
    throw e;
  }
  // A shared unlock lives only in the session, so its expiry locks this process too.
  if (share) { memKey = null; writeSession({ key: key.toString('base64'), pid: process.pid, until: Date.now() + hours * 3600_000 }); }
  else memKey = key;
  notifyVaultChange();
  audit('unlock', { share, hours: share ? hours : undefined });
}

/** End the shared session (only this process's own one with `ownOnly`) and forget the key here. */
export function lockVault({ ownOnly = false } = {}) {
  const had = !!memKey;
  memKey = null;
  const s = readSession();
  if (s && (!ownOnly || s.pid === process.pid)) dropSession();
  notifyVaultChange();
  if (had || s) audit('lock');
}

// ---------- env ----------
export const refId = (v) => (typeof v === 'string' && v.startsWith(REF_PREFIX) ? v.slice(REF_PREFIX.length) : null);

/** True when vault id `id` lives under one of the allowed scopes. */
export function refInScope(id, scopes) {
  if (scopes === undefined || scopes === null) return true;
  const list = Array.isArray(scopes) ? scopes : [scopes];
  return list.some((scope) => {
    const prefix = String(scope).replace(/\/+$/, '');
    return prefix && id.startsWith(`${prefix}/`);
  });
}

/** Env with every "vault:<id>" value replaced; the vault is read only when a reference exists. */
export function resolveEnv(env = {}, scope) {
  const refs = Object.entries(env).map(([k, v]) => [k, refId(v)]).filter(([, id]) => id !== null);
  if (!refs.length) return env;
  for (const [k, id] of refs) {
    if (!refInScope(id, scope)) throw new Error(`${k}: secret "${id}" is not in the vault for this scope (vault reference is not allowed in ${scope}; use ${String(scope).replace(/\/+$/, '')}/...)`);
  }
  const secrets = readSecrets([...new Set(refs.map(([, id]) => id))]);
  const out = {};
  for (const [k, v] of Object.entries(env)) {
    const id = refId(v);
    if (id === null) out[k] = v;
    else if (Object.hasOwn(secrets, id)) out[k] = secrets[id];
    else throw new Error(`${k}: secret "${id}" is not in the vault (mcp-manager secrets set ${id})`);
  }
  return out;
}

/** A server's env with secrets decrypted, the active (or the given) SQL profile applied. */
export function serverEnv(c, name, profile = c.sql.active) {
  serverSpec(c, name, profile); // validates the server (and profile) exists
  const s = c.servers[name];
  const base = resolveEnv(s.env || {}, `servers/${name}`);
  if (name === c.sql.server && profile && c.sql.profiles?.[profile]) {
    const prof = resolveEnv(c.sql.profiles[profile], `profiles/${profile}`);
    return { ...base, ...prof };
  }
  return base;
}

const MIN_BACKUP_PASSPHRASE = 8;
function checkBackupPhrase(phrase) {
  if (typeof phrase !== 'string' || phrase.length < MIN_BACKUP_PASSPHRASE) throw new Error(`the backup passphrase needs at least ${MIN_BACKUP_PASSPHRASE} characters`);
}

/** `data` encrypted under a passphrase (PBKDF2 + AES-256-GCM): the format of vault and database connection backups. */
export function sealWithPhrase(data, phrase) {
  checkBackupPhrase(phrase);
  const kdf = newKdf();
  return seal(kdfKey(phrase, kdf), data, { kdf });
}

/** Opens a sealWithPhrase blob; `what` names the expected file in errors. */
export function openWithPhrase(blob, phrase, what) {
  if (!blob || typeof blob !== 'object' || blob.v !== 1) throw new Error(`not an ${what}`);
  try { checkKdf(blob.kdf, MIN_BACKUP_ITERATIONS); } catch (e) { throw new Error(`not an ${what} (${e.message})`); }
  return unseal(kdfKey(phrase, blob.kdf), blob, 'wrong passphrase or damaged backup');
}

/** Passphrase-encrypted backup of every secret (the master key is not part of it). */
export function exportSecrets(phrase) {
  checkBackupPhrase(phrase);
  const { [CONFIG_HEAD_ID]: _, ...secrets } = readSecrets();
  const blob = sealWithPhrase(secrets, phrase);
  audit('export');
  return blob;
}

/**
 * Merge a backup into the vault (backup values win). Without a master key (new machine, lost
 * credential) an existing OS-mode vault cannot be read: it is kept aside as secrets.enc.orphan-<ts>.
 * A passphrase vault must be unlocked first. Returns the number of imported secrets.
 */
export function importSecrets(blob, phrase) {
  const data = checkMap(openWithPhrase(blob, phrase, 'mcp-manager secrets backup'));
  delete data[CONFIG_HEAD_ID];
  if (vaultMode() === 'os' && !readCredential(KEY_ACCOUNT, KEY_EXPECTED_WAIT_MS)) fs.renameSync(SECRETS_PATH, `${SECRETS_PATH}.orphan-${Date.now()}`);
  update((m) => Object.assign(m, data), Object.keys(data));
  notifyVaultChange();
  audit('import', { ids: Object.keys(data) });
  return Object.keys(data).length;
}
