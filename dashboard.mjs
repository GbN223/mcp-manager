#!/usr/bin/env node
// PeterGuard: dashboard (http://127.0.0.1:4500, opened with a per-run access token) + CLI.
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs, parseEnv } from 'node:util';
import { loadConfig, serverSpec, redactEnv, spawnCommand, readHidden, SECRET_RE, UNSAFE_KEYS, DIR_MODE, FILE_MODE, ROOT, DATA_DIR, STATE_DIR, CONFIG_PATH } from './lib.mjs';
import { LOG_DIR, LOG_KEY_ID, logDay, logFile, openLine } from './logs.mjs';
import { pageRecords } from './log-page.mjs';
import { REVEAL_AGENTS, setReveal } from './reveal-install.mjs';
import { revealMap } from './reveal.mjs';
import { revealText } from './reveal-words.mjs';
import { forgetReplies, readReplies, repliesStamp } from './replies.mjs';
import { forgetTokens } from './token-store.mjs';
import { acceptConfig, adoptUnsigned, configChanges, revertConfig, saveConfig, trustedConfig, verifyConfig, CONFIG_KEY_ID, TAMPERED_MESSAGE } from './integrity.mjs';
import { AGENTS, agentById, isProxied } from './agents.mjs';
import { detectProjectHosts, installProject, projectKey, projectStatus, uninstallProject, PROJECT_HOST_IDS } from './projects.mjs';
import { changePassphrase, deleteSecret, exportSecrets, importSecrets, lockVault, protectVault, readAudit, readSecrets, refId, serverEnv, setSecret, setVaultActor, unlockVault, vaultStatus, CONFIG_HEAD_ID, REF_PREFIX, SECRETS_PATH, LOCKED_MESSAGE } from './vault.mjs';
import { auth as oauthFlow } from '@modelcontextprotocol/sdk/client/auth.js';
import { checkRemoteUrl, oauthIds, VaultOAuthProvider } from './oauth.mjs';
import { checkFolder, columnNames, doctor, listActions, runAction } from './actions.mjs';
import { migrateAll, plainSecrets } from './secrets-migrate.mjs';
import { COLUMN_EXAMPLES, Masker, maskData, validateMask, MASK_KEY_ID } from './mask.mjs';
import { decodeMask, profileColumns, removeProfileColumns, removeProfileNames, renamerFor, revealNames, saveProfileColumns } from './rename.mjs';
import { approveTool, decideApproval, listApprovals, listQuarantine, listSessionGrants, revokeSessionGrant, validatePolicy } from './guard.mjs';
import { pruneLogs, statsCsv, usageStats } from './stats.mjs';
import { guardInstalled, guardTargets, installGuard, uninstallGuard } from './dbguard.mjs';
import { accessOf, buildDbServer, connectionOf, dbCatalog, dbTypeOf, profileWithAccess, withAccess, withConnection } from './databases.mjs';
import { addDbServers, connectDb, DB_FILE, ensurePrereqs, ensureUvx, exportDb, importDb, setupServers } from './provision.mjs';
import { checkUpdate, installUpdate } from './update.mjs';
import { AGENT_ROOT, BOUNDARY_ACTIVE, BOUNDARY_APPLICABLE, DEPLOYED, boundaryEnabled, currentApp, isElevated, relaunchElevated } from './boundary-meta.mjs';
import { PASSPHRASE_NEEDED, applyUpdate, boundaryStatus, brokerOptions, disableBoundary, enableBoundary, ensureBroker, hasPassphrase, openDashboardMedium, openProtectedBrowser, openUrlMedium, pruneApps, removeProtected, runInApp, serverPath, spawnApp } from './boundary.mjs';
import { appOutdated, review } from './boundary-review.mjs';
import { removeUserFile, writeUserFile } from './user-files.mjs';
import { addSource, guardSupported, listSkills, removeSkill, skillState, skillsIn, syncSkill, updateSources } from './skillhub.mjs';

// The API needs this token: the loopback port is reachable by every local program and user, not only the browser.
const TOKEN_FILE = path.join(STATE_DIR, 'dashboard.token');
let accessCode = null; // set when the dashboard is served
const httpError = (status, message) => Object.assign(new Error(message), { status });
const runningActions = new Set(); // one concurrent run per action
let picking = false; // one native folder dialog at a time
let reviewed = null; // Boundary Mode: the update shown to the owner
let updating = { running: false, step: null, error: null };
let pulling = false; // one update of this folder at a time
const firstStarts = new Map(); // server name -> outcome of its first start
const FIRST_START_MS = 10 * 60_000; // a database package can take minutes to download

/**
 * Starts a newly added database server once, so its package is downloaded now and not within an agent's start
 * timeout, and keeps whether it works for the page to show.
 */
function firstStart(cfg, name) {
  firstStarts.set(name, { status: 'starting' });
  const s = { ...cfg.servers[name], timeout: FIRST_START_MS };
  doctor({ ...cfg, servers: { ...cfg.servers, [name]: s } }, [name])
    .then((r) => r.checks.find((x) => x.check === `server ${name}`))
    .then(({ status, detail }) => firstStarts.set(name, { status, detail }))
    .catch((e) => firstStarts.set(name, { status: 'fail', detail: e.message }));
}
// Fingerprint of this process's code: `open` replaces a running dashboard whose code differs (e.g. after an update).
const BUILD = crypto.createHash('sha256')
  .update(fs.readdirSync(ROOT).filter((f) => f.endsWith('.mjs')).sort().map((f) => f + fs.readFileSync(path.join(ROOT, f), 'utf8')).join('\0') + (DEPLOYED ? ROOT : ''))
  .digest('hex').slice(0, 16);

const PROXY = path.join(AGENT_ROOT, 'proxy.mjs').replaceAll('\\', '/');

/**
 * Secret values never land in config.json: a new value for a secret-named key goes to the vault as
 * "<scope>/<KEY>" and the config keeps "vault:<scope>/<KEY>"; "***" keeps what is stored.
 */
const scopePrefix = (scope) => String(scope).replace(/\/+$/, '');
/** A value already holding a "vault:<id>" reference must stay inside this config scope. */
function checkVaultRef(value, scope) {
  const id = refId(value);
  if (id === null) return;
  const prefix = scopePrefix(scope);
  if (!id.startsWith(`${prefix}/`)) throw httpError(400, `vault reference "${value}" is not allowed in ${scope}: references must point inside "${prefix}/..."`);
}

function mergeSecrets(next = {}, prev = {}, scope) {
  const o = {};
  for (const [k, v] of Object.entries(next)) {
    if (refId(v) !== null) { checkVaultRef(v, scope); o[k] = v; }
    else if (!SECRET_RE.test(k) || !v) o[k] = v;
    else if (v === '***') {
      if (prev[k] !== undefined) { checkVaultRef(prev[k], scope); o[k] = prev[k]; }
    }
    else {
      setSecret(`${scopePrefix(scope)}/${k}`, v);
      o[k] = REF_PREFIX + `${scopePrefix(scope)}/${k}`;
    }
  }
  return o;
}

/** Vault id -> the env keys that reference it. */
function secretUsers(c) {
  const used = new Map();
  const scan = (env, where) => { for (const [k, v] of Object.entries(env || {})) { const id = refId(v); if (id) used.set(id, [...(used.get(id) || []), `${where}.${k}`]); } };
  for (const [n, s] of Object.entries(c.servers)) { scan(s.env, `servers.${n}`); scan(s.headers, `servers.${n}.headers`); scan(s.oauth, `servers.${n}.oauth`); }
  for (const [n, p] of Object.entries(c.sql.profiles)) scan(p, `profiles.${n}`);
  return used;
}

/** Delete the vault entries `prevEnv` referenced that the saved config no longer uses. */
function dropUnused(prevEnv, c) {
  const used = secretUsers(c);
  for (const v of Object.values(prevEnv || {})) {
    const id = refId(v);
    // Only drop entries in user-configurable server/profile scopes; never internal keys or OAuth state.
    if (id && !used.has(id) && /^(?:servers|profiles)\/[^/]+\/.+/.test(id)) deleteSecret(id);
  }
}

function agentStatus(c) {
  return AGENTS.map((a) => {
    const detected = a.detected();
    let servers = {};
    let error;
    try { servers = detected ? a.read() : {}; } catch (e) { error = e.message; }
    const proxied = Object.entries(servers).filter(([, s]) => isProxied(s)).map(([n]) => n);
    const importable = Object.entries(servers).filter(([n, s]) => !notImportable(s) && !isProxied(s) && !c.servers[n]).map(([n]) => n);
    const skill = fs.existsSync(path.join(a.skillsDir, 'mcp-manager', 'SKILL.md'));
    return { id: a.id, name: a.name, file: a.file, skillsDir: a.skillsDir, detected, proxied, importable, other: Object.keys(servers).filter((n) => !proxied.includes(n)), skill, error };
  });
}

let outdated = { at: 0, value: false };
/** Asked on every page load, so the comparison is kept for a while. */
function codeOutdated() {
  if (Date.now() - outdated.at > 30_000) outdated = { at: Date.now(), value: appOutdated() };
  return outdated.value;
}

function publicConfig(c) {
  const servers = {};
  // codexExtra holds raw Codex TOML values; an inline `env = { KEY = "…" }` table carries secrets.
  const redactExtra = (x) => x && Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === 'env' || SECRET_RE.test(k) ? '***' : v]));
  for (const [n, s] of Object.entries(c.servers)) servers[n] = { ...s, env: redactEnv(s.env), headers: s.headers && redactEnv(s.headers), oauth: s.oauth && redactEnv(s.oauth), codexExtra: redactExtra(s.codexExtra) };
  const profiles = {};
  for (const [n, p] of Object.entries(c.sql.profiles)) profiles[n] = redactEnv(p);
  const agents = agentStatus(c);
  const installed = Object.fromEntries(Object.keys(c.servers).map((n) => [n, agents.filter((a) => a.proxied.includes(n)).map((a) => a.name)]));
  const projects = Object.fromEntries(Object.entries(c.projects || {}).map(([d, p]) => {
    let status = [];
    try { status = projectStatus(d, c); } catch (e) { status = [{ error: e.message }]; }
    return [d, { ...p, status }];
  }));
  let vault;
  try { vault = vaultStatus(); } catch (e) { vault = { mode: 'error', error: e.message }; }
  const { state } = verifyConfig();
  const integrity = { state, changes: state === 'tampered' ? configChanges() : null };
  // Access level of database servers (and of each SQL profile when the SQL server is one), from flags only.
  const access = {};
  for (const [n, s] of Object.entries(c.servers)) { const x = accessOf(s); if (x) access[n] = x; }
  const sqlSrv = c.servers[c.sql.server];
  const profileAccess = sqlSrv && dbTypeOf(sqlSrv)?.access?.apply ? Object.fromEntries(Object.entries(c.sql.profiles).map(([n, p]) => [n, accessOf(sqlSrv, { ...sqlSrv.env, ...p })])) : {};
  // Added database servers, edited on the SQL profiles tab; the SQL server's connections are the profiles themselves.
  const connections = {};
  for (const [n, s] of Object.entries(c.servers)) {
    const x = n !== c.sql.server && connectionOf(s);
    if (x) connections[n] = { ...x, values: redactEnv(x.values) };
  }
  const boundary = { active: BOUNDARY_ACTIVE, supported: BOUNDARY_APPLICABLE, elevated: isElevated(), platform: process.platform, passphrase: hasPassphrase(STATE_DIR), outdated: DEPLOYED && codeOutdated() };
  return { ...c, sig: undefined, servers, sql: { ...c.sql, profiles, access: profileAccess }, access, connections, integrity, agents, installed, projects, projectHosts: PROJECT_HOST_IDS, dataDir: DATA_DIR, boundary, vault: { ...c.vault, ...vault } };
}

export const EXCLUSIVE_MODES = ['off', 'warn', 'enforce'];

/** Doctor rows for exclusive mode: every agent entry that bypasses MCP Manager fails it. */
function exclusiveChecks(c) {
  if (c.exclusive === 'off') return [];
  const found = bypasses();
  if (!found.length) return [{ check: 'exclusive', status: 'pass', detail: `mode ${c.exclusive}: every agent MCP entry goes through MCP Manager` }];
  return found.map((b) => ({ check: `exclusive ${b.agent}/${b.name}`, status: 'fail', detail: `bypasses MCP Manager${b.reason ? ` (${b.reason}; enforce removes it)` : ''}; run: node dashboard.mjs enforce` }));
}

/**
 * Why an agent entry cannot come under MCP Manager, or null when it can: stdio servers always can; remote
 * ones need an http(s) url the bridge accepts.
 */
function notImportable(s) {
  if (!s.remote) return null;
  if (!s.url) return 'remote entry without a url';
  try { checkRemoteUrl(s.url); } catch (e) { return e.message; }
  return null;
}

/**
 * Pull servers from agent configs: stdio servers and remote (Streamable HTTP / SSE) ones. A server found in
 * several agents is assigned to each of them. Secret-named env and header values go straight to the vault;
 * a Codex `bearer_token_env_var` becomes an Authorization header taken from this machine's env.
 */
export function importFrom(ids = AGENTS.filter((a) => a.detected()).map((a) => a.id)) {
  const c = loadConfig();
  const added = [];
  for (const id of ids) {
    for (const [n, s] of Object.entries(agentById(id).read())) {
      if (isProxied(s) || UNSAFE_KEYS.has(n) || notImportable(s)) continue;
      if (Object.hasOwn(c.servers, n)) {
        if (!c.servers[n].agents?.includes(id)) (c.servers[n].agents ||= []).push(id), added.push(`${n} (+${id})`);
        continue;
      }
      if (s.remote) {
        const headers = { ...s.headers };
        if (s.bearerEnv && process.env[s.bearerEnv]) headers.Authorization = `Bearer ${process.env[s.bearerEnv]}`;
        c.servers[n] = { url: s.url, ...(s.sse ? { transport: 'sse' } : {}), ...(Object.keys(headers).length ? { headers: mergeSecrets(headers, {}, `servers/${n}/headers`) } : {}), enabled: true, agents: [id] };
      } else {
        c.servers[n] = { ...s, ...(s.env ? { env: mergeSecrets(s.env, {}, `servers/${n}`) } : {}), enabled: true, agents: [id] };
        if (n === c.sql.server && s.env?.MSSQL_SERVER) {
          const pname = s.env.MSSQL_DATABASE || 'default';
          c.sql.profiles[pname] = mergeSecrets(Object.fromEntries(Object.entries(s.env).filter(([k]) => k.startsWith('MSSQL_'))), {}, `profiles/${pname}`);
          if (!c.sql.active) c.sql.active = pname;
        }
      }
      added.push(`${n} (${id})`);
    }
  }
  saveConfig(c);
  return added;
}

/** Agent entries that do not go through MCP Manager: [{ agent, name, remote, reason? }]. */
export function bypasses() {
  const out = [];
  for (const a of AGENTS) {
    if (!a.detected()) continue;
    let servers;
    try { servers = a.read(); } catch (e) { out.push({ agent: a.id, name: '(config unreadable)', reason: e.message }); continue; }
    for (const [n, s] of Object.entries(servers)) if (!isProxied(s)) out.push({ agent: a.id, name: n, remote: !!s.remote, reason: notImportable(s) ?? undefined });
  }
  return out;
}

/**
 * Bring every bypassing entry under MCP Manager: import what can be imported, then reinstall those agents
 * exclusively (entries that cannot be imported are removed; every agent config keeps a .bak copy).
 * Returns the entries found; agents must be restarted to pick up the change.
 */
export function enforceExclusive() {
  const found = bypasses().filter((b) => b.name !== '(config unreadable)');
  if (!found.length) return [];
  const ids = [...new Set(found.map((b) => b.agent))];
  importFrom(ids);
  for (const id of ids) install(id, { exclusive: true });
  return found;
}

const originalSpec = ({ enabled, agents, ...spec }) => spec;

/**
 * Sync one agent: every server assigned to it runs through the proxy, even when disabled,
 * so enabling or disabling it from the dashboard takes effect without restarting the agent.
 * Proxied entries no longer assigned are removed from the agent.
 */
export function install(id, { exclusive = false } = {}) {
  const c = loadConfig();
  const a = agentById(id);
  const current = a.read();
  const set = {};
  const remove = [];
  for (const [n, s] of Object.entries(c.servers)) {
    // omp's tool-call deadline must leave the user time to answer the approval shown inside omp.
    const timeout = id === 'omp' && s.timeout ? Math.max(s.timeout, OMP_MIN_TIMEOUT_MS) : s.timeout;
    if (s.agents?.includes(id)) set[n] = { command: 'node', args: [PROXY, n], timeout, codexExtra: s.codexExtra };
    else if (isProxied(current[n])) remove.push(n);
  }
  // Exclusive: the agent keeps only MCP Manager's entries.
  if (exclusive) for (const n of Object.keys(current)) if (!set[n] && !remove.includes(n)) remove.push(n);
  a.write(set, remove);
  if (id === 'omp') writeUserFile(ompApprovalExtension(), `export { default } from ${JSON.stringify(pathToFileURL(path.join(AGENT_ROOT, 'omp-approval.mjs')).href)};\n`);
  if (c.mask.reveal) syncReveal(id, true);
  return Object.keys(set).filter((n) => isProxied(set[n]));
}

const OMP_MIN_TIMEOUT_MS = 6 * 60_000; // above the proxy's 5 min wait for that approval

/** The omp extension that shows held calls inside omp (omp-approval.mjs). */
const ompApprovalExtension = () => path.join(path.dirname(agentById('omp').skillsDir), 'extensions', 'mcp-manager-approval.ts');

/** Restore original commands for servers this agent runs through the proxy. */
export function uninstall(id) {
  const c = loadConfig();
  const a = agentById(id);
  const set = {};
  // A remote server has no command of its own to restore; its proxied entry stays.
  for (const [n, s] of Object.entries(a.read())) if (isProxied(s) && c.servers[n] && !c.servers[n].url) set[n] = originalSpec(c.servers[n]);
  a.write(set);
  if (id === 'omp') removeUserFile(ompApprovalExtension());
  syncReveal(id, false);
  return Object.keys(set);
}

/** The reply decoder of one agent; what is left to do by hand goes to stderr and is returned. */
function syncReveal(id, on) {
  let todo;
  try { todo = setReveal(id, on, { root: AGENT_ROOT }); }
  catch (e) { todo = `${id}: reply decoder not ${on ? 'installed' : 'removed'}: ${e.message}`; }
  if (todo) process.stderr.write(`[reveal] ${todo}\n`);
  return todo;
}

/** Aliases and masked tokens of a pasted reply back into real names and values. */
const decodeReply = (text, mask) => {
  const map = revealMap(mask);
  return revealText(text, (w) => map.get(w));
};

// The Replies tab polls; the name map is only rebuilt when a reply or the mask rules changed.
let replyCache = { stamp: null, replies: [] };
function decodedReplies(mask) {
  const stamp = `${repliesStamp()}\n${JSON.stringify(mask)}`;
  if (stamp !== replyCache.stamp) {
    const saved = readReplies();
    const map = saved.length ? revealMap(mask) : null;
    replyCache = { stamp, replies: saved.map((r) => ({ ...r, text: revealText(r.text, (w) => map.get(w)) })) };
  }
  return replyCache.replies;
}

/** Copy skills/mcp-manager into an agent's global skills folder. */
export function installSkill(id) {
  syncSkill(skillsIn(ROOT).find((s) => s.name === 'mcp-manager'), id, { force: true });
  return path.join(agentById(id).skillsDir, 'mcp-manager');
}

/** Tools tab: skills of the built-in folder and configured sources, with their state in every agent. */
function skillsOverview(specs) {
  const { sources, skills } = listSkills(specs, DATA_DIR);
  const agents = AGENTS.map((a) => ({ id: a.id, name: a.name, detected: a.detected(), guard: guardSupported(a.id) }));
  const stateOf = (s, id) => { try { return skillState(s, id); } catch (e) { return `error: ${e.message}`; } };
  return {
    sources,
    agents,
    skills: skills.map((s) => ({ name: s.name, description: s.description, source: s.source, builtin: s.builtin, guard: s.guard,
      state: Object.fromEntries(agents.map((a) => [a.id, stateOf(s, a.id)])) })),
  };
}

/** `want` maps skill name → agent ids that should have it; other agents lose only copies PeterGuard wrote. */
function applySkills(specs, want, force) {
  const { skills } = listSkills(specs, DATA_DIR);
  return Object.entries(want).flatMap(([name, ids]) => {
    const skill = skills.find((s) => s.name === name);
    if (!skill) return [{ name, agent: null, state: 'error: no such skill' }];
    return AGENTS.map((a) => {
      const wanted = ids.includes(a.id);
      try { return { name, agent: a.id, wanted, state: wanted ? syncSkill(skill, a.id, { force }) : removeSkill(skill, a.id) }; }
      catch (e) { return { name, agent: a.id, wanted, state: `error: ${e.message}` }; }
    });
  });
}

const LOG_READ_MAX = 16 * 1024 * 1024; // newest bytes read per request; the UI polls every 2 s
/** One day's records as `pageRecords` picks them. `truncated`: the oldest of the day were not read. */
function readLogs({ date, ...query }) {
  // date names a file inside LOG_DIR; anything else could walk out of it.
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw httpError(400, 'date must be YYYY-MM-DD');
  const day = date || logDay();
  const f = logFile(day);
  if (!fs.existsSync(f)) return { rows: [], more: false, truncated: false };
  const size = fs.statSync(f).size;
  const start = Math.max(0, size - LOG_READ_MAX);
  const buf = Buffer.alloc(size - start);
  const fd = fs.openSync(f, 'r');
  try { fs.readSync(fd, buf, 0, buf.length, start); } finally { fs.closeSync(fd); }
  let text = buf.toString('utf8');
  if (start) text = text.slice(text.indexOf('\n') + 1); // drop the partial first line
  const lines = text.split('\n').filter(Boolean);
  return { ...pageRecords(lines, (l) => openLine(l, day), query), truncated: start > 0 };
}

const BODY_MAX = 1024 * 1024;
const body = (req) => new Promise((ok, bad) => {
  let d = '';
  req.on('data', (x) => {
    d += x;
    if (d.length <= BODY_MAX) return;
    req.removeAllListeners('data').removeAllListeners('end').resume(); // drain without keeping it, then answer
    bad(httpError(413, 'request body too large'));
  });
  req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch { bad(httpError(400, 'invalid JSON body')); } });
});
const SECURITY_HEADERS = { 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store' };
const json = (res, code, o) => { res.writeHead(code, { ...SECURITY_HEADERS, 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); };

/** The page, with a per-response nonce: only its own script runs, and no other site may frame it. */
function sendPage(res) {
  const nonce = crypto.randomBytes(16).toString('base64');
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8').replace('<script>', `<script nonce="${nonce}">`);
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  });
  res.end(html);
}

/** Proof that this process holds the access code, without revealing it: HMAC of a caller-chosen nonce. */
const proofFor = (code, nonce) => crypto.createHmac('sha256', code).update(nonce).digest('hex');

function authorized(req) {
  const m = /^Bearer (\S+)$/.exec(req.headers.authorization || '');
  if (!m || !accessCode) return false;
  const got = Buffer.from(m[1]);
  const want = Buffer.from(accessCode);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

const isObj = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
const strMap = (x) => isObj(x) && Object.values(x).every((v) => typeof v === 'string');
function checkName(n) {
  if (!n || UNSAFE_KEYS.has(n)) throw httpError(400, `invalid name "${n}"`);
}
function validateServer(s) {
  const fail = (m) => { throw httpError(400, m); };
  if (!isObj(s)) fail('server must be an object');
  if (s.url !== undefined) {
    if (typeof s.url !== 'string') fail('url must be a string');
    try { checkRemoteUrl(s.url); } catch (e) { fail(e.message); }
  } else if (typeof s.command !== 'string' || !s.command.trim()) fail('command (or url, for a remote server) is required');
  if ((s.headers !== undefined || s.oauth !== undefined || s.transport !== undefined) && s.url === undefined) fail('headers, oauth and transport need a url');
  if (s.transport !== undefined && !['http', 'sse'].includes(s.transport)) fail('transport must be http or sse');
  if (s.args !== undefined && !(Array.isArray(s.args) && s.args.every((a) => typeof a === 'string'))) fail('args must be a list of strings');
  if (s.env !== undefined && !strMap(s.env)) fail('env values must be strings');
  if (s.cwd !== undefined && typeof s.cwd !== 'string') fail('cwd must be a string');
  if (s.enabled !== undefined && typeof s.enabled !== 'boolean') fail('enabled must be true or false');
  if (s.timeout !== undefined && !(Number.isFinite(s.timeout) && s.timeout > 0)) fail('timeout must be a positive number');
  if (s.agents !== undefined && !(Array.isArray(s.agents) && s.agents.every((a) => AGENTS.some((x) => x.id === a)))) fail('agents must be known agent ids');
  if (s.headers !== undefined && !strMap(s.headers)) fail('header values must be strings');
  if (s.oauth !== undefined && !(strMap(s.oauth) && Object.keys(s.oauth).every((k) => ['clientId', 'clientSecret', 'scope'].includes(k)))) fail('oauth may hold clientId, clientSecret and scope (strings)');
  // Written verbatim into Codex TOML: a line break would inject arbitrary sections.
  if (s.codexExtra !== undefined && !(strMap(s.codexExtra) && Object.values(s.codexExtra).every((v) => !/[\r\n]/.test(v)))) fail('codexExtra values must be single-line strings');
}

/**
 * Blocks DNS rebinding (Host must be the dashboard's own address) and cross-site
 * requests from a browser (Origin must be local; writes must be JSON, which forces a
 * CORS preflight that this server never grants). Returns a reason, or null when allowed.
 */
function rejectRequest(req) {
  const port = loadConfig().dashboardPort;
  const local = [`localhost:${port}`, `127.0.0.1:${port}`];
  if (!local.includes(req.headers.host)) return 'bad Host header';
  const origin = req.headers.origin;
  if (origin !== undefined && !local.some((h) => origin === `http://${h}`)) return 'cross-origin request';
  if (req.method !== 'GET' && !String(req.headers['content-type'] || '').startsWith('application/json')) return 'JSON content-type required';
  return null;
}

async function route(req, res) {
  const denied = rejectRequest(req);
  if (denied) return json(res, 403, { error: denied });
  const u = new URL(req.url, 'http://x');
  const p = u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const m = req.method;
  if (m === 'GET' && u.pathname === '/') return sendPage(res);
  // The browser returns here from an upstream sign-in; the unguessable state stands in for the access code.
  if (m === 'GET' && u.pathname === '/oauth/callback') return oauthCallback(u, res);
  const publicAssets = {
    '/peter-guard-logo.svg': ['public/peter-guard-logo.svg', 'image/svg+xml'],
    '/peter-guard-logo.png': ['public/peter-guard-logo.png', 'image/png'],
    '/favicon.ico': ['public/peter-guard-logo.ico', 'image/x-icon'],
  };
  if (m === 'GET' && Object.hasOwn(publicAssets, u.pathname)) {
    const [rel, type] = publicAssets[u.pathname];
    try {
      const buf = fs.readFileSync(path.join(ROOT, rel));
      res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': type, 'cache-control': 'public, max-age=3600' });
      return res.end(buf);
    } catch { return json(res, 404, { error: 'not found' }); }
  }
  if (p[0] !== 'api') return json(res, 404, { error: 'not found' });
  const [, a, b, n] = p;
  const nonce = u.searchParams.get('nonce') || '';
  if (m === 'GET' && a === 'proof' && accessCode && /^[\w-]{16,128}$/.test(nonce)) return json(res, 200, { proof: proofFor(accessCode, nonce), build: BUILD });
  if (!authorized(req)) return json(res, 401, { error: 'missing or wrong access code; open the dashboard with `node dashboard.mjs open`' });
  if (m === 'POST' && a === 'shutdown') {
    res.on('finish', () => process.exit(0));
    return json(res, 200, { ok: true });
  }
  const c = loadConfig();

  if (m === 'GET' && a === 'config') return json(res, 200, publicConfig(c));
  // One-click Boundary Mode from the Approvals tab: a detached helper does the move outside this
  // dashboard (which it stops), so the HTTP reply is sent before the window/page is replaced.
  if (m === 'POST' && a === 'boundary' && (b === 'enable' || b === 'disable')) {
    if (!BOUNDARY_APPLICABLE) throw httpError(400, 'Boundary Mode is only available on Windows with the normal data folder (not MCP_MANAGER_HOME)');
    if (b === 'enable' && BOUNDARY_ACTIVE) throw httpError(409, 'Boundary Mode is already enabled');
    if (b === 'disable' && !BOUNDARY_ACTIVE) throw httpError(409, 'Boundary Mode is not enabled');
    if (updating.running) throw httpError(409, 'an update is being installed');
    if (!hasPassphrase(STATE_DIR)) throw httpError(409, PASSPHRASE_NEEDED);
    const args = ['boundary', b, '--open'];
    res.on('finish', () => setTimeout(() => {
      try {
        if (DEPLOYED) spawnApp(args, ROOT);
        else if (currentApp()) runInApp(args, { wait: false }).catch((e) => console.error(e.message));
        else relaunchElevated({ file: process.execPath, args: [path.join(ROOT, 'dashboard.mjs'), ...args], wait: false });
      } catch {}
    }, 150));
    return json(res, 202, { started: true, message: b === 'enable'
      ? 'Approve the Windows administrator prompt (UAC). The first time, PeterGuard installs its protected copy (about a minute). A new window opens when it is ready; then close this one.'
      : 'This window closes and PeterGuard opens again in your browser.' });
  }
  if (a === 'boundary' && b === 'update') {
    if (!DEPLOYED) throw httpError(400, 'Boundary Mode is off: PeterGuard runs the code of this folder directly');
    if (m === 'GET' && n === 'state') return json(res, 200, updating);
    if (updating.running) throw httpError(409, 'an update is being installed');
    if (m === 'GET') {
      reviewed = review({ serverPath: serverPath() });
      return json(res, 200, reviewed.shown);
    }
    if (m === 'POST') {
      // Installs the content captured for the page the owner read, whatever the folder holds by now.
      const { digest } = await body(req);
      if (!reviewed || digest !== reviewed.shown.digest) throw httpError(409, 'this is not the version shown last; review it again');
      const approved = reviewed;
      reviewed = null;
      updating = { running: true, step: 'Starting…', error: null };
      applyUpdate(approved, { onStep: (step) => { updating.step = step; }, reopen: () => openProtectedBrowser(`http://127.0.0.1:${c.dashboardPort}/#t=${accessCode}`) })
        .catch((e) => { updating = { running: false, step: null, error: e.message }; });
      return json(res, 202, updating);
    }
    return json(res, 405, {});
  }
  if (m === 'GET' && a === 'logs') {
    // The log stores results as the AI got them (aliased column/table names); the owner sees real names.
    const dm = decodeMask(c.mask);
    const found = readLogs(Object.fromEntries(u.searchParams));
    const rows = found.rows.map((r) => ({
      ...r,
      args: revealNames(r.args, dm),
      result: revealNames(r.result, dm),
      error: revealNames(r.error, dm),
    }));
    return json(res, 200, { ...found, rows });
  }
  if (m === 'GET' && a === 'log-dates') return json(res, 200, fs.existsSync(LOG_DIR) ? fs.readdirSync(LOG_DIR).filter((f) => f.endsWith('.jsonl')).map((f) => f.slice(0, -6)).sort().reverse() : []);
  // Doctor and actions start programs: only from verified settings, never from an outside edit.
  const runnable = () => {
    const t = trustedConfig();
    if (!t.config) throw httpError(409, t.state === 'locked' ? LOCKED_MESSAGE : TAMPERED_MESSAGE);
    return t.config;
  };
  if (a === 'skills') {
    // Sources and syncs write hooks into agents: only from verified settings.
    const specs = runnable().skillSources || [];
    if (m === 'GET' && !b) return json(res, 200, skillsOverview(specs));
    if (m === 'POST' && b === 'sync') {
      const { want, force } = await body(req);
      if (!isObj(want) || !Object.values(want).every((v) => Array.isArray(v) && v.every((id) => AGENTS.some((x) => x.id === id)))) throw httpError(400, 'want must map skill names to agent ids');
      return json(res, 200, { results: applySkills(specs, want, force === true), ...skillsOverview(specs) });
    }
    if (m === 'POST' && b === 'update') return json(res, 200, { updates: updateSources(specs, DATA_DIR), ...skillsOverview(specs) });
    if (b === 'sources' && (m === 'POST' || m === 'DELETE')) {
      const { source } = await body(req);
      if (typeof source !== 'string' || !source.trim()) throw httpError(400, 'source must be a folder or a git URL');
      const spec = source.trim();
      if (m === 'POST') try { addSource(spec, DATA_DIR); } catch (e) { throw httpError(400, String(e.stderr || e.message).trim()); }
      c.skillSources = m === 'POST' ? [...new Set([...specs, spec])] : specs.filter((s) => s !== spec);
      saveConfig(c);
      return json(res, 200, skillsOverview(c.skillSources));
    }
    return json(res, 404, {});
  }
  if (m === 'GET' && a === 'doctor') return json(res, 200, maskData(await doctor(runnable()), c.mask));
  if (m === 'GET' && a === 'actions' && !b) return json(res, 200, listActions(runnable()));
  if (m === 'POST' && a === 'integrity' && (b === 'accept' || b === 'revert')) {
    if (b === 'accept') acceptConfig(); else revertConfig();
    return json(res, 200, publicConfig(loadConfig()));
  }
  if (m === 'POST' && a === 'actions' && b) {
    // Only configured actions run, with their configured command and args; the body may only choose the folder.
    const rc = runnable();
    if (!Object.hasOwn(rc.actions || {}, b)) return json(res, 404, { error: `unknown action "${b}"` });
    const { cwd } = await body(req);
    if (cwd !== undefined) try { checkFolder(cwd); } catch (e) { throw httpError(400, e.message); }
    if (runningActions.has(b)) return json(res, 409, { error: `action "${b}" is already running` });
    runningActions.add(b);
    try {
      const { code, output } = await runAction(rc, b, [], { cwd });
      return json(res, 200, { code, output: maskData(output, c.mask) });
    } finally { runningActions.delete(b); }
  }
  if (m === 'POST' && a === 'pick-folder') {
    const { start } = await body(req);
    if (picking) return json(res, 409, { error: 'a folder dialog is already open' });
    picking = true;
    // A closed tab or reload closes the dialog too, so it never lingers unseen.
    const gone = new AbortController();
    res.on('close', () => { if (!res.writableFinished) gone.abort(); });
    try { return json(res, 200, { path: await pickFolder(typeof start === 'string' ? start : '', gone.signal) }); }
    catch (e) { throw httpError(501, e.message); }
    finally { picking = false; }
  }
  if (m === 'GET' && a === 'guard') return json(res, 200, { approvals: listApprovals(), quarantine: [], sessions: listSessionGrants() });
  if (m === 'POST' && a === 'session-revoke') {
    const { session, kind } = await body(req);
    try { revokeSessionGrant(String(session ?? ''), kind); } catch (e) { throw httpError(404, e.message); }
    return json(res, 200, { sessions: listSessionGrants() });
  }
  if (m === 'POST' && a === 'approvals' && b) {
    const { verdict, scope } = await body(req);
    try { decideApproval(b, verdict, scope, 'dashboard'); } catch (e) { throw httpError(400, e.message); }
    return json(res, 200, { approvals: listApprovals() });
  }
  if (m === 'POST' && a === 'quarantine' && b) {
    const { name, fp } = await body(req);
    try { approveTool(b, name, fp); } catch (e) { throw httpError(409, e.message); }
    return json(res, 200, { quarantine: listQuarantine() });
  }
  if (m === 'PUT' && a === 'policy') {
    const pol = await body(req);
    try { validatePolicy(pol); } catch (e) { throw httpError(400, e.message); }
    const boundary = BOUNDARY_ACTIVE;
    if (boundary && pol.yoloUntil) throw httpError(400, 'YOLO cannot be enabled in Boundary Mode (approval popups must stay in the elevated trusted side)');
    c.policy = { writes: pol.writes, rules: pol.rules.map(({ server, tool, action }) => ({ server, tool, action })), quarantine: false, validate: pol.validate, yoloUntil: pol.yoloUntil === undefined ? c.policy.yoloUntil : pol.yoloUntil, securityMode: boundary ? 'boundary' : 'local' };
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (m === 'GET' && a === 'stats') {
    const st = usageStats(u.searchParams.get('days')); // built from logs, which hold masked data only
    if (u.searchParams.get('format') !== 'csv') return json(res, 200, st);
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="mcp-usage-${st.from}_${st.to}.csv"` });
    return res.end(statsCsv(st));
  }
  if (m === 'PUT' && a === 'retention') {
    const { days } = await body(req);
    if (!(Number.isInteger(days) && days >= 1 && days <= 3650)) throw httpError(400, 'days must be a whole number from 1 to 3650');
    c.logRetentionDays = days;
    saveConfig(c);
    return json(res, 200, { ...publicConfig(c), pruned: pruneLogs(days) });
  }
  if (a === 'exclusive') {
    if (m === 'PUT' && !b) {
      const { mode } = await body(req);
      if (!EXCLUSIVE_MODES.includes(mode)) throw httpError(400, `mode must be one of: ${EXCLUSIVE_MODES.join(', ')}`);
      c.exclusive = mode;
      saveConfig(c);
      const found = mode === 'enforce' ? enforceExclusive() : [];
      return json(res, 200, { enforced: found, config: publicConfig(loadConfig()) });
    }
    if (m === 'POST' && b === 'enforce') return json(res, 200, { enforced: enforceExclusive(), config: publicConfig(loadConfig()) });
    return json(res, 404, {});
  }
  if (a === 'agents' && b && m === 'POST') {
    const ops = { import: () => importFrom([b]), install: () => install(b), uninstall: () => uninstall(b), skill: () => installSkill(b) };
    if (!Object.hasOwn(ops, n)) return json(res, 404, {});
    try { agentById(b); } catch (e) { throw httpError(404, e.message); }
    return json(res, 200, { result: ops[n](), config: publicConfig(loadConfig()) });
  }

  if (a === 'vault') {
    if (m === 'GET' && !b) return json(res, 200, { ...publicConfig(c).vault, audit: readAudit({ date: u.searchParams.get('date') || undefined, limit: 300 }) });
    if (m !== 'POST' && m !== 'PUT') return json(res, 405, {});
    const x = await body(req);
    const hours = c.vault.lockAfterHours;
    try {
      if (b === 'unlock') { unlockVault(x.passphrase, { share: true, hours }); adoptUnsigned(); }
      else if (b === 'lock') lockVault();
      else if (b === 'protect') { protectVault(x.passphrase); unlockVault(x.passphrase, { share: true, hours }); adoptUnsigned(); }
      else if (b === 'passphrase') changePassphrase(x.old, x.passphrase);
      else if (b === 'settings') {
        if (!(Number.isFinite(x.lockAfterHours) && x.lockAfterHours > 0 && x.lockAfterHours <= 720)) throw new Error('lockAfterHours must be from 1 to 720');
        c.vault = { ...c.vault, lockAfterHours: x.lockAfterHours };
        saveConfig(c);
      } else return json(res, 404, {});
    } catch (e) { throw httpError(e.status || 400, e.message); }
    return json(res, 200, publicConfig(loadConfig()).vault);
  }
  if (m === 'GET' && a === 'databases' && b) return json(res, 200, maskData(firstStarts.get(b) ?? { status: 'unknown' }, c.mask));
  if (m === 'GET' && a === 'databases') return json(res, 200, dbCatalog());
  if (a === 'update' && (m === 'GET' || m === 'POST')) {
    if (pulling) throw httpError(409, 'an update is being installed');
    const { to } = m === 'POST' ? await body(req) : {};
    pulling = m === 'POST';
    try { return json(res, 200, m === 'POST' ? await installUpdate({ to }) : await checkUpdate()); }
    catch (e) { throw httpError(400, e.message); }
    finally { pulling = false; }
  }
  if (m === 'POST' && a === 'databases') {
    const { name, type, values, level, agents } = await body(req);
    if (typeof name !== 'string') throw httpError(400, 'name is required');
    checkName(name);
    if (Object.hasOwn(c.servers, name)) throw httpError(409, `server "${name}" already exists`);
    if (values !== undefined && !isObj(values)) throw httpError(400, 'values must be an object');
    let s;
    try {
      s = buildDbServer(type, values, level);
      // Boundary Mode installs nothing from this elevated process.
      if (s.command === 'uvx') s.command = await ensureUvx(DEPLOYED ? { install: false } : {});
    } catch (e) { throw httpError(400, e.message); }
    if (agents !== undefined) s.agents = agents;
    validateServer(s);
    const next = loadConfig(); // installing uv takes a while; other edits may have been saved meanwhile
    if (Object.hasOwn(next.servers, name)) throw httpError(409, `server "${name}" already exists`);
    next.servers[name] = { ...s, env: mergeSecrets(s.env, {}, `servers/${name}`) };
    saveConfig(next);
    firstStart(runnable(), name);
    return json(res, 200, publicConfig(next));
  }
  if (m === 'PUT' && a === 'access' && b) {
    if (!Object.hasOwn(c.servers, b)) throw httpError(404, `unknown server "${b}"`);
    const { level, profile } = await body(req);
    try {
      if (profile !== undefined) {
        if (b !== c.sql.server || typeof profile !== 'string' || !Object.hasOwn(c.sql.profiles, profile)) throw new Error(`unknown profile "${profile}" for ${b}`);
        c.sql.profiles[profile] = profileWithAccess(c.servers[b], c.sql.profiles[profile], level);
      } else c.servers[b] = withAccess(c.servers[b], level);
    } catch (e) { throw httpError(400, e.message); }
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (m === 'PUT' && a === 'connections' && b) {
    const prev = Object.hasOwn(c.servers, b) && b !== c.sql.server ? c.servers[b] : null;
    if (!prev || !connectionOf(prev)) throw httpError(404, `"${b}" is not a database connection`);
    const values = await body(req);
    if (!strMap(values)) throw httpError(400, 'connection values must be strings');
    let next;
    try { next = withConnection(prev, values); } catch (e) { throw httpError(400, e.message); }
    validateServer(next);
    c.servers[b] = { ...next, env: mergeSecrets(next.env, prev.env, `servers/${b}`) };
    saveConfig(c);
    dropUnused(prev.env, c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'servers' && b && n && m === 'POST') {
    if (!Object.hasOwn(c.servers, b) || !c.servers[b].url) throw httpError(404, `"${b}" is not a remote server`);
    if (n === 'signout') {
      for (const id of Object.values(oauthIds(b))) deleteSecret(id);
      delete c.servers[b].signedInAt;
      saveConfig(c);
      return json(res, 200, publicConfig(c));
    }
    if (n !== 'signin') return json(res, 404, {});
    if (!c.servers[b].oauth) throw httpError(400, `"${b}" does not use OAuth`);
    return json(res, 200, await startSignIn(c, b));
  }
  if (a === 'servers' && b) {
    checkName(b);
    const prev = Object.hasOwn(c.servers, b) ? c.servers[b] : undefined;
    if (m === 'DELETE') {
      delete c.servers[b];
      if (prev?.oauth) for (const id of Object.values(oauthIds(b))) deleteSecret(id);
    } else if (m === 'PUT') {
      const s = await body(req);
      validateServer(s);
      // The form does not send timeout/codexExtra (codexExtra reaches it redacted); keep the stored ones.
      const next = { timeout: prev?.timeout, codexExtra: prev?.codexExtra, transport: s.url && s.url === prev?.url ? prev.transport : undefined, ...s, env: mergeSecrets(s.env, prev?.env, `servers/${b}`) };
      if (s.headers) next.headers = mergeSecrets(s.headers, prev?.headers, `servers/${b}/headers`);
      if (s.oauth) next.oauth = mergeSecrets(s.oauth, prev?.oauth, `servers/${b}/oauth`);
      // Same upstream and client: the stored sign-in still applies.
      if (prev?.signedInAt && prev.url === s.url && s.oauth?.clientId === prev.oauth?.clientId) next.signedInAt = prev.signedInAt;
      c.servers[b] = next;
    } else return json(res, 405, {});
    saveConfig(c);
    for (const k of ['env', 'headers', 'oauth']) dropUnused(prev?.[k], c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'sql') {
    if (b === 'profiles' && n) {
      checkName(n);
      const prev = Object.hasOwn(c.sql.profiles, n) ? c.sql.profiles[n] : undefined;
      if (m === 'DELETE') { delete c.sql.profiles[n]; c.sql.hideAll = (c.sql.hideAll ?? []).filter((p) => p !== n); if (c.sql.active === n) c.sql.active = Object.keys(c.sql.profiles)[0] || ''; removeProfileNames(n); removeProfileColumns(n); }
      else if (m === 'PUT') {
        const pr = await body(req);
        if (!strMap(pr)) throw httpError(400, 'profile values must be strings');
        c.sql.profiles[n] = mergeSecrets(pr, prev, `profiles/${n}`);
        if (prev && JSON.stringify(pr) !== JSON.stringify(prev)) { removeProfileNames(n); removeProfileColumns(n); }
      } else return json(res, 405, {});
      saveConfig(c);
      dropUnused(prev, c);
      return json(res, 200, publicConfig(c));
    } else if (b === 'active' && m === 'POST') {
      const { profile } = await body(req);
      if (typeof profile !== 'string' || !Object.hasOwn(c.sql.profiles, profile)) return json(res, 400, { error: 'unknown profile' });
      c.sql.active = profile;
    } else if (b === 'columns' && m === 'POST') {
      const { profile } = await body(req);
      if (typeof profile !== 'string' || !Object.hasOwn(c.sql.profiles, profile)) return json(res, 400, { error: 'unknown profile' });
      let found;
      try { found = await columnNames(c, profile); } catch (e) { throw httpError(502, `could not read the columns: ${e.message}`); }
      saveProfileColumns(profile, found.columns, found.databases);
      return json(res, 200, { columns: found.columns.length, databases: found.databases });
    } else if (b === 'hide-all' && m === 'PUT') {
      const { profile, on } = await body(req);
      if (typeof profile !== 'string' || !Object.hasOwn(c.sql.profiles, profile)) return json(res, 400, { error: 'unknown profile' });
      c.sql.hideAll = (c.sql.hideAll ?? []).filter((p) => p !== profile).concat(on ? [profile] : []);
      if (!on) removeProfileNames(profile);
    } else if (b === 'settings' && m === 'PUT') {
      const { server } = await body(req);
      if (typeof server !== 'string') throw httpError(400, 'server must be a name');
      c.sql.server = server;
    } else return json(res, 404, {});
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'projects' && b) {
    const dir = projectKey(c, b);
    if (m === 'PUT') {
      setProject(c, dir, await body(req));
      saveConfig(c);
      return json(res, 200, publicConfig(c));
    }
    if (!Object.hasOwn(c.projects || {}, dir)) throw httpError(404, `project "${dir}" not in config`);
    if (m === 'DELETE') {
      uninstallProject(dir, c);
      delete c.projects[dir];
      saveConfig(c);
      return json(res, 200, publicConfig(c));
    }
    const ops = { install: installProject, uninstall: uninstallProject };
    if (m !== 'POST' || !Object.hasOwn(ops, n)) return json(res, 404, {});
    return json(res, 200, { result: ops[n](dir, c), config: publicConfig(c) });
  }
  if (a === 'decode' && m === 'POST') {
    const { text } = await body(req);
    return json(res, 200, { text: decodeReply(String(text ?? ''), c.mask) });
  }
  if (a === 'replies' && m === 'GET') return json(res, 200, decodedReplies(c.mask));
  if (a === 'hidden-names' && m === 'GET') return json(res, 200, { names: renamerFor(decodeMask(c.mask))?.names ?? [] });
  // What the masking tab's settings, saved or not, do to column names. Only kinds are decided here, so any key will do.
  if (a === 'mask-columns' && m === 'POST') {
    const { columns, keep, unmask, strict, names = [] } = await body(req);
    const mk = { enabled: true, columns, keep, unmask, strict, patterns: [] };
    try { validateMask(mk); } catch (e) { throw httpError(400, e.message); }
    const masker = new Masker({ key: 'preview', columns, keep, unmask, strict });
    const rules = new Masker({ key: 'preview' }); // without settings: only these can be unticked
    return json(res, 200, {
      builtIn: Object.entries(COLUMN_EXAMPLES),
      checked: names.map((name) => [String(name), masker.columnPlan(name)]),
      profiles: profileColumns().map((p) => ({ profile: p.profile, databases: p.databases, columns: p.columns.map((name) => [name, masker.columnPlan(name), rules.classify(name)]) })),
    });
  }
  if (a === 'mask' && m === 'PUT') {
    const mk = await body(req);
    try { validateMask(mk); } catch (e) { throw httpError(400, e.message); }
    const toggled = !!c.mask.reveal !== !!mk.reveal;
    c.mask = mk;
    saveConfig(c);
    if (toggled && !mk.reveal) { forgetTokens(); forgetReplies(); }
    // Saving again while it is on repairs an agent installed since, or one this version newly supports.
    const todo = toggled || mk.reveal ? REVEAL_AGENTS.filter((id) => agentById(id).detected()).map((id) => syncReveal(id, !!mk.reveal)).filter(Boolean) : [];
    return json(res, 200, { ...publicConfig(c), todo });
  }
  json(res, 404, { error: 'not found' });
}

/**
 * Windows folder dialog: the Explorer-style one (address bar, paste a path) via IFileOpenDialog with
 * FOS_PICKFOLDERS. The dashboard is a background process, so Windows will not hand its dialog the
 * foreground on its own: the dialog is owned by a transparent topmost window on the screen under the
 * mouse (where Browse… was just clicked), which borrows the foreground window's input queue to take focus.
 */
const WIN_PICKER = `Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FolderPicker {
  [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")] class FileOpenDialog {}
  [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IShellItem {
    void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
    void GetParent(out IShellItem ppsi);
    void GetDisplayName(uint sigdn, [MarshalAs(UnmanagedType.LPWStr)] out string name);
    void GetAttributes(uint mask, out uint attrs);
    void Compare(IShellItem psi, uint hint, out int order);
  }
  [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IFileDialog {
    [PreserveSig] int Show(IntPtr parent);
    void SetFileTypes(uint count, IntPtr specs);
    void SetFileTypeIndex(uint index);
    void GetFileTypeIndex(out uint index);
    void Advise(IntPtr events, out uint cookie);
    void Unadvise(uint cookie);
    void SetOptions(uint options);
    void GetOptions(out uint options);
    void SetDefaultFolder(IShellItem item);
    void SetFolder(IShellItem item);
    void GetFolder(out IShellItem item);
    void GetCurrentSelection(out IShellItem item);
    void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
    void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
    void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
    void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
    void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
    void GetResult(out IShellItem item);
  }
  [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
  static extern void SHCreateItemFromParsingName(string path, IntPtr pbc, [MarshalAs(UnmanagedType.LPStruct)] Guid riid, out IShellItem item);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, IntPtr pid);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] static extern bool AttachThreadInput(uint attach, uint to, bool on);
  [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("user32.dll")] static extern bool BringWindowToTop(IntPtr hwnd);
  public static void Front(IntPtr hwnd) {
    uint fg = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero), me = GetCurrentThreadId();
    bool joined = fg != 0 && fg != me && AttachThreadInput(me, fg, true);
    BringWindowToTop(hwnd);
    SetForegroundWindow(hwnd);
    if (joined) AttachThreadInput(me, fg, false);
  }
  public static string Pick(IntPtr owner, string title, string start) {
    var d = (IFileDialog)new FileOpenDialog();
    d.SetOptions(0x20 | 0x40 | 0x8); // FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR
    d.SetTitle(title);
    if (!String.IsNullOrEmpty(start) && System.IO.Directory.Exists(start)) {
      IShellItem folder;
      SHCreateItemFromParsingName(start, IntPtr.Zero, typeof(IShellItem).GUID, out folder);
      d.SetFolder(folder);
    }
    if (d.Show(owner) != 0) return ""; // cancelled
    IShellItem result; string path;
    d.GetResult(out result);
    result.GetDisplayName(0x80058000, out path); // SIGDN_FILESYSPATH
    return path;
  }
}
'@
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$area = [System.Windows.Forms.Screen]::FromPoint([System.Windows.Forms.Cursor]::Position).WorkingArea
$o = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; FormBorderStyle = 'None'; Opacity = 0; StartPosition = 'Manual' }
$o.Bounds = New-Object System.Drawing.Rectangle(($area.X + [int]($area.Width / 2)), ($area.Y + [int]($area.Height / 3)), 1, 1)
$o.Show(); $o.Hide(); $o.Show() # the first ShowWindow takes the hidden-window flag the dashboard starts us with
[FolderPicker]::Front($o.Handle)
[Console]::Out.Write([FolderPicker]::Pick($o.Handle, 'PeterGuard: choose a folder', $env:MCPM_START))`;

/**
 * Native folder dialog on this machine (the dashboard only listens on 127.0.0.1, so it is the user's).
 * Resolves the chosen absolute path, or '' when cancelled or aborted by `signal` (or after 10 minutes).
 * `start` reaches the dialog through the env, never the command line.
 */
function pickFolder(start, signal) {
  const [command, args] = {
    win32: ['powershell.exe', ['-NoProfile', '-STA', '-EncodedCommand', Buffer.from(WIN_PICKER, 'utf16le').toString('base64')]],
    darwin: ['osascript', ['-e', 'POSIX path of (choose folder with prompt "PeterGuard: choose a folder")']],
  }[process.platform] ?? ['zenity', ['--file-selection', '--directory', '--title=PeterGuard: choose a folder', ...(start ? [`--filename=${start}${path.sep}`] : [])]];
  return new Promise((ok, fail) => {
    const child = spawn(command, args, { env: { ...process.env, MCPM_START: start }, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, signal, timeout: 600_000 });
    let out = '';
    child.stdout.setEncoding('utf8').on('data', (t) => (out += t));
    child.on('error', (e) => { if (e.name !== 'AbortError') fail(new Error(`no folder dialog available (${command}); type the path instead`)); });
    // osascript exits 1 and zenity exits 1 on cancel; an empty answer is a cancel too.
    child.on('close', () => {
      const p = out.trim();
      ok(p && p !== path.parse(p).root ? p.replace(/[\\/]+$/, '') : p); // keep "C:\" and "/" as they are
    });
  });
}

// ---------- upstream OAuth sign-in ----------
const signIns = new Map(); // state -> { name, provider, url, until }

/**
 * Start (or silently finish, when stored tokens still work) the OAuth sign-in to a remote server.
 * Returns { signedIn: true } or { url } for the browser to open; the provider waits for /oauth/callback.
 */
async function startSignIn(c, name) {
  const s = c.servers[name];
  for (const [k, v] of signIns) if (v.until < Date.now() || v.name === name) signIns.delete(k);
  let authUrl = null;
  const provider = new VaultOAuthProvider(name, s, { port: c.dashboardPort, onRedirect: (u) => { authUrl = String(u); } });
  let result;
  try { result = await oauthFlow(provider, { serverUrl: s.url, scope: s.oauth.scope || undefined }); }
  catch (e) { throw httpError(502, `sign-in to ${s.url} failed: ${e.message}`); }
  if (result === 'AUTHORIZED') { markSignedIn(name); return { signedIn: true }; }
  if (!authUrl) throw httpError(502, 'the authorization server gave no sign-in page');
  signIns.set(provider.state(), { name, provider, url: s.url, until: Date.now() + 10 * 60_000 });
  // The protected dashboard window reaches nothing but the dashboard: sign in with the user's browser.
  if (DEPLOYED) { openUrlMedium(authUrl); return { opened: true }; }
  return { url: authUrl };
}

function markSignedIn(name) {
  const c = loadConfig();
  if (!c.servers[name]) return;
  c.servers[name].signedInAt = new Date().toISOString();
  saveConfig(c);
}

async function oauthCallback(u, res) {
  const page = (code, text) => {
    res.writeHead(code, { ...SECURITY_HEADERS, 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
    res.end(`<!doctype html><meta charset="utf-8"><title>PeterGuard</title><body style="font:16px system-ui;margin:48px"><p>${text.replace(/[&<>"]/g, (ch) => `&#${ch.charCodeAt(0)};`)}</p></body>`);
  };
  const st = signIns.get(u.searchParams.get('state') || '');
  if (!st || st.until < Date.now()) return page(400, 'This sign-in link is unknown or expired. Start it again from PeterGuard.');
  signIns.delete(u.searchParams.get('state'));
  const err = u.searchParams.get('error');
  if (err) return page(400, `Sign-in to ${st.name} was refused: ${err} ${u.searchParams.get('error_description') || ''}`);
  try {
    const r = await oauthFlow(st.provider, { serverUrl: st.url, authorizationCode: u.searchParams.get('code') || '' });
    if (r !== 'AUTHORIZED') throw new Error('no token issued');
  } catch (e) { return page(502, `Sign-in to ${st.name} failed: ${e.message}`); }
  markSignedIn(st.name);
  page(200, `Signed in to ${st.name}. You can close this tab; agents use the new sign-in on their next call.`);
}

/** Validate and store config.projects[dir] = { hosts, servers }; dir must be an existing absolute folder. */
function setProject(c, dir, { hosts, servers } = {}) {
  if (!path.isAbsolute(dir) || !fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw httpError(400, `"${dir}" is not an existing absolute folder`);
  if (!Array.isArray(hosts) || !hosts.every((h) => PROJECT_HOST_IDS.includes(h))) throw httpError(400, `hosts must be a list of: ${PROJECT_HOST_IDS.join(', ')}`);
  if (!Array.isArray(servers) || !servers.every((s) => typeof s === 'string' && Object.hasOwn(c.servers, s))) throw httpError(400, 'servers must be a list of configured server names');
  (c.projects ||= {})[dir] = { hosts: [...new Set(hosts)], servers: [...new Set(servers)] };
}

/** `project add|install|uninstall|remove <dir>` and `projects`. */
function projectCli(cmd, args) {
  const c = loadConfig();
  if (cmd === 'projects') {
    for (const dir of Object.keys(c.projects || {})) {
      console.log(dir);
      for (const s of projectStatus(dir, c)) console.log(`    ${s.host.padEnd(9)} ${Object.entries(s.servers).map(([n, v]) => `${n}: ${v}`).join(', ') || '-'}${s.error ? `  ERROR ${s.error}` : ''}`);
    }
    if (!Object.keys(c.projects || {}).length) console.log('no projects; add one with: project add <dir>');
    return;
  }
  const { positionals: [sub, d], values } = parseArgs({ args, allowPositionals: true, options: { hosts: { type: 'string' }, servers: { type: 'string' } } });
  if (!d || !['add', 'install', 'uninstall', 'remove'].includes(sub)) throw new Error('usage: project add|install|uninstall|remove <dir>');
  const dir = projectKey(c, d);
  const list = (v) => v.split(',').map((x) => x.trim()).filter(Boolean);
  if (sub === 'add') {
    const prev = c.projects?.[dir];
    const hosts = values.hosts !== undefined ? list(values.hosts) : prev?.hosts ?? detectProjectHosts(dir);
    setProject(c, dir, { hosts, servers: values.servers !== undefined ? list(values.servers) : prev?.servers ?? [] });
    saveConfig(c);
    console.log(`${dir}: hosts ${hosts.join(', ') || '-'}; servers ${c.projects[dir].servers.join(', ') || '-'} (run: project install)`);
    return;
  }
  if (!Object.hasOwn(c.projects || {}, dir)) throw new Error(`project "${dir}" not in config`);
  const changed = sub === 'install' ? installProject(dir, c) : uninstallProject(dir, c);
  if (sub === 'remove') { delete c.projects[dir]; saveConfig(c); }
  console.log(changed.length ? `changed (backups *.bak-<ts>): ${changed.join(', ')}` : 'nothing to change');
}

/** `setup` on a machine without the database servers: software, server entries and the SQL login. */
async function setupDatabases(agents, dbFile) {
  const c = loadConfig();
  const added = addDbServers(c, agents, ensurePrereqs(c));
  try { await connectDb(c, dbFile); } catch (e) { console.error(`SQL login not set up: ${e.message}`); }
  saveConfig(c);
  if (added.length) console.log(`database servers added: ${added.join(', ')}`);
}

function printChecks(checks) {
  const w = Math.max(...checks.map((x) => x.check.length));
  for (const x of checks) console.log(`${{ pass: '✓', fail: '✗', warn: '!', skip: '-' }[x.status]} ${x.check.padEnd(w)}  ${x.detail}`);
}

const HELP = `mcp-manager <command>
  open                  start dashboard (http://localhost:4500) and open browser
  serve                 start dashboard only
  setup [agent...] [--exclusive] [--db <file>] [--no-db]
                        import + install proxy + install skill (default: every detected agent), and add the
                        sql-server / local-sql-server database servers when missing (--no-db: do not);
                        --db loads SQL logins from a "db export" file (peterguard-db.json here is picked up by itself);
                        --exclusive also removes entries that cannot be imported and turns on exclusive mode "enforce"
  db export [file]      SQL profiles and their passwords, passphrase-encrypted, for another machine
  db import [file]      load such a file (default: peterguard-db.json in this folder)
  enforce               bring every agent MCP entry that bypasses MCP Manager under it now (import or remove)
  import [agent...]     import stdio and remote (http/sse) MCP servers from agent configs; secrets go to the vault
  install <agent...>    route agent MCP servers through the proxy
  uninstall <agent...>  restore original commands
  skill <agent...>      copy the mcp-manager skill into the agent's skills folder (more skills: dashboard → Tools)
  update [--check]      get the newest PeterGuard that passed its tests into this git clone (--check: only say what is new)
  guard <agent...>      DB guard: hook the agent's shell/eval tools so databases are reached only through PeterGuard
                        (claude, codex: PreToolUse hook; omp: extension) — restart the agent afterwards
  unguard <agent...>    remove the DB guard hook
  agents                list agents, config files, proxied servers and DB guard
  run <server> [--profile P] -- <command...>
                        run a command with the server's env, secrets decrypted (no .env files)
  import-env <server|profile:NAME> <file>
                        copy KEY=VALUE lines into a server or SQL profile; secret-named keys go to the vault
  secrets list          vault ids and the env keys that use them
  secrets set <id>      store a value (prompted, or piped on stdin); reference it as "vault:<id>"
  secrets delete <id>
  secrets migrate       move plaintext secret-named values from config.json and *.bak-* backups into the vault
  secrets protect       require a passphrase: agents can use MCP servers only while PeterGuard is open and unlocked
  secrets passphrase    change the vault passphrase
  secrets lock          lock the vault now (stops servers in running agents within ~5 s)
  secrets audit [date]  who decrypted or changed which secrets (YYYY-MM-DD, default today)
  secrets export <file> passphrase-encrypted backup of the vault
  secrets import <file> merge a backup into the vault (also restores a lost master key's data)
  project add <dir> [--hosts a,b] [--servers s1,s2]
                        manage a repo's project-level MCP configs (hosts default: detected marker folders)
  project install|uninstall <dir>
                        write / remove the proxied entries in the project's host configs
  project remove <dir>  uninstall, then drop the project from config.json
  projects              list projects, hosts and per-server status
  decode [file]         put real table/column names back into text the AI wrote with aliases (file or stdin)
  doctor [server...]    check the vault, start each enabled server (MCP handshake, tools/list, SQL probes), project configs;
                        without names also: config signature, vault protection, plaintext secrets, Boundary Mode, agents bypassing the proxy
  boundary status       show Boundary Mode state (data folder, protected copy, broker pipe)
  boundary enable       turn it on (UAC); the first time installs a protected copy of the code. Needs a vault passphrase
  boundary update       open the protected window, where new code of this folder is shown and approved before it is installed
  boundary disable      turn it off (UAC); your data stays where it is
  boundary remove       also delete the protected copy; the next enable installs the code of this folder again
  actions               list configured actions (config.json "actions")
  action <name> [--cwd <dir>] [-- args...]
                        run a configured action with its server's env (in <dir> instead of its configured cwd); exit code passes through
project hosts: ${PROJECT_HOST_IDS.join(', ')}
agents: ${AGENTS.map((a) => a.id).join(', ')}`;

async function promptNew(label) {
  const a = await readHidden(`${label}: `);
  if (!process.stdin.isTTY) return a;
  if (a !== (await readHidden(`${label} (again): `))) throw new Error('values do not match');
  return a;
}

/** Report of secrets-migrate.mjs `migrateAll`: ids and file names only, never values. */
function printMigration({ config, backups, live }) {
  console.log(config.length ? `moved to the vault from config.json: ${config.join(', ')}` : 'no plaintext secrets in config.json');
  for (const b of backups) console.log(`backup ${b.file}: ${b.count} value(s) moved to the vault, file now holds vault references`);
  for (const l of live) console.log(`still plaintext (server runs without PeterGuard, left as is): ${l}`);
}

/** CLI commands that touch secrets or run programs; returns the exit code. */
async function secretCli(cmd, args) {
  if (cmd === 'db') {
    const [sub, file = DB_FILE] = args;
    const c = loadConfig();
    if (sub === 'export') {
      writeUserFile(path.resolve(file), JSON.stringify(exportDb(c, await promptNew('File passphrase (min 8 characters)'))), { mode: FILE_MODE });
      console.log(`wrote ${path.resolve(file)}: copy it into the PeterGuard folder of the other machine, then run Setup.cmd there`);
      return 0;
    }
    if (sub === 'import') {
      const names = importDb(c, JSON.parse(fs.readFileSync(file, 'utf8')), await readHidden('File passphrase: '));
      saveConfig(c);
      console.log(`SQL profiles loaded: ${names.join(', ')}`);
      return 0;
    }
    throw new Error('usage: db export|import [file]');
  }
  if (cmd === 'run') {
    const sep = args.indexOf('--');
    if (sep < 1 || sep === args.length - 1) throw new Error('usage: run <server> [--profile P] -- <command...>');
    const { positionals: [name], values } = parseArgs({ args: args.slice(0, sep), allowPositionals: true, options: { profile: { type: 'string' } } });
    const c = trustedConfig().config;
    if (!c) throw new Error(trustedConfig().state === 'locked' ? LOCKED_MESSAGE : TAMPERED_MESSAGE);
    if (!Object.hasOwn(c.servers, name)) throw new Error(`unknown server "${name}"`);
    if (values.profile && !Object.hasOwn(c.sql.profiles, values.profile)) throw new Error(`unknown profile "${values.profile}"`);
    const env = serverEnv(c, name, values.profile ?? c.sql.active);
    const [command, ...rest] = args.slice(sep + 1);
    // MCP_MANAGER_ROOT lets scripts start a built-in server themselves (e.g. gen_db_index.py).
    const child = spawnCommand(command, rest, { stdio: 'inherit', env: { ...process.env, MCP_MANAGER_ROOT: ROOT, ...env } });
    const { promise, resolve } = Promise.withResolvers();
    child.on('error', (e) => { console.error(e.message); resolve(127); });
    child.on('exit', (code) => resolve(code ?? 1));
    return promise;
  }
  if (cmd === 'import-env') {
    const [target, file] = args;
    if (!target || !file) throw new Error('usage: import-env <server|profile:NAME> <file>');
    const c = loadConfig();
    const profile = target.startsWith('profile:') ? target.slice(8) : null;
    checkName(profile ?? target);
    if (!profile && !Object.hasOwn(c.servers, target)) throw new Error(`unknown server "${target}"`);
    const env = profile ? (c.sql.profiles[profile] ||= {}) : (c.servers[target].env ||= {});
    const scope = profile ? `profiles/${profile}` : `servers/${target}`;
    const vars = parseEnv(fs.readFileSync(file, 'utf8'));
    for (const [k, v] of Object.entries(vars)) {
      if (UNSAFE_KEYS.has(k) || !v) continue;
      if (SECRET_RE.test(k)) { setSecret(`${scope}/${k}`, v); env[k] = REF_PREFIX + `${scope}/${k}`; }
      else env[k] = v;
    }
    saveConfig(c);
    console.log(`${scope}: ${Object.keys(vars).map((k) => (SECRET_RE.test(k) ? `${k} (vault)` : k)).join(', ')}`);
    return 0;
  }
  const [sub, arg] = args;
  if (sub === 'protect') {
    protectVault(await promptNew('New vault passphrase (min 8 characters)'));
    console.log('the vault now needs the passphrase: open PeterGuard and unlock it before agents can use MCP servers');
    return 0;
  }
  if (sub === 'passphrase') {
    const old = await readHidden('Current passphrase: ');
    changePassphrase(old, await promptNew('New passphrase'));
    console.log('passphrase changed');
    return 0;
  }
  if (sub === 'lock') { lockVault(); console.log('vault locked'); return 0; }
  if (sub === 'audit') {
    for (const r of readAudit({ date: arg }).reverse()) console.log(`${r.ts} ${r.op.padEnd(17)} ${String(r.actor).padEnd(22)} ${r.ok === false ? `FAILED ${r.error}` : Array.isArray(r.ids) ? r.ids.join(', ') : r.ids ?? ''}`);
    return 0;
  }
  if (sub === 'list') {
    const c = loadConfig();
    const used = secretUsers(c);
    const ids = Object.keys(readSecrets()).sort();
    for (const id of ids) console.log(`${id}  ${used.has(id) ? '← ' + used.get(id).join(', ') : id === MASK_KEY_ID ? '← data masking (internal)' : id === CONFIG_KEY_ID || id === CONFIG_HEAD_ID ? '← config signature (internal)' : id === LOG_KEY_ID ? '← encrypted call logs (internal)' : '(unused)'}`);
    for (const [id, users] of used) if (!ids.includes(id)) console.log(`${id}  MISSING ← ${users.join(', ')}`);
    for (const [, k, scope] of plainSecrets(c)) console.log(`${scope}/${k}  PLAINTEXT in config.json (run: secrets migrate)`);
    if (!ids.length && !used.size) console.log(`vault empty (${SECRETS_PATH})`);
    return 0;
  }
  if (sub === 'set' && arg) {
    const value = await promptNew(`Value for ${arg}`);
    if (!value) throw new Error('empty value');
    setSecret(arg, value);
    console.log(`stored ${arg}; reference it as "${REF_PREFIX}${arg}"`);
    return 0;
  }
  if (sub === 'delete' && arg) {
    const users = secretUsers(loadConfig()).get(arg);
    if (users) throw new Error(`${arg} is still used by ${users.join(', ')}`);
    if (arg === MASK_KEY_ID) throw new Error(`${arg} keys the masking tokens; deleting it changes every token`);
    if (arg === LOG_KEY_ID) throw new Error(`${arg} opens the encrypted call logs; without it they are unreadable`);
    if (arg === CONFIG_KEY_ID || arg === CONFIG_HEAD_ID) throw new Error(`${arg} signs config.json; without it every proxy treats the config as changed from outside`);
    console.log(deleteSecret(arg) ? `deleted ${arg}` : `${arg} not in the vault`);
    return 0;
  }
  if (sub === 'migrate') {
    printMigration(migrateAll());
    return 0;
  }
  if (sub === 'export' && arg) {
    const blob = exportSecrets(await promptNew('Backup passphrase'));
    fs.writeFileSync(arg, JSON.stringify(blob), { mode: FILE_MODE, flag: 'wx' });
    console.log(`wrote ${arg} (${Object.keys(readSecrets()).length} secrets; keep the passphrase, it is not stored)`);
    return 0;
  }
  if (sub === 'import' && arg) {
    const blob = JSON.parse(fs.readFileSync(arg, 'utf8'));
    console.log(`imported ${importSecrets(blob, await readHidden('Backup passphrase: '))} secrets into ${SECRETS_PATH}`);
    return 0;
  }
  console.log(HELP);
  return 2;
}

/** `doctor`, `actions`, `action`: returns the exit code. */
async function toolCli(cmd, args) {
  const t = trustedConfig();
  const c = t.config;
  if (!c) throw new Error(t.state === 'locked' ? LOCKED_MESSAGE : TAMPERED_MESSAGE);
  if (cmd === 'decode') {
    const text = args[0] ? fs.readFileSync(args[0], 'utf8') : fs.readFileSync(0, 'utf8');
    process.stdout.write(decodeReply(text, c.mask));
    return 0;
  }
  if (cmd === 'doctor') {
    const r = await doctor(c, args);
    const extra = args.length ? [] : exclusiveChecks(c);
    const checks = [...r.checks, ...extra];
    const ok = r.ok && extra.every((x) => x.status !== 'fail');
    printChecks(checks);
    return ok ? 0 : 1;
  }
  if (cmd === 'actions') {
    const list = listActions(c);
    for (const x of list) console.log(`${x.name.padEnd(16)} ${x.label}${x.server ? `  [env: ${x.server}]` : ''}\n    ${[x.command, ...x.args].join(' ')}`);
    if (!list.length) console.log(`no actions in ${CONFIG_PATH}`);
    return 0;
  }
  const [name, ...rest] = args;
  let cwd;
  const usage = 'usage: action <name> [--cwd <dir>] [-- args...]';
  if (rest[0] === '--cwd') {
    if (!rest[1]) throw new Error(usage);
    cwd = path.resolve(rest[1]);
    rest.splice(0, 2);
  }
  const [sep, ...extra] = rest;
  if (!name || (sep !== undefined && sep !== '--')) throw new Error(usage);
  const { code } = await runAction(c, name, extra, { cwd, onOutput: (t, s) => process[s].write(t) });
  return code;
}

const self = process.argv[1] && fs.existsSync(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(path.join(ROOT, 'dashboard.mjs'));
const [cmd = 'serve', ...ids] = self ? process.argv.slice(2) : [];
if (self) setVaultActor(['open', 'serve'].includes(cmd) ? 'dashboard' : `cli:${cmd}`);
/** A locked passphrase vault asks for the passphrase in a terminal; the key stays in this process only. */
async function cliUnlock() {
  if (!process.stdin.isTTY || !vaultStatus().locked) return;
  unlockVault(await readHidden('Vault passphrase: '));
}
// Boundary Mode: the dashboard and every command that touches data run elevated, from the protected copy only.
const handOver = async (args) => {
  try { process.exit(await runInApp(args)); } catch (e) { console.error(e.message); process.exit(1); }
};
const inside = DEPLOYED && isElevated();
if (self && cmd !== 'boundary' && !['help', '--help', '-h'].includes(cmd) && (DEPLOYED || boundaryEnabled()) && !inside) await handOver([cmd, ...ids]);
if (self && cmd === 'boundary') {
  const sub = ids[0] || 'status';
  if (sub === 'status') {
    const st = await boundaryStatus();
    console.log(`Boundary Mode: ${st.enabled ? 'enabled' : 'off'}${st.supported ? '' : ' (Windows only, needs a normal data dir)'}`);
    console.log(`  elevated process: ${st.elevated ? 'yes' : 'no'}${st.enabled ? '  broker: ' + (st.broker ? 'running' : 'NOT running') : ''}`);
    console.log(`  data: ${st.dataDir}`);
    if (st.enabled) console.log(`  protected copy: ${st.app}\n  pipe: ${st.pipe}`);
    else if (st.supported) console.log(`  enable: node dashboard.mjs boundary enable${st.app ? `  (protected copy installed: ${st.app})` : ''}`);
    process.exit(0);
  }
  const fail = (e) => { console.error(e.message); process.exit(1); };
  if (sub === 'selfcheck') {
    // Every module loaded, or this process would not be here; the broker's is loaded on demand.
    await import('./boundary-broker.mjs').catch(fail);
    console.log('selfcheck ok');
    process.exit(0);
  }
  if (sub === 'broker' || sub === 'start') {
    if (!inside) fail(new Error('Boundary Mode: the broker runs only from the protected folder, elevated (open PeterGuard, or start the "PeterGuard Boundary" scheduled task)'));
    try {
      if (!boundaryEnabled()) throw new Error('Boundary Mode is off');
      if (sub === 'start') process.exit(await ensureBroker() ? 0 : 1);
      const { startBroker } = await import('./boundary-broker.mjs');
      await startBroker(brokerOptions());
    } catch (e) { fail(e); }
  } else if (sub === 'update') {
    if (!boundaryEnabled()) fail(new Error('Boundary Mode is off: PeterGuard runs the code of this folder directly. To install a fresh protected copy at the next enable: node dashboard.mjs boundary remove'));
    console.log('Review the new code in the PeterGuard window: Approvals tab, "Review new code". Nothing is installed before you approve it there.');
    await handOver(['open']);
  } else if (sub === 'enable') {
    if (!DEPLOYED && currentApp()) await handOver(['boundary', ...ids]);
    if (!isElevated()) process.exit(relaunchElevated({ file: process.execPath, args: [path.join(ROOT, 'dashboard.mjs'), 'boundary', ...ids] }));
    try {
      const r = await enableBoundary({ onStep: (t) => console.log(t) });
      console.log(`Boundary Mode enabled; your data stays in ${DATA_DIR}.\n  broker: ${r.broker ? 'running' : 'NOT running yet (check the scheduled task)'}\nOpen PeterGuard, enter the vault passphrase and restart running agent sessions.`);
      if (ids.includes('--open')) spawnApp(['open']);
      process.exit(r.broker ? 0 : 1);
    } catch (e) {
      if (ids.includes('--open') && !boundaryEnabled()) openDashboardMedium(); // it may have been stopped already
      fail(e);
    }
  } else if (sub === 'disable' || sub === 'remove') {
    if (!inside && currentApp()) await handOver(['boundary', ...ids]);
    if (!inside) fail(new Error('Boundary Mode is not installed'));
    try {
      if (sub === 'disable' || boundaryEnabled()) await disableBoundary();
      if (sub === 'remove') removeProtected();
      console.log(`Boundary Mode is off${sub === 'remove' ? ' and its protected folder is being deleted' : ''}. Your data is in ${DATA_DIR}; restart agents.`);
      if (ids.includes('--open')) openDashboardMedium();
      process.exit(0);
    } catch (e) {
      if (ids.includes('--open') && boundaryEnabled()) spawnApp(['open'], ROOT); // it may have been stopped already
      else if (ids.includes('--open')) openDashboardMedium();
      fail(e);
    }
  } else { console.error('usage: node dashboard.mjs boundary enable|update|disable|remove|status'); process.exit(2); }
} else if (self && ['run', 'import-env', 'secrets', 'db', 'doctor', 'actions', 'action', 'decode', 'enforce'].includes(cmd)) {
  const needsKey = !(cmd === 'secrets' && ['protect', 'passphrase', 'lock', 'audit'].includes(ids[0])) && cmd !== 'actions';
  (needsKey ? cliUnlock() : Promise.resolve())
    .then(() => {
      if (cmd !== 'enforce') return (['run', 'import-env', 'secrets', 'db'].includes(cmd) ? secretCli : toolCli)(cmd, ids);
      const found = enforceExclusive();
      console.log(found.length ? found.map((b) => `${b.agent}/${b.name}: now through MCP Manager`).join('\n') : 'already goes through MCP Manager');
      return 0;
    })
    .then((code) => process.exit(code), (e) => { console.error(e.message); process.exit(1); });
} else if (self && cmd === 'update') {
  try {
    const found = await checkUpdate();
    if (found.untested) console.log(`${found.untested} newer commit(s) have not passed the tests yet and are left out`);
    if (!found.behind) console.log(`up to date (version ${found.version})`);
    else {
      console.log(`${found.behind} new commit(s), version ${found.version} → ${found.latestVersion}:`);
      for (const x of found.commits) console.log(`  ${x.hash} ${x.date} ${x.subject}`);
      if (!ids.includes('--check')) {
        await installUpdate({ to: found.latest });
        console.log('updated: open PeterGuard again, then restart your agents');
      }
    }
    process.exit(0);
  } catch (e) { console.error(e.message); process.exit(1); }
} else if (self) {
  const each = (fn) => { for (const id of ids) console.log(id, '→', fn(id)); process.exit(0); };
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') { console.log(HELP); process.exit(0); }
  if (cmd === 'import') { console.log('imported:', importFrom(ids.length ? ids : undefined)); process.exit(0); }
  if (cmd === 'install') each(install);
  if (cmd === 'uninstall') each(uninstall);
  if (cmd === 'skill') each(installSkill);
  if (cmd === 'guard' || cmd === 'unguard') {
    try { each(cmd === 'guard' ? installGuard : uninstallGuard); } catch (e) { console.error(e.message); process.exit(1); }
  }
  if (cmd === 'project' || cmd === 'projects') {
    try { projectCli(cmd, ids); } catch (e) { console.error(e.message); process.exit(1); }
    process.exit(0);
  }
  if (cmd === 'agents') {
    const guardText = (g) => (g === null ? 'n/a' : g ? 'yes' : 'no');
    for (const a of agentStatus(loadConfig())) console.log(`${a.detected ? '●' : '○'} ${a.id.padEnd(12)} ${a.file}\n    proxied: ${a.proxied.join(', ') || '-'}  skill: ${a.skill ? 'yes' : 'no'}  db guard: ${guardText(guardInstalled(a.id))}`);
    process.exit(0);
  }
  if (cmd === 'setup') {
    const { values, positionals: args } = parseArgs({ args: ids, allowPositionals: true, options: { exclusive: { type: 'boolean' }, 'no-db': { type: 'boolean' }, db: { type: 'string' } } });
    const { exclusive } = values;
    const added = importFrom(args.length ? args : undefined);
    const targets = args.length ? args : AGENTS.filter((a) => a.detected()).map((a) => a.id);
    if (!values['no-db']) {
      await cliUnlock();
      await setupDatabases(targets, values.db);
    }
    for (const id of targets) { install(id, { exclusive }); installSkill(id); if (guardTargets()[id]) installGuard(id); }
    if (exclusive) { const c = loadConfig(); c.exclusive = 'enforce'; saveConfig(c); }
    console.log('imported:', added, '\ninstalled into:', targets.join(', '), '(backups *.bak-<ts>) - restart those agents');
    // Imported servers bring their passwords along in plaintext: move them (and old backups) to the vault once.
    try { printMigration(migrateAll()); } catch (e) { console.error(`secrets not migrated: ${e.message}`); }
    // Say now whether the database servers work, not at the agent's first query.
    const probe = values['no-db'] ? [] : setupServers(loadConfig());
    if (probe.length) {
      console.log(`checking ${probe.join(', ')} (the first run downloads packages)…`);
      printChecks((await doctor(loadConfig(), probe)).checks);
    }
    process.exit(0);
  }
  if (cmd !== 'open' && cmd !== 'serve') { console.log(HELP); process.exit(2); }
  const port = loadConfig().dashboardPort;
  // 127.0.0.1, not localhost: localhost may resolve to ::1, where another local program could listen.
  const base = `http://127.0.0.1:${port}`;
  const linkFor = (token) => `${base}/#t=${token}`;
  const openBrowser = (token) => {
    if (cmd !== 'open') return;
    const url = linkFor(token);
    if (DEPLOYED) { try { openProtectedBrowser(url); } catch (e) { console.error(e.message); } return; }
    // An elevated terminal: through the desktop shell, so the browser does not inherit the elevated token.
    const [c, a] = process.platform === 'win32'
      ? (isElevated() ? ['explorer.exe', [url]] : ['cmd', ['/c', 'start', '', url]])
      : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
    spawn(c, a, { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  };
  const srv = http.createServer((req, res) => route(req, res).catch((e) => json(res, e.status || 500, { error: e.message })));
  const listen = () => srv.listen(port, '127.0.0.1');
  let retries = 0; // > 0 while waiting for a replaced dashboard to free the port
  srv.on('error', async (e) => {
    if (e.code !== 'EADDRINUSE') throw e;
    if (retries) {
      if (retries++ < 40) return setTimeout(listen, 100);
      console.log(`Port ${port} is still in use after stopping the previous dashboard.`);
      return process.exit(1);
    }
    // Only a server that proves it holds the code we wrote is ours. The code itself is never sent,
    // so another program on the port learns nothing and the browser is not pointed at it.
    let code = '';
    try { code = fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch {}
    const nonce = crypto.randomBytes(24).toString('base64url');
    const proof = await fetch(`${base}/api/proof?nonce=${nonce}`).then((r) => r.json(), () => null).catch(() => null);
    const ours = !!code && typeof proof?.proof === 'string' && proof.proof === proofFor(code, nonce);
    if (ours && proof.build === BUILD) { console.log(`PeterGuard already running: ${linkFor(code)}`); openBrowser(code); }
    else if (ours) {
      // Same data folder, different code: stop it so the page and the API come from this version.
      const r = await fetch(`${base}/api/shutdown`, { method: 'POST', headers: { authorization: `Bearer ${code}`, 'content-type': 'application/json' } }).catch(() => null);
      if (r?.ok) { console.log('Replacing a dashboard running different code…'); retries = 1; return setTimeout(listen, 100); }
      console.log(`A dashboard running older code is on ${base} and cannot be stopped from here; end that "node dashboard.mjs" process and run again.`);
    }
    else console.log(`Port ${port} is used by another program. Set "dashboardPort" in ${CONFIG_PATH} to a free port.`);
    setTimeout(() => process.exit(ours && proof.build === BUILD ? 0 : 1), 300);
  });
  listen();
  srv.once('listening', () => {
    // The vault unlock lives as long as this process: lock on every way out.
    process.on('exit', () => { try { lockVault({ ownOnly: true }); } catch {} });
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) process.on(sig, () => process.exit(0));
    accessCode = crypto.randomBytes(32).toString('base64url');
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: DIR_MODE });
    fs.writeFileSync(TOKEN_FILE, accessCode, { mode: FILE_MODE });
    fs.chmodSync(TOKEN_FILE, FILE_MODE);
    console.log(`PeterGuard: ${linkFor(accessCode)}`);
    openBrowser(accessCode);
    if (DEPLOYED) {
      ensureBroker().catch((e) => console.error(`broker: ${e.message}`));
      try { pruneApps(); } catch {}
    }
    // Sign a config written before signing existed (needs the vault; a locked one is handled on unlock).
    try { adoptUnsigned(); } catch (e) { console.error(`config signing skipped: ${e.message}`); }
    // Retention: old call logs, and guard records (they hold call arguments) of used, expired or ended approvals.
    const prune = () => {
      for (const clean of [() => pruneLogs(loadConfig().logRetentionDays), listApprovals, listSessionGrants]) {
        try { clean(); } catch (e) { console.error(`cleanup failed: ${e.message}`); }
      }
    };
    prune();
    setInterval(prune, 86400_000).unref();
    // Exclusive mode "enforce": entries added to agent configs later are pulled back under MCP Manager.
    const guardAgents = () => {
      try {
        if (loadConfig().exclusive !== 'enforce') return;
        const found = enforceExclusive();
        if (found.length) console.log(`exclusive: brought under MCP Manager ${found.map((b) => `${b.agent}/${b.name}`).join(', ')}; restart those agents`);
      } catch (e) { console.error(`exclusive check failed: ${e.message}`); }
    };
    guardAgents();
    setInterval(guardAgents, 60_000).unref();
  });
}
