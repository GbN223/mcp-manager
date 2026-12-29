// Health checks (`doctor`) and configured actions: named commands run with a server's env.
// config.actions = { [name]: { label, server, cwd, command, args } }; only these names ever run.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { ROOT, STATE_DIR, expandRoot, serverSpec, spawnCommand } from './lib.mjs';
import { liveAgentPlaintext, plainSecrets, plaintextBackups } from './secrets-migrate.mjs';
import { readSecrets, refId, refInScope, serverEnv, vaultMode } from './vault.mjs';
import { projectStatus } from './projects.mjs';
import { verifyConfig } from './integrity.mjs';
import { AGENTS, isProxied } from './agents.mjs';
import { accessOf, dbTypeOf } from './databases.mjs';
import { LOCAL_SERVER } from './provision.mjs';
import { readSchema } from './rename.mjs';
import { layoutProblems } from './boundary.mjs';
import { appOutdated } from './boundary-review.mjs';
import { LEVEL_SERVER, runAsUser } from './boundary-run.mjs';
import { AGENT_ROOT, BOUNDARY_ACTIVE, DEPLOYED, boundaryEnabled, isAdminAccount, isElevated, pingBroker, readUacPolicy } from './boundary-meta.mjs';

const DEFAULT_TIMEOUT = 30_000;
const OUTPUT_MAX = 1024 * 1024; // characters of action output kept (the tail)
const DETAIL_MAX = 300;
const clip = (s) => (s.length > DETAIL_MAX ? s.slice(0, DETAIL_MAX) + '…' : s);

/** Kill a child and its descendants (Windows shells spawn the real server as a grandchild). */
function killTree(c) {
  if (c.exitCode !== null || c.signalCode !== null) return;
  if (process.platform === 'win32' && c.pid) spawn('taskkill', ['/PID', String(c.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
  else c.kill();
}

/** Every "vault:<id>" reference in servers, headers, oauth and SQL profiles, as id -> [{ user, scope }]. */
function vaultRefs(cfg) {
  const refs = new Map();
  const scan = (env, scope) => {
    for (const [k, v] of Object.entries(env || {})) {
      const id = refId(v);
      if (id === null) continue;
      refs.set(id, [...(refs.get(id) || []), { user: `${scope}/${k}`, scope }]);
    }
  };
  for (const [n, s] of Object.entries(cfg.servers || {})) {
    scan(s.env, `servers/${n}`);
    scan(s.headers, `servers/${n}/headers`);
    scan(s.oauth, `servers/${n}/oauth`);
  }
  for (const [n, p] of Object.entries(cfg.sql?.profiles || {})) scan(p, `profiles/${n}`);
  return refs;
}

function checkVault(cfg) {
  const refs = vaultRefs(cfg);
  if (!refs.size) return { check: 'vault', status: 'skip', detail: 'no vault references' };
  const wrong = [];
  for (const [id, uses] of refs) for (const { user, scope } of uses) if (!refInScope(id, scope)) wrong.push(`${user} -> ${id} (allowed only under ${scope}/…)`);
  if (wrong.length) return { check: 'vault', status: 'fail', detail: `vault reference outside its scope: ${wrong.join('; ')}` };
  let secrets;
  try { secrets = readSecrets(); } catch (e) { return { check: 'vault', status: 'fail', detail: e.message }; }
  const missing = [...refs].filter(([id]) => !Object.hasOwn(secrets, id));
  if (missing.length) return { check: 'vault', status: 'fail', detail: `missing: ${missing.map(([id, uses]) => `${id} (${uses.map((u) => u.user).join(', ')})`).join('; ')}` };
  return { check: 'vault', status: 'pass', detail: `${refs.size} reference(s) resolve` };
}

/** "hide all" schema inventories are plaintext files used to decode aliases; flag stale or broken ones. */
function checkSchemaNames(cfg) {
  const dir = path.join(STATE_DIR, 'schema-names');
  let files;
  try { files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')); } catch { return { check: 'schema names', status: 'skip', detail: 'no cached table/column names' }; }
  if (!files.length) return { check: 'schema names', status: 'skip', detail: 'no cached table/column names' };
  const allowed = new Set((cfg.sql?.hideAll || []).map((p) => `${encodeURIComponent(p)}.json`));
  const stale = files.filter((f) => !allowed.has(f));
  const broken = files.filter((f) => { try { return !Array.isArray(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'))); } catch { return true; } });
  const note = `schema-names/ keeps table/column names in plaintext (used to decode aliases, not encrypted): ${files.length} file(s)`;
  if (stale.length || broken.length) return { check: 'schema names', status: 'warn', detail: `${note}; stale/unreadable: ${[...new Set([...stale, ...broken])].join(', ')} (remove or turn Hide all off to prune)` };
  if (DEPLOYED) return { check: 'schema names', status: 'pass', detail: `${files.length} file(s) with table/column names, readable by administrators only` };
  return { check: 'schema names', status: 'warn', detail: note };
}

// ---------- tamper resistance: what an agent with a shell could use to get around the proxy ----------
function checkIntegrity() {
  const { state } = verifyConfig();
  const detail = {
    ok: 'signed by PeterGuard',
    unsigned: 'not signed yet: open the dashboard (it signs the config on start)',
    locked: 'vault locked: cannot check until it is unlocked',
    tampered: 'changed outside PeterGuard: proxies keep the last signed settings; accept or revert it on the dashboard',
  }[state];
  return { check: 'config signature', status: state === 'ok' ? 'pass' : state === 'locked' ? 'skip' : state === 'unsigned' ? 'warn' : 'fail', detail };
}

function checkPlaintext(cfg) {
  const found = [...plainSecrets(cfg).map(([, k, scope]) => `config.json ${scope}/${k}`), ...plaintextBackups().map((b) => `${b.file} (${b.count})`)];
  const live = liveAgentPlaintext();
  if (found.length) return { check: 'plaintext secrets', status: 'fail', detail: `readable by any program: ${found.join(', ')}. Run: node dashboard.mjs secrets migrate` };
  if (live.length) return { check: 'plaintext secrets', status: 'warn', detail: `in agent configs, for servers not run through PeterGuard: ${live.join(', ')}` };
  return { check: 'plaintext secrets', status: 'pass', detail: 'config.json and backups hold vault references only' };
}

function checkSqlTls(cfg) {
  const base = cfg.servers?.[cfg.sql?.server]?.env || {};
  const weak = [];
  for (const [name, p] of Object.entries(cfg.sql?.profiles || {})) {
    const env = { ...base, ...p };
    if (String(env.DB_TRUST_SERVER_CERTIFICATE).toLowerCase() === 'true') weak.push(`${name}: trusts any server certificate (DB_TRUST_SERVER_CERTIFICATE=true)`);
    if (env.DB_ENCRYPT !== undefined && String(env.DB_ENCRYPT).toLowerCase() === 'false') weak.push(`${name}: encryption disabled (DB_ENCRYPT=false)`);
  }
  if (weak.length) return { check: 'SQL TLS', status: 'warn', detail: `weakened SQL Server transport: ${weak.join('; ')}` };
  const count = Object.keys(cfg.sql?.profiles || {}).length;
  return { check: 'SQL TLS', status: count ? 'pass' : 'skip', detail: count ? 'SQL profiles verify server certificates and encrypt' : 'no SQL profiles configured' };
}

function checkVaultMode() {
  const mode = vaultMode();
  if (mode === 'passphrase') return { check: 'vault protection', status: 'pass', detail: 'passphrase: secrets and the config signing key are out of reach while locked' };
  if (mode === 'none') return { check: 'vault protection', status: 'skip', detail: 'no vault yet' };
  return { check: 'vault protection', status: 'warn', detail: 'OS credential store: any program running as you (an agent with a shell too) can read every secret and the config signing key. Set a passphrase in the Vault tab' };
}

async function checkBoundary() {
  if (!BOUNDARY_ACTIVE && !boundaryEnabled()) return { check: 'boundary mode', status: 'skip', detail: 'off: same-user agent shares your Windows token (run: node dashboard.mjs boundary enable)' };
  if (!isElevated()) return { check: 'boundary mode', status: 'warn', detail: 'this process is not elevated; management commands must run elevated' };
  const broker = await pingBroker();
  if (!broker) return { check: 'boundary mode', status: 'fail', detail: 'elevated broker is not running; open PeterGuard or start the "PeterGuard Boundary" scheduled task' };
  return { check: 'boundary mode', status: 'pass', detail: 'elevated broker running; the vault key, config in force, held calls and approval popups are out of reach of an agent' };
}

/** The protected copy: only administrators can change it, it is current, and MCP servers cannot use PeterGuard's rights. */
function checkBoundaryApp() {
  if (!DEPLOYED) return [{ check: 'boundary: code', status: 'fail', detail: 'not running from the protected copy' }];
  const problems = layoutProblems({ state: true });
  const code = problems.length ? { status: 'fail', detail: problems.join('; ') }
    : appOutdated() ? { status: 'warn', detail: `${AGENT_ROOT} has other code than the protected copy; to use it, review it in the Approvals tab` }
      : { status: 'pass', detail: 'runs from a folder only administrators can change' };
  // The real thing: a program started like an MCP server must not get at the protected state.
  const r = runAsUser(process.env.ComSpec, ['/d', '/c', 'whoami /groups & type', path.join(STATE_DIR, 'pipe.key')], { level: LEVEL_SERVER, timeout: 15_000 });
  const level = /S-1-16-(\d+)/.exec(r.stdout || '')?.[1];
  const leaked = (r.stdout || '').includes(fs.readFileSync(path.join(STATE_DIR, 'pipe.key'), 'utf8').trim());
  const rights = leaked || Number(level) > LEVEL_SERVER ? { status: 'fail', detail: 'MCP servers can read PeterGuard\'s protected data' }
    : level ? { status: 'pass', detail: 'MCP servers run without administrator rights and cannot read the protected data' }
      : { status: 'fail', detail: `the server launcher does not work: ${(r.stderr || r.error?.message || `exit ${r.status}`).trim()}` };
  return [{ check: 'boundary: code', ...code }, { check: 'boundary: server rights', ...rights }];
}

/**
 * How easily the agent's Windows account can climb over the UAC boundary, from the UAC settings (readUacPolicy)
 * and whether the account is a local administrator. UAC is not a security boundary for admin accounts.
 */
export function checkUac(uac, admin) {
  const check = 'boundary: account and UAC';
  if (!uac) return { check, status: 'warn', detail: 'cannot read UAC settings (HKLM\\...\\Policies\\System); check them by hand' };
  if (uac.enableLUA === 0) return { check, status: 'fail', detail: 'UAC is off (EnableLUA=0): every admin process runs with the full token, so Boundary Mode protects nothing' };
  if (!admin) return { check, status: 'pass', detail: 'not an administrator account: elevation needs an administrator password' };
  const fix = 'set UAC to ask for credentials: ConsentPromptBehaviorAdmin=1 with PromptOnSecureDesktop=1';
  if (uac.consentAdmin === 0) return { check, status: 'fail', detail: `admin account elevates without any prompt (ConsentPromptBehaviorAdmin=0): an agent gets High integrity at will; ${fix}` };
  const desktop = uac.secureDesktop === 0 ? '; prompts are not on the secure desktop (PromptOnSecureDesktop=0), so a program can click them' : '';
  if (uac.consentAdmin === 5) return { check, status: 'warn', detail: `admin account at the default UAC level: auto-elevating Windows programs allow known silent UAC bypasses${desktop}; ${fix}` };
  if (uac.consentAdmin === 2 || uac.consentAdmin === 4) return { check, status: 'warn', detail: `admin account: one "Yes" on a UAC prompt (which an agent can trigger) lifts it over the boundary${desktop}; ${fix}` };
  return { check, status: desktop ? 'warn' : 'pass', detail: `admin account, elevation asks for credentials${desktop}` };
}

/** session-open events in broker log text since `sinceMs` whose agent-side proxy ran elevated, as server names. */
export function elevatedSessions(logText, sinceMs) {
  const servers = new Set();
  for (const line of logText.split('\n')) {
    if (!line.includes('"clientElevated":true')) continue;
    try {
      const e = JSON.parse(line);
      if (e.event === 'session-open' && e.clientElevated === true && Date.parse(e.ts) >= sinceMs) servers.add(e.server);
    } catch {}
  }
  return [...servers];
}

const ELEVATED_WINDOW_MS = 7 * 24 * 3600_000;
const LOG_TAIL = 2 * 1024 * 1024;

function checkElevatedAgents() {
  const check = 'boundary: agent token';
  let text = '';
  try {
    const file = path.join(STATE_DIR, 'boundary-broker.log');
    const fd = fs.openSync(file, 'r');
    try {
      const size = fs.fstatSync(fd).size;
      const len = Math.min(size, LOG_TAIL);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      text = buf.toString('utf8');
    } finally { fs.closeSync(fd); }
  } catch { return { check, status: 'skip', detail: 'no broker sessions logged yet' }; }
  const servers = elevatedSessions(text, Date.now() - ELEVATED_WINDOW_MS);
  if (servers.length) return { check, status: 'fail', detail: `an agent ran elevated ("Run as administrator") in the last 7 days (servers: ${servers.join(', ')}): it shares the broker's integrity level and can read the protected data. Start agents unelevated` };
  return { check, status: 'pass', detail: 'no elevated agent sessions in the last 7 days' };
}

/** Agent configs that start a managed server (or any database MCP server) directly, without the proxy. */
function checkBypass(cfg) {
  const out = [];
  for (const a of AGENTS) {
    let servers;
    try { servers = a.detected() ? a.read() : {}; } catch { continue; }
    const direct = [], db = [];
    for (const [n, s] of Object.entries(servers)) {
      if (s.remote || isProxied(s)) continue;
      if (Object.hasOwn(cfg.servers || {}, n)) direct.push(n);
      else if (dbTypeOf(s)) db.push(n);
    }
    if (direct.length) out.push({ check: `bypass ${a.id}`, status: 'fail', detail: `${direct.join(', ')} run directly, without masking, policy or logs (${a.file}): click "Install proxy" in the Agents tab` });
    if (db.length) out.push({ check: `bypass ${a.id}`, status: 'warn', detail: `database MCP server(s) not managed by PeterGuard: ${db.join(', ')} (${a.file})` });
  }
  return out.length ? out : [{ check: 'bypass', status: 'pass', detail: 'every managed server runs through the proxy' }];
}

// 'CAN_WRITE_YES' when the login holds a database-level write right (directly or through a role such as
// db_datawriter / db_owner); read-only for the MCP server's checker, so it runs in read-only mode.
const WRITE_PERMS_SQL = `SELECT CASE WHEN HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'INSERT') = 1 OR HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'UPDATE') = 1
  OR HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'DELETE') = 1 OR HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER') = 1 THEN 'CAN_WRITE_YES' ELSE 'CAN_WRITE_NO' END AS w`;

/**
 * Start a server, run the MCP handshake and tools/list (plus `SELECT 1` through execute_sql_query
 * for the SQL server) within its timeout; the child is always killed. Row data is never reported.
 */
/** Start a server, do the MCP handshake and tools/list, run `use` within the server's timeout; the child is always killed. */
async function withServer(cfg, name, profile, use) {
  const spec = serverSpec(cfg, name, profile);
  const env = serverEnv(cfg, name, profile);
  const timeout = spec.timeout || DEFAULT_TIMEOUT;
  const child = spawnCommand(spec.command, spec.args || [], { cwd: spec.cwd || undefined, env: { ...process.env, MCP_MANAGER_ROOT: ROOT, ...env }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  const { promise: ended, reject: end } = Promise.withResolvers();
  ended.catch(() => {});
  let lastErr = '';
  readline.createInterface({ input: child.stderr }).on('line', (l) => { if (l.trim()) lastErr = l.trim(); });
  child.on('error', (e) => end(new Error(e.message)));
  child.on('exit', (code) => end(new Error(`exited (${code})${lastErr ? ': ' + lastErr : ''}`)));
  child.stdin.on('error', () => {}); // EPIPE when the server is already gone; reported by 'exit'
  const waiting = new Map();
  readline.createInterface({ input: child.stdout }).on('line', (l) => {
    let m;
    try { m = JSON.parse(l); } catch { return; }
    if (m?.id !== undefined && waiting.has(m.id)) waiting.get(m.id)(m);
  });
  let nextId = 0;
  const send = (m) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  const request = async (method, params) => {
    const id = ++nextId;
    const { promise, resolve } = Promise.withResolvers();
    waiting.set(id, resolve);
    send({ id, method, params });
    const m = await Promise.race([promise, ended]);
    if (m.error) throw new Error(`${method}: ${m.error.message ?? JSON.stringify(m.error)}`);
    return m.result;
  };
  const timer = setTimeout(() => end(new Error(`no answer within ${timeout} ms`)), timeout);
  try {
    await request('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'mcp-manager-doctor', version: '1' } });
    send({ method: 'notifications/initialized' });
    const tools = (await request('tools/list', {}))?.tools ?? [];
    return await use({ spec, tools, request });
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    killTree(child);
  }
}

/** Every column name the SQL server's `profile` reaches, for the dashboard's masking tab. */
export async function columnNames(cfg, profile) {
  const name = cfg.sql.server;
  if (!Object.hasOwn(cfg.servers || {}, name)) throw new Error(`SQL server "${name}" is not configured`);
  return withServer(cfg, name, profile, async ({ tools, request }) => {
    const tool = tools.find((t) => t.name === 'execute_sql_query') ?? tools.find((t) => t.name === 'mssql_query');
    if (!tool) throw new Error('the server exposes neither execute_sql_query nor mssql_query');
    const run = (args) => request('tools/call', { name: tool.name, arguments: args });
    const schema = await readSchema(tool, run, cfg.sql.profiles[profile]?.MSSQL_ALLOWED_DATABASES);
    const columns = [...new Set(schema.columns)].sort();
    if (!columns.length) throw new Error('no column names came back');
    return { columns, databases: schema.databases };
  });
}

/**
 * Start a server and list its tools (plus `SELECT 1` through execute_sql_query for the SQL server).
 * Row data is never reported.
 */
async function probeServer(cfg, name) {
  const check = `server ${name}`;
  const fail = (detail) => ({ check, status: 'fail', detail: clip(detail) });
  if (!Object.hasOwn(cfg.servers || {}, name)) return fail('not configured');
  try {
    return await withServer(cfg, name, undefined, async ({ spec, tools, request }) => {
    let detail = `${tools.length} tools`;
    if ((name === cfg.sql?.server || name === LOCAL_SERVER) && tools.some((t) => t.name === 'execute_sql_query')) {
      const r = await request('tools/call', { name: 'execute_sql_query', arguments: { query: 'SELECT 1 AS ok' } });
      if (r?.isError) return fail(`${detail}; SELECT 1 failed: ${(r.content || []).map((c) => c.text ?? '').join(' ').trim()}`);
      detail += '; SELECT 1 ok';
    }
    // Access "Read only" is a switch an agent with a shell could flip; the login's own grants are not.
    const acc = accessOf(cfg.servers[name], spec.env);
    const queryTool = { mssql: 'mssql_query', 'mssql-builtin': 'execute_sql_query' }[acc?.type];
    if (acc?.level === 'read' && tools.some((t) => t.name === queryTool)) {
      const r = await request('tools/call', { name: queryTool, arguments: { query: WRITE_PERMS_SQL } });
      const text = (r?.content || []).map((c) => c.text ?? '').join(' ');
      if (text.includes('CAN_WRITE_YES')) return { check, status: 'warn', detail: `${detail}; access is Read only but this login can write (INSERT/UPDATE/DELETE/ALTER): only PeterGuard's switch stops writes. Use a login with read permissions only` };
      detail += text.includes('CAN_WRITE_NO') ? '; login is read-only' : '; write permissions could not be checked';
    }
    return { check, status: 'pass', detail };
    });
  } catch (e) {
    return fail(e.message);
  }
}

function checkProjects(cfg) {
  const out = [];
  for (const dir of Object.keys(cfg.projects ?? {})) {
    let hosts;
    try { hosts = projectStatus(dir, cfg); } catch (e) { out.push({ check: `project ${dir}`, status: 'fail', detail: clip(e.message) }); continue; }
    for (const h of hosts) {
      if (h.error) { out.push({ check: `project ${dir} ${h.host}`, status: 'fail', detail: clip(`${h.file}: ${h.error}`) }); continue; }
      const bad = Object.entries(h.servers || {}).filter(([, s]) => s !== 'proxied');
      out.push({ check: `project ${dir} ${h.host}`, status: bad.length ? 'fail' : 'pass', detail: bad.length ? `${bad.map(([n, s]) => `${n}: ${s}`).join(', ')} (${h.file})` : `${Object.keys(h.servers || {}).length} proxied (${h.file})` });
    }
  }
  return out;
}

/**
 * Health report: vault references, each enabled server (or `names`) started and listed, project
 * host files, plus what an agent with a shell could use to get around the proxy (config signature,
 * vault protection, agent configs that skip the proxy, database logins that can write).
 * Returns { ok, checks: [{ check, status: 'pass'|'warn'|'fail'|'skip', detail }] }; warnings do not fail.
 */
export async function doctor(cfg, names = []) {
  const targets = names.length ? names : Object.entries(cfg.servers || {}).filter(([, s]) => s.enabled !== false).map(([n]) => n);
  const boundaryOn = BOUNDARY_ACTIVE || boundaryEnabled();
  const boundaryRisks = boundaryOn && !names.length ? [...checkBoundaryApp(), checkUac(readUacPolicy(), isAdminAccount()), checkElevatedAgents()] : [];
  const checks = [checkVault(cfg), ...(names.length ? [] : [checkPlaintext(cfg), checkIntegrity(), checkVaultMode(), checkSqlTls(cfg), checkSchemaNames(cfg), await checkBoundary(), ...boundaryRisks, ...checkBypass(cfg)]),
    ...(await Promise.all(targets.map((n) => probeServer(cfg, n)))), ...(names.length ? [] : checkProjects(cfg))];
  return { ok: !checks.some((c) => c.status === 'fail'), checks };
}

/** Configured actions as [{ name, label, server, command, args, cwd }]. */
export const listActions = (cfg) =>
  Object.entries(cfg.actions || {}).map(([name, a]) => ({ name, label: a.label || name, server: a.server || '', command: a.command, args: a.args || [], cwd: a.cwd || '' }));

/** A chosen working folder must be an existing absolute directory. */
export function checkFolder(dir) {
  if (typeof dir !== 'string' || !path.isAbsolute(dir) || !fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) throw new Error(`"${dir}" is not an existing absolute folder`);
}

/**
 * Run a configured action with its server's env (secrets decrypted) plus MCP_MANAGER_ROOT, in its
 * configured `cwd` or in `cwd` given here (only the folder can be chosen; command and args stay configured).
 * `onOutput(text, 'stdout'|'stderr')` streams; resolves { code, output } with the output's last 1 MB.
 */
export async function runAction(cfg, name, extraArgs = [], { onOutput, cwd } = {}) {
  if (!Object.hasOwn(cfg.actions || {}, name)) throw new Error(`unknown action "${name}"`);
  const a = cfg.actions[name];
  if (typeof a.command !== 'string' || !a.command) throw new Error(`action "${name}" has no command`);
  if (cwd !== undefined) checkFolder(cwd);
  const env = a.server ? serverEnv(cfg, a.server) : {};
  const args = [...(a.args || []).map(expandRoot), ...extraArgs];
  let output = '';
  const add = (text, stream) => {
    onOutput?.(text, stream);
    output += text;
    if (output.length > 2 * OUTPUT_MAX) output = output.slice(-OUTPUT_MAX);
  };
  const { promise, resolve } = Promise.withResolvers();
  const child = spawnCommand(expandRoot(a.command), args, { cwd: cwd ?? (expandRoot(a.cwd) || undefined), env: { ...process.env, MCP_MANAGER_ROOT: ROOT, ...env }, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  for (const stream of ['stdout', 'stderr']) {
    child[stream].setEncoding('utf8');
    child[stream].on('data', (t) => add(t, stream));
  }
  child.on('error', (e) => { add(e.message + '\n', 'stderr'); resolve(127); });
  child.on('close', (code) => resolve(code ?? 1));
  const code = await promise;
  return { code, output: output.slice(-OUTPUT_MAX) };
}
