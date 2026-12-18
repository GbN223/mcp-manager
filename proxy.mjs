#!/usr/bin/env node
// Stdio MCP proxy: omp <-> proxy <-> real MCP server.
// Logs every tool call, masks everything the server sends towards the AI, and for the SQL server
// adds tools to list/switch connection profiles inside one session.
// Env values "vault:<id>" are decrypted from the vault only when the server is spawned.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import readline from 'node:readline';
import { loadConfig, serverSpec, writeLog, spawnCommand, CONFIG_PATH } from './lib.mjs';
import { trustedConfig, TAMPERED_MESSAGE } from './integrity.mjs';
import { maskData } from './mask.mjs';
import { DATABASES_SQL, hideAllLines, hideNames, realNamesIn, revealNames, saveProfileNames, schemaNamesSql } from './rename.mjs';
import { argsError, callKind, catalogFile, checkApproval, decide, decideApproval, screenTools, sessionGrants } from './guard.mjs';
import { refId, resolveEnv, setVaultActor, vaultLocked, LOCKED_MESSAGE, SECRETS_PATH } from './vault.mjs';

const NAME = process.argv[2];
if (!NAME) {
  process.stderr.write('usage: node proxy.mjs <serverName>\n');
  process.exit(2);
}
setVaultActor(`proxy:${NAME}`);
let cfg = loadConfig(); // replaced below by the verified config; only the logger may see this one
let isSql = false;
let active = ''; // session-local SQL profile
const session = `${NAME}-${process.pid}`;

const send = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');
// Payload fields are masked here, so no caller can log unmasked data.
const log = (rec) => {
  try {
    const safe = { ts: new Date().toISOString(), server: NAME, session, profile: isSql ? active : undefined, ...rec };
    for (const k of ['args', 'raw', 'result', 'error']) if (safe[k] !== undefined) safe[k] = maskData(safe[k], cfg.mask);
    writeLog(safe, cfg.logMaxChars);
  } catch (e) { process.stderr.write(`[proxy] log failed: ${e.message}\n`); }
};

// ---------- config integrity ----------
// config.json changed outside MCP Manager (bad signature) is never used: the proxy keeps the settings it
// runs with, or on a cold start the last signed copy. Each new outside change is logged once.
let tamperSeen = null;
/** Verified config, or null when config.json was tampered with and no signed copy exists. */
function loadTrusted() {
  const r = trustedConfig();
  if (r.state !== 'tampered') { tamperSeen = null; return r.config; }
  const stamp = fs.existsSync(CONFIG_PATH) ? fs.statSync(CONFIG_PATH).mtimeMs : 0;
  if (stamp !== tamperSeen) {
    tamperSeen = stamp;
    log({ dir: 'event', event: 'config-tampered', fallback: !!r.config });
    process.stderr.write(`[proxy] ${NAME}: ${TAMPERED_MESSAGE}; ${r.config ? 'using the last signed settings' : 'not starting'}\n`);
  }
  return r.config;
}
cfg = loadTrusted() ?? cfg;
isSql = NAME === cfg.sql.server;
active = cfg.sql.active;

// ---------- child management ----------
let child = null;
let initReq = null; // replayed after a restart
let initializedNote = null;
const pending = new Map(); // id -> { method, tool, t0, internal?, resolve? }
let internalId = 0;
// Identity of what the child runs with; a change in the config (or in the vault, when the env
// references it) means the child must be restarted.
const keyOf = (c) => {
  const s = c.servers[NAME];
  if (!s || s.enabled === false) return null;
  const { command, args, cwd, env, url, headers, oauth } = serverSpec(c, NAME, active);
  const vaultStamp = [...Object.values(env), ...Object.values(headers || {}), oauth?.clientSecret].some(refId) && fs.existsSync(SECRETS_PATH) ? fs.statSync(SECRETS_PATH).mtimeMs : 0;
  return JSON.stringify([command, args, cwd, env, url, headers, oauth, vaultStamp]);
};
let seenKey = null; // key the running child (or the last config seen) corresponds to

/** Throws when a referenced secret cannot be read; the caller answers the pending request with that error. */
function startChild() {
  // Re-checked here too: a config edited while the vault was locked could not be verified then.
  const fresh = loadTrusted();
  if (!fresh) throw new Error(TAMPERED_MESSAGE);
  cfg = fresh;
  seenKey = keyOf(cfg);
  // A passphrase-protected vault gates every server, not only those with secrets: MCP Manager must be open and unlocked.
  if (vaultLocked()) throw new Error(LOCKED_MESSAGE);
  const spec = serverSpec(cfg, NAME, active);
  const c = spawnCommand(spec.command, spec.args || [], {
    cwd: spec.cwd || undefined,
    env: { ...process.env, ...resolveEnv(spec.env) },
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  // Agents keep server stderr in their own log files, so it is masked like any other output.
  readline.createInterface({ input: c.stderr }).on('line', (l) => process.stderr.write(maskData(l, cfg.mask) + '\n'));
  readline.createInterface({ input: c.stdout }).on('line', (line) => onChildLine(c, line));
  c.on('exit', (code) => {
    log({ dir: 'event', event: 'child-exit', code });
    if (child === c) {
      child = null;
      failPending(`MCP server "${NAME}" exited (${code})`);
    }
  });
  child = c;
  if (initReq) {
    // A fresh child has not seen the handshake: replay it under a private id so its reply is dropped.
    const id = `__mgr_${++internalId}`;
    pending.set(id, { method: 'initialize', internal: true, resolve: () => {} });
    c.stdin.write(JSON.stringify({ ...initReq, id }) + '\n');
    if (initializedNote) c.stdin.write(JSON.stringify(initializedNote) + '\n');
  }
  log({ dir: "event", event: "child-start" });
  return c;
}

function toChild(msg) {
  if (!child) {
    let reason = keyOf(cfg) === null ? `MCP server "${NAME}" is disabled or removed in MCP Manager` : null;
    if (!reason) {
      try { startChild(); } catch (e) { reason = `MCP server "${NAME}" cannot start: ${e.message}`; log({ dir: 'event', event: 'start-failed', error: e.message }); }
    }
    if (reason) {
      if (msg.id !== undefined) {
        pending.delete(msg.id);
        send({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: reason } });
      }
      return;
    }
  }
  child.stdin.write(JSON.stringify(msg) + '\n');
}

function failPending(reason) {
  for (const [id, p] of pending) if (!p.internal) send({ jsonrpc: '2.0', id, error: { code: -32000, message: reason } });
  pending.clear();
}

function stopChild(reason) {
  const old = child;
  child = null;
  if (!old) return;
  failPending(reason);
  if (process.platform === 'win32' && old.pid) spawn('taskkill', ['/PID', String(old.pid), '/T', '/F'], { windowsHide: true });
  else old.kill();
}

function restartChild(reason = `MCP server "${NAME}" restarted; retry the request`) {
  stopChild(reason);
  try { startChild(); } catch (e) { log({ dir: 'event', event: 'start-failed', error: e.message }); } // replays the handshake when one was seen
}

// ---------- extra SQL tools ----------
const SQL_TOOLS = [
  {
    name: 'mgr_list_sql_servers',
    description: 'MCP Manager: list configured SQL Server connection profiles and which one is active.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'mgr_switch_sql_server',
    description: 'MCP Manager: switch the SQL Server connection (server/database) used by all mssql_* tools in this session. Call mgr_list_sql_servers first for profile names.',
    inputSchema: { type: 'object', properties: { profile: { type: 'string', description: 'profile name' } }, required: ['profile'] },
  },
];
const profileList = () =>
  Object.entries(cfg.sql.profiles).map(([name, p]) => ({ name, server: p.MSSQL_SERVER ?? p.DB_SERVER, database: p.MSSQL_DATABASE ?? p.DB_DATABASE_NAME, readOnly: p.MSSQL_READ_ONLY, active: name === active }));
const textResult = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }] });

async function handleSqlTool(msg) {
  const { name, arguments: args = {} } = msg.params;
  const t0 = Date.now();
  let result;
  if (name === 'mgr_list_sql_servers') result = textResult(profileList());
  else {
    cfg = loadTrusted() ?? cfg;
    if (!cfg.sql.profiles[args.profile]) result = { isError: true, content: [{ type: 'text', text: `Unknown profile "${args.profile}". Available: ${Object.keys(cfg.sql.profiles).join(', ')}` }] };
    else {
      active = args.profile;
      restartChild();
      result = textResult({ switched: true, active: profileList().find((p) => p.active) });
    }
  }
  log({ dir: 'call', id: msg.id, method: 'tools/call', tool: name, args, result, ms: Date.now() - t0 });
  send({ jsonrpc: '2.0', id: msg.id, result });
}

// ---------- guard: quarantine, argument validation, policy ----------
const toolDefs = new Map(); // name -> definition from the server's latest tools/list
const quarantined = new Set(); // names hidden from the client until approved on the dashboard

function refuse(msg, blocked, text) {
  aiSent.delete(msg.id);
  const result = { isError: true, content: [{ type: 'text', text }] };
  log({ dir: 'call', id: msg.id, method: 'tools/call', tool: msg.params?.name, args: msg.params?.arguments, result, blocked, ms: 0 });
  send({ jsonrpc: '2.0', id: msg.id, result });
  return false;
}

const grants = sessionGrants(NAME, session); // "approve this kind / everything" for this session; revocable on the dashboard
let elicitSeq = 0;
const elicits = new Map(); // id of our elicitation/create request -> resolve
const ELICIT_WAIT_MS = 10 * 60_000;
const canElicit = () => !!initReq?.params?.capabilities?.elicitation;
const DIALOG_CHOICES = [
  ['once', 'Approve this call only'],
  ['kind', 'Approve this kind of call for the rest of this session'],
  ['session', 'Approve every call from this session'],
  ['deny', 'Deny'],
];

/** Ask the user in the agent itself (MCP elicitation). Resolves to a scope, 'deny', or null (no answer). */
function askInAgent(tool, shownArgs) {
  const id = `mcp-manager-elicit-${++elicitSeq}`;
  let text = JSON.stringify(shownArgs, null, 2);
  if (text.length > 1500) text = text.slice(0, 1500) + '\n…';
  return new Promise((resolve) => {
    const timer = setTimeout(() => { elicits.delete(id); resolve(null); }, ELICIT_WAIT_MS);
    elicits.set(id, (msg) => {
      clearTimeout(timer);
      const r = msg.result;
      if (msg.error || !r) return resolve(null);
      if (r.action !== 'accept') return resolve('deny');
      const d = r.content?.decision;
      resolve(DIALOG_CHOICES.some(([v]) => v === d) ? d : null);
    });
    send({ jsonrpc: '2.0', id, method: 'elicitation/create', params: {
      message: `MCP Manager: approve "${tool}" on server "${NAME}"?\n\n${text}`,
      requestedSchema: { type: 'object', properties: { decision: { type: 'string', title: 'Decision', enum: DIALOG_CHOICES.map(([v]) => v), enumNames: DIALOG_CHOICES.map(([, l]) => l), default: 'once' } }, required: ['decision'] },
    } });
  });
}

/** True when the call may go to the server; otherwise it has been answered here and never reaches it. */
async function guardCall(msg) {
  const tool = msg.params?.name, args = msg.params?.arguments ?? {};
  const pol = cfg.policy;
  const where = `MCP Manager (dashboard http://127.0.0.1:${cfg.dashboardPort}/, Approvals tab)`;
  if (pol.quarantine && quarantined.has(tool)) return refuse(msg, 'quarantine', `Tool "${tool}" of MCP server "${NAME}" is new or changed its definition, so it is quarantined. Ask the user to review and approve it in ${where}.`);
  const def = toolDefs.get(tool);
  const bad = pol.validate ? argsError(def, args) : null;
  if (bad) return refuse(msg, 'invalid', `Invalid arguments for "${tool}": ${bad}. Nothing was sent to the server; fix the arguments and call again.`);
  const action = decide(pol, NAME, tool, def);
  if (action === 'deny') return refuse(msg, 'policy', `The MCP Manager policy denies "${tool}" on server "${NAME}". Do not retry; tell the user.`);
  if (action !== 'ask') return true;
  const kind = callKind(tool, args);
  if (grants.covers(kind)) return true;
  const shown = maskData(args, cfg.mask);
  let a = checkApproval(NAME, tool, args, shown, session);
  if (a.state === 'held' && canElicit()) {
    const d = await askInAgent(tool, shown);
    if (d) {
      decideApproval(a.id, d === 'deny' ? 'deny' : 'approve', d === 'deny' ? undefined : d);
      a = checkApproval(NAME, tool, args, shown, session);
    }
  }
  if (a.state === 'approved') {
    grants.grant(a.scope, kind, tool, shown);
    if (a.scope !== 'once') log({ dir: 'event', event: 'session-approval', tool, scope: a.scope });
    return true;
  }
  if (a.state === 'denied') return refuse(msg, 'denied', `The user denied this exact call of "${tool}". Do not retry it.`);
  return refuse(msg, 'held', `This call of "${tool}" needs the user's approval and was NOT run. Ask the user to approve it in ${where}, then retry the exact same call (same arguments) within 10 minutes of the approval.`);
}

// The dashboard approved or quarantined a tool: let the client re-list.
fs.watchFile(catalogFile(NAME), { interval: 1000 }, () => send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' }));

// ---------- hidden schema names ----------
// A "hide all" SQL profile hides every table and column name of its database, read once per session and profile.
const schemaLines = new Map(); // profile -> Promise<string[]>
let renameCache = { mask: null, lines: null, out: null };
const hidingAll = () => isSql && (cfg.sql.hideAll ?? []).includes(active);

function internalCall(name, args) {
  if (!child) startChild();
  return new Promise((resolve) => {
    const id = `__mgr_${++internalId}`;
    pending.set(id, { method: 'tools/call', internal: true, resolve });
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) + '\n');
  });
}

async function loadSchemaLines() {
  const tool = toolDefs.has('execute_sql_query') && !toolDefs.has('mssql_query') ? 'execute_sql_query' : 'mssql_query';
  const rows = async (query) => {
    const r = await internalCall(tool, { query, maxRows: 1000, response_format: 'json' });
    if (r.error || r.result?.isError) throw new Error(r.error?.message ?? r.result?.content?.[0]?.text ?? 'query failed');
    const data = JSON.parse(r.result.content.find((x) => x.type === 'text').text);
    return data.rows ?? data.recordset ?? data;
  };
  // Every database the profile may reach: its allowed list, else every database the login can open.
  const allowed = String(cfg.sql.profiles[active]?.MSSQL_ALLOWED_DATABASES ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const dbs = allowed.length ? allowed : (await rows(DATABASES_SQL)).map((x) => x.name).filter(Boolean);
  const row = (await rows(schemaNamesSql(dbs)))[0] ?? {};
  const lines = hideAllLines(String(row.t ?? '').split('|'), String(row.c ?? '').split('|'));
  if (!lines.length) throw new Error('no table or column names came back');
  try { saveProfileNames(active, lines); } catch (e) { process.stderr.write(`[proxy] cannot save schema names: ${e.message}\n`); }
  log({ dir: 'event', event: 'schema-names-hidden', count: lines.length, databases: dbs.length || 1 });
  return lines;
}

/** Make sure the active profile's names are known before anything reaches the server or the AI. */
async function prepareNames() {
  if (!hidingAll()) return;
  if (!schemaLines.has(active)) {
    const profile = active, p = loadSchemaLines();
    schemaLines.set(profile, p);
    p.then((lines) => { p.done = lines; }, () => schemaLines.delete(profile));
  }
  await schemaLines.get(active);
}

/** Rename inside what a tool returned (text, structured content, error text), never the MCP envelope itself. */
function hideForAi(msg, mask) {
  const r = msg.result;
  if (Array.isArray(r?.content)) r.content = r.content.map((c) => (c?.type === 'text' && typeof c.text === 'string' ? { ...c, text: hideNames(c.text, mask) } : c));
  if (r?.structuredContent !== undefined) r.structuredContent = hideNames(r.structuredContent, mask);
  if (typeof msg.error?.message === 'string') msg.error = { ...msg.error, message: hideNames(msg.error.message, mask) };
}

/** Mask config the renamer uses: mask.hide plus, for a "hide all" profile, every name of its database. */
function renameMask() {
  const lines = hidingAll() ? schemaLines.get(active)?.done : null;
  if (!lines) return cfg.mask;
  if (renameCache.mask !== cfg.mask || renameCache.lines !== lines) renameCache = { mask: cfg.mask, lines, out: { ...cfg.mask, hide: [...(cfg.mask.hide ?? []), ...lines] } };
  return renameCache.out;
}

// ---------- message routing ----------
function onClientLine(line) {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return log({ dir: 'event', event: 'bad-client-json', raw: line }); }
  if (!msg.method && elicits.has(msg.id)) { const done = elicits.get(msg.id); elicits.delete(msg.id); return done(msg); }
  if (isSql && msg.method === 'tools/call' && SQL_TOOLS.some((t) => t.name === msg.params?.name)) return void handleSqlTool(msg);
  if (msg.method === 'tools/call' && msg.id !== undefined) {
    return void prepareNames()
      .then(() => {
        // Hidden schema names: the AI writes aliases; the guard, the log and the server see the real names.
        const sent = msg.params?.arguments;
        if (sent) {
          const mask = renameMask(), leaked = realNamesIn(sent, mask);
          msg.params.arguments = revealNames(sent, mask);
          const changed = JSON.stringify(msg.params.arguments) !== JSON.stringify(sent);
          if (changed || leaked.length) aiSent.set(msg.id, { aiArgs: changed ? sent : undefined, leaked: leaked.length ? leaked : undefined });
        }
        return guardCall(msg).catch((e) => refuse(msg, 'error', `MCP Manager could not check this call (${e.message}); it was not run.`));
      }, (e) => refuse(msg, 'error', `MCP Manager hides every table and column name of SQL profile "${active}" and could not read them (${e.message}); the call was not run.`))
      .then((ok) => ok && forward(msg));
  }
  forward(msg);
}

const aiSent = new Map(); // call id -> { aiArgs (as the AI wrote them, when renamed), leaked (real hidden names it used) }
function forward(msg) {
  if (msg.id !== undefined && msg.method) {
    const ai = aiSent.get(msg.id) ?? {};
    aiSent.delete(msg.id);
    pending.set(msg.id, { method: msg.method, tool: msg.params?.name, args: msg.params?.arguments, ...ai, t0: Date.now() });
    if (msg.method === 'tools/call') log({ dir: 'req', id: msg.id, method: msg.method, tool: msg.params?.name, args: msg.params?.arguments, ...ai });
  }
  toChild(msg);
  // Recorded after sending so the first handshake is not replayed twice into a child started just now.
  if (msg.method === 'initialize') initReq = msg;
  if (msg.method === 'notifications/initialized') initializedNote = msg;
}

// Responses to these describe the server (names, schemas), not data; they pass unmasked so schemas stay intact.
const UNMASKED = new Set(['initialize', 'ping', 'tools/list', 'prompts/list', 'resources/list', 'resources/templates/list']);

function onChildLine(c, line) {
  if (c !== child || !line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return process.stderr.write(`[proxy] non-JSON from server: ${maskData(line, cfg.mask)}\n`); }
  const p = msg.id !== undefined && !msg.method ? pending.get(msg.id) : undefined;
  if (p) pending.delete(msg.id);
  if (p?.internal) return p.resolve(msg);
  // Everything else heads to the AI: results and errors of any call, server notifications and server requests.
  const before = p?.method === 'tools/call' ? JSON.stringify(msg) : '';
  if (!UNMASKED.has(p?.method)) for (const k of ['result', 'error', 'params']) if (msg[k] !== undefined) msg[k] = maskData(msg[k], cfg.mask);
  if (p?.method === 'tools/list' && Array.isArray(msg.result?.tools)) {
    for (const t of msg.result.tools) toolDefs.set(t.name, t);
    if (cfg.policy.quarantine) {
      try {
        const s = screenTools(NAME, msg.result.tools, session);
        for (const t of msg.result.tools) quarantined.delete(t.name);
        for (const n of s.quarantined) quarantined.add(n);
        if (s.quarantined.length) log({ dir: 'event', event: 'quarantined', tools: s.quarantined });
        msg.result.tools = s.tools;
      } catch (e) { process.stderr.write(`[proxy] tool catalog check failed: ${e.message}\n`); }
    }
    if (isSql) msg.result.tools = [...SQL_TOOLS, ...msg.result.tools];
  }
  // The log keeps what the AI got (masked, aliased); the arguments stay in real names.
  if (p?.method === 'tools/call') hideForAi(msg, renameMask());
  if (p?.method === 'tools/call') log({ dir: 'call', id: msg.id, method: p.method, tool: p.tool, args: p.args, aiArgs: p.aiArgs, leaked: p.leaked, result: msg.result, error: msg.error, masked: JSON.stringify(msg) !== before, ms: Date.now() - p.t0 });
  send(msg);
}

// Dashboard edits apply live: mask rules, SQL default profile, and this server's command/args/env/enabled.
// A changed server restarts its child; the client gets list_changed and re-lists tools without an agent restart.
function onConfigChange() {
  try {
    const prevDefault = cfg.sql.active, prevQuarantine = cfg.policy.quarantine;
    const next = loadTrusted();
    if (!next) return; // outside change and nothing signed to fall back to: keep what is running
    cfg = next;
    if (isSql && cfg.sql.active !== prevDefault) active = cfg.sql.active;
    const key = keyOf(cfg);
    if (key === seenKey) {
      if (cfg.policy.quarantine !== prevQuarantine) send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
      return;
    }
    log({ dir: 'event', event: 'config-changed', enabled: key !== null });
    if (key === null) stopChild(`MCP server "${NAME}" is disabled or removed in MCP Manager`);
    else if (child) restartChild();
    seenKey = key;
    send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
  } catch (e) { process.stderr.write(`[proxy] reload failed: ${e.message}\n`); }
}
fs.watchFile(CONFIG_PATH, { interval: 1000 }, onConfigChange);
// Locking the vault (or closing the dashboard that unlocked it) stops the running server too.
setInterval(() => {
  if (!child) return;
  try { if (vaultLocked()) { log({ dir: 'event', event: 'vault-locked' }); stopChild(`MCP server "${NAME}" stopped: ${LOCKED_MESSAGE}`); } }
  catch (e) { process.stderr.write(`[proxy] vault check failed: ${e.message}\n`); }
}, 5000).unref();
fs.watchFile(SECRETS_PATH, { interval: 1000 }, onConfigChange);

readline.createInterface({ input: process.stdin }).on('line', onClientLine).on('close', () => {
  grants.drop();
  if (child?.pid && process.platform === 'win32') spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
  else child?.kill();
  process.exit(0);
});
// A disabled server never starts (its requests get the "disabled" error); enabling it later starts it on the next request.
if (keyOf(cfg) !== null) {
  try { startChild(); } catch (e) { process.stderr.write(`[proxy] ${NAME} cannot start: ${e.message}\n`); log({ dir: 'event', event: 'start-failed', error: e.message }); }
}
