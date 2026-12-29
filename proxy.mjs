#!/usr/bin/env node
// Stdio MCP proxy: omp <-> proxy <-> real MCP server.
// Logs every tool call, masks everything the server sends towards the AI, and for the SQL server
// adds tools to list/switch connection profiles inside one session.
// Env values "vault:<id>" are decrypted from the vault only when the server is spawned.
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import readline from 'node:readline';
import { normalizeConfig, serverSpec, spawnCommand, CONFIG_PATH } from './lib.mjs';
import { accessOf, dbTypeOf } from './databases.mjs';
import { writeLog } from './logs.mjs';
import { trustedConfig, TAMPERED_MESSAGE } from './integrity.mjs';
import { MASK_SESSION_ENV, maskData, maskResult, newMaskSession } from './mask.mjs';
import { DATABASES_SQL, hideAllLines, hideNames, pruneProfileNames, realNamesIn, redactSqlLiterals, removeProfileNames, revealArgs, revealNames, saveProfileNames, schemaNamesSql } from './rename.mjs';
import { approvalState, argsError, callKind, checkApproval, decide, decideApproval, fingerprint, offerInAgent, sessionGrants, withdrawApproval } from './guard.mjs';
import { askNative } from './approval-dialog.mjs';
import { agentUiOpen, approvalText, fitsInAgent } from './omp-approval.mjs';
import { readSecrets, refId, serverEnv, setVaultActor, vaultLocked, LOCKED_MESSAGE, SECRETS_PATH } from './vault.mjs';
import { maybeBridge } from './boundary-client.mjs';

const NAME = process.argv[2];
if (!NAME) {
  process.stderr.write('usage: node proxy.mjs <serverName>\n');
  process.exit(2);
}
// Boundary Mode: agent-facing proxy is only a stdio bridge to the elevated broker. It never reads
// config/vault/guard state itself; when the broker is down this fails closed.
try {
  if (await maybeBridge(NAME)) process.exit(0);
} catch (e) {
  process.stderr.write(`[proxy] ${e.message}\n`);
  process.exit(1);
}
setVaultActor(`proxy:${NAME}`);
// Until the signed config is verified, run with safe defaults (masking enabled), never raw config.json.
let cfg = normalizeConfig();
let configVerified = false;
let isSql = false;
let active = ''; // session-local SQL profile
const schemaLines = new Map(); // profile -> Promise<string[]> (with .done and .sig)
let renameCache = { mask: null, lines: null, out: null };
const session = `${NAME}-${process.pid}`;
const maskSalt = newMaskSession(); // `session` mask tokens: one per connection, shared with the server across restarts

// Ids of client requests not answered yet. An id in use is refused: a second request under it would replace the
// first in `pending`, and the first one's data would be handled (masked, logged) as the second one's reply.
const inFlight = new Set();
const send = (msg) => {
  if (!msg.method && msg.id !== undefined && msg.id !== null) inFlight.delete(String(msg.id));
  process.stdout.write(JSON.stringify(msg) + '\n');
};
// Payload fields are masked here, so no caller can log unmasked data.
const log = (rec) => {
  try {
    const safe = { ts: new Date().toISOString(), server: NAME, session, profile: isSql ? active : undefined, ...rec };
    for (const k of ['args', 'aiArgs', 'raw', 'result', 'error']) if (safe[k] !== undefined) safe[k] = maskData(safe[k], cfg.mask);
    for (const k of ['args', 'aiArgs']) if (safe[k] !== undefined) safe[k] = redactSqlLiterals(safe[k]);
    writeLog(safe, cfg.logMaxChars);
  } catch (e) { process.stderr.write(`[proxy] log failed: ${e.message}\n`); }
};

// ---------- config integrity ----------
// config.json changed outside PeterGuard (bad signature) is never used: the proxy keeps the settings it
// runs with, or on a cold start the last signed copy. Each new outside change is logged once.
let tamperSeen = null;
/** Verified config, or null when config.json was tampered with / locked and no signed copy exists. */
function loadTrusted() {
  const r = trustedConfig();
  if (r.state === 'locked') { tamperSeen = null; configVerified = false; return null; }
  if (r.state !== 'tampered') { tamperSeen = null; configVerified = true; return r.config; }
  const stamp = fs.existsSync(CONFIG_PATH) ? fs.statSync(CONFIG_PATH).mtimeMs : 0;
  if (stamp !== tamperSeen) {
    tamperSeen = stamp;
    log({ dir: 'event', event: 'config-tampered', fallback: !!r.config });
    process.stderr.write(`[proxy] ${NAME}: ${TAMPERED_MESSAGE}; ${r.config ? 'using the last signed settings' : 'not starting'}\n`);
  }
  configVerified = !!r.config;
  return r.config;
}
/** Switch to a verified config, preserving a session-selected SQL profile unless the default changed. */
function adoptConfig(next) {
  const prevDefault = cfg.sql.active;
  const wasSql = isSql;
  cfg = next;
  isSql = NAME === cfg.sql.server;
  if (!active || (isSql && (cfg.sql.active !== prevDefault || !wasSql))) active = cfg.sql.active;
  else if (isSql && cfg.sql.profiles && active && !Object.hasOwn(cfg.sql.profiles, active)) active = cfg.sql.active;
  reconcileSchemas();
}
const initialCfg = loadTrusted();
if (initialCfg) adoptConfig(initialCfg);
else { isSql = NAME === cfg.sql.server; active = cfg.sql.active; }

// ---------- child management ----------
let child = null;
let initReq = null; // replayed after a restart
let initializedNote = null;
const pending = new Map(); // id -> { method, tool, t0, internal?, resolve? }
let internalId = 0;
/** Digest of the referenced secrets' values, so saving anything else to the vault restarts no server. */
function secretStamp(values) {
  const ids = values.map(refId).filter(Boolean);
  if (!ids.length) return '';
  try { return crypto.createHash('sha256').update(JSON.stringify(readSecrets(ids))).digest('hex'); } catch { return 'unreadable'; }
}
// Identity of what the child runs with; a change in the config or in a secret it references means the
// child must be restarted.
const keyOf = (c) => {
  const s = c.servers[NAME];
  if (!s || s.enabled === false) return null;
  const { command, args, cwd, env, url, headers, oauth } = serverSpec(c, NAME, active);
  return JSON.stringify([command, args, cwd, env, url, headers, oauth, secretStamp([...Object.values(env), ...Object.values(headers || {}), oauth?.clientSecret])]);
};
let seenKey = null; // key the running child (or the last config seen) corresponds to

/** Throws when a referenced secret cannot be read; the caller answers the pending request with that error. */
function startChild() {
  // A passphrase-protected vault gates every server, not only those with secrets: PeterGuard must be open and unlocked.
  if (vaultLocked()) throw new Error(LOCKED_MESSAGE);
  // Re-checked here too: a config edited while the vault was locked could not be verified then.
  const fresh = loadTrusted();
  if (!fresh) throw new Error(TAMPERED_MESSAGE);
  adoptConfig(fresh);
  seenKey = keyOf(cfg);
  if (seenKey === null) throw new Error(`MCP server "${NAME}" is disabled or removed in PeterGuard`);
  const spec = serverSpec(cfg, NAME, active);
  const c = spawnCommand(spec.command, spec.args || [], {
    cwd: spec.cwd || undefined,
    env: { ...process.env, ...serverEnv(cfg, NAME, active), [MASK_SESSION_ENV]: maskSalt },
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
    let reason = null;
    try {
      if (vaultLocked()) reason = `MCP server "${NAME}" cannot start: ${LOCKED_MESSAGE}`;
      else {
        if (!configVerified) {
          const next = loadTrusted();
          if (next) adoptConfig(next);
        }
        if (!configVerified) reason = `MCP server "${NAME}" cannot start: ${TAMPERED_MESSAGE}`;
        else if (keyOf(cfg) === null) reason = `MCP server "${NAME}" is disabled or removed in PeterGuard`;
        else startChild();
      }
    } catch (e) { reason = `MCP server "${NAME}" cannot start: ${e.message}`; log({ dir: 'event', event: 'start-failed', error: e.message }); }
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
const SWITCH_TOOL = 'mgr_switch_sql_server';
const SQL_TOOLS = [
  {
    name: 'mgr_list_sql_servers',
    description: 'PeterGuard: list configured SQL Server connection profiles and which one is active.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: SWITCH_TOOL,
    description: 'PeterGuard: switch the SQL Server connection (server/database) used by all SQL tools in this session; the user may have to approve it. Call mgr_list_sql_servers first for profile names.',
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
    if (vaultLocked()) result = { isError: true, content: [{ type: 'text', text: LOCKED_MESSAGE }] };
    else {
      const next = loadTrusted();
      if (!next) result = { isError: true, content: [{ type: 'text', text: TAMPERED_MESSAGE }] };
      else {
        adoptConfig(next);
        if (typeof args.profile !== 'string' || !Object.hasOwn(cfg.sql.profiles, args.profile)) result = { isError: true, content: [{ type: 'text', text: `Unknown profile "${args.profile}". Available: ${Object.keys(cfg.sql.profiles).join(', ')}` }] };
        else {
          // Another connection is another blast radius (dev -> prod): it goes through the policy like any call.
          if (args.profile !== active && !(await guardCall(msg))) return;
          active = args.profile;
          restartChild();
          result = textResult({ switched: true, active: profileList().find((p) => p.active) });
        }
      }
    }
  }
  log({ dir: 'call', id: msg.id, method: 'tools/call', tool: name, args, result, ms: Date.now() - t0 });
  send({ jsonrpc: '2.0', id: msg.id, result });
}

// ---------- guard: argument validation, policy ----------
const toolDefs = new Map(); // name -> definition from the server's latest tools/list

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
      message: `PeterGuard: approve "${tool}" on server "${NAME}"?\n\n${text}`,
      requestedSchema: { type: 'object', properties: { decision: { type: 'string', title: 'Decision', enum: DIALOG_CHOICES.map(([v]) => v), enumNames: DIALOG_CHOICES.map(([, l]) => l), default: 'once' } }, required: ['decision'] },
    } });
  });
}

const IN_AGENT_WAIT_MS = 5 * 60_000; // below omp's 10 min deadline for a tool call
const heldInAgent = new Map(); // client call id -> { approvalId, cancelled }
const canAskInAgent = (shown) => initReq?.params?.clientInfo?.name === 'omp-coding-agent' && agentUiOpen() && fitsInAgent(approvalText(shown));

/** Waits for the decision made in omp's dialog. False: the client dropped the call, so it must not run. */
async function waitForAgent(callId, approvalId) {
  const held = { approvalId, cancelled: false };
  heldInAgent.set(callId, held);
  offerInAgent(approvalId, process.pid);
  const end = Date.now() + IN_AGENT_WAIT_MS;
  while (!held.cancelled && Date.now() < end && approvalState(approvalId)?.status === 'pending' && agentUiOpen()) {
    await new Promise((r) => setTimeout(r, 200));
  }
  heldInAgent.delete(callId);
  if (held.cancelled) withdrawApproval(approvalId);
  else offerInAgent(approvalId, null);
  return !held.cancelled;
}

/** True when the call may go to the server; otherwise it has been answered here and never reaches it. */
async function guardCall(msg) {
  const tool = msg.params?.name, args = msg.params?.arguments ?? {};
  const pol = cfg.policy;
  const where = `PeterGuard (dashboard http://127.0.0.1:${cfg.dashboardPort}/, Approvals tab)`;
  const def = toolDefs.get(tool);
  const bad = pol.validate ? argsError(def, args) : null;
  if (bad) return refuse(msg, 'invalid', `Invalid arguments for "${tool}": ${bad}. Nothing was sent to the server; fix the arguments and call again.`);
  const action = decide(pol, NAME, tool, def, args);
  if (action === 'deny') return refuse(msg, 'policy', `The PeterGuard policy denies "${tool}" on server "${NAME}". Do not retry; tell the user.`);
  if (action !== 'ask') return true;
  // Approvals hold for the SQL profile they were given on. A profile switch is never covered by "every call" and
  // its kind names the target profile.
  const profile = isSql ? active : undefined;
  const switching = isSql && tool === SWITCH_TOOL;
  const kind = switching ? fingerprint([tool, args.profile]) : callKind(tool, args, profile);
  if (grants.covers(kind, { all: !switching })) return true;
  if (pol.yolo === true && pol.securityMode === 'local') return true;
  const shown = maskData(args, cfg.mask);
  let a = checkApproval(NAME, tool, args, shown, session, profile);
  // Approval must never be delegated to the MCP client (elicitation). In local mode omp's extension asks in its
  // own UI; otherwise a native Windows dialog. Managed mode remains dashboard-only.
  if (a.state === 'held' && pol.securityMode === 'local' && canAskInAgent(shown)) {
    if (!(await waitForAgent(msg.id, a.id))) {
      inFlight.delete(String(msg.id));
      return false;
    }
    a = checkApproval(NAME, tool, args, shown, session, profile);
  } else if (a.state === 'held' && pol.nativeApproval !== false && process.env.MCP_MANAGER_NO_NATIVE_APPROVAL !== '1' && process.platform === 'win32' && pol.securityMode !== 'managed') {
    const verdict = askNative(`PeterGuard approval · ${NAME}${profile ? ` [${profile}]` : ''} / ${tool}`, JSON.stringify(shown, null, 2));
    if (verdict) {
      decideApproval(a.id, verdict === 'deny' ? 'deny' : 'approve', verdict === 'kind' ? 'kind' : 'once');
      a = checkApproval(NAME, tool, args, shown, session, profile);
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

// ---------- hidden schema names ----------
// A "hide all" SQL profile hides every table and column name of its database, read once per session and profile.
const hidingAll = () => isSql && (cfg.sql.hideAll ?? []).includes(active);
/** Which database/config a cached name list belongs to: a changed profile re-reads the names. */
const schemaSig = (profile) => JSON.stringify([cfg.servers?.[cfg.sql.server]?.env ?? null, cfg.sql.profiles?.[profile] ?? null]);

/** Drop cached names when hide-all is off, a profile is removed or its connection changed; clean stale decode files too. */
function reconcileSchemas() {
  const hide = new Set((cfg.sql?.hideAll ?? []).filter((p) => Object.hasOwn(cfg.sql.profiles ?? {}, p)));
  for (const [profile, p] of schemaLines) {
    if (!hide.has(profile) || p.sig !== schemaSig(profile)) {
      schemaLines.delete(profile);
      if (p.done) removeProfileNames(profile);
    }
  }
  pruneProfileNames(hide);
  renameCache = { mask: null, lines: null, out: null };
}

function internalCall(method, params) {
  if (!child) startChild();
  return new Promise((resolve, reject) => {
    const id = `__mgr_${++internalId}`;
    pending.set(id, { method, internal: true, resolve });
    try { child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); }
    catch (e) { pending.delete(id); reject(e); }
  });
}

let toolsListRequest = null;
/** Discover the server's tools ourselves when the client calls with a cached list and never sent tools/list. */
async function discoverSqlTool() {
  if (!toolsListRequest) {
    toolsListRequest = internalCall('tools/list', {}).then((r) => {
      if (r.error) throw new Error(r.error.message ?? 'tools/list failed');
      return r.result?.tools ?? [];
    }).finally(() => { toolsListRequest = null; });
  }
  const tools = await toolsListRequest;
  for (const t of tools) if (t?.name) toolDefs.set(t.name, t);
  return tools;
}

async function loadSchemaLines() {
  const known = () => (toolDefs.has('execute_sql_query') ? 'execute_sql_query' : toolDefs.has('mssql_query') ? 'mssql_query' : null);
  const tool = known() ?? ((await discoverSqlTool()), known());
  if (!tool) throw new Error('the server exposes neither execute_sql_query nor mssql_query');
  // Each SQL server tool has its own schema: the built-in execute_sql_query takes `limit`/`format`,
  // the mssql plugin takes `maxRows`/`response_format`. Send only the fields the tool actually declares.
  const props = toolDefs.get(tool)?.inputSchema?.properties ?? {};
  const schemaArgs = (query) => {
    const args = { query };
    if (Object.hasOwn(props, 'limit')) args.limit = 1000; else args.maxRows = 1000;
    if (Object.hasOwn(props, 'format')) args.format = 'json'; else args.response_format = 'json';
    return args;
  };
  const rows = async (query) => {
    const r = await internalCall('tools/call', { name: tool, arguments: schemaArgs(query) });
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
  const sig = schemaSig(active);
  const old = schemaLines.get(active);
  if (!old || old.sig !== sig) {
    if (old) schemaLines.delete(active);
    const profile = active, p = loadSchemaLines();
    p.sig = sig;
    schemaLines.set(profile, p);
    p.then((lines) => { p.done = lines; }, () => { if (schemaLines.get(profile) === p) schemaLines.delete(profile); });
  }
  await schemaLines.get(active);
}

const HIDE_RESULT_METHODS = new Set(['tools/call', 'tools/list', 'prompts/list', 'prompts/get', 'resources/list', 'resources/templates/list', 'resources/read']);
/** Rename hidden schema names in results, definitions, errors and resource/prompt content; keep protocol names callable. */
function hideForAi(msg, mask, method, written) {
  const r = msg.result;
  // An error keeps the names the AI wrote itself: "Invalid object name 't_…'" for a name it typed reads as if
  // PeterGuard had rewritten its SQL, and would tell it which alias that name has.
  const keep = msg.error || r?.isError ? written : undefined;
  if (r !== undefined && HIDE_RESULT_METHODS.has(method)) {
    if (method === 'tools/list' && r && typeof r === 'object' && Array.isArray(r.tools)) {
      const { tools, nextCursor, ...rest } = r;
      msg.result = {
        ...hideNames(rest, mask),
        tools: tools.map((t) => {
          if (!t || typeof t !== 'object') return hideNames(t, mask);
          const { name, ...other } = t;
          return { ...(Object.hasOwn(t, 'name') ? { name } : {}), ...hideNames(other, mask) };
        }),
        ...(nextCursor !== undefined ? { nextCursor: hideNames(nextCursor, mask) } : {}),
      };
    } else if (method === 'prompts/list' && r && typeof r === 'object' && Array.isArray(r.prompts)) {
      const { prompts, nextCursor, ...rest } = r;
      msg.result = {
        ...hideNames(rest, mask),
        prompts: prompts.map((p) => {
          if (!p || typeof p !== 'object') return hideNames(p, mask);
          const { name, ...other } = p;
          return { ...(Object.hasOwn(p, 'name') ? { name } : {}), ...hideNames(other, mask) };
        }),
        ...(nextCursor !== undefined ? { nextCursor: hideNames(nextCursor, mask) } : {}),
      };
    } else if (method === 'resources/read' && r && typeof r === 'object' && Array.isArray(r.contents)) {
      const { contents, ...rest } = r;
      msg.result = {
        ...hideNames(rest, mask),
        contents: contents.map((c) => {
          if (!c || typeof c !== 'object' || typeof c.blob !== 'string') return hideNames(c, mask);
          const { blob, ...other } = c;
          return { ...hideNames(other, mask), blob };
        }),
      };
    } else {
      msg.result = hideNames(r, mask, keep);
    }
  }
  if (typeof msg.error?.message === 'string') msg.error = { ...msg.error, message: hideNames(msg.error.message, mask, keep) };
}

/** Mask config the renamer uses: mask.hide plus, for a "hide all" profile, every name of its database. */
function renameMask() {
  const lines = hidingAll() ? schemaLines.get(active)?.done : null;
  if (!lines) return cfg.mask;
  if (renameCache.mask !== cfg.mask || renameCache.lines !== lines) renameCache = { mask: cfg.mask, lines, out: { ...cfg.mask, hide: [...(cfg.mask.hide ?? []), ...lines] } };
  return renameCache.out;
}

// ---------- message routing ----------
/** Why a client message must not go further, or null. Everything the guard does not inspect is refused here. */
function badRequest(msg) {
  if (Array.isArray(msg)) return 'JSON-RPC batches are not accepted; send each request on its own';
  if (!msg || typeof msg !== 'object') return 'not a JSON-RPC message';
  if (msg.method === undefined) return null; // a reply to a server request
  if (typeof msg.method !== 'string' || !msg.method) return 'method must be a string';
  if (msg.id === undefined) return msg.method === 'tools/call' ? 'tools/call needs an id' : null;
  if (typeof msg.id !== 'string' && typeof msg.id !== 'number') return 'id must be a string or a number';
  if (String(msg.id).startsWith('__mgr_')) return 'ids starting with "__mgr_" are reserved';
  return inFlight.has(String(msg.id)) ? `request id ${JSON.stringify(msg.id)} is still in use` : null;
}

function onClientLine(line) {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return log({ dir: 'event', event: 'bad-client-json', chars: line.length }); }
  const bad = badRequest(msg);
  if (bad) {
    // Answered without an id: a reply under an id in use would end the request that owns it.
    log({ dir: 'event', event: 'request-rejected', error: bad });
    return send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: `PeterGuard: ${bad}` } });
  }
  if (msg.method && msg.id !== undefined) inFlight.add(String(msg.id));
  if (msg.method === 'notifications/cancelled') {
    const held = heldInAgent.get(msg.params?.requestId);
    if (held) held.cancelled = true;
  }
  if (!msg.method && elicits.has(msg.id)) { elicits.delete(msg.id); return log({ dir: 'event', event: 'elicitation-blocked', id: msg.id }); }
  if (isSql && msg.method === 'tools/call' && SQL_TOOLS.some((t) => t.name === msg.params?.name)) return void handleSqlTool(msg).catch((e) => refuse(msg, 'error', `PeterGuard could not run this call (${e.message}).`));
  if (msg.method && msg.params && msg.method !== 'tools/call') {
    const hideActive = (cfg.mask?.hide?.length ?? 0) > 0 || hidingAll();
    if (hideActive) {
      const mask = renameMask();
      if (msg.method === 'prompts/get' || ['resources/read', 'resources/subscribe', 'resources/unsubscribe'].includes(msg.method)) {
        msg.params = revealArgs(msg.params, mask);
      } else if (['tools/list', 'prompts/list', 'resources/list', 'resources/templates/list'].includes(msg.method) && typeof msg.params.cursor === 'string') {
        msg.params = { ...msg.params, cursor: revealNames(msg.params.cursor, mask) };
      }
    }
  }
  if (msg.method === 'tools/call' && msg.id !== undefined) {
    return void Promise.resolve()
      .then(() => {
        if (vaultLocked()) return refuse(msg, 'error', LOCKED_MESSAGE);
        if (!configVerified) {
          const next = loadTrusted();
          if (!next) return refuse(msg, 'error', TAMPERED_MESSAGE);
          adoptConfig(next);
        }
        // A database package without a read-only switch of its own: only its reading tools pass while Access is Read only.
        const server = cfg.servers[NAME], readTools = dbTypeOf(server)?.readTools;
        if (readTools && accessOf(server).level !== 'write' && !readTools.includes(msg.params?.name)) {
          return refuse(msg, 'read-only', `"${NAME}" is read only, so ${msg.params?.name} was not run. The owner sets Access in PeterGuard → SQL profiles.`);
        }
        return prepareNames().then(() => {
          // Hidden schema names: the AI writes aliases; the guard, the log and the server see the real names.
          const sent = msg.params?.arguments;
          if (sent) {
            const mask = renameMask(), leaked = realNamesIn(sent, mask);
            msg.params.arguments = revealArgs(sent, mask);
            const changed = JSON.stringify(msg.params.arguments) !== JSON.stringify(sent);
            if (changed || leaked.length) aiSent.set(msg.id, { aiArgs: changed ? sent : undefined, leaked: leaked.length ? leaked : undefined });
          }
          return guardCall(msg);
        }, (e) => refuse(msg, 'error', `PeterGuard hides every table and column name of SQL profile "${active}" and could not read them (${e.message}); the call was not run.`));
      })
      .then((ok) => ok && forward(msg))
      .catch((e) => refuse(msg, 'error', `PeterGuard could not check this call (${e.message}); it was not run.`));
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
  if (Array.isArray(msg)) { for (const m of msg) onChildMessage(m); }
  else onChildMessage(msg);
}

function onChildMessage(msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return;
  const p = msg.id !== undefined && !msg.method ? pending.get(msg.id) : undefined;
  if (p) pending.delete(msg.id);
  if (p?.internal) return p.resolve(msg);
  // Everything else heads to the AI: results and errors of any call, server notifications and server requests.
  const before = p?.method === 'tools/call' ? JSON.stringify(msg) : '';
  if (!UNMASKED.has(p?.method)) {
    for (const k of ['result', 'error', 'params']) {
      if (msg[k] !== undefined) msg[k] = k === 'result' && p?.method === 'tools/call' ? maskResult(msg[k], cfg.mask, p.args) : maskData(msg[k], cfg.mask);
    }
  }
  if (p?.method === 'tools/list' && Array.isArray(msg.result?.tools)) {
    for (const t of msg.result.tools) toolDefs.set(t.name, t);
    if (isSql) msg.result.tools = [...SQL_TOOLS, ...msg.result.tools];
  }
  // The log keeps what the AI got (masked, aliased); the arguments stay in real names.
  if ((p?.method && HIDE_RESULT_METHODS.has(p.method)) || typeof msg.error?.message === 'string') hideForAi(msg, renameMask(), p?.method, p?.leaked);
  if (p?.method === 'tools/call') log({ dir: 'call', id: msg.id, method: p.method, tool: p.tool, args: p.args, aiArgs: p.aiArgs, leaked: p.leaked, result: msg.result, error: msg.error, masked: JSON.stringify(msg) !== before, ms: Date.now() - p.t0 });
  send(msg);
}

// Dashboard edits apply live: mask rules, SQL default profile, and this server's command/args/env/enabled.
// A changed server restarts its child; the client gets list_changed and re-lists tools without an agent restart.
function onConfigChange() {
  try {
    const next = loadTrusted();
    if (!next) return; // locked, or outside change and nothing signed to fall back to: keep what is running
    adoptConfig(next);
    const key = keyOf(cfg);
    if (key === seenKey) return;
    log({ dir: 'event', event: 'config-changed', enabled: key !== null });
    if (key === null) stopChild(`MCP server "${NAME}" is disabled or removed in PeterGuard`);
    else if (child) restartChild();
    seenKey = key;
    send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
  } catch (e) { process.stderr.write(`[proxy] reload failed: ${e.message}\n`); }
}
fs.watchFile(CONFIG_PATH, { interval: 1000 }, onConfigChange);
// Locking the vault (or closing the dashboard that unlocked it) stops the running server too.
setInterval(() => {
  try {
    if (!vaultLocked()) return;
    configVerified = false;
    if (child) { log({ dir: 'event', event: 'vault-locked' }); stopChild(`MCP server "${NAME}" stopped: ${LOCKED_MESSAGE}`); }
  } catch (e) { process.stderr.write(`[proxy] vault check failed: ${e.message}\n`); }
}, 5000).unref();
fs.watchFile(SECRETS_PATH, { interval: 1000 }, onConfigChange);

readline.createInterface({ input: process.stdin }).on('line', onClientLine).on('close', () => {
  grants.drop();
  for (const held of heldInAgent.values()) withdrawApproval(held.approvalId);
  if (child?.pid && process.platform === 'win32') spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
  else child?.kill();
  process.exit(0);
});
// A disabled server never starts (its requests get the "disabled" error); enabling it later starts it on the next request.
if (keyOf(cfg) !== null) {
  try { startChild(); } catch (e) { process.stderr.write(`[proxy] ${NAME} cannot start: ${e.message}\n`); log({ dir: 'event', event: 'start-failed', error: e.message }); }
}
