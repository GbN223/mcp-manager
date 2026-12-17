#!/usr/bin/env node
// Stdio MCP proxy: omp <-> proxy <-> real MCP server.
// Logs every tool call, masks everything the server sends towards the AI, and for the SQL server
// adds tools to list/switch connection profiles inside one session.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import readline from 'node:readline';
import { loadConfig, serverSpec, maskData, writeLog, CONFIG_PATH } from './lib.mjs';

const NAME = process.argv[2];
if (!NAME) {
  process.stderr.write('usage: node proxy.mjs <serverName>\n');
  process.exit(2);
}
let cfg = loadConfig();
const isSql = NAME === cfg.sql.server;
let active = cfg.sql.active; // session-local SQL profile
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

// ---------- child management ----------
let child = null;
let initReq = null; // replayed after a restart
let initializedNote = null;
const pending = new Map(); // id -> { method, tool, t0, internal?, resolve? }
let internalId = 0;
// Identity of what the child runs with; a change in the config means the child must be restarted.
const keyOf = (c) => {
  const s = c.servers[NAME];
  if (!s || s.enabled === false) return null;
  const { command, args, cwd, env } = serverSpec(c, NAME, active);
  return JSON.stringify([command, args, cwd, env]);
};
let seenKey = null; // key the running child (or the last config seen) corresponds to

function startChild() {
  seenKey = keyOf(cfg);
  const spec = serverSpec(cfg, NAME, active);
  const win = process.platform === 'win32';
  const needsShell = win && !/\.(exe|com)$/i.test(spec.command) && !/(^|[\\/])node$/i.test(spec.command);
  const q = (a) => (/[\s"&|<>^]/.test(a) ? `"${String(a).replaceAll('"', '\\"')}"` : a);
  const c = spawn(needsShell ? [spec.command, ...(spec.args || [])].map(q).join(' ') : spec.command, needsShell ? [] : spec.args || [], {
    cwd: spec.cwd || undefined,
    env: { ...process.env, ...spec.env },
    stdio: ['pipe', 'pipe', 'pipe'],
    shell: needsShell,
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
    if (keyOf(cfg) === null) {
      if (msg.id !== undefined) {
        pending.delete(msg.id);
        send({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: `MCP server "${NAME}" is disabled or removed in MCP Manager` } });
      }
      return;
    }
    startChild();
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
  startChild(); // replays the handshake when one was seen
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
  Object.entries(cfg.sql.profiles).map(([name, p]) => ({ name, server: p.MSSQL_SERVER, database: p.MSSQL_DATABASE, readOnly: p.MSSQL_READ_ONLY, active: name === active }));
const textResult = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }] });

async function handleSqlTool(msg) {
  const { name, arguments: args = {} } = msg.params;
  const t0 = Date.now();
  let result;
  if (name === 'mgr_list_sql_servers') result = textResult(profileList());
  else {
    cfg = loadConfig();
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

// ---------- message routing ----------
function onClientLine(line) {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return log({ dir: 'event', event: 'bad-client-json', raw: line }); }
  if (isSql && msg.method === 'tools/call' && SQL_TOOLS.some((t) => t.name === msg.params?.name)) return void handleSqlTool(msg);
  if (msg.id !== undefined && msg.method) {
    pending.set(msg.id, { method: msg.method, tool: msg.params?.name, args: msg.params?.arguments, t0: Date.now() });
    if (msg.method === 'tools/call') log({ dir: 'req', id: msg.id, method: msg.method, tool: msg.params?.name, args: msg.params?.arguments });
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
  if (p?.method === 'tools/list' && isSql && msg.result?.tools) msg.result.tools = [...SQL_TOOLS, ...msg.result.tools];
  if (p?.method === 'tools/call') log({ dir: 'call', id: msg.id, method: p.method, tool: p.tool, args: p.args, result: msg.result, error: msg.error, masked: JSON.stringify(msg) !== before, ms: Date.now() - p.t0 });
  send(msg);
}

// Dashboard edits apply live: mask rules, SQL default profile, and this server's command/args/env/enabled.
// A changed server restarts its child; the client gets list_changed and re-lists tools without an agent restart.
fs.watchFile(CONFIG_PATH, { interval: 1000 }, () => {
  try {
    const prevDefault = cfg.sql.active;
    cfg = loadConfig();
    if (isSql && cfg.sql.active !== prevDefault) active = cfg.sql.active;
    const key = keyOf(cfg);
    if (key === seenKey) return;
    log({ dir: 'event', event: 'config-changed', enabled: key !== null });
    if (key === null) stopChild(`MCP server "${NAME}" is disabled or removed in MCP Manager`);
    else if (child) restartChild();
    seenKey = key;
    send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
  } catch (e) { process.stderr.write(`[proxy] reload failed: ${e.message}\n`); }
});

readline.createInterface({ input: process.stdin }).on('line', onClientLine).on('close', () => {
  if (child?.pid && process.platform === 'win32') spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
  else child?.kill();
  process.exit(0);
});
startChild();
