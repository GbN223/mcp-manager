#!/usr/bin/env node
// Stdio MCP proxy: omp <-> proxy <-> real MCP server.
// Logs every request/response, masks tools/call results, and for the SQL server
// adds tools to list/switch connection profiles inside one session.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import readline from 'node:readline';
import { loadConfig, serverSpec, maskResult, writeLog, CONFIG_PATH } from './lib.mjs';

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
const log = (rec) => {
  try { writeLog({ ts: new Date().toISOString(), server: NAME, session, profile: isSql ? active : undefined, ...rec }, cfg.logMaxChars); } catch (e) { process.stderr.write(`[proxy] log failed: ${e.message}\n`); }
};

// ---------- child management ----------
let child = null;
let initReq = null; // replayed after a restart
let initializedNote = null;
const pending = new Map(); // id -> { method, tool, t0, internal?, resolve? }
let internalId = 0;

function startChild() {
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
  c.stderr.on('data', (d) => process.stderr.write(d));
  readline.createInterface({ input: c.stdout }).on('line', (line) => onChildLine(c, line));
  c.on('exit', (code) => {
    log({ dir: 'event', event: 'child-exit', code });
    if (child === c) {
      child = null;
      for (const [id, p] of pending) if (!p.internal) send({ jsonrpc: '2.0', id, error: { code: -32000, message: `MCP server "${NAME}" exited (${code})` } });
      pending.clear();
    }
  });
  child = c;
  log({ dir: "event", event: "child-start" });
  return c;
}

function toChild(msg) {
  if (!child) startChild();
  child.stdin.write(JSON.stringify(msg) + '\n');
}

function internalRequest(method, params) {
  const id = `__mgr_${++internalId}`;
  return new Promise((resolve) => {
    pending.set(id, { method, internal: true, resolve });
    toChild({ jsonrpc: '2.0', id, method, params });
  });
}

async function restartChild() {
  const old = child;
  child = null;
  if (old) {
    pending.clear();
    if (process.platform === 'win32' && old.pid) spawn('taskkill', ['/PID', String(old.pid), '/T', '/F'], { windowsHide: true });
    else old.kill();
  }
  startChild();
  if (initReq) {
    await internalRequest('initialize', initReq.params);
    if (initializedNote) toChild(initializedNote);
  }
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
      await restartChild();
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
  if (msg.method === 'initialize') initReq = msg;
  if (msg.method === 'notifications/initialized') initializedNote = msg;
  if (isSql && msg.method === 'tools/call' && SQL_TOOLS.some((t) => t.name === msg.params?.name)) return void handleSqlTool(msg);
  if (msg.id !== undefined && msg.method) {
    pending.set(msg.id, { method: msg.method, tool: msg.params?.name, args: msg.params?.arguments, t0: Date.now() });
    if (msg.method === 'tools/call') log({ dir: 'req', id: msg.id, method: msg.method, tool: msg.params?.name, args: msg.params?.arguments });
  }
  toChild(msg);
}

function onChildLine(c, line) {
  if (c !== child || !line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return process.stderr.write(`[proxy] non-JSON from server: ${line}\n`); }
  const p = msg.id !== undefined && !msg.method ? pending.get(msg.id) : undefined;
  if (!p) return send(msg);
  pending.delete(msg.id);
  if (p.internal) return p.resolve(msg);
  if (p.method === 'tools/list' && isSql && msg.result?.tools) msg.result.tools = [...SQL_TOOLS, ...msg.result.tools];
  if (p.method === 'tools/call') {
    const raw = msg.result;
    if (raw) {
      const { result, changed } = maskResult(raw, cfg.mask);
      msg.result = result;
      log({ dir: 'call', id: msg.id, method: p.method, tool: p.tool, args: p.args, raw: changed ? raw : undefined, result, masked: changed, ms: Date.now() - p.t0 });
    } else log({ dir: 'call', id: msg.id, method: p.method, tool: p.tool, args: p.args, error: msg.error, ms: Date.now() - p.t0 });
  }
  send(msg);
}

// Dashboard edits: reload mask rules live; restart SQL child when active profile changes.
fs.watchFile(CONFIG_PATH, { interval: 1000 }, () => {
  try {
    const next = loadConfig();
    const prevDefault = cfg.sql.active;
    cfg = next;
    if (isSql && next.sql.active !== prevDefault) { active = next.sql.active; if (child) restartChild(); }
  } catch (e) { process.stderr.write(`[proxy] reload failed: ${e.message}\n`); }
});

readline.createInterface({ input: process.stdin }).on('line', onClientLine).on('close', () => {
  if (child?.pid && process.platform === 'win32') spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true });
  else child?.kill();
  process.exit(0);
});
startChild();
