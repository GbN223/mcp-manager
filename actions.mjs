// Health checks (`doctor`) and configured actions: named commands run with a server's env.
// config.actions = { [name]: { label, server, cwd, command, args } }; only these names ever run.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { ROOT, expandRoot, serverSpec, spawnCommand } from './lib.mjs';
import { readSecrets, refId, serverEnv } from './vault.mjs';
import { projectStatus } from './projects.mjs';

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

/** Every "vault:<id>" reference in servers and SQL profiles, as id -> ["servers/<name>/<KEY>", ...]. */
function vaultRefs(cfg) {
  const refs = new Map();
  const scan = (env, scope) => {
    for (const [k, v] of Object.entries(env || {})) {
      const id = refId(v);
      if (id !== null) refs.set(id, [...(refs.get(id) || []), `${scope}/${k}`]);
    }
  };
  for (const [n, s] of Object.entries(cfg.servers || {})) scan(s.env, `servers/${n}`);
  for (const [n, p] of Object.entries(cfg.sql?.profiles || {})) scan(p, `profiles/${n}`);
  return refs;
}

function checkVault(cfg) {
  const refs = vaultRefs(cfg);
  if (!refs.size) return { check: 'vault', status: 'skip', detail: 'no vault references' };
  let secrets;
  try { secrets = readSecrets(); } catch (e) { return { check: 'vault', status: 'fail', detail: e.message }; }
  const missing = [...refs].filter(([id]) => !Object.hasOwn(secrets, id));
  if (missing.length) return { check: 'vault', status: 'fail', detail: `missing: ${missing.map(([id, users]) => `${id} (${users.join(', ')})`).join('; ')}` };
  return { check: 'vault', status: 'pass', detail: `${refs.size} reference(s) resolve` };
}

/**
 * Start a server, run the MCP handshake and tools/list (plus `SELECT 1` through execute_sql_query
 * for the SQL server) within its timeout; the child is always killed. Row data is never reported.
 */
async function probeServer(cfg, name) {
  const check = `server ${name}`;
  const fail = (detail) => ({ check, status: 'fail', detail: clip(detail) });
  if (!Object.hasOwn(cfg.servers || {}, name)) return fail('not configured');
  let spec, env;
  try {
    spec = serverSpec(cfg, name);
    env = serverEnv(cfg, name);
  } catch (e) { return fail(e.message); }
  const timeout = spec.timeout || DEFAULT_TIMEOUT;
  let child;
  try {
    child = spawnCommand(spec.command, spec.args || [], { cwd: spec.cwd || undefined, env: { ...process.env, MCP_MANAGER_ROOT: ROOT, ...env }, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  } catch (e) { return fail(e.message); }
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
    let detail = `${tools.length} tools`;
    if (name === cfg.sql?.server) {
      const r = await request('tools/call', { name: 'execute_sql_query', arguments: { query: 'SELECT 1 AS ok' } });
      if (r?.isError) return fail(`${detail}; SELECT 1 failed: ${(r.content || []).map((c) => c.text ?? '').join(' ').trim()}`);
      detail += '; SELECT 1 ok';
    }
    return { check, status: 'pass', detail };
  } catch (e) {
    return fail(e.message);
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    killTree(child);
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
 * host files. Returns { ok, checks: [{ check, status: 'pass'|'fail'|'skip', detail }] }.
 */
export async function doctor(cfg, names = []) {
  const targets = names.length ? names : Object.entries(cfg.servers || {}).filter(([, s]) => s.enabled !== false).map(([n]) => n);
  const checks = [checkVault(cfg), ...(await Promise.all(targets.map((n) => probeServer(cfg, n)))), ...(names.length ? [] : checkProjects(cfg))];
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
