#!/usr/bin/env node
// MCP Manager: dashboard (http://127.0.0.1:4500, opened with a per-run access token) + CLI.
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, saveConfig, redactEnv, validateMask, SECRET_RE, UNSAFE_KEYS, DIR_MODE, FILE_MODE, LOG_DIR, logFile, ROOT, DATA_DIR, CONFIG_PATH } from './lib.mjs';
import { AGENTS, agentById } from './agents.mjs';

// The API needs this token: the loopback port is reachable by every local program and user, not only the browser.
const TOKEN_FILE = path.join(DATA_DIR, 'dashboard.token');
let accessCode = null; // set when the dashboard is served
const httpError = (status, message) => Object.assign(new Error(message), { status });

const PROXY = path.join(ROOT, 'proxy.mjs').replaceAll('\\', '/');
const isProxied = (s) => Array.isArray(s?.args) && s.args.some((a) => /[\\/]proxy\.mjs$/.test(String(a)));

/** Keep stored secrets when the client sends back the "***" placeholder. */
function mergeSecrets(next = {}, prev = {}) {
  const o = {};
  for (const [k, v] of Object.entries(next)) o[k] = v === '***' && SECRET_RE.test(k) ? prev[k] : v;
  return o;
}

function agentStatus(c) {
  return AGENTS.map((a) => {
    const detected = a.detected();
    let servers = {};
    let error;
    try { servers = detected ? a.read() : {}; } catch (e) { error = e.message; }
    const proxied = Object.entries(servers).filter(([, s]) => isProxied(s)).map(([n]) => n);
    const importable = Object.entries(servers).filter(([n, s]) => !s.remote && !isProxied(s) && !c.servers[n]).map(([n]) => n);
    const skill = fs.existsSync(path.join(a.skillsDir, 'mcp-manager', 'SKILL.md'));
    return { id: a.id, name: a.name, file: a.file, skillsDir: a.skillsDir, detected, proxied, importable, other: Object.keys(servers).filter((n) => !proxied.includes(n)), skill, error };
  });
}

function publicConfig(c) {
  const servers = {};
  // codexExtra holds raw Codex TOML values; an inline `env = { KEY = "…" }` table carries secrets.
  const redactExtra = (x) => x && Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === 'env' || SECRET_RE.test(k) ? '***' : v]));
  for (const [n, s] of Object.entries(c.servers)) servers[n] = { ...s, env: redactEnv(s.env), codexExtra: redactExtra(s.codexExtra) };
  const profiles = {};
  for (const [n, p] of Object.entries(c.sql.profiles)) profiles[n] = redactEnv(p);
  const agents = agentStatus(c);
  const installed = Object.fromEntries(Object.keys(c.servers).map((n) => [n, agents.filter((a) => a.proxied.includes(n)).map((a) => a.name)]));
  return { ...c, servers, sql: { ...c.sql, profiles }, agents, installed, dataDir: DATA_DIR };
}

/** Pull stdio servers from agent configs. A server found in several agents is assigned to each of them. */
export function importFrom(ids = AGENTS.filter((a) => a.detected()).map((a) => a.id)) {
  const c = loadConfig();
  const added = [];
  for (const id of ids) {
    for (const [n, s] of Object.entries(agentById(id).read())) {
      if (s.remote || isProxied(s) || UNSAFE_KEYS.has(n)) continue;
      if (Object.hasOwn(c.servers, n)) {
        if (!c.servers[n].agents?.includes(id)) (c.servers[n].agents ||= []).push(id), added.push(`${n} (+${id})`);
        continue;
      }
      c.servers[n] = { ...s, enabled: true, agents: [id] };
      added.push(`${n} (${id})`);
      if (n === c.sql.server && s.env?.MSSQL_SERVER) {
        const pname = s.env.MSSQL_DATABASE || 'default';
        c.sql.profiles[pname] = Object.fromEntries(Object.entries(s.env).filter(([k]) => k.startsWith('MSSQL_')));
        if (!c.sql.active) c.sql.active = pname;
      }
    }
  }
  saveConfig(c);
  return added;
}

const originalSpec = ({ enabled, agents, ...spec }) => spec;

/**
 * Sync one agent: every server assigned to it runs through the proxy, even when disabled,
 * so enabling or disabling it from the dashboard takes effect without restarting the agent.
 * Proxied entries no longer assigned are removed from the agent.
 */
export function install(id) {
  const c = loadConfig();
  const a = agentById(id);
  const current = a.read();
  const set = {};
  const remove = [];
  for (const [n, s] of Object.entries(c.servers)) {
    if (s.agents?.includes(id)) set[n] = { command: 'node', args: [PROXY, n], timeout: s.timeout, codexExtra: s.codexExtra };
    else if (isProxied(current[n])) remove.push(n);
  }
  a.write(set, remove);
  return Object.keys(set).filter((n) => isProxied(set[n]));
}

/** Restore original commands for servers this agent runs through the proxy. */
export function uninstall(id) {
  const c = loadConfig();
  const a = agentById(id);
  const set = {};
  for (const [n, s] of Object.entries(a.read())) if (isProxied(s) && c.servers[n]) set[n] = originalSpec(c.servers[n]);
  a.write(set);
  return Object.keys(set);
}

/** Copy skills/mcp-manager/SKILL.md into an agent's global skills folder. */
export function installSkill(id) {
  const dir = path.join(agentById(id).skillsDir, 'mcp-manager');
  fs.mkdirSync(dir, { recursive: true });
  const src = fs.readFileSync(path.join(ROOT, 'skills', 'mcp-manager', 'SKILL.md'), 'utf8');
  fs.writeFileSync(path.join(dir, 'SKILL.md'), src.replaceAll('{{MCP_MANAGER_ROOT}}', ROOT.replaceAll('\\', '/')));
  return dir;
}

const LOG_READ_MAX = 16 * 1024 * 1024; // newest bytes read per request; the UI polls every 2 s
function readLogs({ date, server, limit = 300, q }) {
  // date names a file inside LOG_DIR; anything else could walk out of it.
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw httpError(400, 'date must be YYYY-MM-DD');
  const f = date ? path.join(LOG_DIR, `${date}.jsonl`) : logFile();
  if (!fs.existsSync(f)) return [];
  const size = fs.statSync(f).size;
  const start = Math.max(0, size - LOG_READ_MAX);
  const buf = Buffer.alloc(size - start);
  const fd = fs.openSync(f, 'r');
  try { fs.readSync(fd, buf, 0, buf.length, start); } finally { fs.closeSync(fd); }
  let text = buf.toString('utf8');
  if (start) text = text.slice(text.indexOf('\n') + 1); // drop the partial first line
  const lines = text.split('\n').filter(Boolean);
  limit = Math.min(Math.max(Number(limit) || 300, 1), 5000);
  const out = [];
  for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
    if (server && !lines[i].includes(`"server":"${server}"`)) continue;
    if (q && !lines[i].toLowerCase().includes(q.toLowerCase())) continue;
    try { out.push(JSON.parse(lines[i])); } catch {}
  }
  return out;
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
  if (typeof s.command !== 'string' || !s.command.trim()) fail('command is required');
  if (s.args !== undefined && !(Array.isArray(s.args) && s.args.every((a) => typeof a === 'string'))) fail('args must be a list of strings');
  if (s.env !== undefined && !strMap(s.env)) fail('env values must be strings');
  if (s.cwd !== undefined && typeof s.cwd !== 'string') fail('cwd must be a string');
  if (s.enabled !== undefined && typeof s.enabled !== 'boolean') fail('enabled must be true or false');
  if (s.timeout !== undefined && !(Number.isFinite(s.timeout) && s.timeout > 0)) fail('timeout must be a positive number');
  if (s.agents !== undefined && !(Array.isArray(s.agents) && s.agents.every((a) => AGENTS.some((x) => x.id === a)))) fail('agents must be known agent ids');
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
  if (p[0] !== 'api') return json(res, 404, { error: 'not found' });
  const [, a, b, n] = p;
  const nonce = u.searchParams.get('nonce') || '';
  if (m === 'GET' && a === 'proof' && accessCode && /^[\w-]{16,128}$/.test(nonce)) return json(res, 200, { proof: proofFor(accessCode, nonce) });
  if (!authorized(req)) return json(res, 401, { error: 'missing or wrong access code; open the dashboard with `node dashboard.mjs open`' });
  const c = loadConfig();

  if (m === 'GET' && a === 'config') return json(res, 200, publicConfig(c));
  if (m === 'GET' && a === 'logs') return json(res, 200, readLogs(Object.fromEntries(u.searchParams)));
  if (m === 'GET' && a === 'log-dates') return json(res, 200, fs.existsSync(LOG_DIR) ? fs.readdirSync(LOG_DIR).filter((f) => f.endsWith('.jsonl')).map((f) => f.slice(0, -6)).sort().reverse() : []);
  if (a === 'agents' && b && m === 'POST') {
    const ops = { import: () => importFrom([b]), install: () => install(b), uninstall: () => uninstall(b), skill: () => installSkill(b) };
    if (!Object.hasOwn(ops, n)) return json(res, 404, {});
    try { agentById(b); } catch (e) { throw httpError(404, e.message); }
    return json(res, 200, { result: ops[n](), config: publicConfig(loadConfig()) });
  }

  if (a === 'servers' && b) {
    checkName(b);
    const prev = Object.hasOwn(c.servers, b) ? c.servers[b] : undefined;
    if (m === 'DELETE') delete c.servers[b];
    else if (m === 'PUT') {
      const s = await body(req);
      validateServer(s);
      // The form does not send timeout/codexExtra (codexExtra reaches it redacted); keep the stored ones.
      c.servers[b] = { timeout: prev?.timeout, codexExtra: prev?.codexExtra, ...s, env: mergeSecrets(s.env, prev?.env) };
    } else return json(res, 405, {});
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'sql') {
    if (b === 'profiles' && n) {
      checkName(n);
      if (m === 'DELETE') { delete c.sql.profiles[n]; if (c.sql.active === n) c.sql.active = Object.keys(c.sql.profiles)[0] || ''; }
      else if (m === 'PUT') {
        const pr = await body(req);
        if (!strMap(pr)) throw httpError(400, 'profile values must be strings');
        c.sql.profiles[n] = mergeSecrets(pr, Object.hasOwn(c.sql.profiles, n) ? c.sql.profiles[n] : undefined);
      } else return json(res, 405, {});
    } else if (b === 'active' && m === 'POST') {
      const { profile } = await body(req);
      if (typeof profile !== 'string' || !Object.hasOwn(c.sql.profiles, profile)) return json(res, 400, { error: 'unknown profile' });
      c.sql.active = profile;
    } else if (b === 'settings' && m === 'PUT') {
      const { server } = await body(req);
      if (typeof server !== 'string') throw httpError(400, 'server must be a name');
      c.sql.server = server;
    } else return json(res, 404, {});
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'mask' && m === 'PUT') {
    const mk = await body(req);
    try { validateMask(mk); } catch (e) { throw httpError(400, e.message); }
    c.mask = mk;
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  json(res, 404, { error: 'not found' });
}

const HELP = `mcp-manager <command>
  open                  start dashboard (http://localhost:4500) and open browser
  serve                 start dashboard only
  setup [agent...]      import + install proxy + install skill (default: every detected agent)
  import [agent...]     import stdio MCP servers from agent configs
  install <agent...>    route agent MCP servers through the proxy
  uninstall <agent...>  restore original commands
  skill <agent...>      copy the mcp-manager skill into the agent's skills folder
  agents                list agents, config files and proxied servers
agents: ${AGENTS.map((a) => a.id).join(', ')}`;

const self = process.argv[1] && fs.existsSync(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(path.join(ROOT, 'dashboard.mjs'));
if (self) {
  const [cmd = 'serve', ...ids] = process.argv.slice(2);
  const each = (fn) => { for (const id of ids) console.log(id, '→', fn(id)); process.exit(0); };
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') { console.log(HELP); process.exit(0); }
  if (cmd === 'import') { console.log('imported:', importFrom(ids.length ? ids : undefined)); process.exit(0); }
  if (cmd === 'install') each(install);
  if (cmd === 'uninstall') each(uninstall);
  if (cmd === 'skill') each(installSkill);
  if (cmd === 'agents') { for (const a of agentStatus(loadConfig())) console.log(`${a.detected ? '●' : '○'} ${a.id.padEnd(12)} ${a.file}\n    proxied: ${a.proxied.join(', ') || '-'}  skill: ${a.skill ? 'yes' : 'no'}`); process.exit(0); }
  if (cmd === 'setup') {
    const added = importFrom(ids.length ? ids : undefined);
    const targets = ids.length ? ids : AGENTS.filter((a) => a.detected()).map((a) => a.id);
    for (const id of targets) { install(id); installSkill(id); }
    console.log('imported:', added, '\ninstalled into:', targets.join(', '), '(backups *.bak-<ts>) — restart those agents');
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
    const [c, a] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
    spawn(c, a, { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  };
  const srv = http.createServer((req, res) => route(req, res).catch((e) => json(res, e.status || 500, { error: e.message })));
  srv.on('error', async (e) => {
    if (e.code !== 'EADDRINUSE') throw e;
    // Only a server that proves it holds the code we wrote is ours. The code itself is never sent,
    // so another program on the port learns nothing and the browser is not pointed at it.
    let code = '';
    try { code = fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch {}
    const nonce = crypto.randomBytes(24).toString('base64url');
    const proof = await fetch(`${base}/api/proof?nonce=${nonce}`).then((r) => r.json(), () => null).catch(() => null);
    const ours = !!code && typeof proof?.proof === 'string' && proof.proof === proofFor(code, nonce);
    if (ours) { console.log(`MCP Manager already running: ${linkFor(code)}`); openBrowser(code); }
    else console.log(`Port ${port} is used by another program. Set "dashboardPort" in ${CONFIG_PATH} to a free port.`);
    setTimeout(() => process.exit(ours ? 0 : 1), 300);
  });
  srv.listen(port, '127.0.0.1', () => {
    accessCode = crypto.randomBytes(32).toString('base64url');
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: DIR_MODE });
    fs.writeFileSync(TOKEN_FILE, accessCode, { mode: FILE_MODE });
    fs.chmodSync(TOKEN_FILE, FILE_MODE);
    console.log(`MCP Manager: ${linkFor(accessCode)}`);
    openBrowser(accessCode);
  });
}
