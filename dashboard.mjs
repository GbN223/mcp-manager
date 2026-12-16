#!/usr/bin/env node
// MCP Manager: dashboard (http://localhost:4500) + CLI.
import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig, saveConfig, redactEnv, SECRET_RE, LOG_DIR, logFile, ROOT, DATA_DIR } from './lib.mjs';
import { AGENTS, agentById } from './agents.mjs';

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
  for (const [n, s] of Object.entries(c.servers)) servers[n] = { ...s, env: redactEnv(s.env) };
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
      if (s.remote || isProxied(s)) continue;
      if (c.servers[n]) {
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
 * Sync one agent: servers assigned to it (and enabled) run through the proxy;
 * proxied entries that are disabled or no longer assigned are removed from the agent.
 */
export function install(id) {
  const c = loadConfig();
  const a = agentById(id);
  const current = a.read();
  const set = {};
  const remove = [];
  for (const [n, s] of Object.entries(c.servers)) {
    if (s.agents?.includes(id) && s.enabled !== false) set[n] = { command: 'node', args: [PROXY, n], timeout: s.timeout, codexExtra: s.codexExtra };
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

function readLogs({ date, server, limit = 300, q }) {
  const f = date ? path.join(LOG_DIR, `${date}.jsonl`) : logFile();
  if (!fs.existsSync(f)) return [];
  const lines = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean);
  const out = [];
  for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
    if (server && !lines[i].includes(`"server":"${server}"`)) continue;
    if (q && !lines[i].toLowerCase().includes(q.toLowerCase())) continue;
    try { out.push(JSON.parse(lines[i])); } catch {}
  }
  return out;
}

const body = (req) => new Promise((ok, bad) => { let d = ''; req.on('data', (x) => (d += x)); req.on('end', () => { try { ok(d ? JSON.parse(d) : {}); } catch (e) { bad(e); } }); });
const json = (res, code, o) => { res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); };

async function route(req, res) {
  const u = new URL(req.url, 'http://x');
  const p = u.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const m = req.method;
  if (m === 'GET' && u.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return fs.createReadStream(path.join(ROOT, 'public', 'index.html')).pipe(res);
  }
  if (p[0] !== 'api') return json(res, 404, { error: 'not found' });
  const c = loadConfig();
  const [, a, b, n] = p;

  if (m === 'GET' && a === 'config') return json(res, 200, publicConfig(c));
  if (m === 'GET' && a === 'logs') return json(res, 200, readLogs(Object.fromEntries(u.searchParams)));
  if (m === 'GET' && a === 'log-dates') return json(res, 200, fs.existsSync(LOG_DIR) ? fs.readdirSync(LOG_DIR).filter((f) => f.endsWith('.jsonl')).map((f) => f.slice(0, -6)).sort().reverse() : []);
  if (a === 'agents' && b && m === 'POST') {
    const r = { import: () => importFrom([b]), install: () => install(b), uninstall: () => uninstall(b), skill: () => installSkill(b) }[n];
    if (!r) return json(res, 404, {});
    return json(res, 200, { result: r(), config: publicConfig(loadConfig()) });
  }

  if (a === 'servers' && b) {
    if (m === 'DELETE') delete c.servers[b];
    else if (m === 'PUT') { const s = await body(req); c.servers[b] = { ...s, env: mergeSecrets(s.env, c.servers[b]?.env) }; }
    else return json(res, 405, {});
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'sql') {
    if (b === 'profiles' && n) {
      if (m === 'DELETE') { delete c.sql.profiles[n]; if (c.sql.active === n) c.sql.active = Object.keys(c.sql.profiles)[0] || ''; }
      else if (m === 'PUT') c.sql.profiles[n] = mergeSecrets(await body(req), c.sql.profiles[n]);
      else return json(res, 405, {});
    } else if (b === 'active' && m === 'POST') {
      const { profile } = await body(req);
      if (!c.sql.profiles[profile]) return json(res, 400, { error: 'unknown profile' });
      c.sql.active = profile;
    } else if (b === 'settings' && m === 'PUT') c.sql.server = (await body(req)).server;
    else return json(res, 404, {});
    saveConfig(c);
    return json(res, 200, publicConfig(c));
  }
  if (a === 'mask' && m === 'PUT') {
    const mk = await body(req);
    for (const pt of mk.patterns || []) new RegExp(pt.regex); // validate before saving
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
  const url = `http://localhost:${port}`;
  const openBrowser = () => {
    if (cmd !== 'open') return;
    const [c, a] = process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : [process.platform === 'darwin' ? 'open' : 'xdg-open', [url]];
    spawn(c, a, { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  };
  const srv = http.createServer((req, res) => route(req, res).catch((e) => json(res, 500, { error: e.message })));
  srv.on('error', (e) => {
    if (e.code !== 'EADDRINUSE') throw e;
    console.log(`MCP Manager already running: ${url}`);
    openBrowser();
    setTimeout(() => process.exit(0), 300);
  });
  srv.listen(port, '127.0.0.1', () => { console.log(`MCP Manager: ${url}`); openBrowser(); });
}
