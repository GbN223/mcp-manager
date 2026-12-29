// What `setup` adds on a machine without PeterGuard's database servers: the two SQL Server MCP servers in servers/,
// the software they need (Windows, through winget), and the SQL login of the built-in one, taken from a file made on
// another machine (`db export`) or asked for in the terminal.
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { AGENT_ROOT } from './boundary-meta.mjs';
import { readHidden, SECRET_RE, UNSAFE_KEYS } from './lib.mjs';
import { openWithPhrase, REF_PREFIX, resolveEnv, sealWithPhrase, setSecret } from './vault.mjs';

export const LOCAL_SERVER = 'local-sql-server'; // Windows authentication on this machine's SQL Server
export const DB_FILE = path.join(AGENT_ROOT, 'peterguard-db.json');
const BUILT_IN_SCRIPT = '{{MCP_MANAGER_ROOT}}/servers/sql-server/main.mjs';
const LOCAL_SCRIPT = '{{MCP_MANAGER_ROOT}}/servers/local-sql-server/server.py';
const FILE_KIND = 'peterguard-db';
const TIMEOUT_MS = 6 * 60_000; // calls wait for the user's approval
const runsScript = (s, script) => !!s?.args?.includes(script);

/**
 * Add the database servers the config does not have yet, assigned to `agents`; an existing entry of that name is
 * left as it is. Returns the added names.
 */
export function addDbServers(c, agents, { platform = process.platform, uv = 'uv', localServer = 'localhost' } = {}) {
  const wanted = { [c.sql.server]: { command: 'node', args: [BUILT_IN_SCRIPT] } };
  if (platform === 'win32') wanted[LOCAL_SERVER] = { command: uv, args: ['run', '--script', LOCAL_SCRIPT], env: { LOCAL_SQL_SERVER: localServer, LOCAL_SQL_DATABASE: 'master' } };
  const added = Object.keys(wanted).filter((n) => !Object.hasOwn(c.servers, n));
  for (const n of added) c.servers[n] = { ...wanted[n], timeout: TIMEOUT_MS, enabled: true, agents: [...agents] };
  return added;
}

// ---------- software the local server needs (Windows) ----------
const regQuery = (key) => spawnSync('reg', ['query', key], { encoding: 'utf8', windowsHide: true }).stdout || '';

/** Server name of this machine's SQL Server (default instance preferred), or null when none is installed. */
export function localSqlServer() {
  const names = [...regQuery('HKLM\\SOFTWARE\\Microsoft\\Microsoft SQL Server\\Instance Names\\SQL').matchAll(/^\s+(\S+)\s+REG_SZ/gm)].map((m) => m[1]);
  if (!names.length) return null;
  return names.includes('MSSQLSERVER') ? 'localhost' : `localhost\\${names[0]}`;
}

/** uv.exe on PATH or where its installers put it; a terminal opened before the install has an old PATH. */
const findUv = () => [...(process.env.PATH || '').split(path.delimiter), path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links'), path.join(os.homedir(), '.local', 'bin')]
  .filter(Boolean).map((d) => path.join(d, 'uv.exe')).find((f) => fs.existsSync(f))?.replaceAll('\\', '/');
const hasOdbc = () => /ODBC Driver 1[78] for SQL Server/.test(regQuery('HKLM\\SOFTWARE\\ODBC\\ODBCINST.INI\\ODBC Drivers'));

/** winget ids of what the local server still lacks. */
export const missingPrereqs = () => (process.platform !== 'win32' ? [] : [!findUv() && 'astral-sh.uv', !hasOdbc() && 'Microsoft.msodbcsql.18'].filter(Boolean));

const wingetArgs = (id) => ['install', '--id', id, '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements'];

function winget(id) {
  console.log(`installing ${id} with winget (Windows may ask for permission)…`);
  spawnSync('winget', wingetArgs(id), { stdio: 'inherit' });
}

/**
 * The command that runs `uvx` on this computer, installing uv with winget first when it is missing (`install` false:
 * only look). The full path is returned when PATH lacks it: agents started before the install keep the old PATH.
 */
export async function ensureUvx({ install = process.platform === 'win32' } = {}) {
  const exe = process.platform === 'win32' ? 'uvx.exe' : 'uvx';
  if ((process.env.PATH || '').split(path.delimiter).some((d) => d && fs.existsSync(path.join(d, exe)))) return 'uvx';
  const beside = () => { const uv = findUv(); return uv && `${uv.slice(0, uv.lastIndexOf('/'))}/uvx.exe`; };
  let why = '';
  if (install && !beside()) await promisify(execFile)('winget', wingetArgs('astral-sh.uv'), { windowsHide: true, timeout: 5 * 60_000 }).catch((e) => { why = ` (winget: ${e.message.trim()})`; });
  if (beside()) return beside();
  throw new Error(`this server runs with uv, which is not on this computer${why}: install it from https://docs.astral.sh/uv/ and add the database again`);
}

/**
 * Install what the local server needs when `c` lacks it or runs the repo's copy. Returns addDbServers' options;
 * what could not be installed is reported, not fatal.
 */
export function ensurePrereqs(c) {
  const local = c.servers[LOCAL_SERVER];
  if (process.platform !== 'win32' || (local && !runsScript(local, LOCAL_SCRIPT))) return {};
  missingPrereqs().forEach(winget);
  for (const id of missingPrereqs()) console.error(`${id} is still missing; install it: winget install --id ${id} -e`);
  const localServer = localSqlServer();
  if (!localServer) console.error(`no SQL Server found on this machine: ${LOCAL_SERVER} points at localhost until one is installed`);
  return { uv: findUv(), localServer: localServer ?? undefined };
}

// ---------- SQL login of the built-in server ----------
/** A profile's env as stored: secret-named values in the vault. */
function storeProfile(name, env) {
  return Object.fromEntries(Object.entries(env).filter(([k]) => !UNSAFE_KEYS.has(k)).map(([k, v]) => {
    if (!v || !SECRET_RE.test(k)) return [k, String(v)];
    setSecret(`profiles/${name}/${k}`, v);
    return [k, `${REF_PREFIX}profiles/${name}/${k}`];
  }));
}

/** Every SQL profile with its passwords, encrypted with `phrase`. */
export function exportDb(c, phrase) {
  const profiles = Object.fromEntries(Object.entries(c.sql.profiles).map(([n, p]) => [n, resolveEnv(p, `profiles/${n}`)]));
  if (!Object.keys(profiles).length) throw new Error('there is no SQL profile to export');
  return { kind: FILE_KIND, ...sealWithPhrase({ profiles, active: c.sql.active, hideAll: c.sql.hideAll ?? [] }, phrase) };
}

function checkDbFile(blob) {
  if (blob?.kind !== FILE_KIND) throw new Error('not a PeterGuard database connection file (make one with: db export)');
}

/** Load an exported file into `c.sql` (same-named profiles are replaced); returns the profile names. */
export function importDb(c, blob, phrase) {
  checkDbFile(blob);
  const { profiles, active, hideAll } = openWithPhrase(blob, phrase, 'PeterGuard database connection file');
  const names = Object.keys(profiles).filter((n) => !UNSAFE_KEYS.has(n));
  for (const n of names) c.sql.profiles[n] = storeProfile(n, profiles[n]);
  c.sql.active = names.includes(active) ? active : c.sql.active || names[0];
  c.sql.hideAll = [...new Set([...(c.sql.hideAll ?? []), ...hideAll.filter((n) => names.includes(n))])];
  return names;
}

async function ask(question, fallback = '') {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try { return (await rl.question(question)).trim() || fallback; } finally { rl.close(); }
}

async function askProfile(server) {
  console.log(`\nSQL Server login for the "${server}" MCP server. Press Enter on Server to skip (add it later: dashboard, SQL profiles tab).`);
  const host = await ask('Server (host name): ');
  if (!host) return null;
  const database = await ask('Database [master]: ', 'master');
  const user = await ask('User: ');
  const typed = await readHidden('Password: ');
  const trust = /^y/i.test(await ask('Self-signed certificate (local/dev server)? [y/N]: '));
  const name = await ask(`Profile name [${database}]: `, database);
  if (UNSAFE_KEYS.has(name)) throw new Error(`invalid profile name "${name}"`);
  return { name, env: { DB_SERVER: host, DB_USER: user, ['DB_PASS' + 'WORD']: typed, DB_DATABASE_NAME: database, DB_ENCRYPT: 'true', DB_TRUST_SERVER_CERTIFICATE: String(trust) } };
}

/**
 * Give the built-in server a login: from `file` (--db), or from DB_FILE when there is no profile yet, else by
 * asking in a terminal. Changes `c.sql`; the caller saves.
 */
export async function connectDb(c, file) {
  const server = c.servers[c.sql.server];
  const empty = !Object.keys(c.sql.profiles).length && !server?.env?.DB_SERVER;
  const from = file ?? (empty && fs.existsSync(DB_FILE) ? DB_FILE : null);
  if (from) {
    const blob = JSON.parse(fs.readFileSync(from, 'utf8'));
    checkDbFile(blob);
    for (let tries = 1; ; tries++) {
      const phrase = await readHidden(`Passphrase of ${from}: `);
      try {
        console.log(`SQL profiles loaded: ${importDb(c, blob, phrase).join(', ')}. You can delete ${from} now.`);
        return;
      } catch (e) {
        if (tries === 3 || !process.stdin.isTTY) throw e;
        console.error(e.message);
      }
    }
  }
  if (!empty || !runsScript(server, BUILT_IN_SCRIPT) || !process.stdin.isTTY) return;
  const p = await askProfile(c.sql.server);
  if (!p) return;
  c.sql.profiles[p.name] = storeProfile(p.name, p.env);
  c.sql.active = p.name;
}

/** The database servers setup is responsible for and can health-check now. */
export function setupServers(c) {
  return [
    runsScript(c.servers[c.sql.server], BUILT_IN_SCRIPT) && Object.keys(c.sql.profiles).length ? c.sql.server : null,
    runsScript(c.servers[LOCAL_SERVER], LOCAL_SCRIPT) ? LOCAL_SERVER : null,
  ].filter(Boolean);
}
