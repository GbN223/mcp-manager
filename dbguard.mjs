// DB guard: agent hooks that keep database access on MCP Manager's MCP tools (logged, masked, guarded).
// An agent's shell/eval tool call is refused when it runs a database client (sqlcmd, psql…), loads a database
// driver (inline or in a script it runs), carries a connection string, reaches into MCP Manager's secrets, or
// touches the guard's own hook files.
// Installed per agent: Claude Code and Codex PreToolUse command hooks (this file, stdin JSON, exit 2 = block),
// omp a tool_call extension. Same Windows user as the agent: this stops an agent that follows its tools, not a
// determined one; the real boundary is the database login's own permissions.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const MARK = 'dbguard.mjs';
const OMP_EXT = 'mcp-manager-dbguard.ts';

const MESSAGE = 'MCP Manager DB guard: database access goes only through MCP Manager\'s MCP tools '
  + '(e.g. mssql_query / execute_sql_query via the sqlserver or sql-server server); '
  + 'they log every call, mask results and apply the call guard. Do not use other clients, drivers or self-written scripts.';

// Shell/eval tools whose input runs as a program; file tools (write, edit…) only hold text.
const COMMAND_TOOL = /bash|shell|powershell|exec|eval|terminal|command|ctx_batch/i;
const FILE_TOOL = /^(write|edit|multiedit|multi_edit|notebookedit|apply_patch|ast_edit|create_file|str_replace)/i;

const CLIENT = /(?:^|[\s;&|(`'"\\/])(sqlcmd|osql|isql|bcp|sqlpackage|mssql-cli|usql|psql|pg_dump|pg_restore|mysql|mysqldump|mariadb|mongosh|mongo|mongoexport|sqlite3|duckdb)(?:\.exe)?(?=$|[\s;&|)`'"])/im;
const POWERSHELL = /\b(Invoke-Sqlcmd|Invoke-DbaQuery|Connect-DbaInstance|Get-DbaDatabase)\b|System\.Data\.(SqlClient|Odbc|OleDb)|Microsoft\.Data\.SqlClient|\b(SqlConnection|OdbcConnection|OleDbConnection)\b/i;
const DRIVER_JS = /(?:require\s*\(|import\s*\(|\bfrom)\s*['"`](mssql|tedious|msnodesqlv8|pg|postgres|mysql2?|mariadb|mongodb|mongoose|better-sqlite3|sqlite3|knex|sequelize|typeorm|@prisma\/client|odbc)(?:\/[^'"`]*)?['"`]/;
const DRIVER_PY = /(?:^|[\s;('"`])(?:import|from)\s+(pyodbc|pymssql|psycopg2?|pymysql|MySQLdb|mysql\.connector|pymongo|sqlite3|sqlalchemy|aioodbc|asyncpg|duckdb)\b/m;
const CONN_STRING = /\b(Data Source|Server|Host|Address)\s*=\s*[^;'"]+;[^'"\n]*\b(Initial Catalog|Database|User ID|Uid|Integrated Security|Trusted_Connection)\s*=/i;
const CONN_URL = /\b(mssql|sqlserver|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?):\/\/[^\s'"]*@/i;
// MCP Manager internals that hand out credentials, and the guard's own files.
const MANAGER = /dashboard\.mjs["']?\s+(run|secrets|import-env)\b|\b(vault|integrity|secrets-migrate)\.mjs\b|secrets\.enc|config\.trusted\.json|dashboard\.token/i;
const GUARD_FILES = /dbguard|\.claude[\\/]+settings(\.local)?\.json|\.codex[\\/]+(hooks\.json|config\.toml)/i;

const SCRIPT = /[^\s'"`;&|()<>]+\.(?:mjs|cjs|js|ts|py|ps1|psm1|cmd|bat|sh)\b/gi;
const SCRIPT_MAX = 512 * 1024;

/** Reason a text that will run is refused, or null. `scripts` also checks client names (shell scripts). */
function scan(text, { clients = true } = {}) {
  if (clients && CLIENT.test(text)) return `runs a database client (${text.match(CLIENT)[1]})`;
  if (POWERSHELL.test(text)) return `uses a .NET/PowerShell database API (${text.match(POWERSHELL)[0]})`;
  if (DRIVER_JS.test(text)) return `loads a database driver (${text.match(DRIVER_JS)[1]})`;
  if (DRIVER_PY.test(text)) return `loads a database driver (${text.match(DRIVER_PY)[1]})`;
  if (CONN_STRING.test(text) || CONN_URL.test(text)) return 'carries a database connection string';
  return null;
}

/** Scripts named in a command: their source is what runs, so it is checked too (one level, no imports). */
function scanScripts(text, cwd) {
  for (const m of text.matchAll(SCRIPT)) {
    const f = path.resolve(cwd, m[0].replace(/^~(?=[\\/])/, os.homedir()));
    let src;
    try {
      const st = fs.statSync(f);
      if (!st.isFile() || st.size > SCRIPT_MAX || f === SELF) continue;
      src = fs.readFileSync(f, 'utf8');
    } catch { continue; }
    const shellLike = /\.(ps1|psm1|cmd|bat|sh)$/i.test(f);
    const why = scan(src, { clients: shellLike }) || (MANAGER.test(src) ? 'reaches MCP Manager secrets' : null);
    if (why) return `script ${m[0]} ${why}`;
  }
  return null;
}

const strings = (v, out = []) => {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) strings(x, out);
  else if (v && typeof v === 'object') for (const x of Object.values(v)) strings(x, out);
  return out;
};

/** Returns the refusal message for one tool call, or null to let it run. */
export function checkToolUse({ tool = '', input = {}, cwd = process.cwd() } = {}) {
  if (FILE_TOOL.test(tool)) {
    const target = strings([input?.file_path, input?.path, input?.filePath, input?.notebook_path]).join('\n');
    return target && GUARD_FILES.test(target) ? `${MESSAGE}\nRefused: edits the DB guard's hook files.` : null;
  }
  if (!COMMAND_TOOL.test(tool)) return null;
  const text = strings(input).join('\n');
  if (!text) return null;
  let why = null;
  if (MANAGER.test(text)) why = 'reaches MCP Manager secrets (run/secrets/vault)';
  else if (GUARD_FILES.test(text)) why = 'touches the DB guard\'s hook files';
  else why = scan(text) || scanScripts(text, cwd);
  return why ? `${MESSAGE}\nRefused: ${why}.` : null;
}

// ---------- install per agent ----------
const hookCommand = () => `node "${SELF.replaceAll('\\', '/')}"`;
const isOurs = (h) => typeof h?.command === 'string' && h.command.includes(MARK);

function readJson(file) {
  const t = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
  return t ? JSON.parse(t) : {};
}
function writeJson(file, j) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.bak-${Date.now()}`);
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(j, null, 2));
  fs.renameSync(tmp, file);
}

/** Claude Code settings.json and Codex hooks.json share the PreToolUse command-hook format. */
function hookFileTarget(file) {
  const groups = () => readJson(file).hooks?.PreToolUse ?? [];
  return {
    installed: () => groups().some((g) => g?.hooks?.some(isOurs)),
    install() {
      const j = readJson(file);
      const pre = ((j.hooks ||= {}).PreToolUse ||= []).filter((g) => !g?.hooks?.some(isOurs));
      pre.unshift({ matcher: '*', hooks: [{ type: 'command', command: hookCommand(), timeout: 10 }] });
      j.hooks.PreToolUse = pre;
      writeJson(file, j);
      return file;
    },
    uninstall() {
      const j = readJson(file);
      if (!j.hooks?.PreToolUse) return file;
      j.hooks.PreToolUse = j.hooks.PreToolUse.filter((g) => !g?.hooks?.some(isOurs));
      if (!j.hooks.PreToolUse.length) delete j.hooks.PreToolUse;
      writeJson(file, j);
      return file;
    },
  };
}

function ompTarget(file) {
  const src = () => `// @mcp-manager-dbguard: written by MCP Manager (dashboard.mjs guard omp); remove with "unguard omp".
import { checkToolUse } from ${JSON.stringify(pathToFileURL(SELF).href)};

export default function (pi) {
  pi.on("tool_call", async (event, ctx) => {
    const reason = checkToolUse({ tool: event.toolName, input: event.input, cwd: ctx?.cwd ?? process.cwd() });
    if (reason) return { block: true, reason };
  });
}
`;
  return {
    installed: () => fs.existsSync(file),
    install() { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, src()); return file; },
    uninstall() { fs.rmSync(file, { force: true }); return file; },
  };
}

/** Hook targets per agent id; agents without a pre-tool hook API are absent. */
export function guardTargets(home = os.homedir()) {
  return {
    claude: hookFileTarget(path.join(home, '.claude', 'settings.json')),
    codex: hookFileTarget(path.join(home, '.codex', 'hooks.json')),
    omp: ompTarget(path.join(home, '.omp', 'agent', 'extensions', OMP_EXT)),
  };
}
const target = (id, home) => {
  const t = guardTargets(home)[id];
  if (!t) throw new Error(`agent "${id}" has no pre-tool hook API: the DB guard cannot be installed (the skill's rule still applies)`);
  return t;
};
export const installGuard = (id, home) => target(id, home).install();
export const uninstallGuard = (id, home) => target(id, home).uninstall();
export const guardInstalled = (id, home) => guardTargets(home)[id]?.installed() ?? null;

// ---------- hook entry: Claude Code / Codex PreToolUse ----------
if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { raw += d; });
  process.stdin.on('end', () => {
    let ev;
    try { ev = JSON.parse(raw); } catch { process.exit(0); }
    const reason = checkToolUse({ tool: ev.tool_name, input: ev.tool_input, cwd: ev.cwd || process.cwd() });
    if (!reason) process.exit(0);
    process.stderr.write(reason + '\n');
    process.exit(2);
  });
}
