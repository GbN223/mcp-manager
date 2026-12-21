// Database MCP catalog: which MCP server package to run for each database type, the fields the
// "Add database" form asks for (with suggested defaults), and how each access level (read only,
// confirmed writes, writes) maps onto that package's own env/args switches. The database server
// enforces these switches itself; the proxy's approval rules are a separate, extra layer.

/** Access levels, least to most permissive. */
export const ACCESS_LEVELS = {
  read: 'Read only',
  confirm: 'Read & write, confirm each write',
  write: 'Read & write',
};

const enc = encodeURIComponent;
const has = (pkg) => (s) => (s.args || []).some((a) => a.includes(pkg));

/** Levels set by env values; `defaults` are the package's own values for unset keys. */
function envAccess(levels, defaults = {}) {
  return {
    levels: Object.keys(levels),
    apply: (env, level) => ({ ...env, ...levels[level] }),
    detect: (env) => Object.keys(levels).find((l) => Object.entries(levels[l]).every(([k, v]) => String(env[k] ?? defaults[k] ?? '').toLowerCase() === v)),
  };
}

/** Levels set by one `--flag=value` argument. */
function argAccess(flag, levels, fallback) {
  const isFlag = (a) => a.startsWith(flag + '=');
  return {
    levels: Object.keys(levels),
    applyArgs: (args, level) => [...args.filter((a) => !isFlag(a)), `${flag}=${levels[level]}`],
    detectArgs: (args) => {
      const v = args.find(isFlag)?.slice(flag.length + 1) ?? fallback;
      return Object.keys(levels).find((l) => levels[l] === v);
    },
  };
}

export const DB_TYPES = [
  {
    id: 'mssql',
    name: 'SQL Server / Azure SQL',
    package: '@piyapat/mssql-mcp-server',
    match: has('@piyapat/mssql-mcp-server'),
    fields: [
      { key: 'MSSQL_SERVER', label: 'Host', placeholder: 'myserver.database.windows.net', required: true },
      { key: 'MSSQL_PORT', label: 'Port', default: '1433' },
      { key: 'MSSQL_DATABASE', label: 'Default database', placeholder: 'master', hint: 'tools may still pick another database unless limited below' },
      { key: 'MSSQL_ALLOWED_DATABASES', label: 'Allowed databases', placeholder: 'empty: all databases the login can open; or Sales,Reference', hint: 'limiting needs GRANT SHOWPLAN for the login' },
      { key: 'MSSQL_USER', label: 'User', required: true },
      { key: 'MSSQL_PASSWORD', label: 'Password', secret: true, required: true },
      { key: 'MSSQL_ENCRYPT', label: 'Encrypt', default: 'true', options: ['true', 'false'] },
      { key: 'MSSQL_TRUST_CERT', label: 'Trust server certificate', default: 'false', options: ['true', 'false'], hint: 'true for self-signed certificates (local / dev servers)' },
    ],
    build: (v) => ({ command: 'npx', args: ['-y', '@piyapat/mssql-mcp-server'], env: { ...v } }),
    access: envAccess({
      read: { MSSQL_READ_ONLY: 'true', MSSQL_WRITE_CONFIRMATION: 'off' },
      confirm: { MSSQL_READ_ONLY: 'false', MSSQL_WRITE_CONFIRMATION: 'elicit' },
      write: { MSSQL_READ_ONLY: 'false', MSSQL_WRITE_CONFIRMATION: 'off' },
    }, { MSSQL_READ_ONLY: 'true', MSSQL_WRITE_CONFIRMATION: 'off' }),
  },
  {
    id: 'postgres',
    name: 'PostgreSQL',
    package: 'postgres-mcp (needs uv: https://docs.astral.sh/uv/)',
    match: has('postgres-mcp'),
    fields: [
      { key: 'host', label: 'Host', default: 'localhost', required: true },
      { key: 'port', label: 'Port', default: '5432' },
      { key: 'database', label: 'Database', default: 'postgres', required: true },
      { key: 'user', label: 'User', default: 'postgres', required: true },
      { key: 'password', label: 'Password', secret: true },
      { key: 'sslmode', label: 'SSL mode', default: 'prefer', options: ['disable', 'prefer', 'require', 'verify-full'] },
    ],
    build: (v) => ({
      command: 'uvx',
      args: ['postgres-mcp'],
      env: { DATABASE_URI: `postgresql://${enc(v.user)}${v.password ? ':' + enc(v.password) : ''}@${v.host}:${v.port || '5432'}/${enc(v.database)}?sslmode=${enc(v.sslmode || 'prefer')}` },
    }),
    access: argAccess('--access-mode', { read: 'restricted', write: 'unrestricted' }, 'unrestricted'),
  },
  {
    id: 'mysql',
    name: 'MySQL / MariaDB',
    package: '@benborla29/mcp-server-mysql',
    match: has('@benborla29/mcp-server-mysql'),
    fields: [
      { key: 'MYSQL_HOST', label: 'Host', default: '127.0.0.1', required: true },
      { key: 'MYSQL_PORT', label: 'Port', default: '3306' },
      { key: 'MYSQL_DB', label: 'Database', hint: 'empty: every database the user can see' },
      { key: 'MYSQL_USER', label: 'User', default: 'root', required: true },
      { key: 'MYSQL_PASS', label: 'Password', secret: true },
    ],
    build: (v) => ({ command: 'npx', args: ['-y', '@benborla29/mcp-server-mysql'], env: { ...v } }),
    access: envAccess({
      read: { ALLOW_INSERT_OPERATION: 'false', ALLOW_UPDATE_OPERATION: 'false', ALLOW_DELETE_OPERATION: 'false' },
      write: { ALLOW_INSERT_OPERATION: 'true', ALLOW_UPDATE_OPERATION: 'true', ALLOW_DELETE_OPERATION: 'true' },
    }, { ALLOW_INSERT_OPERATION: 'false', ALLOW_UPDATE_OPERATION: 'false', ALLOW_DELETE_OPERATION: 'false' }),
  },
  {
    id: 'mongodb',
    name: 'MongoDB',
    package: 'mongodb-mcp-server',
    match: has('mongodb-mcp-server'),
    fields: [
      { key: 'MDB_MCP_CONNECTION_STRING', label: 'Connection string', placeholder: 'mongodb+srv://user:pass@cluster0.example.mongodb.net/mydb', secret: true, required: true },
    ],
    build: (v) => ({ command: 'npx', args: ['-y', 'mongodb-mcp-server'], env: { ...v } }),
    access: envAccess({ read: { MDB_MCP_READ_ONLY: 'true' }, write: { MDB_MCP_READ_ONLY: 'false' } }, { MDB_MCP_READ_ONLY: 'false' }),
  },
  {
    id: 'sqlite',
    name: 'SQLite',
    package: 'mcp-server-sqlite (needs uv: https://docs.astral.sh/uv/)',
    match: has('mcp-server-sqlite'),
    fields: [{ key: 'path', label: 'Database file', placeholder: 'C:/data/app.db', required: true }],
    build: (v) => ({ command: 'uvx', args: ['mcp-server-sqlite', '--db-path', v.path], env: {} }),
    // No read-only switch in this package: limit it with an approval rule instead.
    access: null,
  },
];

export const dbType = (id) => DB_TYPES.find((t) => t.id === id);
export const dbTypeOf = (server) => (server && !server.url ? DB_TYPES.find((t) => t.match(server)) : undefined);
const levelsOf = (t) => t?.access?.levels ?? [];

/** Form metadata for the dashboard (no functions). */
export const dbCatalog = () => ({
  levels: ACCESS_LEVELS,
  types: DB_TYPES.map((t) => ({ id: t.id, name: t.name, package: t.package, fields: t.fields, levels: levelsOf(t) })),
});

/** Server entry for a new database connection; throws on unknown type, missing fields or level. */
export function buildDbServer(typeId, values = {}, level = 'read') {
  const t = dbType(typeId);
  if (!t) throw new Error(`unknown database type "${typeId}"`);
  const v = {};
  for (const f of t.fields) {
    const x = values[f.key];
    if (x !== undefined && typeof x !== 'string') throw new Error(`${f.label} must be text`);
    const val = (x ?? '').trim() || f.default || '';
    if (f.required && !val) throw new Error(`${f.label} is required`);
    if (f.options && val && !f.options.includes(val)) throw new Error(`${f.label} must be one of: ${f.options.join(', ')}`);
    if (val) v[f.key] = val;
  }
  const s = { ...t.build(v), enabled: true, agents: [] };
  return t.access ? withAccess(s, level) : s;
}

/** Current access level of a server (`env` overrides: the active SQL profile), or null when not settable. */
export function accessOf(server, env = server.env || {}) {
  const t = dbTypeOf(server);
  if (!t?.access) return null;
  const level = t.access.detect ? t.access.detect(env) : t.access.detectArgs(server.args || []);
  return { type: t.id, levels: t.access.levels, level: level ?? 'custom' };
}

function check(t, level) {
  if (!levelsOf(t).includes(level)) throw new Error(`${t?.name ?? 'this server'} supports access levels: ${levelsOf(t).join(', ') || 'none'}`);
}

/** Server with its access switched to `level` (env or args, whichever the package uses). */
export function withAccess(server, level) {
  const t = dbTypeOf(server);
  check(t, level);
  return t.access.apply
    ? { ...server, env: t.access.apply(server.env || {}, level) }
    : { ...server, args: t.access.applyArgs(server.args || [], level) };
}

/** A SQL profile's env with access switched; only for packages switched by env. */
export function profileWithAccess(server, profile, level) {
  const t = dbTypeOf(server);
  check(t, level);
  if (!t.access.apply) throw new Error(`${t.name} access is set on the server, not per profile`);
  return t.access.apply(profile, level);
}
