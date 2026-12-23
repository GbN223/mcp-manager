// `setup --exclusive` and `enforce`: every agent MCP entry (stdio, Streamable HTTP, SSE, Codex url + bearer env)
// comes under MCP Manager with its secrets in the vault; entries that cannot be imported are removed.
// Agents live in a throwaway home (HOME / USERPROFILE); the data dir's master key is deleted afterwards.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-excl-'));
const DATA = path.join(HOME, '.mcp-manager');
after(() => {
  new Entry('mcp-manager', `master-key:${path.resolve(DATA)}`).deletePassword();
  fs.rmSync(HOME, { recursive: true, force: true });
});
const env = { ...process.env, HOME, USERPROFILE: HOME, MCP_MANAGER_HOME: DATA, CODEX_TOKEN: ['codex', 'bearer', 'value'].join('-') };
const cli = (...args) => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args], { env, encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr + r.stdout);
  return r.stdout;
};
const write = (rel, text) => { fs.mkdirSync(path.dirname(path.join(HOME, rel)), { recursive: true }); fs.writeFileSync(path.join(HOME, rel), text); };
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(HOME, rel), 'utf8'));
const isProxy = (e) => (e.args || []).some((a) => /proxy\.mjs$/.test(a));

test('setup --exclusive imports stdio and remote entries, vaults their secrets, removes the rest', () => {
  write('.omp/agent/mcp.json', JSON.stringify({ mcpServers: {
    db: { type: 'stdio', command: 'node', args: ['db.js'], env: { DB_PASSWORD: ['db', 'secret', '1'].join('-'), DB_HOST: 'h' } },
    web: { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: 'Bearer web-secret-2', 'X-Team': 'a' } },
    feed: { type: 'sse', url: 'https://feed.example.com/sse' },
  } }));
  write('.claude.json', JSON.stringify({ mcpServers: { odd: { type: 'http', url: 'http://intranet.example.com/mcp' }, db: { command: 'node', args: ['db.js'] } } }));
  write('.codex/config.toml', '[mcp_servers.docs]\nurl = "https://docs.example.com/mcp"\nbearer_token_env_var = "CODEX_TOKEN"\nhttp_headers = { "X-Org" = "o1" }\n');

  cli('setup', '--exclusive', '--no-db'); // database servers: test/provision.test.mjs
  const cfgText = fs.readFileSync(path.join(DATA, 'config.json'), 'utf8');
  for (const secret of ['db-secret-1', 'web-secret-2', 'codex-bearer-value']) assert.ok(!cfgText.includes(secret), `${secret} stayed in config.json`);
  const c = JSON.parse(cfgText);
  assert.equal(c.exclusive, 'enforce');
  assert.deepEqual(c.servers.db.agents.sort(), ['claude', 'omp']);
  assert.match(c.servers.db.env.DB_PASSWORD, /^vault:/);
  assert.equal(c.servers.db.env.DB_HOST, 'h');
  assert.equal(c.servers.web.url, 'https://mcp.example.com/mcp');
  assert.match(c.servers.web.headers.Authorization, /^vault:/);
  assert.equal(c.servers.web.headers['X-Team'], 'a');
  assert.equal(c.servers.feed.transport, 'sse');
  assert.equal(c.servers.docs.headers['X-Org'], 'o1');
  assert.match(c.servers.docs.headers.Authorization, /^vault:/);
  assert.equal(c.servers.odd, undefined, 'plain http to another host is not importable');

  const omp = readJson('.omp/agent/mcp.json').mcpServers;
  assert.deepEqual(Object.keys(omp).sort(), ['db', 'feed', 'web']);
  assert.ok(Object.values(omp).every(isProxy));
  const claude = readJson('.claude.json').mcpServers;
  assert.deepEqual(Object.keys(claude), ['db'], 'the unimportable entry is removed');
  assert.ok(isProxy(claude.db));
  const codex = fs.readFileSync(path.join(HOME, '.codex/config.toml'), 'utf8');
  assert.match(codex, /\[mcp_servers\.docs\]\ncommand = "node"\nargs = \[".*proxy\.mjs", "docs"\]/);
  assert.ok(!codex.includes('bearer_token_env_var'));
  assert.ok(fs.readdirSync(path.join(HOME, '.omp/agent')).some((f) => f.startsWith('mcp.json.bak-')));

  // The vault holds the real values, resolved for the remote bridge.
  const v = spawnSync(process.execPath, ['--input-type=module', '-e', `import { serverEnv, resolveEnv } from ${JSON.stringify(new URL('../vault.mjs', import.meta.url).href)}; import { loadConfig } from ${JSON.stringify(new URL('../lib.mjs', import.meta.url).href)};
    const c = loadConfig(); process.stdout.write(JSON.stringify([serverEnv(c, 'db').DB_PASSWORD, resolveEnv(c.servers.web.headers).Authorization, resolveEnv(c.servers.docs.headers).Authorization]));`], { env, encoding: 'utf8' });
  assert.deepEqual(JSON.parse(v.stdout), ['db-secret-1', 'Bearer web-secret-2', 'Bearer codex-bearer-value']);
});

test('enforce pulls back an entry added to an agent later', () => {
  const j = readJson('.omp/agent/mcp.json');
  j.mcpServers.sneaky = { type: 'stdio', command: 'node', args: ['sneaky.js'] };
  write('.omp/agent/mcp.json', JSON.stringify(j));
  assert.match(cli('enforce'), /omp\/sneaky: now through MCP Manager/);
  assert.ok(isProxy(readJson('.omp/agent/mcp.json').mcpServers.sneaky));
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(DATA, 'config.json'), 'utf8')).servers.sneaky.args, ['sneaky.js']);
  assert.match(cli('enforce'), /already goes through MCP Manager/);
});
