// Project-scoped host configs (projects.mjs) and the `project` CLI, against temp folders only.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { dropKeys } from './drop-keys.mjs';
import { installProject, uninstallProject, projectStatus, detectProjectHosts, PROXY } from '../projects.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const dirs = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-proj-')); dirs.push(d); return d; };
after(() => {
  dropKeys(...dirs);
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
});

const ALL = ['opencode', 'claude', 'codex', 'grok', 'zcode'];
const FILES = { opencode: '.opencode/opencode.json', claude: '.mcp.json', codex: '.codex/config.toml', grok: '.grok/config.toml', zcode: '.zcode/mcp.json' };
const cfgFor = (dir, servers, hosts = ALL) => ({ servers: { a: { timeout: 60000 }, b: {}, c: {} }, projects: { [dir]: { hosts, servers } } });
const read = (dir, h) => fs.readFileSync(path.join(dir, FILES[h]), 'utf8');
const put = (dir, h, text) => { fs.mkdirSync(path.dirname(path.join(dir, FILES[h])), { recursive: true }); fs.writeFileSync(path.join(dir, FILES[h]), text); };
const snapshot = (dir) => Object.fromEntries(ALL.map((h) => [h, read(dir, h)]));

const LEGACY = `model = "o3"

# >>> dba-workflow (generated; re-run dba-workflow init)
[mcp_servers.a]
command = "node"
args = ["C:/old/plugin/dist/mcp/main.js"]
# <<< dba-workflow

[profiles.fast]
model = "o4-mini"
`;

test('install writes proxy entries, keeps unrelated keys/tables, replaces legacy and bare tables, and is idempotent', () => {
  const dir = tmp();
  put(dir, 'claude', JSON.stringify({ mcpServers: { keep: { command: 'npx', args: ['x'] } }, other: 1 }));
  put(dir, 'opencode', JSON.stringify({ $schema: 'https://opencode.ai/config.json', instructions: ['AGENTS.md'] }));
  put(dir, 'codex', LEGACY);
  put(dir, 'grok', 'theme = "dark"\n\n[mcp_servers.b]\ncommand = "python"\nargs = ["old.py"]\n\n[mcp_servers.b.env]\nX = "1"\n\n[mcp_servers.keep]\ncommand = "uvx"\nargs = ["k"]\n');
  const cfg = cfgFor(dir, ['a', 'b']);
  const changed = installProject(dir, cfg);
  assert.equal(changed.length, 5);

  const claude = JSON.parse(read(dir, 'claude'));
  assert.deepEqual(claude.mcpServers.a, { command: 'node', args: [PROXY, 'a'] });
  assert.deepEqual(claude.mcpServers.keep, { command: 'npx', args: ['x'] });
  assert.equal(claude.other, 1);
  const oc = JSON.parse(read(dir, 'opencode'));
  assert.deepEqual(oc.mcp.a, { type: 'local', command: ['node', PROXY, 'a'], enabled: true, timeout: 60000 });
  assert.equal(oc.mcp.b.timeout, 30000);
  assert.deepEqual(oc.instructions, ['AGENTS.md']);
  assert.deepEqual(JSON.parse(read(dir, 'zcode')).mcpServers.b, { command: 'node', args: [PROXY, 'b'] });

  const codex = read(dir, 'codex');
  assert.doesNotMatch(codex, /dba-workflow|main\.js/);
  assert.match(codex, /^model = "o3"$/m);
  assert.match(codex, /\[profiles\.fast\]\nmodel = "o4-mini"/);
  assert.match(codex, /# >>> mcp-manager[^\n]*\n\[mcp_servers\.a\]\ncommand = "node"\nargs = \[[^\n]*proxy\.mjs","a"\]\n\n\[mcp_servers\.b\][\s\S]*# <<< mcp-manager/);
  const grok = read(dir, 'grok');
  assert.doesNotMatch(grok, /old\.py|X = "1"|mcp_servers\.b\.env/);
  assert.equal(grok.match(/\[mcp_servers\.b\]/g).length, 1);
  assert.match(grok, /\[mcp_servers\.b\]\ncommand = "node"\nargs = [^\n]+\nenabled = true\nstartup_timeout_sec = 30/);
  assert.match(grok, /\[mcp_servers\.keep\]\ncommand = "uvx"/);
  assert.match(grok, /^theme = "dark"$/m);

  const before = snapshot(dir);
  const backups = fs.readdirSync(path.join(dir, '.codex')).length;
  assert.deepEqual(installProject(dir, cfg), []);
  assert.deepEqual(snapshot(dir), before);
  assert.equal(fs.readdirSync(path.join(dir, '.codex')).length, backups);
  assert.ok(fs.readdirSync(path.join(dir, '.codex')).some((f) => f.startsWith('config.toml.bak-')));
});

test('status, unassigned servers removed on reinstall, uninstall keeps other entries', () => {
  const dir = tmp();
  put(dir, 'claude', JSON.stringify({ mcpServers: { c: { command: 'npx', args: ['c'] } } }));
  put(dir, 'codex', '[mcp_servers.c]\ncommand = "uvx"\nargs = ["c"]\n');
  const cfg = cfgFor(dir, ['a', 'b', 'c']);
  // c is a non-proxy entry in claude and codex until install replaces it.
  assert.deepEqual(projectStatus(dir, cfg).find((s) => s.host === 'claude').servers, { a: 'missing', b: 'missing', c: 'other' });
  installProject(dir, cfg);
  for (const s of projectStatus(dir, cfg)) assert.deepEqual(s.servers, { a: 'proxied', b: 'proxied', c: 'proxied' }, s.host);
  assert.equal(projectStatus(dir, cfg)[0].file, path.join(dir, FILES.opencode));

  cfg.projects[dir].servers = ['a'];
  installProject(dir, cfg);
  const all = { ...cfg, projects: { [dir]: { hosts: ALL, servers: ['a', 'b', 'c'] } } };
  for (const s of projectStatus(dir, all)) assert.deepEqual(s.servers, { a: 'proxied', b: 'missing', c: 'missing' }, s.host);

  put(dir, 'claude', JSON.stringify({ mcpServers: { ...JSON.parse(read(dir, 'claude')).mcpServers, keep: { command: 'npx', args: ['k'] } } }));
  put(dir, 'codex', read(dir, 'codex') + '\n[mcp_servers.keep]\ncommand = "uvx"\nargs = ["k"]\n');
  uninstallProject(dir, cfg);
  assert.deepEqual(JSON.parse(read(dir, 'claude')).mcpServers, { keep: { command: 'npx', args: ['k'] } });
  const codex = read(dir, 'codex');
  assert.doesNotMatch(codex, /mcp-manager|proxy\.mjs/);
  assert.match(codex, /\[mcp_servers\.keep\]/);
  assert.equal(JSON.parse(read(dir, 'opencode')).mcp.a, undefined);
  assert.deepEqual(uninstallProject(dir, cfg), []);
});

test('detectProjectHosts uses marker folders', () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.claude'));
  fs.mkdirSync(path.join(dir, '.grok'));
  assert.deepEqual(detectProjectHosts(dir), ['claude', 'grok']);
});

test('CLI project add / install / projects in an isolated data dir', () => {
  const home = tmp();
  const dir = tmp();
  fs.mkdirSync(path.join(dir, '.codex'));
  fs.mkdirSync(path.join(dir, '.claude'));
  fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify({ servers: { s1: { command: 'node', args: [], enabled: true, agents: [] } } }));
  const cli = (...args) => spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args], { env: { ...process.env, MCP_MANAGER_HOME: home }, encoding: 'utf8' });

  assert.equal(cli('project', 'add', dir, '--servers', 'nope').status, 1);
  let r = cli('project', 'add', dir, '--servers', 's1');
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8')).projects[dir], { hosts: ['claude', 'codex'], servers: ['s1'] });
  r = cli('project', 'install', dir);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, '.mcp.json'), 'utf8')).mcpServers.s1, { command: 'node', args: [PROXY, 's1'] });
  r = cli('projects');
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /claude\s+s1: proxied/);
  assert.match(r.stdout, /codex\s+s1: proxied/);
  r = cli('project', 'remove', dir);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8')).projects[dir], undefined);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, '.mcp.json'), 'utf8')).mcpServers, {});
});
