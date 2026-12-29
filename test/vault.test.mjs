// Vault, `secrets`/`import-env`/`run` CLI and proxy secret injection, against throwaway data dirs.
// Each data dir has its own master key in the OS credential store; every key created here is deleted.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const homes = [];
const newHome = () => {
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-test-'));
  homes.push(h);
  return h;
};
const keyEntry = (home) => new Entry('mcp-manager', `master-key:${path.resolve(home)}`);
/** Delete the master key and wait until reads agree: Windows Credential Manager can serve a deleted entry briefly. */
const dropKey = (home) => {
  const e = keyEntry(home);
  e.deletePassword();
  for (let i = 0; i < 100 && e.getPassword(); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
};
after(() => {
  for (const h of homes) {
    keyEntry(h).deletePassword();
    fs.rmSync(h, { recursive: true, force: true });
  }
});

const ref = (id) => ['vault', id].join(':');
/** Data dir and user home both in `home`: agent configs (and their backups) are looked up under the home dir. */
const isolated = (home) => ({ ...process.env, MCP_MANAGER_HOME: home, USERPROFILE: home, HOME: home });
/**
 * Run `body` in a fresh process bound to `home` (DATA_DIR is fixed at import time). `t(name, fn)`
 * records fn's result, or "ERR <message>" when it throws; the records come back as an object.
 */
const vaultDo = (home, body) => {
  const url = JSON.stringify(pathToFileURL(path.join(ROOT, 'vault.mjs')).href);
  const code = `import * as v from ${url}; const out = {}; const t = (k, f) => { try { out[k] = f(); } catch (e) { out[k] = 'ERR ' + e.message; } }; ${body}; process.stdout.write(JSON.stringify(out));`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { env: isolated(home), encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};
const vaultFile = (home) => path.join(home, 'secrets.enc');
const cli = (home, args, input) =>
  spawnSync(process.execPath, [path.join(ROOT, 'dashboard.mjs'), ...args], { env: isolated(home), input, encoding: 'utf8', timeout: 60_000 });
const writeConfig = (home, c) => fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify(c));
const readConfig = (home) => JSON.parse(fs.readFileSync(path.join(home, 'config.json'), 'utf8'));

test('values round-trip, are encrypted at rest, and resolve into env', () => {
  const home = newHome();
  const out = vaultDo(home, `
    t('set', () => v.setSecret('servers/a/A', 'v@lue-123'));
    t('env', () => v.resolveEnv({ A: ${JSON.stringify(ref('servers/a/A'))}, B: 'plain' }));
    t('missing', () => v.resolveEnv({ C: ${JSON.stringify(ref('servers/a/NOPE'))} }));
    t('del', () => v.deleteSecret('servers/a/A'));
    t('delAgain', () => v.deleteSecret('servers/a/A'))`);
  assert.deepEqual(out.env, { A: 'v@lue-123', B: 'plain' });
  assert.match(out.missing, /C: secret "servers\/a\/NOPE" is not in the vault/);
  assert.equal(out.del, true);
  assert.equal(out.delAgain, false);
  assert.ok(!fs.readFileSync(vaultFile(home), 'utf8').includes('v@lue'));
});

test('env without references never creates a vault or a key', () => {
  const home = newHome();
  assert.deepEqual(vaultDo(home, `t('env', () => v.resolveEnv({ A: '1' }))`).env, { A: '1' });
  assert.equal(fs.existsSync(vaultFile(home)), false);
  assert.equal(keyEntry(home).getPassword(), null);
});

test('secret reads are scoped; resolveEnv and serverEnv reject cross-scope refs', () => {
  const home = newHome();
  const out = vaultDo(home, `
    v.setSecret('servers/a/A', 'a-val');
    v.setSecret('servers/a/B', 'b-val');
    v.setSecret('servers/b/Z', 'z-val');
    t('subset', () => v.readSecrets(['servers/a/A']));
    t('all', () => Object.keys(v.readSecrets()).sort());
    t('ok', () => v.resolveEnv({ X: ${JSON.stringify(ref('servers/a/A'))} }, 'servers/a'));
    t('cross', () => v.resolveEnv({ X: ${JSON.stringify(ref('servers/b/Z'))} }, 'servers/a'));
    t('internal', () => v.resolveEnv({ X: ${JSON.stringify(ref('config/hmac-key'))} }, 'servers/a'));
    t('missing', () => v.resolveEnv({ X: ${JSON.stringify(ref('servers/a/NOPE'))} }, 'servers/a'));
    const c = { servers: {
      a: { command: 'node', args: [], env: { X: ${JSON.stringify(ref('servers/a/A'))} } },
      b: { command: 'node', args: [], env: { X: ${JSON.stringify(ref('servers/a/A'))} } },
    }, sql: { server: 'sql', active: '', profiles: {} } };
    t('srvOk', () => v.serverEnv(c, 'a'));
    t('srvCross', () => v.serverEnv(c, 'b'));
  `);
  assert.deepEqual(out.subset, { 'servers/a/A': 'a-val' });
  assert.deepEqual(out.all, ['servers/a/A', 'servers/a/B', 'servers/b/Z']);
  assert.deepEqual(out.ok, { X: 'a-val' });
  assert.match(out.cross, /not in the vault for this scope/);
  assert.match(out.internal, /not allowed in servers\/a/);
  assert.match(out.missing, /secret "servers\/a\/NOPE" is not in the vault/);
  assert.deepEqual(out.srvOk, { X: 'a-val' });
  assert.match(out.srvCross, /not in the vault for this scope/);
});

test('vault backup import validates KDF bounds and blob shape; export needs an 8-char passphrase', () => {
  const home = newHome();
  const out = vaultDo(home, `
    v.setSecret('a', '1');
    t('short', () => v.exportSecrets('short'));
    const good = v.exportSecrets('long enough');
    t('hugeIter', () => v.importSecrets({ ...good, kdf: { ...good.kdf, iterations: 1e9 } }, 'long enough'));
    t('tinyCt', () => v.importSecrets({ ...good, ct: 'AAAA' }, 'long enough'));
    t('badIv', () => v.importSecrets({ ...good, iv: 'AAAA' }, 'long enough'));
    t('wrongPhrase', () => v.importSecrets(good, 'wrong passphrase'));
  `);
  assert.match(out.short, /at least 8/);
  assert.match(out.hugeIter, /not an mcp-manager secrets backup/);
  assert.match(out.tinyCt, /wrong passphrase or damaged backup/);
  assert.match(out.badIv, /wrong passphrase or damaged backup/);
  assert.match(out.wrongPhrase, /wrong passphrase or damaged backup/);
});

test('concurrent vault updates serialize without losing secrets', async () => {
  const home = newHome();
  const url = JSON.stringify(pathToFileURL(path.join(ROOT, 'vault.mjs')).href);
  const code = `import * as v from ${url}; const id = process.argv[1]; for (let i = 0; i < 5; i++) v.setSecret('concurrent/' + id + '/' + i, 'v');`;
  await Promise.all(Array.from({ length: 6 }, (_, i) => new Promise((ok, fail) => {
    const p = spawn(process.execPath, ['--input-type=module', '-e', code, String(i)], { env: isolated(home), stdio: ['ignore', 'ignore', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d; });
    p.on('exit', (c) => (c === 0 ? ok() : fail(new Error(`child ${i} exit ${c}: ${err}`))));
  })));
  const all = vaultDo(home, `t('all', () => v.readSecrets())`).all;
  assert.equal(Object.keys(all).filter((k) => k.startsWith('concurrent/')).length, 30);
});

test('a tampered vault and a missing master key are refused', () => {
  const home = newHome();
  vaultDo(home, `v.setSecret('k', 'value')`);
  const good = fs.readFileSync(vaultFile(home), 'utf8');
  const blob = JSON.parse(good);
  const ct = Buffer.from(blob.ct, 'base64');
  ct[0] ^= 1;
  fs.writeFileSync(vaultFile(home), JSON.stringify({ ...blob, ct: ct.toString('base64') }));
  assert.match(vaultDo(home, `t('read', () => v.readSecrets())`).read, /cannot be decrypted/);
  fs.writeFileSync(vaultFile(home), good);
  dropKey(home);
  // Writing must not silently replace an unreadable vault with a new key.
  const out = vaultDo(home, `t('read', () => v.readSecrets()); t('write', () => v.setSecret('k2', 'x'))`);
  assert.match(out.read, /master key not found/);
  assert.match(out.write, /master key not found/);
  assert.equal(fs.readFileSync(vaultFile(home), 'utf8'), good);
});

test('backup restores into a home whose master key was lost; wrong passphrase is rejected', () => {
  const home = newHome();
  const backupFile = path.join(home, 'backup.json');
  vaultDo(home, `v.setSecret('a', '1'); v.setSecret('b', '2');
    (await import('node:fs')).writeFileSync(${JSON.stringify(backupFile)}, JSON.stringify(v.exportSecrets('correct horse')))`);
  assert.equal(fs.readFileSync(backupFile, 'utf8').includes('"1"'), false);
  const load = `JSON.parse((await import('node:fs')).readFileSync(${JSON.stringify(backupFile)}, 'utf8'))`;
  assert.match(vaultDo(home, `const b = ${load}; t('wrong', () => v.importSecrets(b, 'wrong'))`).wrong, /wrong passphrase/);
  dropKey(home); // credential lost: the old vault is unreadable
  const out = vaultDo(home, `const b = ${load}; t('n', () => v.importSecrets(b, 'correct horse')); t('all', () => v.readSecrets())`);
  assert.equal(out.n, 2);
  assert.deepEqual(out.all, { a: '1', b: '2' });
  assert.equal(fs.readdirSync(home).filter((f) => f.startsWith('secrets.enc.orphan-')).length, 1);
});

test('CLI: import-env and migrate keep secrets out of config.json; run injects them; delete refuses used ids', () => {
  const home = newHome();
  writeConfig(home, { servers: { s: { command: 'node', args: [], env: { LEGACY_TOKEN: 'tok-1', PLAIN: 'p' } } } });
  const envFile = path.join(home, 'in.env');
  fs.writeFileSync(envFile, 'DB_SERVER=db.example\nDB_PASSWORD="pw with spaces"\nJIRA_PROJECT_KEYS=WC,WES\n');
  assert.equal(cli(home, ['import-env', 's', envFile]).status, 0);
  // Old agent-config backups holding the same password and new ones (JSON and TOML).
  const claudeBak = path.join(home, '.claude.json.bak-1');
  fs.writeFileSync(claudeBak, JSON.stringify({ mcpServers: { x: { command: 'npx', env: { DB_PASSWORD: 'pw with spaces', API_TOKEN: 'tok-new', HOST: 'h' } } } }, null, 2));
  const codexBak = path.join(home, '.codex', 'config.toml.bak-1');
  fs.mkdirSync(path.dirname(codexBak));
  fs.writeFileSync(codexBak, '[mcp_servers.y]\ncommand = "npx"\n\n[mcp_servers.y.env]\nSECRET_KEY = "s3\\"cr"\nLEGACY_PASSWORD = \'plain\\literal\'\nREGION = "ap"\n');
  const mig = cli(home, ['secrets', 'migrate']);
  assert.equal(mig.status, 0, mig.stderr);
  assert.ok(!/pw with spaces|tok-new|s3/.test(mig.stdout), 'the report never shows values');
  const text = fs.readFileSync(path.join(home, 'config.json'), 'utf8');
  assert.ok(!text.includes('pw with spaces') && !text.includes('tok-1'));
  assert.deepEqual(JSON.parse(fs.readFileSync(claudeBak, 'utf8')).mcpServers.x.env, { DB_PASSWORD: 'vault:servers/s/DB_PASSWORD', API_TOKEN: 'vault:backups/.claude.json.bak-1/API_TOKEN', HOST: 'h' });
  assert.equal(fs.readFileSync(codexBak, 'utf8'), '[mcp_servers.y]\ncommand = "npx"\n\n[mcp_servers.y.env]\nSECRET_KEY = "vault:backups/config.toml.bak-1/SECRET_KEY"\nLEGACY_PASSWORD = "vault:backups/config.toml.bak-1/LEGACY_PASSWORD"\nREGION = "ap"\n');
  const stored = vaultDo(home, `t('all', () => v.readSecrets())`).all;
  assert.equal(stored['backups/.claude.json.bak-1/API_TOKEN'], 'tok-new');
  assert.equal(stored['backups/config.toml.bak-1/SECRET_KEY'], 's3"cr');
  assert.equal(stored['backups/config.toml.bak-1/LEGACY_PASSWORD'], 'plain\\literal');
  assert.match(cli(home, ['secrets', 'migrate']).stdout, /^no plaintext secrets in config.json\s*$/, 'a second run finds nothing');
  assert.deepEqual(readConfig(home).servers.s.env, {
    LEGACY_TOKEN: 'vault:servers/s/LEGACY_TOKEN', PLAIN: 'p', DB_SERVER: 'db.example',
    DB_PASSWORD: 'vault:servers/s/DB_PASSWORD', JIRA_PROJECT_KEYS: 'WC,WES',
  });
  const show = 'process.stdout.write([process.env.DB_PASSWORD, process.env.LEGACY_TOKEN, process.env.JIRA_PROJECT_KEYS].join("|"))';
  const r = cli(home, ['run', 's', '--', 'node', '-e', show]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout, 'pw with spaces|tok-1|WC,WES');
  assert.equal(cli(home, ['run', 's', '--', 'node', '-e', 'process.exit(7)']).status, 7);
  const del = cli(home, ['secrets', 'delete', 'servers/s/DB_PASSWORD']);
  assert.equal(del.status, 1);
  assert.match(del.stderr, /still used by servers\.s\.DB_PASSWORD/);
  assert.equal(cli(home, ['secrets', 'set', 'extra/X'], 'piped\n').status, 0);
  assert.match(cli(home, ['secrets', 'list']).stdout, /extra\/X {2}\(unused\)/);
});

/** Drive proxy.mjs for `server` through initialize + one tools/call; returns the call's response. */
async function callThroughProxy(home, server) {
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), server], { env: { ...process.env, MCP_MANAGER_HOME: home, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' } });
  const lines = readline.createInterface({ input: p.stdout });
  const replies = new Map();
  const waiters = new Map();
  lines.on('line', (l) => { const m = JSON.parse(l); if (m.id !== undefined) (waiters.get(m.id) ?? ((x) => replies.set(m.id, x)))(m); });
  const reply = (id) => replies.get(id) ?? new Promise((r) => waiters.set(id, r));
  const send = (m) => p.stdin.write(JSON.stringify(m) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '0' } } });
  await reply(1);
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  await reply(2);
  send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'env', arguments: {} } });
  const res = await reply(3);
  p.stdin.end();
  return res;
}

test('proxy decrypts references when spawning the server and reports a missing secret', async () => {
  const home = newHome();
  // Minimal stdio MCP server: answers initialize, and any tools/call with the env it was given.
  const server = path.join(home, 'server.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.id === undefined) return;
  const result = m.method === 'initialize' ? { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: { name: 'fake', version: '0' } }
    : m.method === 'tools/list' ? { tools: [{ name: 'env', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }] }
    : { content: [{ type: 'text', text: (process.env.API_TOKEN ?? '') + '|' + (process.env.REGION ?? '') }] };
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n');
});`);
  writeConfig(home, { policy: { writes: 'allow', rules: [], quarantine: false, validate: true }, servers: {
    ok: { command: 'node', args: [server], env: { API_TOKEN: 'vault:servers/ok/API_TOKEN', REGION: 'ap-2' } },
    broken: { command: 'node', args: [server], env: { API_TOKEN: 'vault:servers/broken/API_TOKEN' } },
  } });
  vaultDo(home, "v.setSecret('servers/ok/API_TOKEN', 'secret-xyz')");
  const ok = await callThroughProxy(home, 'ok');
  assert.equal(ok.result.content[0].text, 'secret-xyz|ap-2');
  const broken = await callThroughProxy(home, 'broken');
  assert.match(broken.error.message, /cannot start: API_TOKEN: secret "servers\/broken\/API_TOKEN" is not in the vault/);
});

test('dashboard: Load columns reads every column name of a profile without hide-all; deleting the profile forgets them', async () => {
  const home = newHome();
  const port = 45000 + Math.floor(Math.random() * 5000);
  const server = path.join(home, 'sql-fake.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.id === undefined) return;
  const rows = () => (m.params.arguments.query.includes('sys.databases') ? [{ name: 'Db1' }] : [{ t: 'Customer', c: 'name|CustName|OrderNo' }]);
  const result = m.method === 'initialize' ? { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: { name: 'fake', version: '0' } }
    : m.method === 'tools/list' ? { tools: [{ name: 'mssql_query', inputSchema: { type: 'object' } }] }
    : { content: [{ type: 'text', text: JSON.stringify({ rows: rows() }) }] };
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result }) + '\\n');
});`);
  writeConfig(home, { dashboardPort: port, servers: { db: { command: 'node', args: [server], env: {} } }, sql: { server: 'db', active: 'dev', profiles: { dev: {} }, hideAll: [] } });
  const srv = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: isolated(home) });
  try {
    await new Promise((ok, fail) => { srv.stdout.once('data', ok); srv.once('exit', (code) => fail(new Error(`dashboard exited (${code})`))); });
    const token = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const call = (p, method, body) => fetch(`http://127.0.0.1:${port}/api/${p}`, {
      method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body),
    }).then((x) => x.json());
    assert.deepEqual(await call('sql/columns', 'POST', { profile: 'dev' }), { columns: 3, databases: ['Db1'] });
    const listed = async () => (await call('mask-columns', 'POST', { columns: [], keep: [], strict: false })).profiles;
    assert.deepEqual((await listed())[0].columns.map(([c]) => c), ['CustName', 'OrderNo', 'name']);
    await call('sql/profiles/dev', 'DELETE');
    assert.deepEqual(await listed(), []);
  } finally {
    srv.kill();
  }
});

test('dashboard: mask-columns classifies typed and cached column names with unsaved settings', async () => {
  const home = newHome();
  const port = 45000 + Math.floor(Math.random() * 5000);
  writeConfig(home, { dashboardPort: port, servers: {} });
  fs.mkdirSync(path.join(home, 'schema-names'));
  fs.writeFileSync(path.join(home, 'schema-names', 'Sales%20DB.json'), JSON.stringify(['Customer', '.CustName', '.OrderNo']));
  const srv = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: isolated(home) });
  try {
    await new Promise((ok, fail) => { srv.stdout.once('data', ok); srv.once('exit', (code) => fail(new Error(`dashboard exited (${code})`))); });
    const token = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const r = await fetch(`http://127.0.0.1:${port}/api/mask-columns`, {
      method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ columns: ['orderno'], keep: [], strict: false, names: ['Notes', 'BankAccount'] }),
    }).then((x) => x.json());
    assert.deepEqual(r.checked, [['Notes', null], ['BankAccount', 'bank']]);
    assert.deepEqual(r.profiles, [{ profile: 'Sales DB', databases: [], columns: [['CustName', 'name', 'name'], ['OrderNo', 'pii', null]] }]);
    assert.ok(r.builtIn.some(([kind, list]) => kind === 'bank' && list.includes('SoTK')));
  } finally {
    srv.kill();
  }
});

test('dashboard: a typed secret goes to the vault, *** keeps it, removing the key deletes it', async () => {
  const home = newHome();
  const port = 45000 + Math.floor(Math.random() * 5000);
  writeConfig(home, { dashboardPort: port, servers: { s: { command: 'node', args: [], env: {} } } });
  const srv = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: { ...process.env, MCP_MANAGER_HOME: home } });
  try {
    let stderr = '';
    srv.stderr.on('data', (d) => { stderr += d; });
    await new Promise((ok, fail) => {
      srv.stdout.once('data', ok);
      srv.once('exit', (code) => fail(new Error(`dashboard exited (${code}) before it was ready: ${stderr}`)));
    });
    const token = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const put = (env) => fetch(`http://127.0.0.1:${port}/api/servers/s`, {
      method: 'PUT', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ command: 'node', args: [], env }),
    }).then((r) => r.json());
    const KEY = ['DB', 'PASSWORD'].join('_');
    const shown = await put({ [KEY]: 'typed-1', HOST: 'h' });
    assert.equal(shown.servers.s.env[KEY], '***');
    assert.equal(readConfig(home).servers.s.env[KEY], ref(`servers/s/${KEY}`));
    assert.ok(!fs.readFileSync(path.join(home, 'config.json'), 'utf8').includes('typed-1'));
    await put({ [KEY]: '***', HOST: 'h2' });
    assert.equal(vaultDo(home, `t('all', () => v.readSecrets())`).all[`servers/s/${KEY}`], 'typed-1');
    const badRef = await fetch(`http://127.0.0.1:${port}/api/servers/s`, {
      method: 'PUT', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ command: 'node', args: [], env: { [KEY]: ref('config/hmac-key') } }),
    });
    assert.equal(badRef.status, 400);
    assert.match((await badRef.json()).error, /not allowed in servers\/s/);
    await put({ HOST: 'h2' });
    // Only the config signing key (integrity.mjs) stays: it is not referenced by any env.
    assert.deepEqual(Object.keys(vaultDo(home, `t('all', () => v.readSecrets())`).all).sort(), ['config/current-signature', 'config/hmac-key']);
  } finally {
    srv.kill();
  }
});
