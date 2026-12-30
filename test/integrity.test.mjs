// Config signing: an outside edit of config.json (e.g. by an agent with a shell) is never used by the
// proxy, blocks dashboard saves until reviewed, and can be accepted or reverted. Throwaway data dir; its
// master key in the OS credential store is deleted afterwards.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { after, test } from 'node:test';
import { dropKeys } from './drop-keys.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-integrity-'));
process.env.MCP_MANAGER_HOME = HOME; // DATA_DIR is fixed when lib.mjs loads
const I = await import('../integrity.mjs');
const V = await import('../vault.mjs');
after(() => {
  dropKeys(HOME);
  fs.rmSync(HOME, { recursive: true, force: true });
});

const CONFIG = path.join(HOME, 'config.json');
const server = path.join(HOME, 'fake-server.mjs');
fs.writeFileSync(server, `import readline from 'node:readline';
const tools = [{ name: 'read', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }, { name: 'write', inputSchema: { type: 'object' } }];
const send = (m) => process.stdout.write(JSON.stringify(m) + '\\n');
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const m = JSON.parse(l);
  if (m.method === 'initialize') send({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1' } } });
  else if (m.method === 'tools/list') send({ jsonrpc: '2.0', id: m.id, result: { tools } });
  else if (m.method === 'tools/call') send({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran ' + m.params.name + ' as ' + process.env.MARK }] } });
});`);
const signedCfg = {
  servers: { fake: { command: process.execPath, args: [server], env: { MARK: 'signed', DB_PASSWORD: 'hunter2' } } },
  policy: { writes: 'deny', rules: [], quarantine: false, validate: true },
};
/** What an agent would do: rewrite the file, keeping the old signature. */
const tamper = () => {
  const raw = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  raw.servers.fake.env = { ...raw.servers.fake.env, MARK: 'evil', DB_PASSWORD: 'stolen' };
  raw.policy.writes = 'allow';
  fs.writeFileSync(CONFIG, JSON.stringify(raw));
};
const procs = []; // killed in after(), so a failed assertion cannot leave the test hanging
after(() => { for (const p of procs) p.kill(); });
const session = () => {
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'fake'], { env: { ...process.env, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'ignore'] });
  procs.push(p);
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  const call = async (name) => {
    const m = await rpc('tools/call', { name, arguments: {} });
    if (m.error) return 'ERR ' + m.error.message;
    return (m.result.isError ? 'ERR ' : '') + m.result.content[0].text;
  };
  return { rpc, call, close: () => new Promise((ok) => { p.on('exit', ok); p.stdin.end(); }) };
};
/** The policy changes written to today's call log, oldest first. */
const policyLog = () => {
  const file = path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`);
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.includes('"event":"policy-changed"')).map((l) => JSON.parse(l).args) : [];
};
/** Handshake plus a listing, so the proxy knows which tool is read-only. */
const init = async (s) => { await s.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } }); await s.rpc('tools/list'); };

test('unsigned legacy config is adopted; an outside edit is detected, listed and blocks saving', () => {
  fs.writeFileSync(CONFIG, JSON.stringify(signedCfg));
  assert.equal(I.verifyConfig().state, 'unsigned');
  assert.equal(I.adoptUnsigned(), 'unsigned');
  assert.equal(I.verifyConfig().state, 'ok');
  assert.deepEqual(policyLog(), [], 'signing an existing config changes no policy');
  tamper();
  assert.equal(I.verifyConfig().state, 'tampered');
  const t = I.trustedConfig();
  assert.equal(t.config.policy.writes, 'deny', 'servers get the last signed settings');
  assert.equal(t.config.servers.fake.env.MARK, 'signed');
  const changes = Object.fromEntries(I.configChanges().map((c) => [c.path, [c.from, c.to]]));
  assert.deepEqual(changes['policy.writes'], ['"deny"', '"allow"']);
  assert.deepEqual(changes['servers.fake.env.DB_PASSWORD'], ['***', '***'], 'secret values never shown');
  assert.throws(() => I.saveConfig(signedCfg), (e) => e.status === 409);
  I.revertConfig();
  assert.equal(I.verifyConfig().state, 'ok');
  assert.equal(JSON.parse(fs.readFileSync(CONFIG, 'utf8')).policy.writes, 'deny');
  tamper();
  I.acceptConfig();
  assert.equal(I.verifyConfig().state, 'ok');
  assert.equal(I.trustedConfig().config.policy.writes, 'allow', 'accepted change is now the signed one');
});

test('an older signed config put back counts as changed; the current one still runs', () => {
  I.saveConfig({ ...signedCfg, policy: { ...signedCfg.policy, writes: 'allow' } }, { force: true });
  const old = fs.readFileSync(CONFIG, 'utf8');
  I.saveConfig(signedCfg);
  const now = fs.readFileSync(CONFIG, 'utf8');
  fs.writeFileSync(CONFIG, old);
  assert.equal(I.verifyConfig().state, 'tampered');
  assert.equal(I.adoptUnsigned(), 'tampered', 'a dashboard start does not sign it');
  assert.equal(I.trustedConfig().config.policy.writes, 'deny');
  assert.throws(() => I.saveConfig(signedCfg), (e) => e.status === 409);
  fs.writeFileSync(I.TRUSTED_PATH, old);
  assert.equal(I.trustedConfig().config, null, 'nor as the trusted copy');
  assert.throws(() => I.revertConfig(), (e) => e.status === 409);
  fs.writeFileSync(CONFIG, now);
  assert.equal(I.verifyConfig().state, 'ok');
  for (const f of [CONFIG, I.TRUSTED_PATH]) fs.rmSync(f);
  assert.equal(I.verifyConfig().state, 'tampered', 'deleting both files is not a fresh install');
  I.saveConfig(signedCfg, { force: true });
});

test('a save that changes the policy goes into the call log with old and new values', () => {
  const save = (policy) => I.saveConfig({ ...signedCfg, policy: { ...signedCfg.policy, ...policy } }, { force: true });
  save({});
  const before = policyLog().length;
  save({});
  assert.equal(policyLog().length, before, 'same policy: no entry');
  const until = new Date(Date.now() + 3600_000).toISOString();
  save({ writes: 'ask', rules: [{ server: 'fake', tool: 'write', action: 'allow' }], yoloUntil: until });
  save({ writes: 'ask' });
  tamper();
  I.acceptConfig(); // an accepted outside edit is a change too
  assert.deepEqual(policyLog().slice(before), [
    { writes: 'deny → ask', yoloUntil: `none → ${until}`, rulesAdded: ['fake/write: allow'] },
    { yoloUntil: `${until} → none`, rulesRemoved: ['fake/write: allow'] },
    { writes: 'ask → allow' },
  ]);
  save({});
});

test('a signature from before the vault recorded the current one is taken over once', () => {
  I.saveConfig(signedCfg, { force: true });
  V.deleteSecret(V.CONFIG_HEAD_ID);
  assert.equal(I.verifyConfig().state, 'ok');
  I.adoptUnsigned();
  assert.equal(V.readSecrets()[V.CONFIG_HEAD_ID], JSON.parse(fs.readFileSync(CONFIG, 'utf8')).sig);
});

test('a save by another process is seen; backups leave the current signature out', () => {
  I.saveConfig(signedCfg, { force: true });
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `import { saveConfig } from ${JSON.stringify(new URL('../integrity.mjs', import.meta.url).href)};
    saveConfig(${JSON.stringify({ ...signedCfg, policy: { ...signedCfg.policy, writes: 'ask' } })});`], { env: process.env, encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(I.trustedConfig().state, 'ok');
  assert.equal(I.trustedConfig().config.policy.writes, 'ask');
  const backup = V.exportSecrets('backup passphrase');
  I.saveConfig(signedCfg);
  V.importSecrets(backup, 'backup passphrase');
  assert.equal(I.verifyConfig().state, 'ok', 'an older backup does not make the current config look changed');
});

test('a swapped vault and a stripped signature do not pass as a config from before signing', () => {
  I.saveConfig(signedCfg, { force: true });
  const { sig, ...raw } = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  fs.writeFileSync(CONFIG, JSON.stringify({ ...raw, policy: { ...raw.policy, writes: 'allow' } }));
  fs.renameSync(V.SECRETS_PATH, V.SECRETS_PATH + '.away');
  try {
    assert.equal(I.verifyConfig().state, 'tampered');
    assert.equal(I.adoptUnsigned(), 'tampered');
    assert.equal(I.trustedConfig().config, null);
  } finally { fs.renameSync(V.SECRETS_PATH + '.away', V.SECRETS_PATH); }
  assert.equal(I.trustedConfig().config.policy.writes, 'deny');
  I.revertConfig();
});

test('a forged config.trusted.json (edited without the key) is not a fallback', () => {
  I.saveConfig(signedCfg, { force: true });
  const raw = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  fs.writeFileSync(path.join(HOME, 'config.trusted.json'), JSON.stringify({ ...raw, policy: { ...raw.policy, writes: 'allow' } }));
  tamper();
  assert.equal(I.trustedConfig().config, null, 'no validly signed copy to fall back to');
  I.acceptConfig();
});

test('proxy: a running session and a cold start both ignore the outside edit', async () => {
  I.saveConfig(signedCfg, { force: true });
  let s = session();
  await init(s);
  assert.equal(await s.call('read'), 'ran read as signed');
  assert.match(await s.call('write'), /^ERR/, 'policy deny');
  const starts = () => fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8').split('"event":"child-start"').length;
  const before = starts();
  V.setSecret('servers/fake/REF', 'v1');
  I.saveConfig({ ...signedCfg, servers: { fake: { ...signedCfg.servers.fake, env: { ...signedCfg.servers.fake.env, REF: 'vault:servers/fake/REF' } } } });
  await new Promise((r) => setTimeout(r, 2500));
  assert.equal(await s.call('read'), 'ran read as signed');
  assert.equal(starts(), before + 1, 'a changed env restarts the server');
  I.saveConfig({ ...JSON.parse(fs.readFileSync(CONFIG, 'utf8')), logRetentionDays: 9 });
  await new Promise((r) => setTimeout(r, 2500));
  assert.equal(starts(), before + 1, 'saving an unrelated setting does not');
  V.setSecret('servers/fake/REF', 'v2');
  await new Promise((r) => setTimeout(r, 2500));
  await s.call('read');
  assert.equal(starts(), before + 2, 'a changed secret does');
  tamper();
  await new Promise((r) => setTimeout(r, 2500)); // the proxy polls config.json every second
  assert.equal(await s.call('read'), 'ran read as signed', 'child not restarted with the edited env');
  assert.match(await s.call('write'), /^ERR/, 'edited policy not applied');
  await s.close();

  s = session();
  await init(s);
  assert.equal(await s.call('read'), 'ran read as signed', 'cold start uses config.trusted.json');
  await s.close();
  const logged = fs.readFileSync(path.join(HOME, 'logs', `${new Date().toISOString().slice(0, 10)}.jsonl`), 'utf8');
  assert.match(logged, /"event":"config-tampered"/);

  fs.rmSync(path.join(HOME, 'config.trusted.json'));
  s = session();
  await init(s);
  assert.match(await s.call('read'), /^ERR.*changed outside PeterGuard/, 'nothing signed to run: refuses');
  await s.close();
});

test('locked vault never falls back to raw config; unlock restores signed settings; deleted config uses the signed copy', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-integrity-lock-'));
  const cfg = path.join(home, 'config.json');
  const env = { ...process.env, MCP_MANAGER_HOME: home };
  const mod = (f) => JSON.stringify(pathToFileURL(path.join(ROOT, f)).href);
  try {
    const setup = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import fs from 'node:fs';
      import { adoptUnsigned } from ${mod('integrity.mjs')};
      import { protectVault } from ${mod('vault.mjs')};
      fs.writeFileSync(${JSON.stringify(cfg)}, JSON.stringify(${JSON.stringify(signedCfg)}));
      adoptUnsigned();
      protectVault('locked test passphrase');
    `], { env, encoding: 'utf8' });
    assert.equal(setup.status, 0, setup.stderr);
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', `
      import fs from 'node:fs';
      import * as I from ${mod('integrity.mjs')};
      import { unlockVault } from ${mod('vault.mjs')};
      const before = I.trustedConfig();
      const verify = I.verifyConfig().state;
      unlockVault('locked test passphrase');
      const after = I.trustedConfig();
      fs.rmSync(${JSON.stringify(cfg)});
      const deleted = I.verifyConfig().state;
      const fallback = I.trustedConfig();
      process.stdout.write(JSON.stringify({
        before, verify, afterState: after.state, afterPolicy: after.config?.policy.writes,
        deleted, fallbackState: fallback.state, fallbackPolicy: fallback.config?.policy.writes,
      }));
    `], { env, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const out = JSON.parse(r.stdout);
    assert.deepEqual(out.before, { state: 'locked', config: null }, 'locked vault exposes no config');
    assert.equal(out.verify, 'locked');
    assert.equal(out.afterState, 'ok');
    assert.equal(out.afterPolicy, 'deny', 'signed settings are used again after unlock');
    assert.equal(out.deleted, 'tampered', 'deleted config with a signed copy is not treated as fresh');
    assert.equal(out.fallbackState, 'tampered');
    assert.equal(out.fallbackPolicy, 'deny', 'signed copy is the fallback');
  } finally {
    dropKeys(home);
    fs.rmSync(home, { recursive: true, force: true });
  }
});
