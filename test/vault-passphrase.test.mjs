// Passphrase vault: protect, locked by default, a shared unlock that ends with its holder, passphrase change,
// the audit trail, and the proxy refusing to start servers while locked. Throwaway data dirs; every
// credential-store entry created here (master and session keys) is deleted.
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
  const h = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-pass-'));
  homes.push(h);
  return h;
};
const entry = (home, kind) => new Entry('mcp-manager', `${kind}:${path.resolve(home)}`);
after(() => {
  for (const h of homes) {
    for (const k of ['master-key', 'session-key']) entry(h, k).deletePassword();
    fs.rmSync(h, { recursive: true, force: true });
  }
});

const url = JSON.stringify(pathToFileURL(path.join(ROOT, 'vault.mjs')).href);
const prelude = `import * as v from ${url}; v.setVaultActor('test'); const out = {}; const t = (k, f) => { try { out[k] = f(); } catch (e) { out[k] = 'ERR ' + e.message; } };`;
const vaultDo = (home, body) => {
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', `${prelude} ${body}; process.stdout.write(JSON.stringify(out));`], { env: { ...process.env, MCP_MANAGER_HOME: home }, encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};
/** A process that unlocks with a shared session and stays alive until killed (like the dashboard). */
const holder = (home, phrase, hours = 1) => new Promise((ok, fail) => {
  const p = spawn(process.execPath, ['--input-type=module', '-e', `${prelude} v.unlockVault(${JSON.stringify(phrase)}, { share: true, hours: ${hours} }); console.log('ready'); setInterval(() => {}, 1000);`], { env: { ...process.env, MCP_MANAGER_HOME: home }, stdio: ['ignore', 'pipe', 'inherit'] });
  p.on('error', fail);
  p.on('exit', (code) => fail(new Error(`holder exited (${code}) before unlocking`)));
  readline.createInterface({ input: p.stdout }).once('line', () => ok(p));
});
const kill = (p) => new Promise((ok) => {
  if (p.exitCode !== null || p.signalCode !== null) return ok();
  p.on('exit', ok);
  p.kill();
});

test('protect: locked for every other process; the OS master key is gone; values survive', () => {
  const home = newHome();
  const out = vaultDo(home, `v.setSecret('servers/a/PASS', 'pw-1');
    t('short', () => v.protectVault('short'));
    t('protect', () => v.protectVault('correct horse battery'));
    t('here', () => v.readSecrets(['servers/a/PASS'])['servers/a/PASS']);
    t('again', () => v.protectVault('another passphrase'))`);
  assert.match(out.short, /at least 8/);
  assert.equal(out.here, 'pw-1');
  assert.match(out.again, /already uses a passphrase/);
  assert.equal(entry(home, 'master-key').getPassword(), null);
  const blob = JSON.parse(fs.readFileSync(path.join(home, 'secrets.enc'), 'utf8'));
  assert.deepEqual([blob.v, blob.key, blob.kdf.name], [2, 'passphrase', 'PBKDF2']);
  const other = vaultDo(home, `t('status', () => v.vaultStatus()); t('env', () => v.resolveEnv({ P: 'vault:servers/a/PASS' })); t('write', () => v.setSecret('x', 'y'))`);
  assert.deepEqual(other.status, { mode: 'passphrase', locked: true, until: null, holder: null });
  assert.match(other.env, /vault is locked/);
  assert.match(other.write, /vault is locked/);
  const wrong = vaultDo(home, `t('u', () => v.unlockVault('wrong passphrase'))`);
  assert.match(wrong.u, /wrong passphrase/);
  const cli = vaultDo(home, `v.unlockVault('correct horse battery'); t('env', () => v.resolveEnv({ P: 'vault:servers/a/PASS' }))`);
  assert.deepEqual(cli.env, { P: 'pw-1' });
});

test('a shared unlock serves other processes until its holder exits; passphrase change', async () => {
  const home = newHome();
  vaultDo(home, `v.setSecret('k', 'v1'); v.protectVault('first passphrase')`);
  const h = await holder(home, 'first passphrase');
  try {
    const out = vaultDo(home, `t('status', () => v.vaultStatus().locked); t('read', () => v.readSecrets(['k']).k); t('set', () => v.setSecret('k2', 'v2'))`);
    assert.deepEqual([out.status, out.read, out.set], [false, 'v1', undefined]);
    const ch = vaultDo(home, `t('bad', () => v.changePassphrase('nope', 'second passphrase')); t('ok', () => v.changePassphrase('first passphrase', 'second passphrase'))`);
    assert.match(ch.bad, /wrong passphrase/);
    // Another process changed the passphrase: the holder's session (old key) is ended.
    assert.equal(vaultDo(home, `t('l', () => v.vaultStatus().locked)`).l, true);
    assert.deepEqual(vaultDo(home, `v.unlockVault('second passphrase'); t('all', () => v.readSecrets())`).all, { k: 'v1', k2: 'v2' });
  } finally { await kill(h); }
  const h2 = await holder(home, 'second passphrase');
  assert.equal(vaultDo(home, `t('l', () => v.vaultStatus().locked)`).l, false);
  await kill(h2);
  assert.equal(vaultDo(home, `t('l', () => v.vaultStatus().locked)`).l, true, 'holder gone: locked');
  assert.equal(entry(home, 'session-key').getPassword(), null, 'stale session removed');
});

test('an expired session locks', async () => {
  const home = newHome();
  vaultDo(home, `v.protectVault('some passphrase')`);
  const h = await holder(home, 'some passphrase', 0.0003); // ~1 s
  try {
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(vaultDo(home, `t('l', () => v.vaultStatus().locked)`).l, true);
  } finally { await kill(h); }
});

test('audit: reads name the ids and the actor; failures are recorded; values never appear', () => {
  const home = newHome();
  vaultDo(home, `v.setSecret('servers/s/TOKEN', 'tok-secret-value'); t('e', () => v.resolveEnv({ T: 'vault:servers/s/TOKEN' })); v.protectVault('audit passphrase')`);
  vaultDo(home, `t('e', () => v.resolveEnv({ T: 'vault:servers/s/TOKEN' })); t('u', () => v.unlockVault('bad passphrase'))`);
  const recs = vaultDo(home, `t('a', () => v.readAudit())`).a.reverse();
  const ops = recs.map((r) => `${r.op}:${r.ok === false ? 'fail' : 'ok'}`);
  assert.deepEqual(ops, ['write:ok', 'read:ok', 'protect:ok', 'read:fail', 'unlock:fail']);
  assert.deepEqual(recs[1].ids, ['servers/s/TOKEN']);
  assert.equal(recs[1].actor, 'test');
  assert.match(recs[3].error, /locked/);
  const raw = fs.readdirSync(path.join(home, 'audit')).map((f) => fs.readFileSync(path.join(home, 'audit', f), 'utf8')).join('');
  assert.ok(!raw.includes('tok-secret-value'));
});

test('proxy: no server starts while the vault is locked, then works once unlocked', async () => {
  const home = newHome();
  const server = path.join(home, 'srv.mjs');
  fs.writeFileSync(server, `import readline from 'node:readline';
readline.createInterface({ input: process.stdin }).on('line', (l) => { const m = JSON.parse(l); if (m.id !== undefined) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { ok: m.method } }) + '\\n'); });`);
  fs.writeFileSync(path.join(home, 'config.json'), JSON.stringify({ servers: { plain: { command: process.execPath, args: [server] } } }));
  vaultDo(home, `v.protectVault('proxy passphrase')`);
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'plain'], { env: { ...process.env, MCP_MANAGER_HOME: home, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'ignore'] });
  const replies = [];
  const waiters = [];
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); if (m.id !== undefined) (waiters.shift() ?? ((x) => replies.push(x)))(m); });
  const rpc = (id, method) => new Promise((ok) => { waiters.push(ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method }) + '\n'); });
  const locked = await rpc(1, 'ping');
  assert.match(locked.error.message, /vault is locked/);
  const h = await holder(home, 'proxy passphrase');
  try {
    assert.deepEqual((await rpc(2, 'ping')).result, { ok: 'ping' });
  } finally { await kill(h); }
  await new Promise((ok) => { p.on('exit', ok); p.stdin.end(); });
});
