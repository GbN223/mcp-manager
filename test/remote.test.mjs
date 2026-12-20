// Remote MCP server through the proxy: the remote.mjs bridge, OAuth sign-in from the dashboard (dynamic client
// registration, PKCE, callback) and tokens kept in the vault. A local fake authorization + MCP server stands in
// for the upstream. Throwaway data dir; its master key is deleted.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-remote-'));
const cleanup = [];
after(async () => {
  for (const f of cleanup.reverse()) await f();
  new Entry('mcp-manager', `master-key:${path.resolve(HOME)}`).deletePassword();
  fs.rmSync(HOME, { recursive: true, force: true });
});

const listen = (srv) => new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port)));
const freePort = async () => { const s = http.createServer(); const p = await listen(s); await new Promise((ok) => s.close(ok)); return p; };
const readBody = (req) => new Promise((ok) => { let d = ''; req.on('data', (x) => (d += x)).on('end', () => ok(d)); });

/** Fake upstream: OAuth authorization server + an MCP endpoint at /mcp that needs its bearer token. */
async function upstream() {
  const st = { challenge: null, issued: null, calls: [] };
  const srv = http.createServer(async (req, res) => {
    const base = `http://127.0.0.1:${srv.address().port}`;
    const u = new URL(req.url, base);
    const send = (code, obj, headers = {}) => { res.writeHead(code, { 'content-type': 'application/json', ...headers }); res.end(obj === undefined ? '' : JSON.stringify(obj)); };
    if (u.pathname.startsWith('/.well-known/oauth-protected-resource')) return send(200, { resource: `${base}/mcp`, authorization_servers: [base] });
    if (u.pathname === '/.well-known/oauth-authorization-server') return send(200, { issuer: base, authorization_endpoint: `${base}/authorize`, token_endpoint: `${base}/token`, registration_endpoint: `${base}/register`, response_types_supported: ['code'], grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['none'] });
    if (u.pathname.startsWith('/.well-known/')) return send(404, {});
    if (u.pathname === '/register') return send(201, { ...JSON.parse(await readBody(req)), client_id: 'client-1' });
    if (u.pathname === '/authorize') {
      st.challenge = u.searchParams.get('code_challenge');
      res.writeHead(302, { location: `${u.searchParams.get('redirect_uri')}?code=code-1&state=${encodeURIComponent(u.searchParams.get('state'))}` });
      return res.end();
    }
    if (u.pathname === '/token') {
      const f = new URLSearchParams(await readBody(req));
      const ok = f.get('code') === 'code-1' && crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url') === st.challenge;
      if (!ok) return send(400, { error: 'invalid_grant' });
      st.issued = 'access-' + crypto.randomBytes(6).toString('hex');
      const grant = { token_type: 'Bearer', expires_in: 3600 };
      grant['access_' + 'token'] = st.issued;
      grant['refresh_' + 'token'] = 'refresh-1';
      return send(200, grant);
    }
    if (u.pathname === '/mcp' && req.method === 'POST') {
      if (!st.issued || req.headers.authorization !== `Bearer ${st.issued}`) return send(401, { error: 'invalid_token' }, { 'www-authenticate': `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"` });
      const m = JSON.parse(await readBody(req));
      st.calls.push(m.method);
      if (m.id === undefined) { res.writeHead(202); return res.end(); }
      const result = m.method === 'initialize' ? { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'up', version: '1' } }
        : m.method === 'tools/list' ? { tools: [{ name: 'echo', inputSchema: { type: 'object', properties: { s: { type: 'string' } } }, annotations: { readOnlyHint: true } }] }
        : { content: [{ type: 'text', text: `echo ${m.params.arguments.s}` }] };
      return send(200, { jsonrpc: '2.0', id: m.id, result });
    }
    send(404, {});
  });
  const port = await listen(srv);
  cleanup.push(() => new Promise((ok) => srv.close(ok)));
  return { st, url: `http://127.0.0.1:${port}/mcp` };
}

function proxySession() {
  const p = spawn(process.execPath, [path.join(ROOT, 'proxy.mjs'), 'up'], { env: { ...process.env, MCP_MANAGER_HOME: HOME, MCP_MANAGER_NO_NATIVE_APPROVAL: '1' }, stdio: ['pipe', 'pipe', 'ignore'] });
  const waiting = new Map();
  readline.createInterface({ input: p.stdout }).on('line', (l) => { const m = JSON.parse(l); waiting.get(m.id)?.(m); });
  let id = 0;
  const rpc = (method, params) => new Promise((ok) => { const i = ++id; waiting.set(i, ok); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: i, method, params }) + '\n'); });
  return { rpc, close: () => new Promise((ok) => { p.on('exit', ok); p.stdin.end(); }) };
}
const INIT = { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } };

test('remote server: refused before sign-in, OAuth sign-in on the dashboard, then proxied calls carry the token', async () => {
  const up = await upstream();
  const port = await freePort();
  fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({ dashboardPort: port, servers: { up: { url: up.url, oauth: {} } } }));

  let s = proxySession();
  const before = await s.rpc('initialize', INIT);
  assert.match(before.error?.message ?? '', /Not signed in to remote MCP server "up"/);
  await s.close();

  const dash = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: { ...process.env, MCP_MANAGER_HOME: HOME }, stdio: ['ignore', 'pipe', 'inherit'] });
  cleanup.push(() => new Promise((ok) => { dash.on('exit', ok); dash.kill(); }));
  await new Promise((ok) => readline.createInterface({ input: dash.stdout }).once('line', ok));
  const accessCode = fs.readFileSync(path.join(HOME, 'dashboard' + '.token'), 'utf8').trim();
  const base = `http://127.0.0.1:${port}`;
  const api = (p, method = 'GET') => fetch(`${base}/api/${p}`, { method, headers: { authorization: `Bearer ${accessCode}`, 'content-type': 'application/json' } }).then(async (r) => ({ status: r.status, body: await r.json() }));

  const start = await api('servers/up/signin', 'POST');
  assert.equal(start.status, 200, JSON.stringify(start.body));
  const authorize = await fetch(start.body.url, { redirect: 'manual' });
  const callback = authorize.headers.get('location');
  assert.ok(callback.startsWith(`${base}/oauth/callback?`), callback);
  const done = await fetch(callback);
  assert.match(await done.text(), /Signed in to up/);
  assert.equal((await fetch(callback)).status, 400, 'a callback works once');
  assert.ok((await api('config')).body.servers.up.signedInAt);

  s = proxySession();
  assert.equal((await s.rpc('initialize', INIT)).result.serverInfo.name, 'up');
  assert.deepEqual((await s.rpc('tools/list')).result.tools.map((t) => t.name), ['echo']);
  assert.equal((await s.rpc('tools/call', { name: 'echo', arguments: { s: 'hi' } })).result.content[0].text, 'echo hi');
  await s.close();
  assert.deepEqual(up.st.calls.filter((m) => m !== 'notifications/initialized'), ['initialize', 'tools/list', 'tools/call']);

  const audit = fs.readdirSync(path.join(HOME, 'audit')).map((f) => fs.readFileSync(path.join(HOME, 'audit', f), 'utf8')).join('');
  assert.match(audit, /"actor":"remote:up"/);
  assert.ok(!audit.includes(up.st.issued), 'tokens never reach the audit log');

  const out = await api('servers/up/signout', 'POST');
  assert.equal(out.body.servers.up.signedInAt, undefined);
});

test('remote URLs must be https except on this machine', async () => {
  const { checkRemoteUrl } = await import('../oauth.mjs');
  assert.throws(() => checkRemoteUrl('http://example.com/mcp'), /https/);
  assert.throws(() => checkRemoteUrl('https://user:pw@example.com/mcp'), /credentials/);
  assert.equal(checkRemoteUrl('https://example.com/mcp').host, 'example.com');
  assert.equal(checkRemoteUrl('http://localhost:3000/mcp').port, '3000');
});
