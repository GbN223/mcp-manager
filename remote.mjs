#!/usr/bin/env node
// Stdio <-> Streamable HTTP bridge for a remote MCP server (config: { url, headers?, oauth? }).
// The proxy runs it as the server's child, so logging, masking and the call guard apply unchanged.
// Header values may be vault references; OAuth tokens come from the vault and are refreshed there.
import readline from 'node:readline';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js';
import { TAMPERED_MESSAGE, trustedConfig } from './integrity.mjs';
import { checkRemoteUrl, VaultOAuthProvider } from './oauth.mjs';
import { resolveEnv, setVaultActor } from './vault.mjs';

const NAME = process.argv[2];
setVaultActor(`remote:${NAME}`);
// Never the url/headers of a config edited outside MCP Manager: that could send credentials elsewhere.
const cfg = trustedConfig().config;
if (!cfg) {
  process.stderr.write(`[remote] ${TAMPERED_MESSAGE}\n`);
  process.exit(2);
}
const s = cfg.servers[NAME];
if (!s?.url) {
  process.stderr.write(`[remote] server "${NAME}" has no url in the MCP Manager config\n`);
  process.exit(2);
}
const send = (m) => process.stdout.write(JSON.stringify(m) + '\n');
const transport = new StreamableHTTPClientTransport(checkRemoteUrl(s.url), {
  requestInit: { headers: resolveEnv(s.headers || {}) },
  authProvider: s.oauth ? new VaultOAuthProvider(NAME, s, { port: cfg.dashboardPort }) : undefined,
});
const initIds = new Set();
transport.onmessage = (m) => {
  // The protocol version header must follow the version the server agreed to.
  if (initIds.has(m.id) && m.result?.protocolVersion) { initIds.delete(m.id); transport.setProtocolVersion(m.result.protocolVersion); }
  send(m);
};
transport.onerror = (e) => process.stderr.write(`[remote] ${NAME}: ${e.message}\n`);
await transport.start();

const failure = (e) => (e instanceof UnauthorizedError || /not signed in/.test(e.message)
  ? `Not signed in to remote MCP server "${NAME}" (or the sign-in expired). Ask the user to click "Sign in" for it in MCP Manager → MCP servers.`
  : `Remote MCP server "${NAME}" (${s.url}): ${e.message}`);

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.method === 'initialize') initIds.add(msg.id);
  transport.send(msg).catch((e) => {
    if (msg.id !== undefined && msg.method) send({ jsonrpc: '2.0', id: msg.id, error: { code: -32001, message: failure(e) } });
    else process.stderr.write(`[remote] ${NAME}: ${e.message}\n`);
  });
}).on('close', async () => {
  await transport.close().catch(() => {});
  process.exit(0);
});
