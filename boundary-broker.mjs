// Boundary Mode broker: runs elevated (High integrity), accepts agent-facing thin proxies over a named
// pipe, and spawns one elevated proxy worker per session. Data/guard/approval files and popup windows
// belong to this elevated token, so a medium-integrity process of the same Windows user cannot read,
// modify, self-approve or automate them.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { boundaryHome, PIPE_NAME, ROOT } from './boundary-meta.mjs';

const MAX_SESSIONS = 64;
const UNSAFE = new Set(['__proto__', 'constructor', 'prototype']);
const validServer = (s) => typeof s === 'string' && s.length > 0 && s.length <= 120 && !UNSAFE.has(s) && !/[\\/\0\r\n]/.test(s) && s !== '.' && s !== '..';

export function startBroker({ home = process.env.MCP_MANAGER_HOME || boundaryHome, pipe = PIPE_NAME } = {}) {
  const dataHome = path.resolve(home);
  const logFile = path.join(dataHome, 'boundary-broker.log');
  const log = (event, extra = {}) => {
    try {
      fs.mkdirSync(dataHome, { recursive: true, mode: 0o700 });
      fs.appendFileSync(logFile, JSON.stringify({ ts: new Date().toISOString(), event, ...extra }) + '\n', { mode: 0o600 });
    } catch {}
  };
  let active = 0;
  const killTree = (c) => {
    if (!c || c.exitCode !== null) return;
    try {
      if (process.platform === 'win32' && c.pid) spawn('taskkill', ['/PID', String(c.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      else c.kill();
    } catch {}
  };
  const proxyPath = path.join(ROOT, 'proxy.mjs');

  const server = net.createServer((socket) => {
    let buf = '';
    let opened = false;
    let worker = null;
    let closed = false;
    const closeSession = () => {
      if (closed) return;
      closed = true;
      if (worker) { killTree(worker); active = Math.max(0, active - 1); }
    };
    const fail = (reason) => {
      try { socket.write(JSON.stringify({ jsonrpc: '2.0', error: { code: -32000, message: reason } }) + '\n'); } catch {}
      try { socket.destroy(); } catch {}
      closeSession();
    };
    const openWorker = (serverName, clientElevated) => {
      opened = true;
      if (active >= MAX_SESSIONS) return fail('Boundary Mode: too many active proxy sessions');
      const env = { ...process.env, MCP_MANAGER_HOME: dataHome, MCPM_BOUNDARY: '1', MCP_MANAGER_BOUNDARY_WORKER: '1' };
      delete env.MCP_MANAGER_NO_NATIVE_APPROVAL; // boundary popups are native windows from the elevated worker
      delete env.MCPM_BOUNDARY_ELEVATED;
      let child;
      try {
        child = spawn(process.execPath, [proxyPath, serverName], { env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
      } catch (e) { return fail(`Boundary Mode: could not start proxy worker (${e.message})`); }
      worker = child;
      active++;
      log('session-open', { server: serverName, pid: child.pid, active, ...(clientElevated ? { clientElevated: true } : {}) });
      readline.createInterface({ input: child.stdout }).on('line', (line) => {
        if (!socket.destroyed) { try { socket.write(line + '\n'); } catch {} }
      });
      readline.createInterface({ input: child.stderr }).on('line', (line) => { if (line.trim()) log('worker-stderr', { server: serverName, line: line.slice(0, 1000) }); });
      child.on('error', (e) => fail(`Boundary Mode: proxy worker failed (${e.message})`));
      child.on('exit', (code, signal) => {
        log('session-exit', { server: serverName, pid: child.pid, code, signal });
        if (!closed) {
          closed = true;
          active = Math.max(0, active - 1);
          try { socket.end(); } catch {}
        }
      });
      child.stdin.on('error', () => {});
    };

    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
      buf += chunk;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, '');
        buf = buf.slice(i + 1);
        if (!opened) {
          let msg;
          try { msg = JSON.parse(line); } catch { return fail('Boundary Mode: bad handshake'); }
          if (msg?.op === 'ping') {
            try { socket.end(JSON.stringify({ ok: true, boundary: true }) + '\n'); } catch {}
            return;
          }
          if (msg?.mcpManager !== 'boundary' || msg.v !== 1 || !validServer(msg.server)) return fail('Boundary Mode: bad handshake');
          openWorker(msg.server, msg.elevated === true);
          if (closed) return;
          continue;
        }
        if (worker && !worker.stdin.destroyed) {
          try { worker.stdin.write(line + '\n'); } catch {}
        }
      }
      if (buf.length > 16 * 1024 * 1024) fail('Boundary Mode: message too large');
    });
    socket.on('close', closeSession);
    socket.on('error', closeSession);
  });

  return new Promise((resolve, reject) => {
    server.once('error', (e) => {
      if (e.code === 'EADDRINUSE') reject(new Error(`Boundary Mode: another broker is already listening on ${pipe}`));
      else reject(e);
    });
    server.listen(pipe, () => {
      try {
        fs.mkdirSync(dataHome, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(dataHome, 'broker.pid'), String(process.pid), { mode: 0o600 });
      } catch {}
      log('broker-start', { pid: process.pid, pipe });
      const cleanup = () => {
        try {
          const pf = path.join(dataHome, 'broker.pid');
          if (fs.existsSync(pf) && fs.readFileSync(pf, 'utf8').trim() === String(process.pid)) fs.rmSync(pf, { force: true });
          fs.appendFileSync(logFile, JSON.stringify({ ts: new Date().toISOString(), event: 'broker-stop', pid: process.pid }) + '\n');
        } catch {}
      };
      process.on('exit', cleanup);
      for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) process.on(sig, () => process.exit(0));
      resolve(server);
    });
  });
}
