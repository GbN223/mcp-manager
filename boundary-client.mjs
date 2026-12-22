// Thin proxy side of Boundary Mode: when the public pointer says Boundary Mode is active,
// proxy.mjs stops touching data/secrets and simply bridges stdio JSON-RPC to the elevated broker.
import net from 'node:net';
import readline from 'node:readline';
import { DEPLOYED, PIPE_NAME, boundaryEnabled, readBoundaryPointer, tokenElevated } from './boundary-meta.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function connect(pipe, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    let lastErr = null;
    const attempt = () => {
      const sock = net.connect(pipe);
      let settled = false;
      sock.once('connect', () => { if (!settled) { settled = true; resolve(sock); } });
      sock.once('error', (err) => {
        if (settled) return;
        settled = true;
        lastErr = err;
        sock.destroy();
        if (Date.now() >= deadline) reject(lastErr);
        else setTimeout(attempt, 100);
      });
    };
    attempt();
  });
}

/**
 * Returns false when this is a normal (non-boundary) proxy launch or the elevated broker's own worker.
 * When Boundary Mode is active it connects to the broker and stays until stdin/pipe closes, then resolves true.
 * Throws if Boundary Mode is on but the broker is unreachable (fail closed, never fall back to local data).
 */
export async function maybeBridge(name) {
  if (DEPLOYED || !boundaryEnabled()) return false; // DEPLOYED: the broker's own worker
  // Holds the pipe key. The agent may delete or change it: then the broker refuses the session.
  const pointer = readBoundaryPointer();
  let sock;
  try {
    sock = await connect(PIPE_NAME, 8000);
  } catch (e) {
    throw new Error(`Boundary Mode: broker is not running on ${PIPE_NAME} (${e?.code || e?.message || e}). Open PeterGuard (node dashboard.mjs open) or start the "${'PeterGuard Boundary'}" scheduled task; the call was not run.`);
  }
  const done = new Promise((resolve) => {
    let finished = false;
    const finish = () => { if (!finished) { finished = true; resolve(true); } };
    sock.on('close', finish);
    sock.on('error', (e) => { process.stderr.write(`[proxy] boundary pipe error: ${e.message}\n`); finish(); });
    sock.on('end', finish);
  });
  // elevated: the agent itself runs at High integrity, which voids the boundary; the broker logs it for doctor.
  sock.write(JSON.stringify({ mcpManager: 'boundary', v: 1, server: name, key: pointer?.key, elevated: tokenElevated() }) + '\n');
  const stdin = readline.createInterface({ input: process.stdin });
  stdin.on('line', (line) => { try { sock.write(line + '\n'); } catch {} });
  stdin.on('close', () => { try { sock.end(); } catch {} });
  const out = readline.createInterface({ input: sock });
  out.on('line', (line) => process.stdout.write(line + '\n'));
  return done;
}

export { sleep };
