#!/usr/bin/env node
// Turns what an agent wrote back into real names and values, for the owner's screen only: the agent's context and
// transcript keep the aliases. `--claude-hook`: Claude Code MessageDisplay hook. `--serve`: a JSON list of words
// per line in, {word: value} out (omp-reveal.mjs). `--stop-hook codex|antigravity`: keep the reply for the
// dashboard, which decodes it (replies.mjs).
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './lib.mjs';
import { decodeMask, renamerFor } from './rename.mjs';
import { saveReply } from './replies.mjs';
import { REVEALABLE, revealText } from './reveal-words.mjs';
import { readTokens } from './token-store.mjs';
import { setVaultActor } from './vault.mjs';

/** Map of alias or token (lower case) -> real name or value. */
export function revealMap(mask = loadConfig().mask) {
  const map = readTokens();
  for (const [real, alias] of renamerFor(decodeMask(mask))?.names ?? []) map.set(alias.toLowerCase(), real);
  return map;
}

function serve() {
  let map;
  readline.createInterface({ input: process.stdin }).on('line', (line) => {
    let words;
    try { words = JSON.parse(line); } catch { return; }
    // Unknown words may have been masked since the last read.
    if (!map || words.some((w) => !map.has(w))) {
      try { map = revealMap(); } catch (e) { process.stderr.write(`[reveal] ${e.message}\n`); map ??= new Map(); }
    }
    process.stdout.write(JSON.stringify(Object.fromEntries(words.map((w) => [w, map.get(w) ?? null]))) + '\n');
  });
}

function onEvent(handle) {
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => { raw += d; });
  process.stdin.on('end', () => handle(JSON.parse(raw)));
}

/** Never keeps the agent going, whatever happens: Antigravity wants a decision, Codex any JSON. */
function stopHook(agent) {
  onEvent((event) => {
    try { saveReply(agent, event); }
    catch (e) { process.stderr.write(`[reveal] reply not saved: ${e.message}\n`); }
    process.stdout.write(agent === 'antigravity' ? '{"decision":""}' : '{}');
  });
}

function claudeHook() {
  onEvent(({ delta }) => {
    // Most batches have nothing to decode: they must not cost a vault read.
    if (typeof delta !== 'string' || delta.search(REVEALABLE) < 0) return;
    const map = revealMap();
    const shown = revealText(delta, (w) => map.get(w));
    if (shown !== delta) process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'MessageDisplay', displayContent: shown } }));
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  setVaultActor('reveal');
  if (process.argv[2] === '--serve') serve();
  else if (process.argv[2] === '--claude-hook') claudeHook();
  else if (process.argv[2] === '--stop-hook') stopHook(process.argv[3]);
  else { process.stderr.write('usage: reveal.mjs --serve | --claude-hook | --stop-hook <agent>\n'); process.exitCode = 1; }
}
