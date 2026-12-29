// omp extension: the reply on screen shows real names and values instead of aliases and masked tokens. Display only:
// the session, the model context and /export keep what the model wrote. The vault is read by a child
// (reveal.mjs --serve), since omp's extension loader cannot resolve packages.
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { REVEALABLE, revealText } from './reveal-words.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), 'reveal.mjs');

export default function ompReveal(pi) {
  const known = new Map(); // word (lower case) -> value, or null when PeterGuard has none
  const asked = new Set();
  const waiting = new Set(); // timestamps of replies drawn with words still being looked up
  let child, ui;

  function start() {
    const proc = spawn('node', [CLI, '--serve'], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
    readline.createInterface({ input: proc.stdout }).on('line', (line) => {
      for (const [word, value] of Object.entries(JSON.parse(line))) known.set(word, value);
      for (const timestamp of waiting) ui?.rerenderMessage(timestamp);
      waiting.clear();
    });
    const gone = () => { if (child === proc) { child = undefined; asked.clear(); } };
    proc.on('error', gone).on('exit', gone);
    proc.stdin.on('error', gone);
    for (const handle of [proc, proc.stdin, proc.stdout]) handle.unref?.(); // never keeps omp open
    child = proc;
  }

  pi.on('session_start', (_event, ctx) => { if (ctx.hasUI && ctx.agent?.kind !== 'sub') ui = ctx.ui; });
  pi.on('session_shutdown', () => { child?.kill(); child = undefined; });
  pi.registerAssistantTextRenderer(({ message, text }) => {
    const missing = [];
    for (const [match] of text.matchAll(REVEALABLE)) {
      const word = match.toLowerCase();
      if (known.has(word)) continue;
      waiting.add(message.timestamp);
      if (!asked.has(word)) { asked.add(word); missing.push(word); }
    }
    if (missing.length) {
      if (!child) start();
      child.stdin.write(JSON.stringify(missing) + '\n');
    }
    return revealText(text, (word) => known.get(word));
  });
}
