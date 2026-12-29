// The way back from masked tokens, kept only while mask.reveal is on: DATA_DIR/tokens/<day>.jsonl, each line a batch of
// [token, value] pairs sealed like the log lines. Read for what the owner sees, never for anything an agent gets.
import fs from 'node:fs';
import path from 'node:path';
import { DATA_DIR, DIR_MODE, FILE_MODE } from './lib.mjs';
import { logDay, openLine, sealLine } from './logs.mjs';
import { appendUserFile } from './user-files.mjs';

export const TOKEN_DIR = path.join(DATA_DIR, 'tokens');
const SEEN_MAX = 100_000;
const RETRIES = 3;
const seen = new Set(); // tokens this process already saved today
let seenDay = '';
let pending = [];

/** Forget what was saved: the files may be gone (setting switched off and on again). */
export const resetSeenTokens = () => seen.clear();

/** Queue one pair; a batch is written once the current masking pass is done. */
export function rememberToken(token, value) {
  const day = logDay();
  if (day !== seenDay || seen.size >= SEEN_MAX) { seen.clear(); seenDay = day; }
  if (seen.has(token)) return;
  seen.add(token);
  if (pending.push([token, value]) === 1) queueMicrotask(flushTokens);
}

function flushTokens() {
  const batch = pending;
  pending = [];
  save(batch, 0);
}

function save(batch, attempt) {
  const day = logDay();
  try { appendUserFile(path.join(TOKEN_DIR, `${day}.jsonl`), sealLine(JSON.stringify(batch), day) + '\n', { mode: FILE_MODE, dirMode: DIR_MODE }); }
  catch (e) {
    // The OS credential store can miss an existing key for a moment while other processes use it.
    if (attempt < RETRIES) return void setTimeout(save, 1000 * (attempt + 1), batch, attempt + 1).unref();
    // Masking goes on; only the way back for these values is missing.
    for (const [token] of batch) seen.delete(token);
    process.stderr.write(`[reveal] tokens not saved: ${e.message}\n`);
  }
}

/** Map of token (lower case) -> value, from every kept day. */
export function readTokens() {
  const out = new Map();
  let files;
  try { files = fs.readdirSync(TOKEN_DIR); } catch { return out; }
  for (const f of files.sort()) {
    const day = f.slice(0, -6);
    for (const line of fs.readFileSync(path.join(TOKEN_DIR, f), 'utf8').split('\n')) {
      const text = line && openLine(line, day);
      if (!text) continue;
      try { for (const [token, value] of JSON.parse(text)) out.set(token.toLowerCase(), value); } catch {}
    }
  }
  return out;
}

export const forgetTokens = () => fs.rmSync(TOKEN_DIR, { recursive: true, force: true });
