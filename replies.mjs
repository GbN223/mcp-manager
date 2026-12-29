// Final replies of agents that cannot redraw them (Antigravity, Codex): their Stop hook saves the reply here as the model
// wrote it, aliases and tokens included, and the dashboard decodes it when the owner looks.
// DATA_DIR/replies/<day>.jsonl, one reply per line.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DATA_DIR, DIR_MODE, FILE_MODE } from './lib.mjs';
import { REVEALABLE } from './reveal-words.mjs';
import { appendUserFile } from './user-files.mjs';

export const REPLY_DIR = path.join(DATA_DIR, 'replies');
const TRANSCRIPT_TAIL = 2 * 1024 * 1024;
const REPLY_MAX = 200_000;

/** The last `max` bytes of `file` as whole lines. */
function tailLines(file, max) {
  const size = fs.statSync(file).size;
  const start = Math.max(0, size - max);
  const buf = Buffer.alloc(size - start);
  const fd = fs.openSync(file, 'r');
  try { fs.readSync(fd, buf, 0, buf.length, start); } finally { fs.closeSync(fd); }
  const lines = buf.toString('utf8').split('\n');
  return (start ? lines.slice(1) : lines).filter(Boolean);
}

/** What the model said since the user's last message, from an Antigravity transcript. */
function antigravityReply(transcript) {
  const named = transcript.replace(/^~(?=[\\/])/, os.homedir());
  const full = named.replace(/transcript\.jsonl$/, 'transcript_full.jsonl'); // the short one may cut long replies
  const lines = tailLines(fs.existsSync(full) ? full : named, TRANSCRIPT_TAIL);
  const said = [];
  for (let i = lines.length - 1; i >= 0; i--) {
    let step;
    try { step = JSON.parse(lines[i]); } catch { continue; }
    if (step.type === 'USER_INPUT') break;
    if (step.type === 'PLANNER_RESPONSE' && typeof step.content === 'string') said.unshift(step.content);
  }
  return said.join('\n\n');
}

/** { session, text } of the reply that `agent`'s Stop event ends, or null. */
function replyOf(agent, event) {
  if (agent === 'codex') return { session: event.session_id, text: event.last_assistant_message };
  if (agent === 'antigravity') return event.transcriptPath ? { session: event.conversationId, text: antigravityReply(event.transcriptPath) } : null;
  return null;
}

const dayFiles = () => { try { return fs.readdirSync(REPLY_DIR).filter((f) => f.endsWith('.jsonl')).sort().reverse(); } catch { return []; } };

/** Keep the reply when there is something to decode in it. */
export function saveReply(agent, event, now = new Date()) {
  const reply = replyOf(agent, event);
  if (typeof reply?.text !== 'string' || reply.text.search(REVEALABLE) < 0) return;
  const record = { ts: now.toISOString(), agent, session: reply.session, text: reply.text.slice(0, REPLY_MAX) };
  // Stop can fire again for the same reply (background work, another hook keeping the agent going).
  const [last] = readReplies(1);
  if (last?.agent === agent && last.session === record.session && last.text === record.text) return;
  appendUserFile(path.join(REPLY_DIR, `${record.ts.slice(0, 10)}.jsonl`), JSON.stringify(record) + '\n', { mode: FILE_MODE, dirMode: DIR_MODE });
}

/** The newest `limit` replies, newest first, as saved. */
export function readReplies(limit = 50) {
  const out = [];
  for (const f of dayFiles()) {
    const lines = fs.readFileSync(path.join(REPLY_DIR, f), 'utf8').split('\n').filter(Boolean);
    for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) { try { out.push(JSON.parse(lines[i])); } catch {} }
    if (out.length >= limit) break;
  }
  return out;
}

/** Changes whenever a reply is added or removed. */
export const repliesStamp = () => dayFiles().map((f) => `${f}:${fs.statSync(path.join(REPLY_DIR, f)).size}`).join('|');

export const forgetReplies = () => fs.rmSync(REPLY_DIR, { recursive: true, force: true });
