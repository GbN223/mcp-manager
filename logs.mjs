// Call logs: DATA_DIR/logs/<date>.jsonl, one JSON record per line. In Boundary Mode the folder is readable by the agent,
// so each line is encrypted (AES-256-GCM, key "log/key" in the vault, bound to its date): { enc: 1, d: base64(iv + ct + tag) }.
// Both kinds of lines can be in one file, and encrypted ones stay readable to PeterGuard after Boundary Mode is off.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DEPLOYED } from './boundary-meta.mjs';
import { DATA_DIR, DIR_MODE, FILE_MODE } from './lib.mjs';
import { appendUserFile } from './user-files.mjs';
import { onVaultChange, readSecrets, update } from './vault.mjs';

export const LOG_DIR = path.join(DATA_DIR, 'logs');
export const LOG_KEY_ID = 'log/key';
export const logDay = (d = new Date()) => d.toISOString().slice(0, 10);
export const logFile = (day = logDay()) => path.join(LOG_DIR, `${day}.jsonl`);

let key;
onVaultChange(() => { key = undefined; });
function logKey({ create = false } = {}) {
  if (key) return key;
  let hex = readSecrets([LOG_KEY_ID])[LOG_KEY_ID];
  if (!hex && create) hex = update((m) => (m[LOG_KEY_ID] ||= crypto.randomBytes(32).toString('hex')), [LOG_KEY_ID]);
  if (!hex) throw new Error('no log key');
  return (key = Buffer.from(hex, 'hex'));
}

export function sealLine(line, day) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', logKey({ create: true }), iv).setAAD(Buffer.from(day));
  return JSON.stringify({ enc: 1, d: Buffer.concat([iv, c.update(line, 'utf8'), c.final(), c.getAuthTag()]).toString('base64') });
}

/** The record text of a stored line, or null when it is encrypted and cannot be opened (vault locked, altered line). */
export function openLine(line, day) {
  if (!line.startsWith('{"enc":1,')) return line;
  try {
    const b = Buffer.from(JSON.parse(line).d, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', logKey(), b.subarray(0, 12)).setAAD(Buffer.from(day));
    d.setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString('utf8');
  } catch { return null; }
}

const LOG_FIELDS = ['args', 'result', 'error', 'raw', 'tool', 'line'];
export function writeLog(rec, maxChars) {
  let line = JSON.stringify(rec);
  if (line.length > maxChars) {
    // Every field a server or client controls is cut, so one record stays near maxChars.
    const each = Math.floor(maxChars / (LOG_FIELDS.length + 1));
    for (const k of LOG_FIELDS) if (rec[k] !== undefined) rec[k] = String(typeof rec[k] === 'string' ? rec[k] : JSON.stringify(rec[k])).slice(0, each) + ' …[truncated]';
    line = JSON.stringify(rec);
  }
  const day = logDay();
  if (DEPLOYED) {
    try { line = sealLine(line, day); } catch {
      // Locked vault: nothing runs, only events are logged; without their content.
      line = JSON.stringify({ ts: rec.ts, server: rec.server, session: rec.session, dir: rec.dir, event: rec.event });
    }
  }
  appendUserFile(logFile(day), line + '\n', { mode: FILE_MODE, dirMode: DIR_MODE });
}
