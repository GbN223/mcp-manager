// Approval inside omp. An omp session with a UI registers here; the proxy then holds an `ask` call open instead
// of opening the Windows dialog, and this extension shows it in omp's own selector. Only the user can answer it:
// the model has no tool that reaches `ctx.ui`. Local mode only.
import fs from 'node:fs';
import path from 'node:path';
import { approvalState, decideApproval, GUARD_DIR, listApprovals } from './guard.mjs';

const UI_DIR = path.join(GUARD_DIR, 'ui'); // one empty file per omp process that can show the dialog
const POLL_MS = 400;
const MAX_CHARS = 2000;
const MAX_LINES = 30;
const CHOICES = [
  // First is preselected: a stray Enter denies.
  ['Deny', 'deny'],
  ['Approve this call', 'once'],
  ['Approve same kind, this session', 'kind'],
];

export const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };

/** True while some running omp session can show the dialog. */
export function agentUiOpen() {
  if (!fs.existsSync(UI_DIR)) return false;
  return fs.readdirSync(UI_DIR).some((f) => {
    if (alive(Number(f))) return true;
    fs.rmSync(path.join(UI_DIR, f), { force: true });
    return false;
  });
}

/** The call as the dialog shows it: SQL with its own line breaks, invisible and control characters spelled out. */
export function approvalText(args) {
  return Object.entries(args ?? {})
    .map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
    .join('\n')
    .replace(/\r\n/g, '\n')
    .replace(/\t/g, '  ')
    .replace(/[^\P{C}\n]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}

/** The selector cannot be trusted to show a long call in full; those go to the scrollable window. */
export const fitsInAgent = (text) => text.length <= MAX_CHARS && text.split('\n').length <= MAX_LINES;

export default function ompApproval(pi) {
  const file = path.join(UI_DIR, String(process.pid));
  let asking = false;

  const stillWaiting = (id) => {
    const r = approvalState(id);
    return r?.status === 'pending' && !!r.inAgent && alive(r.inAgent);
  };

  async function poll(ctx) {
    if (asking) return;
    const held = listApprovals().find((a) => stillWaiting(a.id));
    if (!held) return;
    asking = true;
    const gone = new AbortController(); // decided elsewhere, cancelled, or timed out
    const watch = ctx.setInterval(() => { if (!stillWaiting(held.id)) gone.abort(); }, POLL_MS);
    try {
      const where = `${held.server}${held.profile ? ` [${held.profile}]` : ''} / ${held.tool}`;
      const picked = await ctx.ui.select(`PeterGuard: approve ${where}?\n\n${approvalText(held.args)}`, CHOICES.map(([label]) => label), { signal: gone.signal });
      if (gone.signal.aborted || !stillWaiting(held.id)) return;
      const choice = CHOICES.find(([label]) => label === picked)?.[1] ?? 'deny'; // Esc denies
      decideApproval(held.id, choice === 'deny' ? 'deny' : 'approve', choice === 'kind' ? 'kind' : 'once');
    } finally {
      ctx.clearTimer(watch);
      asking = false;
    }
  }

  let timer;
  pi.on('session_start', (_event, ctx) => {
    if (!ctx.hasUI || ctx.agent?.kind === 'sub' || timer) return;
    fs.mkdirSync(UI_DIR, { recursive: true });
    fs.writeFileSync(file, '');
    timer = ctx.setInterval(() => poll(ctx).catch((e) => ctx.ui.notify(`PeterGuard approval: ${e.message}`, 'error')), POLL_MS);
  });
  pi.on('session_shutdown', () => {
    if (!timer) return;
    timer = undefined;
    fs.rmSync(file, { force: true });
  });
}
