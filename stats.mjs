// Usage and health figures from the proxy call logs (LOG_DIR/<date>.jsonl), and log retention.
import fs from 'node:fs';
import path from 'node:path';
import { LOG_DIR, openLine } from './logs.mjs';
import { REPLY_DIR } from './replies.mjs';
import { TOKEN_DIR } from './token-store.mjs';

export const MAX_STAT_DAYS = 31;
const pct = (sorted, p) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] : null);
const errorText = (r) => {
  if (r.error) return r.error.message ?? JSON.stringify(r.error);
  return (r.result?.content || []).map((c) => c.text ?? '').join(' ').slice(0, 300);
};

/** Log dates (YYYY-MM-DD) of the last `days` days, today included, in UTC like the log file names. */
function lastDates(days, now = Date.now()) {
  return Array.from({ length: days }, (_, i) => new Date(now - i * 86400_000).toISOString().slice(0, 10)).reverse();
}

/**
 * Per server and tool over the last `days` days: calls, errors, blocked calls (policy, quarantine,
 * invalid arguments), latency p50/p95/max, the last error; per day: calls and errors; per server: restarts.
 */
export function usageStats(days = 7) {
  days = Math.min(Math.max(Math.trunc(Number(days)) || 7, 1), MAX_STAT_DAYS);
  const tools = new Map(), daily = new Map(), servers = new Map();
  const dates = lastDates(days);
  for (const d of dates) daily.set(d, { date: d, calls: 0, errors: 0, blocked: 0 });
  for (const d of dates) {
    const f = path.join(LOG_DIR, `${d}.jsonl`);
    if (!fs.existsSync(f)) continue;
    for (const stored of fs.readFileSync(f, 'utf8').split('\n')) {
      const line = openLine(stored, d);
      if (!line) continue;
      const isCall = line.includes('"dir":"call"');
      if (!isCall && !line.includes('"event":"child-exit"') && !line.includes('"event":"start-failed"')) continue;
      let r;
      try { r = JSON.parse(line); } catch { continue; }
      if (r.dir === 'event') {
        const s = servers.get(r.server) ?? { server: r.server, exits: 0, startFailures: 0 };
        if (r.event === 'child-exit') s.exits++; else s.startFailures++;
        servers.set(r.server, s);
        continue;
      }
      if (r.dir !== 'call' || !r.tool) continue;
      const key = `${r.server}\0${r.tool}`;
      const t = tools.get(key) ?? { server: r.server, tool: r.tool, calls: 0, errors: 0, blocked: 0, ms: [], lastError: null, lastCall: null };
      const failed = !!(r.error || r.result?.isError);
      t.calls++;
      if (r.blocked) t.blocked++;
      else if (failed) { t.errors++; t.lastError = { ts: r.ts, text: errorText(r) }; }
      if (!r.blocked && Number.isFinite(r.ms)) t.ms.push(r.ms);
      t.lastCall = r.ts;
      tools.set(key, t);
      const day = daily.get(d);
      day.calls++;
      if (r.blocked) day.blocked++; else if (failed) day.errors++;
    }
  }
  const rows = [...tools.values()].map(({ ms, ...t }) => {
    ms.sort((a, b) => a - b);
    return { ...t, errorRate: t.calls ? +(t.errors / t.calls).toFixed(3) : 0, p50: pct(ms, 50), p95: pct(ms, 95), max: ms.at(-1) ?? null };
  }).sort((a, b) => b.calls - a.calls);
  return { days, from: dates[0], to: dates.at(-1), tools: rows, daily: [...daily.values()], servers: [...servers.values()] };
}

const CSV_COLS = ['server', 'tool', 'calls', 'errors', 'blocked', 'errorRate', 'p50', 'p95', 'max', 'lastCall', 'lastError'];
const csvCell = (v) => {
  const s = v == null ? '' : typeof v === 'object' ? `${v.ts} ${v.text}` : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
};
export const statsCsv = (st) => [CSV_COLS.join(','), ...st.tools.map((t) => CSV_COLS.map((c) => csvCell(t[c])).join(','))].join('\r\n') + '\r\n';

/** Delete call logs (with saved tokens and replies) older than `days` days; returns the deleted log file names. */
export function pruneLogs(days, now = Date.now()) {
  if (!(Number.isInteger(days) && days > 0)) return [];
  const keepFrom = new Date(now - (days - 1) * 86400_000).toISOString().slice(0, 10);
  const prune = (dir) => {
    if (!fs.existsSync(dir)) return [];
    const gone = fs.readdirSync(dir).filter((f) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(f) && f.slice(0, 10) < keepFrom);
    for (const f of gone) fs.rmSync(path.join(dir, f), { force: true });
    return gone;
  };
  prune(TOKEN_DIR);
  prune(REPLY_DIR);
  return prune(LOG_DIR);
}
