// Which records of a day's call log one dashboard request gets. The caller reads the file and opens its lines.
export const LOG_PAGE = 10;

/**
 * `lines` as stored (oldest first), `open(line)` the record text or null. Newest first: page `page` of LOG_PAGE
 * matches, or with `all` every match. `more`: older matches follow. `calls`: tool call results and policy changes only.
 */
export function pageRecords(lines, open, { server, q, calls, page, all } = {}) {
  let skip = all ? 0 : (Math.max(Math.floor(Number(page)) || 1, 1) - 1) * LOG_PAGE;
  const limit = all ? Infinity : LOG_PAGE;
  const needle = q?.toLowerCase();
  const rows = [];
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = open(lines[i]);
    if (!line || (server && !line.includes(`"server":"${server}"`))) continue;
    if (needle && !line.toLowerCase().includes(needle)) continue;
    let r;
    try { r = JSON.parse(line); } catch { continue; }
    if (calls && r.dir !== 'call' && r.event !== 'policy-changed') continue;
    if (skip) { skip--; continue; }
    if (rows.length === limit) return { rows, more: true };
    rows.push(r);
  }
  return { rows, more: false };
}
