// Project-scoped host configs (opencode, Claude Code, Codex, Grok, Z Code) inside a repo folder.
// Every managed entry launches `node <ROOT>/proxy.mjs <server>` and carries no env.
// config.projects = { "<absolute dir>": { hosts: string[], servers: string[] } }
import fs from 'node:fs';
import path from 'node:path';
import { ROOT, UNSAFE_KEYS } from './lib.mjs';

export const PROXY = path.join(ROOT, 'proxy.mjs').replaceAll('\\', '/');
const isProxyArgs = (args) => Array.isArray(args) && args.some((a) => /[\\/]proxy\.mjs$/.test(String(a)));

const BLOCK_START = '# >>> mcp-manager (generated; re-run: mcp-manager project install)';
const BLOCK_END = '# <<< mcp-manager';
const LEGACY_START = '# >>> dba-workflow';
const LEGACY_END = '# <<< dba-workflow';

function readText(file) {
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
}
/** Write only when the text changes; the previous file is kept as <file>.bak-<ts>. */
function writeIfChanged(file, before, text) {
  if (before === text) return false;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (before !== null) fs.copyFileSync(file, `${file}.bak-${Date.now()}`);
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
  return true;
}

/** Hosts whose config is JSON with a map of servers under `key`. */
function jsonHost(id, rel, key, toEntry, argsOf) {
  return {
    id, rel,
    read(dir) {
      const t = readText(path.join(dir, rel))?.trim();
      const map = t ? JSON.parse(t)[key] || {} : {};
      return Object.fromEntries(Object.entries(map).filter(([n]) => !UNSAFE_KEYS.has(n)).map(([n, e]) => [n, isProxyArgs(argsOf(e)) ? 'proxied' : 'other']));
    },
    /** set: name -> timeout(ms); remove: proxied names to drop. */
    write(dir, set, remove) {
      const file = path.join(dir, rel);
      const before = readText(file);
      if (before === null && !Object.keys(set).length) return false;
      const j = before?.trim() ? JSON.parse(before) : {};
      j[key] ||= {};
      for (const n of remove) if (isProxyArgs(argsOf(j[key][n]))) delete j[key][n];
      for (const [n, timeout] of Object.entries(set)) j[key][n] = toEntry(n, timeout);
      return writeIfChanged(file, before, JSON.stringify(j, null, 2) + '\n');
    },
  };
}

// ---------- TOML ([mcp_servers.<name>] tables inside a marker block) ----------
const tomlKey = (k) => (/^[A-Za-z0-9_-]+$/.test(k) ? k : JSON.stringify(k));
const SECTION_RE = /^\s*\[\s*mcp_servers\.("(?:[^"\\]|\\.)*"|[A-Za-z0-9_-]+)/;
const sectionName = (line) => {
  const m = line.match(SECTION_RE);
  return m && (m[1].startsWith('"') ? JSON.parse(m[1]) : m[1]);
};
/** Cut the text between start/end marker lines; returns [text without block, index of the block or -1]. */
function cutBlock(text, start, end) {
  const i = text.indexOf(start);
  if (i === -1) return [text, -1];
  const j = text.indexOf(end, i);
  const nl = j === -1 ? -1 : text.indexOf('\n', j);
  const stop = nl === -1 ? text.length : nl + 1;
  return [text.slice(0, i) + text.slice(stop), i, text.slice(i, stop)];
}
/** name -> 'proxied' | 'other' for every [mcp_servers.<name>] table in the text. */
function tomlServers(text) {
  const out = {};
  let cur = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) {
      const n = sectionName(line);
      const sub = n !== null && line.match(/^\s*\[\s*mcp_servers\.("(?:[^"\\]|\\.)*"|[A-Za-z0-9_-]+)\s*\]/);
      cur = sub && !UNSAFE_KEYS.has(n) ? n : null;
      if (cur && !out[cur]) out[cur] = 'other';
    } else if (cur) {
      const m = line.match(/^\s*args\s*=\s*(\[.*\])\s*$/);
      if (m && /proxy\.mjs["']/.test(m[1])) out[cur] = 'proxied';
    }
  }
  return out;
}
/** Drop [mcp_servers.<name>] and [mcp_servers.<name>.*] tables for the given names. */
function stripTables(text, names) {
  const out = [];
  let skipping = false;
  for (const line of text.split('\n')) {
    if (/^\s*\[/.test(line)) skipping = names.has(sectionName(line));
    if (!skipping) out.push(line);
  }
  return out.join('\n');
}

function tomlHost(id, rel, extra) {
  return {
    id, rel,
    read(dir) {
      const t = readText(path.join(dir, rel));
      return t === null ? {} : tomlServers(t);
    },
    write(dir, set, remove) {
      const file = path.join(dir, rel);
      const before = readText(file);
      if (before === null && !Object.keys(set).length) return false;
      let text = (before ?? '').replace(/\r\n/g, '\n');
      const [noBlock, at, block] = cutBlock(text, BLOCK_START, BLOCK_END);
      text = noBlock;
      // Entries already in our block stay unless removed; install passes the full assignment.
      const kept = block ? tomlTables(block) : {};
      for (const n of remove) delete kept[n];
      const names = Object.keys(set);
      if (names.length) {
        let pos = at;
        for (;;) {
          const [t2, i] = cutBlock(text, LEGACY_START, LEGACY_END);
          if (i === -1) break;
          text = t2;
          if (pos === -1 || i < pos) pos = i;
        }
        // A header-like placeholder survives stripTables and ends any table being skipped before it.
        const HOLD = '[__mcp_manager_block__]\n';
        if (pos !== -1) text = text.slice(0, pos) + HOLD + text.slice(pos);
        text = stripTables(text, new Set(names));
        pos = text.indexOf(HOLD);
        if (pos !== -1) text = text.slice(0, pos) + text.slice(pos + HOLD.length);
        for (const n of names) kept[n] = renderTable(n, set[n], extra);
        return writeIfChanged(file, before, place(text, pos, kept));
      }
      return writeIfChanged(file, before, place(text, at, kept));
    },
  };
}
/** Tables inside our block, by name (text of each, without the markers). */
function tomlTables(block) {
  const out = {};
  let cur = null;
  for (const line of block.split('\n')) {
    if (line.startsWith(BLOCK_START) || line.startsWith(BLOCK_END)) { cur = null; continue; }
    if (/^\s*\[/.test(line)) { cur = sectionName(line); if (cur !== null) out[cur] = []; continue; }
    if (cur !== null && line.trim()) out[cur].push(line);
  }
  for (const n of Object.keys(out)) out[n] = `[mcp_servers.${tomlKey(n)}]\n${out[n].join('\n')}`;
  return out;
}
const renderTable = (n, _timeout, extra) =>
  [`[mcp_servers.${tomlKey(n)}]`, 'command = "node"', `args = ${JSON.stringify([PROXY, n])}`, ...extra].join('\n');
/** Put the block (or nothing, when empty) at pos, else append it. */
function place(text, pos, tables) {
  const body = Object.values(tables);
  if (!body.length) return text.replace(/\n{3,}/g, '\n\n');
  const block = `${BLOCK_START}\n${body.join('\n\n')}\n${BLOCK_END}\n`;
  if (pos === -1) return `${text.length ? text.replace(/\n+$/, '') + '\n\n' : ''}${block}`;
  return text.slice(0, pos) + block + text.slice(pos);
}

const proxyEntry = (n) => ({ command: 'node', args: [PROXY, n] });
export const PROJECT_HOSTS = [
  jsonHost('opencode', '.opencode/opencode.json', 'mcp', (n, timeout) => ({ type: 'local', command: ['node', PROXY, n], enabled: true, timeout: timeout ?? 30000 }), (e) => (Array.isArray(e?.command) ? e.command : [])),
  jsonHost('claude', '.mcp.json', 'mcpServers', proxyEntry, (e) => e?.args),
  tomlHost('codex', '.codex/config.toml', []),
  tomlHost('grok', '.grok/config.toml', ['enabled = true', 'startup_timeout_sec = 30']),
  jsonHost('zcode', '.zcode/mcp.json', 'mcpServers', proxyEntry, (e) => e?.args),
];
export const PROJECT_HOST_IDS = PROJECT_HOSTS.map((h) => h.id);
const hostById = (id) => {
  const h = PROJECT_HOSTS.find((x) => x.id === id);
  if (!h) throw new Error(`unknown project host "${id}" (known: ${PROJECT_HOST_IDS.join(', ')})`);
  return h;
};
const sameDir = (d) => (process.platform === 'win32' ? path.resolve(d).toLowerCase() : path.resolve(d));
/** Config key for a project folder: the entry for the same folder in any spelling (slashes, case on Windows), else the resolved path. */
export const projectKey = (cfg, dir) => Object.keys(cfg.projects || {}).find((k) => sameDir(k) === sameDir(dir)) ?? path.resolve(dir);
const projectOf = (dir, cfg) => {
  const p = cfg.projects?.[projectKey(cfg, dir)];
  if (!p) throw new Error(`project "${dir}" not in config`);
  return p;
};

/** Hosts whose marker folder (.opencode, .claude, .codex, .grok, .zcode) exists in dir. */
export function detectProjectHosts(dir) {
  return PROJECT_HOST_IDS.filter((id) => fs.existsSync(path.join(dir, `.${id}`)));
}

/** Write proxied entries for the project's servers into each of its hosts; drop proxied entries no longer assigned. Returns changed files. */
export function installProject(dir, cfg) {
  const p = projectOf(dir, cfg);
  const changed = [];
  for (const id of p.hosts) {
    const h = hostById(id);
    const set = Object.fromEntries(p.servers.map((n) => [n, cfg.servers?.[n]?.timeout]));
    const current = h.read(dir);
    const remove = Object.keys(current).filter((n) => current[n] === 'proxied' && !Object.hasOwn(set, n));
    if (h.write(dir, set, remove)) changed.push(path.join(dir, h.rel));
  }
  return changed;
}

/** Remove every proxied entry from the project's hosts; other entries stay. Returns changed files. */
export function uninstallProject(dir, cfg) {
  const p = projectOf(dir, cfg);
  const changed = [];
  for (const id of p.hosts) {
    const h = hostById(id);
    const current = h.read(dir);
    const remove = Object.keys(current).filter((n) => current[n] === 'proxied');
    if (remove.length && h.write(dir, {}, remove)) changed.push(path.join(dir, h.rel));
  }
  return changed;
}

/** Per host: its file and, per assigned server, 'proxied' | 'missing' | 'other'. */
export function projectStatus(dir, cfg) {
  const p = projectOf(dir, cfg);
  return p.hosts.map((id) => {
    const h = hostById(id);
    const file = path.join(dir, h.rel);
    let current = {};
    let error;
    try { current = h.read(dir); } catch (e) { error = e.message; }
    const servers = Object.fromEntries(p.servers.map((n) => [n, current[n] ?? 'missing']));
    return error ? { host: id, file, servers, error } : { host: id, file, servers };
  });
}
