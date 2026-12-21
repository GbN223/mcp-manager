// Adapters for each agent's MCP config + skills folder.
// Normalized server spec: { command, args, env, cwd, timeout(ms) }.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { UNSAFE_KEYS } from './lib.mjs';

const H = os.homedir();

function backup(file) {
  if (fs.existsSync(file)) fs.copyFileSync(file, `${file}.bak-${Date.now()}`);
}
function readJson(file) {
  const t = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
  return t ? JSON.parse(t) : {};
}
/** tmp + rename, so an agent reading its config never sees a half-written file. */
function writeAtomic(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  backup(file);
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
}
const writeJson = (file, j) => writeAtomic(file, JSON.stringify(j, null, 2));

const strMap = (x) => !!x && typeof x === 'object' && !Array.isArray(x) && Object.values(x).every((v) => typeof v === 'string');
/**
 * A remote entry: { remote: true, url?, headers?, sse? }. Streamable HTTP is `type: "http"` / `httpUrl` /
 * `serverUrl`; SSE is `type: "sse"`, or a bare `url` where the agent reads `url` as SSE (Gemini-style configs).
 */
function remoteFrom(e, bareUrlIsSse) {
  const type = String(e.type || e.transport || '').toLowerCase();
  const url = [e.httpUrl, e.serverUrl, e.url].find((u) => typeof u === 'string' && u);
  const sse = type === 'sse' || (!type && bareUrlIsSse && !e.httpUrl && !e.serverUrl && !!e.url);
  return clean({ remote: true, url, headers: strMap(e.headers) ? e.headers : undefined, sse: sse || undefined });
}

/** Agents whose MCP config is a JSON file with a top-level `mcpServers` map. */
function jsonAgent({ id, name, file, home, skillsDir, toEntry, fromEntry, bareUrlIsSse = false }) {
  return {
    id, name, file, skillsDir,
    detected: () => fs.existsSync(file) || fs.existsSync(home),
    read() {
      const out = {};
      for (const [n, e] of Object.entries(readJson(file).mcpServers || {})) {
        if (UNSAFE_KEYS.has(n) || !e || typeof e !== 'object') continue;
        if (Object.hasOwn(e, 'command') && e.command && (!e.type || e.type === 'stdio')) out[n] = fromEntry(e);
        else out[n] = remoteFrom(e, bareUrlIsSse);
      }
      return out;
    },
    /** set: name -> spec, remove: names */
    write(set, remove = []) {
      const j = readJson(file);
      j.mcpServers ||= {};
      for (const n of remove) delete j.mcpServers[n];
      for (const [n, s] of Object.entries(set)) j.mcpServers[n] = toEntry(s);
      writeJson(file, j);
    },
  };
}
/** An agent entry that runs a server through PeterGuard's proxy. */
export const isProxied = (s) => Array.isArray(s?.args) && s.args.some((a) => /[\\/]proxy\.mjs$/.test(String(a)));
const clean = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && !(typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length)));
const baseFrom = (e) => clean({ command: e.command, args: e.args || [], env: e.env, cwd: e.cwd });

// ---------- Codex: ~/.codex/config.toml ----------
const CODEX_FILE = path.join(H, '.codex', 'config.toml');
const tomlKey = (k) => (/^[A-Za-z0-9_-]+$/.test(k) ? k : JSON.stringify(k));
const tomlStr = (s) => JSON.stringify(String(s));
function tomlValue(raw) {
  raw = raw.trim();
  if (raw.startsWith("'")) return raw.slice(1, raw.lastIndexOf("'"));
  if (raw.startsWith('"')) return JSON.parse(raw.slice(0, raw.lastIndexOf('"') + 1));
  if (raw.startsWith('[')) return JSON.parse(raw.replace(/'([^']*)'/g, (_, s) => JSON.stringify(s)).replace(/,\s*]$/, ']'));
  if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
  if (raw === 'true' || raw === 'false') return raw === 'true';
  throw new Error('unsupported TOML value');
}
const headerName = (line) => {
  const m = line.match(/^\s*\[\s*mcp_servers\.("(?:[^"\\]|\\.)*"|[A-Za-z0-9_-]+)(\.env)?\s*\]/);
  const name = m && (m[1].startsWith('"') ? JSON.parse(m[1]) : m[1]);
  // A section named __proto__ would write into Object.prototype; such sections are ignored.
  return m && !UNSAFE_KEYS.has(name) && { name, env: !!m[2] };
};
/** Remove every [mcp_servers.<name>] / [mcp_servers.<name>.*] section. */
function stripCodex(text, names) {
  const out = [];
  let skipping = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) {
      const h = line.match(/^\s*\[\s*mcp_servers\.("(?:[^"\\]|\\.)*"|[A-Za-z0-9_-]+)/);
      const n = h && (h[1].startsWith('"') ? JSON.parse(h[1]) : h[1]);
      skipping = !!n && names.includes(n);
    }
    if (!skipping) out.push(line);
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
}
const codex = {
  id: 'codex', name: 'Codex', file: CODEX_FILE, skillsDir: path.join(H, '.codex', 'skills'),
  detected: () => fs.existsSync(path.join(H, '.codex')),
  read() {
    if (!fs.existsSync(CODEX_FILE)) return {};
    const out = {};
    let cur = null;
    for (const line of fs.readFileSync(CODEX_FILE, 'utf8').split(/\r?\n/)) {
      if (/^\s*\[/.test(line)) {
        const h = headerName(line);
        cur = h ? ((out[h.name] ||= {}), { s: out[h.name], env: h.env }) : null;
        continue;
      }
      const kv = cur && line.match(/^\s*("?[\w-]+"?)\s*=\s*(.+)$/);
      if (!kv) continue;
      const k = kv[1].replaceAll('"', '');
      if (UNSAFE_KEYS.has(k)) continue;
      if (!cur.env && k === 'http_headers') {
        // Inline table: { "Name" = "value", ... }
        for (const [, hk, hv] of kv[2].matchAll(/"?([\w-]+)"?\s*=\s*"((?:[^"\\]|\\.)*)"/g)) (cur.s.headers ||= {})[hk] = JSON.parse(`"${hv}"`);
        continue;
      }
      if (!cur.env && !['command', 'args', 'cwd', 'tool_timeout_sec', 'url', 'bearer_token_env_var'].includes(k)) { (cur.s.codexExtra ||= {})[k] = kv[2].trim(); continue; }
      let v;
      try { v = tomlValue(kv[2]); } catch { continue; }
      if (cur.env) (cur.s.env ||= {})[k] = String(v);
      else if (k === 'command' || k === 'args' || k === 'cwd') cur.s[k] = v;
      else if (k === 'tool_timeout_sec') cur.s.timeout = v * 1000;
      else if (k === 'url') cur.s.url = String(v);
      else cur.s.bearerEnv = String(v);
    }
    // Codex remote servers are Streamable HTTP; a bearer token comes from the named env var.
    for (const [n, s] of Object.entries(out)) if (!s.command) out[n] = clean({ remote: true, url: s.url, headers: s.headers, bearerEnv: s.bearerEnv });
    return out;
  },
  /** Codex-only keys (env_vars, startup_timeout_sec, enabled…) are kept verbatim from the current file or spec.codexExtra. */
  write(set, remove = []) {
    const names = [...remove, ...Object.keys(set)];
    const current = this.read();
    let text = fs.existsSync(CODEX_FILE) ? stripCodex(fs.readFileSync(CODEX_FILE, 'utf8'), names) : '';
    for (const [n, s] of Object.entries(set)) {
      const lines = [`[mcp_servers.${tomlKey(n)}]`, `command = ${tomlStr(s.command)}`, `args = [${(s.args || []).map(tomlStr).join(', ')}]`];
      if (s.cwd) lines.push(`cwd = ${tomlStr(s.cwd)}`);
      if (s.timeout) lines.push(`tool_timeout_sec = ${Math.ceil(s.timeout / 1000)}`);
      for (const [k, raw] of Object.entries({ ...current[n]?.codexExtra, ...s.codexExtra })) lines.push(`${tomlKey(k)} = ${raw}`);
      if (s.env && Object.keys(s.env).length) {
        lines.push('', `[mcp_servers.${tomlKey(n)}.env]`);
        for (const [k, v] of Object.entries(s.env)) lines.push(`${tomlKey(k)} = ${tomlStr(v)}`);
      }
      text += `\n${lines.join('\n')}\n`;
    }
    writeAtomic(CODEX_FILE, text);
  },
};

export const AGENTS = [
  jsonAgent({
    id: 'omp', name: 'omp', file: path.join(H, '.omp', 'agent', 'mcp.json'), home: path.join(H, '.omp'),
    skillsDir: path.join(H, '.omp', 'agent', 'skills'),
    fromEntry: (e) => clean({ ...baseFrom(e), timeout: e.timeout }),
    toEntry: (s) => clean({ type: 'stdio', command: s.command, args: s.args, env: s.env, cwd: s.cwd, timeout: s.timeout }),
  }),
  jsonAgent({
    id: 'claude', name: 'Claude Code', file: path.join(H, '.claude.json'), home: path.join(H, '.claude'),
    skillsDir: path.join(H, '.claude', 'skills'),
    fromEntry: baseFrom,
    toEntry: (s) => clean({ type: 'stdio', command: s.command, args: s.args, env: s.env }),
  }),
  codex,
  jsonAgent({
    id: 'antigravity', name: 'Antigravity', file: path.join(H, '.gemini', 'config', 'mcp_config.json'), home: path.join(H, '.gemini'),
    skillsDir: path.join(H, '.gemini', 'config', 'skills'),
    fromEntry: baseFrom,
    toEntry: (s) => clean({ command: s.command, args: s.args, env: s.env, cwd: s.cwd }),
    bareUrlIsSse: true,
  }),
];
export const agentById = (id) => {
  const a = AGENTS.find((x) => x.id === id);
  if (!a) throw new Error(`unknown agent "${id}" (${AGENTS.map((x) => x.id).join(', ')})`);
  return a;
};
