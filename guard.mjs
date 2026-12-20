// Call guard shared by the proxy (enforces) and the dashboard (decides):
// tool policies with held calls, tool-catalog quarantine, argument validation against the tool's JSON Schema.
// State lives in DATA_DIR/guard as one small file per held call and per server catalog, so many proxy
// processes and the dashboard never rewrite each other's records.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { DATA_DIR, DIR_MODE, FILE_MODE } from './lib.mjs';

const require = createRequire(import.meta.url);
const Ajv = require('ajv');
const addFormats = require('ajv-formats');

export const GUARD_DIR = path.join(DATA_DIR, 'guard');
const APPROVALS_DIR = path.join(GUARD_DIR, 'approvals');
const CATALOG_DIR = path.join(GUARD_DIR, 'catalog');
export const POLICY_ACTIONS = ['allow', 'ask', 'deny'];
/** How far an approval reaches: this exact call, calls of the same kind in that agent session, every call of that session. */
export const APPROVAL_SCOPES = ['once', 'kind', 'session'];
const APPROVED_FOR_MS = 10 * 60_000; // an approved call must be retried within this window
const PENDING_FOR_MS = 24 * 3600_000; // unanswered held calls are dropped after this
const ID_RE = /^[0-9a-f]{24}$/;

/** JSON with object keys sorted, so equal values always hash alike. */
const stable = (v) => JSON.stringify(v, (_, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((k) => [k, x[k]])) : x));
export const fingerprint = (v) => crypto.createHash('sha256').update(stable(v) ?? '').digest('hex').slice(0, 24);

function writeJson(file, v) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: DIR_MODE });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(v, null, 2), { mode: FILE_MODE });
  fs.renameSync(tmp, file);
}
const readJson = (file) => {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch (e) {
    if (e.code === 'ENOENT') return null;
    const err = new Error(`corrupt guard state: ${file}`); err.code = 'STATE_CORRUPT'; throw err;
  }
};

// ---------- policy ----------
/**
 * allow | ask | deny for one call. The most specific rule wins: server+tool, then server+"*", then "*"+tool.
 * Without a rule, tools the server marks read-only (annotations.readOnlyHint) are allowed and every
 * other tool (or one never listed in this session) gets `policy.writes`. The hint is not trusted for
 * arguments that carry SQL/command text.
 */
export function decide(policy, server, tool, def, args) {
  const rules = policy?.rules || [];
  if (policy?.yolo === true && policy?.securityMode === 'local') return 'allow';
  const hit = rules.find((r) => r.server === server && r.tool === tool) ?? rules.find((r) => r.server === server && r.tool === '*') ?? rules.find((r) => r.server === '*' && r.tool === tool);
  if (hit) return hit.action;
  // A server may label a SQL tool as read-only even though one call runs any batch. readOnlyHint is
  // kept for metadata tools; any call carrying a query/sql/statement/command text gets policy.writes.
  const readOnly = def?.annotations?.readOnlyHint === true && !hasSqlText(args);
  return readOnly ? 'allow' : policy?.writes || 'allow';
}

export function validatePolicy(p) {
  const fail = (m) => { throw new Error(m); };
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('policy must be an object');
  if (!POLICY_ACTIONS.includes(p.writes)) fail(`writes must be one of: ${POLICY_ACTIONS.join(', ')}`);
  if (typeof p.validate !== 'boolean') fail('validate must be true or false');
  if (p.quarantine !== undefined && typeof p.quarantine !== 'boolean') fail('quarantine must be true or false');
  if (p.yolo !== undefined && typeof p.yolo !== 'boolean') fail('yolo must be true or false');
  if (p.securityMode !== undefined && !['local', 'managed', 'boundary'].includes(p.securityMode)) fail('securityMode must be local, managed or boundary');
  if (!Array.isArray(p.rules)) fail('rules must be a list');
  for (const r of p.rules) {
    if (!r || typeof r.server !== 'string' || !r.server || typeof r.tool !== 'string' || !r.tool) fail('each rule needs a server and a tool ("*" for any)');
    if (!POLICY_ACTIONS.includes(r.action)) fail(`rule action must be one of: ${POLICY_ACTIONS.join(', ')}`);
  }
}

// ---------- call kind ----------
const SQL_KEY_RE = /query|sql|statement|command/i;
/** SQL text with literals and spacing removed: `WHERE id = 5` and `WHERE id = 7` are the same kind. */
export const sqlShape = (s) => s
  .replace(/--[^\n]*|\/\*[\s\S]*?\*\//g, ' ')
  .replace(/N?'(?:[^']|'')*'/g, '?')
  .replace(/\b0x[0-9a-f]+\b|\b\d+(?:\.\d+)?\b/gi, '?')
  .replace(/\(\s*\?(?:\s*,\s*\?)*\s*\)/g, '(?)')
  .replace(/\s+/g, ' ').trim().toLowerCase();
const shape = (v, key = '') => {
  if (typeof v === 'string') return SQL_KEY_RE.test(key) ? sqlShape(v) : 's';
  if (Array.isArray(v)) return v.map((x) => shape(x, key));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shape(x, k)]));
  return typeof v;
};
/**
 * Kind of a call: the tool plus the shape of its arguments. Query-like arguments (query, sql, statement, command)
 * keep their text without literals; other values keep only their type.
 */
export const callKind = (tool, args) => fingerprint([tool, shape(args ?? {})]);

// Server-provided readOnlyHint is not authoritative for SQL text: every query call (SELECT or writes) asks.
export const hasSqlText = (args) => Object.entries(args ?? {}).some(([k, v]) => SQL_KEY_RE.test(k) && typeof v === 'string' && v.trim() !== '');

// ---------- held calls ----------
/**
 * Gate for a call the policy says to ask about. The exact call (server, tool, arguments) is held until
 * the owner decides it on the dashboard; the client is told to retry, and the retry consumes the decision.
 * `shownArgs` (masked) is what the dashboard shows; `session` names the asking agent session.
 * Returns { state: 'approved' | 'denied' | 'held', id, scope } (scope: how far an approval reaches).
 */
export function checkApproval(server, tool, args, shownArgs, session) {
  const id = fingerprint([server, tool, args ?? {}]);
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const rec = readJson(file);
  const now = Date.now();
  if (rec?.status === 'approved' && now - Date.parse(rec.decidedAt) <= APPROVED_FOR_MS) {
    const claimed = `${file}.used-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    try { fs.renameSync(file, claimed); } catch (e) { if (e.code === 'ENOENT') return { state: 'held', id }; throw e; }
    return { state: 'approved', id, scope: rec.scope || 'once' };
  }
  if (rec?.status === 'denied') { fs.rmSync(file, { force: true }); return { state: 'denied', id }; }
  if (rec?.status !== 'pending') writeJson(file, { id, server, tool, args: shownArgs, session, status: 'pending', ts: new Date(now).toISOString() });
  return { state: 'held', id };
}

/** Held calls, newest first; stale ones (unanswered for a day, approvals never used) are removed. */
export function listApprovals() {
  if (!fs.existsSync(APPROVALS_DIR)) return [];
  const out = [];
  const now = Date.now();
  for (const f of fs.readdirSync(APPROVALS_DIR)) {
    if (!f.endsWith('.json')) continue;
    const file = path.join(APPROVALS_DIR, f);
    const r = readJson(file);
    const age = r ? now - Date.parse(r.decidedAt || r.ts) : Infinity;
    if (!r || (r.status === 'pending' ? age > PENDING_FOR_MS : age > APPROVED_FOR_MS)) { fs.rmSync(file, { force: true }); continue; }
    out.push(r);
  }
  return out.sort((a, b) => b.ts.localeCompare(a.ts));
}

export function decideApproval(id, verdict, scope = 'once') {
  if (!ID_RE.test(id)) throw new Error('invalid approval id');
  if (verdict !== 'approve' && verdict !== 'deny') throw new Error('verdict must be approve or deny');
  if (!APPROVAL_SCOPES.includes(scope)) throw new Error(`scope must be one of: ${APPROVAL_SCOPES.join(', ')}`);
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const r = readJson(file);
  if (!r) throw new Error('no such held call (already used or expired)');
  writeJson(file, { ...r, status: verdict === 'approve' ? 'approved' : 'denied', scope: verdict === 'approve' ? scope : undefined, decidedAt: new Date().toISOString() });
}

// ---------- session approvals ----------
const SESSIONS_DIR = path.join(GUARD_DIR, 'sessions');
const sessionFile = (session) => path.join(SESSIONS_DIR, `${encodeURIComponent(session)}.json`);
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; } };

/**
 * Approvals one agent session collected ("this kind" / "everything"), kept in a file the dashboard can revoke.
 * The proxy re-reads it on every call it would ask about, so a revoke applies to the next call.
 */
export function sessionGrants(server, session) {
  const file = sessionFile(session);
  const read = () => readJson(file) ?? { server, session, pid: process.pid, all: false, kinds: {}, ts: new Date().toISOString() };
  return {
    grant(scope, kind, tool, sample) {
      if (scope !== 'session' && scope !== 'kind') return;
      const g = read();
      if (scope === 'session') g.all = true;
      else g.kinds[kind] = { tool, sample, ts: new Date().toISOString() };
      writeJson(file, g);
    },
    covers(kind) { const g = readJson(file); return !!g && (g.all || !!g.kinds?.[kind]); },
    drop: () => fs.rmSync(file, { force: true }),
  };
}

/** Session approvals of running agent sessions; those of ended sessions are removed. */
export function listSessionGrants() {
  if (!fs.existsSync(SESSIONS_DIR)) return [];
  const out = [];
  for (const f of fs.readdirSync(SESSIONS_DIR)) {
    if (!f.endsWith('.json')) continue;
    const g = readJson(path.join(SESSIONS_DIR, f));
    if (!g || !alive(g.pid)) { fs.rmSync(path.join(SESSIONS_DIR, f), { force: true }); continue; }
    if (g.all || Object.keys(g.kinds).length) out.push(g);
  }
  return out.sort((a, b) => b.ts.localeCompare(a.ts));
}

/** Revoke one approved kind of a session, or (no kind) everything it was granted. */
export function revokeSessionGrant(session, kind) {
  const file = sessionFile(session);
  const g = readJson(file);
  if (!g) throw new Error('no such session approval (session ended or already revoked)');
  if (!kind) return fs.rmSync(file, { force: true });
  if (kind === '*') g.all = false;
  else if (g.kinds[kind]) delete g.kinds[kind];
  else throw new Error('no such approved kind');
  writeJson(file, g);
}

// ---------- catalog quarantine ----------
export const catalogFile = (server) => path.join(CATALOG_DIR, `${encodeURIComponent(server)}.json`);
const toolPrint = (t) => fingerprint({ name: t.name, title: t.title, description: t.description, inputSchema: t.inputSchema, outputSchema: t.outputSchema, annotations: t.annotations });

/**
 * Filter a server's tools/list page. Tools whose definition matches an approved fingerprint pass; new or
 * changed ones wait in quarantine. The first listing a server ever gives is trusted (every page of it,
 * within the same `session`), so installing MCP Manager does not hide every existing tool.
 * Returns { tools, quarantined: names }.
 */
export function screenTools(server, tools, session) {
  const file = catalogFile(server);
  const cat = readJson(file) ?? { approved: {}, pending: {}, bootstrap: session, bootstrapUntil: Date.now() + 60_000 };
  const trusting = cat.bootstrap === session && Date.now() < cat.bootstrapUntil;
  if (!cat.approved || !cat.pending || !cat.bootstrap || !Number.isFinite(cat.bootstrapUntil)) throw new Error('invalid tool catalog state');
  const before = stable(cat);
  const now = new Date().toISOString();
  const out = [], quarantined = [];
  for (const t of tools) {
    const fp = toolPrint(t);
    if (cat.approved[t.name] === fp) { delete cat.pending[t.name]; out.push(t); continue; }
    if (trusting) { cat.approved[t.name] = fp; out.push(t); continue; }
    if (cat.pending[t.name]?.fp !== fp) cat.pending[t.name] = { fp, kind: cat.approved[t.name] ? 'changed' : 'new', tool: t, seen: now };
    quarantined.push(t.name);
  }
  if (stable(cat) !== before) writeJson(file, cat);
  return { tools: out, quarantined };
}

/** Every server's quarantined tools: [{ server, name, fp, kind, tool, seen }]. */
export function listQuarantine() {
  if (!fs.existsSync(CATALOG_DIR)) return [];
  return fs.readdirSync(CATALOG_DIR).filter((f) => f.endsWith('.json')).flatMap((f) => {
    const server = decodeURIComponent(f.slice(0, -5));
    return Object.entries(readJson(path.join(CATALOG_DIR, f))?.pending || {}).map(([name, p]) => ({ server, name, ...p }));
  });
}

/** Approve the definition the owner saw (fp); a definition that changed again meanwhile stays quarantined. */
export function approveTool(server, name, fp) {
  const file = catalogFile(server);
  const cat = readJson(file);
  const p = cat?.pending?.[name];
  if (!p) throw new Error(`"${name}" is not quarantined on ${server}`);
  if (p.fp !== fp) throw new Error(`"${name}" changed again; reload and review it`);
  cat.approved[name] = fp;
  delete cat.pending[name];
  writeJson(file, cat);
}

// ---------- argument validation ----------
const ajv = new Ajv({ allErrors: true, strict: false });
addFormats(ajv);
const compiled = new Map(); // schema fingerprint -> validate function, or null when it does not compile

/** Error text when `args` do not match the tool's inputSchema; null when they do or cannot be checked. */
export function argsError(def, args) {
  if (!def?.inputSchema || typeof def.inputSchema !== 'object') return null;
  const key = fingerprint(def.inputSchema);
  if (!compiled.has(key)) {
    // $schema names a draft Ajv may not bundle; the keywords themselves are what matter.
    const { $schema, ...schema } = def.inputSchema;
    try { compiled.set(key, ajv.compile(schema)); } catch { compiled.set(key, null); }
  }
  const check = compiled.get(key);
  if (!check || check(args ?? {})) return null;
  return check.errors.map((e) => `${e.instancePath || '(arguments)'} ${e.message}${e.params?.additionalProperty ? ` "${e.params.additionalProperty}"` : ''}`).join('; ');
}
