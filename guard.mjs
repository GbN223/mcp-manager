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
const readJson = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };

// ---------- policy ----------
/**
 * allow | ask | deny for one call. The most specific rule wins: server+tool, then server+"*", then "*"+tool.
 * Without a rule, tools the server marks read-only (annotations.readOnlyHint) are allowed and every
 * other tool (or one never listed in this session) gets `policy.writes`.
 */
export function decide(policy, server, tool, def) {
  const rules = policy?.rules || [];
  const hit = rules.find((r) => r.server === server && r.tool === tool) ?? rules.find((r) => r.server === server && r.tool === '*') ?? rules.find((r) => r.server === '*' && r.tool === tool);
  if (hit) return hit.action;
  return def?.annotations?.readOnlyHint === true ? 'allow' : policy?.writes || 'allow';
}

export function validatePolicy(p) {
  const fail = (m) => { throw new Error(m); };
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('policy must be an object');
  if (!POLICY_ACTIONS.includes(p.writes)) fail(`writes must be one of: ${POLICY_ACTIONS.join(', ')}`);
  for (const k of ['quarantine', 'validate']) if (typeof p[k] !== 'boolean') fail(`${k} must be true or false`);
  if (!Array.isArray(p.rules)) fail('rules must be a list');
  for (const r of p.rules) {
    if (!r || typeof r.server !== 'string' || !r.server || typeof r.tool !== 'string' || !r.tool) fail('each rule needs a server and a tool ("*" for any)');
    if (!POLICY_ACTIONS.includes(r.action)) fail(`rule action must be one of: ${POLICY_ACTIONS.join(', ')}`);
  }
}

// ---------- held calls ----------
/**
 * Gate for a call the policy says to ask about. The exact call (server, tool, arguments) is held until
 * the owner decides it on the dashboard; the client is told to retry, and the retry consumes the decision.
 * `shownArgs` (masked) is what the dashboard shows. Returns { state: 'approved' | 'denied' | 'held', id }.
 */
export function checkApproval(server, tool, args, shownArgs) {
  const id = fingerprint([server, tool, args ?? {}]);
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const rec = readJson(file);
  const now = Date.now();
  if (rec?.status === 'approved' && now - Date.parse(rec.decidedAt) <= APPROVED_FOR_MS) { fs.rmSync(file, { force: true }); return { state: 'approved', id }; }
  if (rec?.status === 'denied') { fs.rmSync(file, { force: true }); return { state: 'denied', id }; }
  if (rec?.status !== 'pending') writeJson(file, { id, server, tool, args: shownArgs, status: 'pending', ts: new Date(now).toISOString() });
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

export function decideApproval(id, verdict) {
  if (!ID_RE.test(id)) throw new Error('invalid approval id');
  if (verdict !== 'approve' && verdict !== 'deny') throw new Error('verdict must be approve or deny');
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const r = readJson(file);
  if (!r) throw new Error('no such held call (already used or expired)');
  writeJson(file, { ...r, status: verdict === 'approve' ? 'approved' : 'denied', decidedAt: new Date().toISOString() });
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
