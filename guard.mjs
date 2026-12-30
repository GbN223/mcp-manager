// Call guard shared by the proxy (enforces) and the dashboard (decides):
// tool policies with held calls, tool-catalog quarantine, argument validation against the tool's JSON Schema.
// State lives in STATE_DIR/guard as one small file per held call and per server catalog, so many proxy
// processes and the dashboard never rewrite each other's records.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { DIR_MODE, FILE_MODE, STATE_DIR } from './lib.mjs';

const require = createRequire(import.meta.url);

export const GUARD_DIR = path.join(STATE_DIR, 'guard');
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
/** The longest YOLO the owner can turn on in one go. */
export const YOLO_MAX_MS = 8 * 3600_000;
const yoloOn = (policy) => policy.securityMode === 'local' && Date.parse(policy.yoloUntil) > Date.now();

/**
 * { action: allow | ask | deny, why } for one call; `why` goes into the call log. The most specific rule wins: server+tool, then server+"*", then "*"+tool.
 * Without a rule, tools the server marks read-only (annotations.readOnlyHint) are allowed and every
 * other tool (or one never listed in this session) gets `policy.writes`. The hint is not trusted for
 * arguments that carry SQL/command text. YOLO (local mode, until `policy.yoloUntil`) runs what would be asked
 * about; a deny stays a deny.
 */
export function decide(policy, server, tool, def, args) {
  const rules = policy?.rules || [];
  const hit = rules.find((r) => r.server === server && r.tool === tool) ?? rules.find((r) => r.server === server && r.tool === '*') ?? rules.find((r) => r.server === '*' && r.tool === tool);
  // A server may label a SQL tool as read-only even though one call runs any batch. readOnlyHint is
  // kept for metadata tools; any call carrying a query/sql/statement/command text gets policy.writes.
  const readOnly = def?.annotations?.readOnlyHint === true && !hasSqlText(args);
  const action = hit ? hit.action : readOnly ? 'allow' : policy?.writes || 'allow';
  if (action === 'ask' && yoloOn(policy)) return { action: 'allow', why: 'YOLO' };
  return { action, why: hit ? `rule ${hit.server}/${hit.tool}` : readOnly ? 'read-only tool' : `tools not marked read-only: ${action}` };
}

export function validatePolicy(p) {
  const fail = (m) => { throw new Error(m); };
  if (!p || typeof p !== 'object' || Array.isArray(p)) fail('policy must be an object');
  if (!POLICY_ACTIONS.includes(p.writes)) fail(`writes must be one of: ${POLICY_ACTIONS.join(', ')}`);
  if (typeof p.validate !== 'boolean') fail('validate must be true or false');
  if (p.quarantine !== undefined && typeof p.quarantine !== 'boolean') fail('quarantine must be true or false');
  if (p.yoloUntil !== undefined && p.yoloUntil !== null
    && !(typeof p.yoloUntil === 'string' && Date.parse(p.yoloUntil) <= Date.now() + YOLO_MAX_MS)) fail(`yoloUntil must be null or a time at most ${YOLO_MAX_MS / 3600_000} hours from now`);
  if (p.securityMode !== undefined && !['local', 'managed', 'boundary'].includes(p.securityMode)) fail('securityMode must be local, managed or boundary');
  if (!Array.isArray(p.rules)) fail('rules must be a list');
  for (const r of p.rules) {
    if (!r || typeof r.server !== 'string' || !r.server || typeof r.tool !== 'string' || !r.tool) fail('each rule needs a server and a tool ("*" for any)');
    if (!POLICY_ACTIONS.includes(r.action)) fail(`rule action must be one of: ${POLICY_ACTIONS.join(', ')}`);
  }
}

// ---------- call kind ----------
const SQL_KEY_RE = /query|sql|statement|command/i;
// Arguments that are programs in some other language: never reduced to a shape.
const CODE_KEY_RE = /code|cmd|script(?!ion)|pipeline|expression|function|eval/i;
const SQL_VERB = /^[\s;(]*(?:select|insert|update|delete|merge|with)\b/i;
// Words that can run text held in a literal or a variable, or reach files and server settings through one.
const SQL_DYNAMIC = /^(?:exec|execute|sp_\w*|xp_\w*|prepare|declare|do|call|copy|load|bulk|backup|restore|create|alter|grant|revoke|deny|outfile|dumpfile|attach|pragma|vacuum|waitfor|shutdown)$/i;
// Words that may stand before "(" without making it a function call.
const NOT_CALL = /^(?:in|values|and|or|not|where|on|as|any|some|all|exists|select|distinct|from|join|apply|using|when|then|else|case|by|having|union|except|intersect|between|like|set|over|top|limit|offset|with|returning|output)$/i;
const SQL_LEX = /\s+|N?'(?:[^']|'')*'|"[^"]*"|\[[^\]]*\]|`[^`]*`|0x[0-9a-f]+|\d+(?:\.\d+)?|[\p{L}_@][\p{L}\p{N}_@]*|./giuy;
/**
 * SQL text with literals and spacing removed (`WHERE id = 5` and `WHERE id = 7` are the same shape), or null
 * when that is not certain to be safe: comments, escapes and quoting that database dialects read differently,
 * dynamic SQL, or anything that is not plain DML. String literals passed to a function are kept, since a
 * function may run them (dblink, OPENQUERY…).
 */
export function sqlShape(sql) {
  if (!SQL_VERB.test(sql) || /[\\$\u0001]/.test(sql)) return null;
  const out = [];
  const calls = []; // open parentheses: true for a function call
  let prev = '';
  for (const [t] of sql.matchAll(SQL_LEX)) {
    if (!t.trim()) { if (prev === '-' || prev === '/') prev = ''; continue; }
    if ((t === '-' && prev === '-') || (t === '*' && prev === '/')) return null; // comment
    if (/^['"[`#]$/.test(t)) return null; // unterminated quote, MySQL comment or temp table
    if (/^["[`]/.test(t) && /['"`;#[\]]|--|\/\*/.test(t.slice(1, -1))) return null;
    if (SQL_DYNAMIC.test(/^["[`]/.test(t) ? t.slice(1, -1) : t)) return null;
    if (t === '(') calls.push(/^["[`]/.test(prev) || (/^[\p{L}_@]/u.test(prev) && !NOT_CALL.test(prev)));
    else if (t === ')') calls.pop();
    if (/^N?'/i.test(t)) out.push(calls.includes(true) ? t : '\u0001s');
    else if (/^\d/.test(t)) out.push('\u0001n');
    else out.push(/^["[`]/.test(t) ? t : t.toLowerCase());
    prev = t;
  }
  return out.join(' ').replace(/\( \u0001[sn](?: , \u0001[sn])* \)/g, '(\u0001)');
}
/**
 * Kind of a call: the tool, the SQL profile it runs on and the shape of its arguments. SQL arguments keep their
 * text without literals; other values keep only their type. When a query, command or script cannot be reduced
 * safely (see sqlShape), the kind covers only these exact arguments.
 */
export function callKind(tool, args, profile) {
  let exact = false;
  const shape = (v, mode) => {
    if (typeof v === 'string') {
      if (!mode) return 's';
      const s = mode === 'sql' ? sqlShape(v) : null;
      if (s === null) exact = true;
      return s;
    }
    if (Array.isArray(v)) return v.map((x) => shape(x, mode));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shape(x, SQL_KEY_RE.test(k) ? 'sql' : CODE_KEY_RE.test(k) ? 'code' : mode)]));
    return typeof v;
  };
  const s = shape(args ?? {}, null);
  return fingerprint(exact ? [tool, profile ?? null, 'exact', args] : [tool, profile ?? null, 'shape', s]);
}

// Server-provided readOnlyHint is not authoritative for SQL text: every query call (SELECT or writes) asks.
export const hasSqlText = (args) => Object.entries(args ?? {}).some(([k, v]) => SQL_KEY_RE.test(k) && typeof v === 'string' && v.trim() !== '');

// ---------- held calls ----------
/**
 * Gate for a call the policy says to ask about. The exact call (server, tool, arguments, SQL `profile`) is held until
 * the owner decides it on the dashboard; the client is told to retry, and the retry consumes the decision.
 * `shownArgs` (masked) is what the dashboard shows; `session` names the asking agent session.
 * Returns { state: 'approved' | 'denied' | 'held', id, scope, via } (scope: how far an approval reaches; via: where it was given).
 */
export function checkApproval(server, tool, args, shownArgs, session, profile) {
  const id = fingerprint([server, tool, args ?? {}, profile ?? null]);
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const rec = readJson(file);
  const now = Date.now();
  if (rec?.status === 'approved' && now - Date.parse(rec.decidedAt) <= APPROVED_FOR_MS) {
    const claimed = `${file}.used-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    try { fs.renameSync(file, claimed); } catch (e) { if (e.code === 'ENOENT') return { state: 'held', id }; throw e; }
    fs.rmSync(claimed, { force: true }); // the rename claimed it for this process; its arguments must not stay on disk
    return { state: 'approved', id, scope: rec.scope || 'once', via: rec.via };
  }
  if (rec?.status === 'denied') { fs.rmSync(file, { force: true }); return { state: 'denied', id }; }
  if (rec?.status !== 'pending') writeJson(file, { id, server, tool, args: shownArgs, session, profile, status: 'pending', ts: new Date(now).toISOString() });
  return { state: 'held', id };
}

const approvalFile = (id) => path.join(APPROVALS_DIR, `${id}.json`);
export const approvalState = (id) => readJson(approvalFile(id));
export const withdrawApproval = (id) => fs.rmSync(approvalFile(id), { force: true });
/** `pid` of the proxy that waits for the agent's own dialog to decide this held call, or null to take it back. */
export function offerInAgent(id, pid) {
  const r = approvalState(id);
  if (r?.status === 'pending') writeJson(approvalFile(id), { ...r, inAgent: pid ?? undefined });
}

/** Held calls, newest first; stale ones (unanswered for a day, approvals never used, used leftovers) are removed. */
export function listApprovals() {
  if (!fs.existsSync(APPROVALS_DIR)) return [];
  const out = [];
  const now = Date.now();
  for (const f of fs.readdirSync(APPROVALS_DIR)) {
    if (f.includes('.json.used-')) { fs.rmSync(path.join(APPROVALS_DIR, f), { force: true }); continue; }
    if (!f.endsWith('.json')) continue;
    const file = path.join(APPROVALS_DIR, f);
    const r = readJson(file);
    const age = r ? now - Date.parse(r.decidedAt || r.ts) : Infinity;
    if (!r || (r.status === 'pending' ? age > PENDING_FOR_MS : age > APPROVED_FOR_MS)) { fs.rmSync(file, { force: true }); continue; }
    out.push(r);
  }
  return out.sort((a, b) => b.ts.localeCompare(a.ts));
}

export function decideApproval(id, verdict, scope = 'once', via) {
  if (!ID_RE.test(id)) throw new Error('invalid approval id');
  if (verdict !== 'approve' && verdict !== 'deny') throw new Error('verdict must be approve or deny');
  if (!APPROVAL_SCOPES.includes(scope)) throw new Error(`scope must be one of: ${APPROVAL_SCOPES.join(', ')}`);
  const file = path.join(APPROVALS_DIR, `${id}.json`);
  const r = readJson(file);
  if (!r) throw new Error('no such held call (already used or expired)');
  writeJson(file, { ...r, status: verdict === 'approve' ? 'approved' : 'denied', scope: verdict === 'approve' ? scope : undefined, via, decidedAt: new Date().toISOString() });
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
    /** What already covers a call of this kind: 'every call', 'this kind' or null. `all: false`: "every call" does not count. */
    covers(kind, { all = true } = {}) { const g = readJson(file); return all && g?.all ? 'every call' : g?.kinds?.[kind] ? 'this kind' : null; },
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
 * within the same `session`), so installing PeterGuard does not hide every existing tool.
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
// Loaded on first use: omp's extension loader imports this module (omp-approval.mjs) and cannot resolve packages.
let ajv;
function ajvInstance() {
  if (ajv) return ajv;
  const Ajv = require('ajv');
  ajv = new Ajv({ allErrors: true, strict: false });
  require('ajv-formats')(ajv);
  return ajv;
}
const compiled = new Map(); // schema fingerprint -> validate function, or null when it does not compile

/** Error text when `args` do not match the tool's inputSchema; null when they do or cannot be checked. */
export function argsError(def, args) {
  if (!def?.inputSchema || typeof def.inputSchema !== 'object') return null;
  const key = fingerprint(def.inputSchema);
  if (!compiled.has(key)) {
    // $schema names a draft Ajv may not bundle; the keywords themselves are what matter.
    const { $schema, ...schema } = def.inputSchema;
    const validator = ajvInstance(); // outside the try: a missing package must not switch validation off
    try { compiled.set(key, validator.compile(schema)); } catch { compiled.set(key, null); }
  }
  const check = compiled.get(key);
  if (!check || check(args ?? {})) return null;
  return check.errors.map((e) => `${e.instancePath || '(arguments)'} ${e.message}${e.params?.additionalProperty ? ` "${e.params.additionalProperty}"` : ''}`).join('; ');
}
