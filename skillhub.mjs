// Skills from any folder or git repo, synced into the chosen agents. A skill folder holds SKILL.md and may add:
//   guard.mjs     a tool-call guard: omp extension, and Claude Code / Codex PreToolUse hook (`--hook <agent>`)
//   omp-agents/   omp agent definitions the skill spawns
// Frontmatter `agents: omp` limits a skill to those agents. Placeholders {{SKILLS_DIR}} and {{MCP_MANAGER_ROOT}}
// are filled at install. Folders written here carry a marker; only those are replaced or removed without `force`.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { agentById } from './agents.mjs';
import { AGENT_ROOT, DEPLOYED } from './boundary-meta.mjs';
import { ROOT } from './lib.mjs';
import { changeUserFiles } from './user-files.mjs';

export const MARKER = '.agent-skills';
const SKIP = new Set(['.git', 'node_modules', '__pycache__', MARKER]);
const GIT_URL = /^(https:\/\/|ssh:\/\/|git@)/i;

const posix = (p) => p.replaceAll('\\', '/');
const exists = (p) => { try { fs.accessSync(p); return true; } catch { return false; } };
const real = (p) => { try { return fs.realpathSync.native(p); } catch { return null; } };
const isLink = (p) => { try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; } };

/** Regular files below `dir`, relative. Links inside a skill are skipped so a source cannot pull in other files. */
function filesUnder(dir, rel = '') {
  return fs.readdirSync(path.join(dir, rel), { withFileTypes: true }).flatMap((e) => {
    if (SKIP.has(e.name)) return [];
    const r = path.join(rel, e.name);
    if (e.isDirectory()) return filesUnder(dir, r);
    return e.isFile() ? [r] : [];
  });
}

// ---------- sources ----------

export const isGitSource = (spec) => GIT_URL.test(spec);

/** Folder a source lives in; git sources are cloned below `dataDir`. */
export function sourceDir(spec, dataDir) {
  if (!isGitSource(spec)) return path.resolve(spec.replace(/^~(?=$|[\\/])/, () => os.homedir()));
  const name = spec.replace(/\/+$/, '').split(/[/:]/).pop().replace(/\.git$/i, '').replace(/[^\w.-]/g, '_');
  return path.join(dataDir, 'skill-sources', name);
}

// Never as administrator: git reads config and hooks from folders an agent can write.
function git(args) {
  if (DEPLOYED) throw new Error('git skill sources are not available in Boundary Mode; clone the repo yourself and add the folder');
  execFileSync('git', args, { stdio: 'pipe', timeout: 120_000 });
}

/** Makes a source readable (clones a git URL once) and returns its folder; throws when it holds no skill. */
export function addSource(spec, dataDir) {
  const dir = sourceDir(spec, dataDir);
  if (isGitSource(spec) && !exists(dir)) git(['clone', '--quiet', '--depth', '1', '--', spec, dir]);
  if (!skillsIn(dir).length) throw new Error(`no skill found in ${dir} (expected <folder>/SKILL.md or skills/<name>/SKILL.md)`);
  return dir;
}

export function updateSources(specs, dataDir) {
  return specs.filter(isGitSource).map((spec) => {
    try { git(['-C', sourceDir(spec, dataDir), 'pull', '--ff-only', '--quiet']); return { source: spec, ok: true }; }
    catch (e) { return { source: spec, ok: false, error: String(e.stderr || e.message).trim() }; }
  });
}

function frontmatter(text) {
  const head = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text)?.[1] ?? '';
  const field = (name) => new RegExp(`^${name}:\\s*(.*)$`, 'm').exec(head)?.[1].trim().replace(/^["']|["']$/g, '') ?? '';
  return { description: field('description'), agents: field('agents').split(/[,\s]+/).filter(Boolean) };
}

/** Skills of one folder: `<root>/skills/*` (repo or plugin layout), else `<root>/*` (an agent's skills folder). */
export function skillsIn(root) {
  const base = exists(path.join(root, 'skills')) ? path.join(root, 'skills') : root;
  let names;
  try { names = fs.readdirSync(base); } catch { return []; }
  return names.sort().flatMap((name) => {
    const dir = real(path.join(base, name)); // a linked skill folder (e.g. ~/.claude/skills) counts
    if (!dir || !exists(path.join(dir, 'SKILL.md'))) return [];
    const meta = frontmatter(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8'));
    return [{ name, dir, description: meta.description, agents: meta.agents, guard: exists(path.join(dir, 'guard.mjs')) }];
  });
}

/** All skills of the built-in folder and the configured sources; the first of a name wins. */
export function listSkills(specs, dataDir) {
  const sources = [{ spec: ROOT, builtin: true }, ...specs.map((spec) => ({ spec, builtin: false }))];
  const byName = new Map();
  const report = sources.map(({ spec, builtin }) => {
    const found = skillsIn(sourceDir(spec, dataDir));
    for (const s of found) if (!byName.has(s.name)) byName.set(s.name, { ...s, source: spec, builtin });
    return { source: spec, builtin, git: isGitSource(spec), skills: found.length };
  });
  return { sources: report, skills: [...byName.values()] };
}

// ---------- targets ----------

/** An agent's folders under `home` (its usual location relative to the real home). */
function targetsOf(agentId, home) {
  const skillsDir = path.join(home, path.relative(os.homedir(), agentById(agentId).skillsDir));
  const base = path.dirname(skillsDir);
  return { skillsDir, base };
}

const guardFile = (agentId, name, base) => (agentId === 'omp'
  ? path.join(base, 'extensions', `skill-${name}-guard.ts`)
  : path.join(base, 'hooks', `skill-${name}-guard.mjs`));
const HOOKS_JSON = { claude: 'settings.json', codex: 'hooks.json' };
export const guardSupported = (agentId) => agentId === 'omp' || agentId in HOOKS_JSON;

/** Claude Code settings.json / Codex hooks.json with this skill's guard added or removed; other hooks are kept. */
function hooksChange(agentId, name, base, command) {
  const file = path.join(base, HOOKS_JSON[agentId]);
  const text = exists(file) ? fs.readFileSync(file, 'utf8').trim() : '';
  const j = text ? JSON.parse(text) : {};
  const mine = (h) => typeof h?.command === 'string' && h.command.includes(`skill-${name}-guard.mjs`);
  const groups = j.hooks?.PreToolUse ?? [];
  const current = groups.flatMap((g) => g.hooks ?? []).filter(mine).map((h) => h.command);
  if (command ? current.length === 1 && current[0] === command : !current.length) return null;
  const pre = groups.map((g) => ({ ...g, hooks: (g.hooks ?? []).filter((h) => !mine(h)) })).filter((g) => g.hooks.length);
  if (command) pre.push({ matcher: '*', hooks: [{ type: 'command', command, timeout: 10 }] });
  if (pre.length) (j.hooks ||= {}).PreToolUse = pre;
  else if (j.hooks) delete j.hooks.PreToolUse;
  return { file, text: Buffer.from(JSON.stringify(j, null, 2)).toString('base64'), encoding: 'base64', backup: true };
}

/** Every file the skill puts into one agent, as path -> bytes, plus the hook command when it has one. */
function plan(skill, agentId, home) {
  const { skillsDir, base } = targetsOf(agentId, home);
  const vars = { SKILLS_DIR: posix(skillsDir), MCP_MANAGER_ROOT: posix(AGENT_ROOT) };
  const render = (file) => {
    const bytes = fs.readFileSync(file);
    if (bytes.includes(0) || !bytes.includes('{{')) return bytes;
    return Buffer.from(Object.entries(vars).reduce((t, [k, v]) => t.replaceAll(`{{${k}}}`, v), bytes.toString('utf8')));
  };
  const target = path.join(skillsDir, skill.name);
  const files = new Map();
  const extras = new Map();
  let command = null;
  for (const rel of filesUnder(skill.dir)) {
    const bytes = render(path.join(skill.dir, rel));
    files.set(path.join(target, rel), bytes);
    if (agentId === 'omp' && rel.startsWith(`omp-agents${path.sep}`)) extras.set(path.join(base, 'agents', path.basename(rel)), bytes);
    if (rel === 'guard.mjs' && guardSupported(agentId)) {
      const file = guardFile(agentId, skill.name, base);
      extras.set(file, bytes);
      if (agentId !== 'omp') command = `node "${posix(file)}" --hook ${agentId}`;
    }
  }
  return { target, base, files, extras, command };
}

const same = (entries) => [...entries].every(([file, bytes]) => exists(file) && fs.readFileSync(file).equals(bytes));

/**
 * absent | installed | outdated (ours) | foreign (someone else's, differs) | linked (a link this did not make)
 * | source (the skill is read from this very folder) | unsupported
 */
export function skillState(skill, agentId, home = os.homedir()) {
  if (skill.agents.length && !skill.agents.includes(agentId)) return 'unsupported';
  const { target, base, files, extras, command } = plan(skill, agentId, home);
  if (real(target) === skill.dir) return 'source';
  if (!exists(target)) return 'absent';
  const current = same(files) && same(extras) && !(HOOKS_JSON[agentId] && command && hooksChange(agentId, skill.name, base, command));
  if (current) return 'installed';
  if (isLink(target)) return 'linked';
  return exists(path.join(target, MARKER)) ? 'outdated' : 'foreign';
}

const write = (file, bytes) => ({ file, text: bytes.toString('base64'), encoding: 'base64' });
const remove = (file) => ({ file, text: null });

export function syncSkill(skill, agentId, { home = os.homedir(), force = false } = {}) {
  const state = skillState(skill, agentId, home);
  if (state === 'unsupported' || state === 'source' || (state === 'linked' && !force)) return state;
  if (state === 'foreign' && !force) return 'foreign';
  const { target, base, files, extras, command } = plan(skill, agentId, home);
  if (state === 'installed' && isLink(target)) return state;
  const changes = [];
  if (isLink(target)) changes.push(remove(target)); // the link itself, not what it points to
  else if (exists(target)) {
    // Files dropped from the source leave the copy too.
    for (const rel of filesUnder(target)) if (!files.has(path.join(target, rel))) changes.push(remove(path.join(target, rel)));
  }
  for (const [file, bytes] of [...files, ...extras]) changes.push(write(file, bytes));
  changes.push(write(path.join(target, MARKER), Buffer.from('synced by PeterGuard; edit the source, not this copy\n')));
  if (command) { const c = hooksChange(agentId, skill.name, base, command); if (c) changes.push(c); }
  changeUserFiles(changes);
  return 'installed';
}

/** Removes a copy this wrote, with its guard and omp agents; anything else stays. */
export function removeSkill(skill, agentId, { home = os.homedir() } = {}) {
  const { target, base, extras } = plan(skill, agentId, home);
  if (isLink(target) || !exists(path.join(target, MARKER)) || real(target) === skill.dir) return skillState(skill, agentId, home);
  const changes = [remove(target), ...[...extras].filter(([file, bytes]) => file.endsWith('.md') ? same([[file, bytes]]) : true).map(([file]) => remove(file))];
  if (HOOKS_JSON[agentId]) { const c = hooksChange(agentId, skill.name, base, null); if (c) changes.push(c); }
  changeUserFiles(changes);
  return 'absent';
}
