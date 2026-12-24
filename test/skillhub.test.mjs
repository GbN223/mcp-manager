import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { listSkills, removeSkill, skillState, skillsIn, syncSkill } from '../skillhub.mjs';

const write = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
const read = (...p) => fs.readFileSync(path.join(...p), 'utf8');
const hooksOf = (file) => JSON.parse(read(file)).hooks.PreToolUse.flatMap((g) => g.hooks.map((h) => h.command));

/** A hook that refuses every call whose command mentions "forbidden". */
const GUARD = `import fs from 'node:fs';
if (process.argv[2] === '--hook') { const j = JSON.parse(fs.readFileSync(0, 'utf8')); if (j.tool_input.command.includes('forbidden')) { process.stderr.write('no'); process.exit(2); } }
export default function () {}
`;

function fixture(t) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hub-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const src = path.join(tmp, 'pack');
  write(path.join(src, 'skills', 'work', 'SKILL.md'), '---\nname: work\ndescription: "does work"\n---\nat {{SKILLS_DIR}}\n');
  write(path.join(src, 'skills', 'work', 'guard.mjs'), GUARD);
  write(path.join(src, 'skills', 'work', 'refs', 'a.md'), 'a\n');
  write(path.join(src, 'skills', 'work', 'asset.bin'), Buffer.from([0, 1, 2, 255]));
  write(path.join(src, 'skills', 'maths', 'SKILL.md'), '---\nname: maths\ndescription: m\nagents: omp\n---\n');
  write(path.join(src, 'skills', 'maths', 'omp-agents', 'prover.md'), 'prover\n');
  const home = path.join(tmp, 'home');
  const skill = (name) => skillsIn(src).find((s) => s.name === name);
  return { tmp, src, home, skill };
}

test('sync installs files, guard hook and omp agents, keeping other hooks; removal undoes only that', (t) => {
  const { home, skill } = fixture(t);
  const settings = path.join(home, '.claude', 'settings.json');
  write(settings, JSON.stringify({ model: 'x', hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: 'node other.mjs' }] }] } }));

  assert.equal(syncSkill(skill('work'), 'claude', { home }), 'installed');
  assert.equal(syncSkill(skill('work'), 'omp', { home }), 'installed');
  const claude = path.join(home, '.claude', 'skills', 'work');
  assert.match(read(claude, 'SKILL.md'), new RegExp(`at ${path.join(home, '.claude', 'skills').replaceAll('\\', '/')}`));
  assert.deepEqual([...fs.readFileSync(path.join(claude, 'asset.bin'))], [0, 1, 2, 255]);
  assert.ok(fs.existsSync(path.join(home, '.omp', 'agent', 'extensions', 'skill-work-guard.ts')));
  const [kept, mine] = hooksOf(settings);
  assert.equal(kept, 'node other.mjs');
  assert.equal(JSON.parse(read(settings)).model, 'x');

  // The installed hook command is what Claude Code runs.
  const run = (command) => spawnSync(mine, { shell: true, input: JSON.stringify({ tool_name: 'Bash', tool_input: { command } }), encoding: 'utf8' }).status;
  assert.equal(run('echo forbidden'), 2);
  assert.equal(run('echo ok'), 0);

  assert.equal(syncSkill(skill('maths'), 'omp', { home }), 'installed');
  assert.equal(syncSkill(skill('maths'), 'claude', { home }), 'unsupported');
  assert.equal(read(home, '.omp', 'agent', 'agents', 'prover.md'), 'prover\n');

  assert.equal(removeSkill(skill('work'), 'claude', { home }), 'absent');
  assert.ok(!fs.existsSync(claude));
  assert.deepEqual(hooksOf(settings), ['node other.mjs']);
  assert.ok(!fs.existsSync(path.join(home, '.claude', 'hooks', 'skill-work-guard.mjs')));
  assert.equal(removeSkill(skill('maths'), 'omp', { home }), 'absent');
  assert.ok(!fs.existsSync(path.join(home, '.omp', 'agent', 'agents', 'prover.md')));
});

test('a hand-written copy is kept without force, and a source change shows as outdated and drops removed files', (t) => {
  const { src, home, skill } = fixture(t);
  const mine = path.join(home, '.claude', 'skills', 'work', 'SKILL.md');
  write(mine, 'hand written\n');
  assert.equal(syncSkill(skill('work'), 'claude', { home }), 'foreign');
  assert.equal(removeSkill(skill('work'), 'claude', { home }), 'foreign');
  assert.equal(read(mine), 'hand written\n');
  assert.equal(syncSkill(skill('work'), 'claude', { home, force: true }), 'installed');

  fs.rmSync(path.join(src, 'skills', 'work', 'refs', 'a.md'));
  assert.equal(skillState(skill('work'), 'claude', home), 'installed');
  write(path.join(src, 'skills', 'work', 'SKILL.md'), '---\nname: work\ndescription: d\n---\nnew\n');
  assert.equal(skillState(skill('work'), 'claude', home), 'outdated');
  assert.equal(syncSkill(skill('work'), 'claude', { home }), 'installed');
  assert.ok(!fs.existsSync(path.join(home, '.claude', 'skills', 'work', 'refs', 'a.md')));
});

test('an agent folder used as a source is never written onto itself; a linked skill is left alone', (t) => {
  const { tmp, home, skill } = fixture(t);
  syncSkill(skill('work'), 'claude', { home });
  const fromClaude = skillsIn(path.join(home, '.claude', 'skills')).find((s) => s.name === 'work');
  assert.equal(syncSkill(fromClaude, 'claude', { home, force: true }), 'source');
  assert.equal(removeSkill(fromClaude, 'claude', { home }), 'source');
  assert.equal(syncSkill(fromClaude, 'omp', { home }), 'installed');

  const elsewhere = path.join(tmp, 'elsewhere');
  write(path.join(elsewhere, 'SKILL.md'), 'theirs\n');
  const link = path.join(home, '.codex', 'skills', 'work');
  fs.mkdirSync(path.dirname(link), { recursive: true });
  fs.symlinkSync(elsewhere, link, 'junction');
  assert.equal(syncSkill(skill('work'), 'codex', { home }), 'linked');
  assert.equal(read(elsewhere, 'SKILL.md'), 'theirs\n');
});

test('the built-in folder comes first: its skill wins over a source of the same name', (t) => {
  const { tmp } = fixture(t);
  const src = path.join(tmp, 'other');
  write(path.join(src, 'mcp-manager', 'SKILL.md'), '---\nname: mcp-manager\ndescription: impostor\n---\n');
  const { skills } = listSkills([src], tmp);
  assert.equal(skills.filter((s) => s.name === 'mcp-manager').length, 1);
  assert.equal(skills.find((s) => s.name === 'mcp-manager').builtin, true);
});
