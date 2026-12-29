// Decoding a reply for the owner's screen: saved tokens and hidden names back into real values.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';

const ROOT = path.resolve(import.meta.dirname, '..');
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-reveal-'));
process.env.MCP_MANAGER_HOME = HOME; // DATA_DIR is fixed when lib.mjs loads
const mask = { enabled: true, reveal: true, columns: [], keep: [], patterns: [], hide: ['Customer', '.Salary'] };
fs.writeFileSync(path.join(HOME, 'config.json'), JSON.stringify({ mask }));
const { maskData } = await import('../mask.mjs');
const { hideNames } = await import('../rename.mjs');
const { TOKEN_DIR, forgetTokens, readTokens } = await import('../token-store.mjs');
const { default: ompReveal } = await import('../omp-reveal.mjs');
const { setReveal } = await import('../reveal-install.mjs');
const { forgetReplies, readReplies } = await import('../replies.mjs');
after(async () => {
  try { const { Entry } = await import('@napi-rs/keyring'); new Entry('mcp-manager', 'master-key:' + path.resolve(HOME)).deletePassword(); } catch {}
  fs.rmSync(HOME, { recursive: true, force: true });
});

/** The batch is written after the masking pass, and later when the credential store misses the key. */
const saved = async (count) => {
  for (let i = 0; i < 200 && readTokens().size < count; i++) await new Promise((ok) => setTimeout(ok, 50));
};
const hook = (delta) => spawnSync(process.execPath, [path.join(ROOT, 'reveal.mjs'), '--claude-hook'], { env: process.env, input: JSON.stringify({ delta }), encoding: 'utf8' });

test('a Claude Code reply shows real names and values; the token file is encrypted and goes when switched off', async () => {
  const { Email, note } = maskData({ Email: 'jane|doe@x.com', note: 'call 0412 345 678' }, mask);
  const phone = note.split(' ')[1];
  const table = hideNames('Customer', mask), column = hideNames('Salary', mask);
  await saved(2);
  const stored = fs.readdirSync(TOKEN_DIR).map((f) => fs.readFileSync(path.join(TOKEN_DIR, f), 'utf8')).join('');
  assert.doesNotMatch(stored, /jane|0412/);

  const r = hook(`| ${table}.${column} | ${Email} |\ncall ${phone}, not NAME_0123456789abcdef\n`);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).hookSpecificOutput.displayContent, '| Customer.Salary | jane\\|doe@x.com |\ncall 0412 345 678, not NAME_0123456789abcdef\n');
  assert.equal(hook('nothing to decode\n').stdout, '');

  forgetTokens();
  assert.equal(readTokens().size, 0);
});

test('omp draws the reply with real values once they are looked up', async () => {
  const fresh = maskData({ Email: 'sam@x.com' }, mask).Email;
  await saved(1);
  let render, start, stop;
  ompReveal({ registerAssistantTextRenderer: (f) => { render = f; }, on: (name, f) => { if (name === 'session_start') start = f; else stop = f; } });
  let redraw;
  const redrawn = new Promise((ok) => { redraw = ok; });
  start({}, { hasUI: true, ui: { rerenderMessage: redraw } });
  const message = { timestamp: 7 };
  const text = `mail ${fresh} about ${hideNames('Customer', mask)}`;
  assert.equal(render({ message, text }), text, 'unchanged until the answer is in');
  const keep = setTimeout(() => {}, 20_000); // the child is unref'd so it never holds omp open
  assert.equal(await redrawn, 7);
  clearTimeout(keep);
  assert.equal(render({ message, text }), 'mail sam@x.com about Customer');
  stop();
});

test('no token is saved when decoding is off', async () => {
  forgetTokens();
  maskData({ Email: 'off@x.com' }, { ...mask, reveal: false });
  await null;
  assert.equal(readTokens().size, 0);
});

const stop = (agent, event) => spawnSync(process.execPath, [path.join(ROOT, 'reveal.mjs'), '--stop-hook', agent], { env: process.env, input: JSON.stringify(event), encoding: 'utf8' });

test('a Codex or Antigravity Stop hook keeps the reply as written, once, and never keeps the agent going', () => {
  forgetReplies();
  const table = hideNames('Customer', mask);
  const codex = { session_id: 's1', last_assistant_message: `rows of ${table}` };
  assert.equal(stop('codex', codex).stdout, '{}');
  stop('codex', codex);
  stop('codex', { session_id: 's1', last_assistant_message: 'nothing hidden here' });

  // Only what the model said after the user's last message, across its steps.
  const dir = path.join(HOME, 'brain');
  fs.mkdirSync(dir, { recursive: true });
  const steps = [{ type: 'USER_INPUT', content: 'q1' }, { type: 'PLANNER_RESPONSE', content: `old ${table}` }, { type: 'USER_INPUT', content: 'q2' },
    { type: 'PLANNER_RESPONSE', tool_calls: [] }, { type: 'GENERIC', content: `tool ${table}` }, { type: 'PLANNER_RESPONSE', content: `first ${table}` }, { type: 'PLANNER_RESPONSE', content: 'second' }];
  fs.writeFileSync(path.join(dir, 'transcript.jsonl'), steps.map((s) => JSON.stringify(s)).join('\n') + '\n');
  const r = stop('antigravity', { conversationId: 'c1', transcriptPath: path.join(dir, 'transcript.jsonl') });
  assert.equal(r.stdout, '{"decision":""}', r.stderr);
  assert.equal(stop('antigravity', { conversationId: 'c2', transcriptPath: path.join(dir, 'gone.jsonl') }).stdout, '{"decision":""}', 'a missing transcript changes nothing for the agent');

  assert.deepEqual(readReplies().map((x) => [x.agent, x.text]), [['antigravity', `first ${table}\n\nsecond`], ['codex', `rows of ${table}`]]);
  forgetReplies();
});

test('installing the decoder keeps the other hooks and removing it leaves them', () => {
  const home = path.join(HOME, 'agents');
  const settings = path.join(home, '.claude', 'settings.json');
  fs.mkdirSync(path.dirname(settings), { recursive: true });
  const mine = { hooks: { MessageDisplay: [{ hooks: [{ type: 'command', command: 'mine' }] }] }, model: 'x' };
  fs.writeFileSync(settings, JSON.stringify(mine));
  const read = () => JSON.parse(fs.readFileSync(settings, 'utf8'));
  const opts = { home, root: ROOT, enable: () => true };
  setReveal('claude', true, opts);
  setReveal('claude', true, opts);
  const commands = read().hooks.MessageDisplay.flatMap((g) => g.hooks.map((h) => h.command));
  assert.equal(commands.length, 2);
  assert.match(commands[1], /reveal\.mjs" --claude-hook$/);
  setReveal('claude', false, opts);
  assert.deepEqual(read(), mine);

  const extension = path.join(home, '.omp', 'agent', 'extensions', 'mcp-manager-reveal.ts');
  assert.equal(setReveal('omp', true, opts), null);
  assert.match(fs.readFileSync(extension, 'utf8'), /omp-reveal\.mjs/);
  setReveal('omp', false, opts);
  assert.equal(fs.existsSync(extension), false);
  assert.match(setReveal('omp', true, { ...opts, enable: () => false }), /omp config set/);
  setReveal('omp', false, opts);

  for (const [id, file, other, find] of [
    ['codex', path.join(home, '.codex', 'hooks.json'), { hooks: { PreToolUse: [{ matcher: '*', hooks: [] }] } }, (j) => j.hooks.Stop[0].hooks[0].command],
    ['antigravity', path.join(home, '.gemini', 'config', 'hooks.json'), { mine: { PreToolUse: [] } }, (j) => j['peterguard-reply'].Stop[0].command],
  ]) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(other));
    const todo = setReveal(id, true, opts);
    assert.equal(!!todo, id === 'codex', `${id}: ${todo}`);
    assert.equal(setReveal(id, true, opts), null, 'nothing to do the second time');
    assert.match(find(JSON.parse(fs.readFileSync(file, 'utf8'))), new RegExp(`--stop-hook ${id}$`));
    setReveal(id, false, opts);
    const after = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.deepEqual(id === 'codex' ? after.hooks : after, id === 'codex' ? other.hooks : other);
  }
});
