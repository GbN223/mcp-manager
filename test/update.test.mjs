// Updating the folder PeterGuard runs from: a local "repository" plays GitHub.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { checkUpdate, installUpdate } from '../update.mjs';

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-update-'));
after(() => fs.rmSync(TMP, { recursive: true, force: true }));

const git = (dir, ...args) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'core.autocrlf=false', ...args], { stdio: 'pipe' }).toString().trim();
const commit = (dir, subject, files) => {
  for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), text);
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', subject);
};
const version = (v) => JSON.stringify({ version: v });

/** [upstream, clone] with one commit. */
function repos(name) {
  const up = path.join(TMP, name), clone = path.join(TMP, `${name}-clone`);
  fs.mkdirSync(up);
  git(up, 'init', '-q', '-b', 'main');
  commit(up, 'first', { 'package.json': version('1.0.0'), 'a.txt': 'a\n' });
  execFileSync('git', ['clone', '-q', '-c', 'core.autocrlf=false', up, clone], { stdio: 'pipe' });
  return [up, clone];
}

test('new commits are listed, installed, and packages follow only when they changed', async () => {
  const [up, root] = repos('plain');
  let installs = 0;
  const opts = { root, deployed: false, npm: async () => { installs++; } };
  assert.equal((await checkUpdate(opts)).behind, 0);
  assert.equal((await installUpdate(opts)).updated, false);

  commit(up, 'code only', { 'a.txt': 'b\n' });
  const found = await checkUpdate(opts);
  assert.deepEqual(found.commits.map((c) => c.subject), ['code only']);
  assert.deepEqual(await installUpdate({ ...opts, to: found.latest }), { updated: true, version: '1.0.0', packages: false });
  assert.equal(installs, 0);
  assert.equal(fs.readFileSync(path.join(root, 'a.txt'), 'utf8'), 'b\n');

  commit(up, 'release', { 'package.json': version('1.1.0') });
  const shown = await checkUpdate(opts);
  assert.equal(shown.latestVersion, '1.1.0');
  commit(up, 'after the page was shown', { 'a.txt': 'c\n' });
  assert.deepEqual(await installUpdate({ ...opts, to: shown.latest }), { updated: true, version: '1.1.0', packages: true });
  assert.equal(installs, 1);
  assert.equal(fs.readFileSync(path.join(root, 'a.txt'), 'utf8'), 'b\n'); // only what was shown
});

test('local work is never overwritten', async () => {
  const [up, edited] = repos('edited');
  commit(up, 'change a', { 'a.txt': 'theirs\n' });
  fs.writeFileSync(path.join(edited, 'a.txt'), 'mine\n');
  assert.deepEqual((await checkUpdate({ root: edited, deployed: false })).changed, ['a.txt']);
  await assert.rejects(installUpdate({ root: edited, deployed: false }), /git merge: /);
  assert.equal(fs.readFileSync(path.join(edited, 'a.txt'), 'utf8'), 'mine\n');

  const [up2, ahead] = repos('ahead');
  commit(up2, 'theirs', { 'a.txt': 'theirs\n' });
  commit(ahead, 'mine', { 'b.txt': 'mine\n' });
  await assert.rejects(installUpdate({ root: ahead, deployed: false }), /commits of its own/);
});

test('refused outside a git clone, in Boundary Mode and for anything but a commit id', async () => {
  const [, root] = repos('refused');
  await assert.rejects(checkUpdate({ root: TMP, deployed: false }), /not a git clone/);
  await assert.rejects(checkUpdate({ root, deployed: true }), /Boundary Mode/);
  await assert.rejects(installUpdate({ root, deployed: false, to: '--help' }), /not a commit id/);
});
