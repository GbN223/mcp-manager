// Is there a newer PeterGuard that passed its tests, and bringing this folder to it: a fast-forward, then the packages
// when they changed. Never as administrator: git reads config and hooks from folders an agent can write.
import { exec, execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { DEPLOYED } from './boundary-meta.mjs';
import { ROOT } from './lib.mjs';

const REPO = 'https://github.com/GbN223/mcp-manager';
// --no-save: a rewritten package-lock.json would be a local change that blocks the next update.
const NPM_INSTALL = 'npm install --omit=dev --no-save --no-audit --no-fund';

async function git(root, ...args) {
  try {
    const { stdout } = await promisify(execFile)('git', ['-C', root, ...args], { timeout: 120_000, windowsHide: true, env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } });
    return stdout.trim();
  } catch (e) {
    if (e.code === 'ENOENT') throw new Error('git is not installed');
    throw new Error(`git ${args[0]}: ${(e.stderr || e.message).trim()}`);
  }
}

const npmInstall = (root) => promisify(exec)(NPM_INSTALL, { cwd: root, windowsHide: true, timeout: 10 * 60_000 });
const versionOf = (json) => JSON.parse(json).version;

/**
 * The branch a folder is brought to. GitHub Actions moves "stable" to each commit of main that passed the tests
 * (.github/workflows/test.yml): a folder on main takes those commits, one on another branch follows that branch.
 */
async function newest(root) {
  const upstream = await git(root, 'rev-parse', '--abbrev-ref', '@{u}');
  const stable = upstream.replace(/\/main$/, '/stable');
  return stable !== upstream && await git(root, 'branch', '--remotes', '--list', stable) ? stable : upstream;
}

/**
 * Fetches and compares: { version, latestVersion, current, latest, ahead (commits of its own), behind,
 * untested (newer commits of main that are not in stable), commits, changed (local edits) }.
 */
export async function checkUpdate({ root = ROOT, deployed = DEPLOYED } = {}) {
  if (deployed) throw new Error('Boundary Mode: run "git pull origin stable" in your own checkout, then Approvals → Review new code');
  if (!fs.existsSync(path.join(root, '.git'))) throw new Error(`${root} is not a git clone, so it cannot update itself: get the new version from ${REPO}`);
  await git(root, 'fetch', '--quiet');
  const to = await newest(root);
  const count = async (...range) => Number(await git(root, 'rev-list', '--count', ...range));
  const ahead = await count('HEAD', '--not', to, '@{u}');
  const behind = await count(`HEAD..${to}`);
  const log = behind ? await git(root, 'log', '--format=%h%x09%cs%x09%s', '--max-count=50', `HEAD..${to}`) : '';
  const changed = await git(root, 'diff', '--name-only', 'HEAD');
  return {
    version: versionOf(fs.readFileSync(path.join(root, 'package.json'), 'utf8')),
    latestVersion: versionOf(await git(root, 'show', `${to}:package.json`)),
    current: await git(root, 'rev-parse', 'HEAD'),
    latest: await git(root, 'rev-parse', to),
    ahead,
    behind,
    untested: await count(`${to}..@{u}`),
    commits: log ? log.split('\n').map((l) => { const [hash, date, ...subject] = l.split('\t'); return { hash, date, subject: subject.join('\t') }; }) : [],
    changed: changed ? changed.split('\n') : [],
  };
}

/** Moves the folder to `to` (the commit the owner was shown; default: the newest). Local edits it would overwrite stop it. */
export async function installUpdate({ root = ROOT, deployed = DEPLOYED, to, npm = npmInstall } = {}) {
  const found = await checkUpdate({ root, deployed });
  const target = to ?? found.latest;
  if (!/^[0-9a-f]{40,64}$/.test(target)) throw new Error('not a commit id');
  if (found.ahead) throw new Error('this folder has commits of its own: update it with git yourself');
  if (!found.behind) return { updated: false, version: found.version, packages: false };
  await git(root, 'merge', '--ff-only', '--quiet', target);
  const packages = !!(await git(root, 'diff', '--name-only', found.current, 'HEAD', '--', 'package.json', 'package-lock.json'));
  if (packages) {
    try { await npm(root); } catch (e) {
      throw new Error(`the code is updated but its packages are not installed: run "${NPM_INSTALL}" in ${root} (${String(e.stderr || e.message).trim()})`);
    }
  }
  return { updated: true, version: versionOf(fs.readFileSync(path.join(root, 'package.json'), 'utf8')), packages };
}
