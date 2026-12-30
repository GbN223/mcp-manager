// The dashboard's skills API against a throwaway data dir and user home.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { freePort } from './free-port.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const { Entry } = createRequire(import.meta.url)('@napi-rs/keyring');
const write = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };

test('API: import a source, sync it into the ticked agent, untick to remove, forget the source', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-skills-'));
  const port = await freePort();
  write(path.join(home, 'config.json'), JSON.stringify({ dashboardPort: port, servers: {} }));
  const source = path.join(home, 'pack');
  write(path.join(source, 'skills', 'work', 'SKILL.md'), '---\nname: work\ndescription: does work\n---\n');
  write(path.join(source, 'skills', 'work', 'guard.mjs'), 'export default function () {}\n');
  const copy = path.join(home, '.claude', 'skills', 'work', 'SKILL.md');
  const settings = path.join(home, '.claude', 'settings.json');

  const dash = spawn(process.execPath, [path.join(ROOT, 'dashboard.mjs'), 'serve'], { env: { ...process.env, MCP_MANAGER_HOME: home, USERPROFILE: home, HOME: home } });
  try {
    await new Promise((ok) => dash.stdout.once('data', ok));
    const code = fs.readFileSync(path.join(home, 'dashboard.token'), 'utf8').trim();
    const call = async (p, method = 'GET', body) => {
      const r = await fetch(`http://127.0.0.1:${port}/api/${p}`, { method, headers: { authorization: `Bearer ${code}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
      return { status: r.status, body: await r.json() };
    };
    const work = (r) => r.body.skills.find((s) => s.name === 'work');

    assert.ok((await call('skills')).body.skills.some((s) => s.name === 'mcp-manager' && s.builtin));
    assert.equal((await call('skills/sources', 'POST', { source: path.join(home, 'missing') })).status, 400);
    const added = await call('skills/sources', 'POST', { source });
    assert.equal(work(added).state.claude, 'absent');
    assert.equal(work(added).guard, true);

    assert.equal((await call('skills/sync', 'POST', { want: { work: ['nobody'] } })).status, 400);
    const synced = await call('skills/sync', 'POST', { want: { work: ['claude'] } });
    assert.equal(work(synced).state.claude, 'installed');
    assert.equal(work(synced).state.omp, 'absent');
    assert.ok(fs.existsSync(copy));
    assert.match(fs.readFileSync(settings, 'utf8'), /skill-work-guard\.mjs/);

    await call('skills/sync', 'POST', { want: { work: [] } });
    assert.ok(!fs.existsSync(copy));
    assert.doesNotMatch(fs.readFileSync(settings, 'utf8'), /skill-work-guard/);

    assert.equal(work(await call('skills/sources', 'DELETE', { source })), undefined);
  } finally {
    dash.kill();
    await new Promise((ok) => dash.once('exit', ok));
    new Entry('mcp-manager', `master-key:${path.resolve(home)}`).deletePassword();
    fs.rmSync(home, { recursive: true, force: true });
  }
});
