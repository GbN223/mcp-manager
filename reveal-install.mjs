// Puts the reply decoder into an agent, or takes it out.
// omp: an extension plus the setting that runs reply renderers. Claude Code: a MessageDisplay hook. Both redraw the reply.
// Antigravity and Codex hooks cannot change a reply: their Stop hook saves it for the dashboard's Replies tab.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { removeUserFile, writeUserFile } from './user-files.mjs';

export const REVEAL_AGENTS = ['omp', 'claude', 'codex', 'antigravity'];
const OMP_SETTING = 'extensionRenderers.assistantText';
const ANTIGRAVITY_HOOK = 'peterguard-reply';

const enableOmpRenderers = () => {
  const r = spawnSync('omp', ['config', 'set', OMP_SETTING, 'true'], { encoding: 'utf8', windowsHide: true, timeout: 30_000 });
  return r.status === 0;
};

const read = (file) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '');

function setOmp(on, { home, root, enable }) {
  const file = path.join(home, '.omp', 'agent', 'extensions', 'mcp-manager-reveal.ts');
  if (!on) { if (fs.existsSync(file)) removeUserFile(file); return null; }
  const source = `export { default } from ${JSON.stringify(pathToFileURL(path.join(root, 'omp-reveal.mjs')).href)};\n`;
  if (read(file) === source) return null; // installed already: omp is not started just to set the setting again
  writeUserFile(file, source);
  return enable() ? null : `omp: turn on "${OMP_SETTING}" (/settings → Extension Reply Renderers), or run: omp config set ${OMP_SETTING} true`;
}

/** Apply `change` to a JSON settings file; true when the file had to be rewritten. */
function editJson(file, on, change) {
  const before = read(file).trim();
  if (!on && !before) return false;
  const j = before ? JSON.parse(before) : {};
  const was = JSON.stringify(j);
  change(j);
  if (JSON.stringify(j) === was) return false;
  writeUserFile(file, JSON.stringify(j, null, 2), { backup: true });
  return true;
}

const command = (root, args) => `node "${path.join(root, 'reveal.mjs').replaceAll('\\', '/')}" ${args}`;
const ours = (h) => typeof h?.command === 'string' && /reveal\.mjs"? --(claude-hook|stop-hook)/.test(h.command);

/** Claude Code settings.json and Codex hooks.json: hooks.<event> is a list of groups. */
function setGrouped(file, event, line, on) {
  return editJson(file, on, (j) => {
    const rest = (j.hooks?.[event] ?? []).filter((g) => !g?.hooks?.some(ours));
    if (on) rest.push({ hooks: [{ type: 'command', command: line, timeout: 10 }] });
    if (rest.length) (j.hooks ||= {})[event] = rest;
    else if (j.hooks) delete j.hooks[event];
  });
}

const SETTERS = {
  omp: setOmp,
  claude(on, { home, root }) {
    setGrouped(path.join(home, '.claude', 'settings.json'), 'MessageDisplay', command(root, '--claude-hook'), on);
    return null;
  },
  codex(on, { home, root }) {
    const changed = setGrouped(path.join(home, '.codex', 'hooks.json'), 'Stop', command(root, '--stop-hook codex'), on);
    return changed && on ? 'Codex: run /hooks and trust the new Stop hook; Codex skips it until then.' : null;
  },
  antigravity(on, { home, root }) {
    editJson(path.join(home, '.gemini', 'config', 'hooks.json'), on, (j) => {
      if (on) j[ANTIGRAVITY_HOOK] = { Stop: [{ type: 'command', command: command(root, '--stop-hook antigravity'), timeout: 10 }] };
      else delete j[ANTIGRAVITY_HOOK];
    });
    return null;
  },
};

/** Install (`on`) or remove the decoder of agent `id`. Returns what the user still has to do, or null. */
export function setReveal(id, on, { home = os.homedir(), root, enable = enableOmpRenderers }) {
  return Object.hasOwn(SETTERS, id) ? SETTERS[id](on, { home, root, enable }) : null;
}
