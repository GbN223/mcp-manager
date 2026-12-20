// DB guard: which agent tool calls are refused, and the per-agent hook install round trip.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { checkToolUse, guardInstalled, installGuard, uninstallGuard } from '../dbguard.mjs';

const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpm-dbguard-'));
after(() => fs.rmSync(HOME, { recursive: true, force: true }));
const bash = (command, cwd = HOME) => checkToolUse({ tool: 'Bash', input: { command }, cwd });

test('database clients, drivers, connection strings and secrets are refused in shell tools', () => {
  for (const cmd of [
    'sqlcmd -S localhost -E -Q "SELECT 1"',
    'C:\\tools\\sqlcmd.exe -S . -i x.sql',
    'powershell -c "Invoke-Sqlcmd -Query \'SELECT 1\'"',
    'node -e "require(\'mssql\').connect(cfg)"',
    'python -c "import pyodbc; pyodbc.connect(s)"',
    'echo "Server=localhost;Database=UsCycle;Integrated Security=true"',
    'psql postgres://app@db/x',
    'node dashboard.mjs run sqlserver -- node x.js',
    'node -e "import(\'./vault.mjs\')"',
  ]) assert.match(bash(cmd) ?? '', /Refused/, cmd);
});

test('a script named in the command is checked: driver inside it is refused, plain script runs', () => {
  fs.writeFileSync(path.join(HOME, 'q.mjs'), "import sql from 'mssql';\nawait sql.connect({});\n");
  fs.writeFileSync(path.join(HOME, 'ok.mjs'), "console.log('mysql is a word here');\n");
  fs.writeFileSync(path.join(HOME, 'q.py'), 'import os\nfrom pymssql import connect\n');
  assert.match(bash('node q.mjs'), /script q\.mjs loads a database driver \(mssql\)/);
  assert.match(bash('python ./q.py --x'), /pymssql/);
  assert.equal(bash('node ok.mjs'), null);
});

test('ordinary commands, MCP tool commands and file tools pass', () => {
  for (const cmd of ['git status', 'npm test', 'mcp__sqlserver_mssql_query -j \'{"query":"SELECT TOP 10 * FROM core.Observation"}\'']) assert.equal(bash(cmd), null, cmd);
  assert.equal(checkToolUse({ tool: 'Write', input: { file_path: 'notes.md', content: 'run sqlcmd -S x' } }), null);
  assert.equal(checkToolUse({ tool: 'mcp__sqlserver__mssql_query', input: { query: 'SELECT 1' } }), null);
});

test('eval code with a driver and edits to the hook files are refused', () => {
  assert.match(checkToolUse({ tool: 'eval', input: { language: 'py', code: 'import pyodbc\n' } }), /pyodbc/);
  assert.match(checkToolUse({ tool: 'Edit', input: { file_path: path.join(HOME, '.claude', 'settings.json') } }), /hook files/);
  assert.match(bash('rm ~/.omp/agent/extensions/mcp-manager-dbguard.ts'), /hook files/);
});

test('install keeps other hooks, uninstall removes only ours; the hook process blocks with exit 2', () => {
  const settings = path.join(HOME, '.claude', 'settings.json');
  fs.mkdirSync(path.dirname(settings), { recursive: true });
  const other = { matcher: 'Bash', hooks: [{ type: 'command', command: 'other-hook' }] };
  fs.writeFileSync(settings, JSON.stringify({ model: 'x', hooks: { PreToolUse: [other] } }));
  installGuard('claude', HOME);
  installGuard('claude', HOME); // idempotent
  let j = JSON.parse(fs.readFileSync(settings, 'utf8'));
  assert.equal(j.hooks.PreToolUse.length, 2);
  assert.equal(guardInstalled('claude', HOME), true);
  const cmd = j.hooks.PreToolUse[0].hooks[0].command;
  const run = (input) => spawnSync(cmd, { shell: true, input: JSON.stringify(input), encoding: 'utf8' });
  const blocked = run({ tool_name: 'Bash', tool_input: { command: 'sqlcmd -Q "SELECT 1"' }, cwd: HOME });
  assert.equal(blocked.status, 2);
  assert.match(blocked.stderr, /MCP Manager DB guard/);
  assert.equal(run({ tool_name: 'Bash', tool_input: { command: 'git status' }, cwd: HOME }).status, 0);
  uninstallGuard('claude', HOME);
  j = JSON.parse(fs.readFileSync(settings, 'utf8'));
  assert.deepEqual(j, { model: 'x', hooks: { PreToolUse: [other] } });

  installGuard('omp', HOME);
  assert.equal(guardInstalled('omp', HOME), true);
  uninstallGuard('omp', HOME);
  assert.equal(guardInstalled('omp', HOME), false);
  assert.throws(() => installGuard('antigravity', HOME), /no pre-tool hook API/);
});
