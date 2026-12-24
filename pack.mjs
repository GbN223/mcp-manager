// Build dist/mcp-manager-<version>.zip without local secrets (config.json) or logs.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
const FILES = ['lib.mjs', 'agents.mjs', 'proxy.mjs', 'dashboard.mjs', 'vault.mjs', 'mask.mjs', 'projects.mjs', 'actions.mjs', 'skillhub.mjs', 'servers', 'pack.mjs', 'package.json', 'package-lock.json', 'public', 'skills', 'commands', '.claude-plugin', 'README.md', 'docs', 'LICENSE', 'NOTICE', 'Setup.cmd', 'Open PeterGuard.cmd', 'setup.sh', 'open.sh', '.gitignore'];
const { version } = JSON.parse(fs.readFileSync('package.json', 'utf8'));
fs.mkdirSync('dist', { recursive: true });
const out = `dist/mcp-manager-${version}.zip`;
fs.rmSync(out, { force: true });
execFileSync('tar', ['-a', '-cf', out, ...FILES], { stdio: 'inherit' });
console.log('built', out);
