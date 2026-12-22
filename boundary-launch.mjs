// Boundary Mode: first script of every elevated PeterGuard process, started by peterguard.cmd in the protected app
// folder. Windows builds an elevated process's environment from HKCU, which the agent can edit, so nothing of it is
// kept: the environment recorded in boundary-app.json at enable/update replaces it before any other module loads.
import fs from 'node:fs';
import path from 'node:path';

const { env } = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, 'boundary-app.json'), 'utf8'));
for (const k of Object.keys(process.env)) delete process.env[k];
Object.assign(process.env, env);
process.argv[1] = path.join(import.meta.dirname, 'dashboard.mjs');
await import('./dashboard.mjs');
