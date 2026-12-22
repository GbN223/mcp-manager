---
name: mcp-manager
description: Manage MCP servers through PeterGuard — inspect what each MCP tool call ran and returned before it reached the AI (e.g. SQL queries and result rows), mask sensitive data, switch SQL Server profiles inside a session, add/edit MCP servers and install them for omp, Claude Code, Codex and Antigravity. Use when the user says "PeterGuard", "manage mcp", "show MCP logs", "what did the SQL MCP run", "switch SQL server", "mask MCP data", "add an MCP server".
---

# PeterGuard

Code: `{{MCP_MANAGER_ROOT}}` (in a Claude Code plugin install: `${CLAUDE_PLUGIN_ROOT}`).
Data: `~/.mcp-manager/` (`config.json`: servers and SQL profiles, secrets only as `vault:<id>` references; `secrets.enc`: the encrypted vault, master key in the OS credential store; `logs/<YYYY-MM-DD>.jsonl`). Override with env `MCP_MANAGER_HOME`. Never print decrypted secrets or the vault contents.

## Rule: databases only through PeterGuard
Every database read or write goes through PeterGuard's MCP tools (`mssql_query`, `execute_sql_query`, `list_tables`, …), so it is logged, masked and checked by the call guard.
- Never run a database client (`sqlcmd`, `Invoke-Sqlcmd`, `psql`, `mysql`, `mongosh`, `sqlite3`, `bcp`…), never load a driver (`mssql`, `tedious`, `pyodbc`, `psycopg`, `SqlConnection`…) inline or in a script you write, never build a connection string, and never read secrets (`run`, `secrets`, `vault.mjs`).
- A tool missing, quarantined or failing (permissions, held call): tell the user what to approve or grant; do not work around it.
- The DB guard hook (`node dashboard.mjs guard <agent>`) refuses such shell/eval calls in Claude Code, Codex and omp.

## How it works
Each agent's MCP entry becomes `node <root>/proxy.mjs <server>`. The proxy starts the real server from `config.json`, logs every `tools/call` (args + result), masks everything the server sends towards the AI (results, errors, notifications, stderr; by JSON key, table column and regex), and for the SQL server adds tools:
- `mgr_list_sql_servers` — profiles and which is active
- `mgr_switch_sql_server {profile}` — switch server/database for this session only; needs the user's approval like any other call

## Commands (run in the code folder)
| Task | Command |
|---|---|
| Open dashboard (http://127.0.0.1:4500, with a per-run access code in the link) | `node dashboard.mjs open` |
| First-time setup on a machine | `node dashboard.mjs setup [omp claude codex antigravity]` |
| Status of every agent | `node dashboard.mjs agents` |
| Route one agent through the proxy / undo | `node dashboard.mjs install <agent>` / `uninstall <agent>` |
| Import MCP servers from an agent | `node dashboard.mjs import <agent>` |
| Install this skill into an agent | `node dashboard.mjs skill <agent>` |
| Run a command with a server's env (no `.env` files; secrets decrypted) — for the user's own terminal; agents are refused | `node dashboard.mjs run <server> [--profile P] -- <command...>` |
| DB guard: install / remove the agent hook, status in `agents` | `node dashboard.mjs guard <agent>` / `unguard <agent>` |
| Bring a `KEY=VALUE` file into a server / SQL profile (secret keys → vault) | `node dashboard.mjs import-env <server\|profile:NAME> <file>` |
| Vault: list ids / store a value / remove | `node dashboard.mjs secrets list` / `secrets set <id>` (the user types it) / `secrets delete <id>` |
| Move plaintext secrets out of config.json | `node dashboard.mjs secrets migrate` |
| Backup / restore the vault | `node dashboard.mjs secrets export <file>` / `secrets import <file>` (passphrase prompted) |
| Project-level MCP configs for a repo (opencode, claude, codex, grok, zcode) | `node dashboard.mjs project add <dir> [--hosts a,b] [--servers s1,s2]`, then `project install <dir>`; `project uninstall\|remove <dir>`; status: `projects` |
| Health check: vault, every enabled server (handshake, tool count, SQL `SELECT 1`), project configs | `node dashboard.mjs doctor [server...]` |
| List / run a configured action with its server's env | `node dashboard.mjs actions` / `action <name> [-- args...]` |

Agent config files: omp `~/.omp/agent/mcp.json`, Claude Code `~/.claude.json`, Codex `~/.codex/config.toml`, Antigravity `~/.gemini/config/mcp_config.json`. Every write leaves `<file>.bak-<timestamp>`. Restart the agent only after install/uninstall or when assigning a server to a new agent. Editing a server's command, args, env or enabled flag applies live: the proxy restarts the server and the agent re-lists its tools.

## Built-in SQL server and masking
- `sql-server` runs `servers/sql-server/main.mjs` with the active SQL profile's `DB_*` env (password from the vault); tools `execute_sql_query`, `list_tables`, `describe_table`. Results come back masked as keyed tokens (`EMAIL_…`): compare and group on tokens, filter on raw values in SQL.
- Masking rules (extra column words, keep words, regex patterns) are in `config.json` `mask` / the Data masking tab; the engine is `mask.mjs`, its HMAC key the vault entry `mask/hmac-key` (never delete it: every token would change).

## Answering questions about MCP traffic
- "What did the SQL MCP run / return?" → read today's `~/.mcp-manager/logs/*.jsonl`, filter `dir == "call"` and `server`; `args.query` is the SQL, `result` is what the AI received. While masking is enabled, logs hold only masked data; with masking off they hold the raw values.
- The dashboard API needs the access code from `~/.mcp-manager/dashboard.token`; do not call it, use the files and commands above.
- Switching SQL server mid-session → call `mgr_switch_sql_server`; add profiles in the dashboard (SQL profiles tab).
- HTTP/remote MCP servers cannot be proxied; they stay untouched.
