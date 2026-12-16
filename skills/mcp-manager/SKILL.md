---
name: mcp-manager
description: Manage MCP servers through MCP Manager — inspect what each MCP tool call ran and returned before it reached the AI (e.g. SQL queries and result rows), mask sensitive data, switch SQL Server profiles inside a session, add/edit MCP servers and install them for omp, Claude Code, Codex and Antigravity. Use when the user says "MCP Manager", "manage mcp", "show MCP logs", "what did the SQL MCP run", "switch SQL server", "mask MCP data", "add an MCP server".
---

# MCP Manager

Code: `{{MCP_MANAGER_ROOT}}` (in a Claude Code plugin install: `${CLAUDE_PLUGIN_ROOT}`).
Data: `~/.mcp-manager/` (`config.json` holds secrets — never print it; `logs/<YYYY-MM-DD>.jsonl`). Override with env `MCP_MANAGER_HOME`.

## How it works
Each agent's MCP entry becomes `node <root>/proxy.mjs <server>`. The proxy starts the real server from `config.json`, logs every `tools/call` (args + result), masks results (column names + regex) before they go to the AI, and for the SQL server adds tools:
- `mgr_list_sql_servers` — profiles and which is active
- `mgr_switch_sql_server {profile}` — switch server/database for this session only

## Commands (run in the code folder)
| Task | Command |
|---|---|
| Open dashboard (http://localhost:4500) | `node dashboard.mjs open` |
| First-time setup on a machine | `node dashboard.mjs setup [omp claude codex antigravity]` |
| Status of every agent | `node dashboard.mjs agents` |
| Route one agent through the proxy / undo | `node dashboard.mjs install <agent>` / `uninstall <agent>` |
| Import MCP servers from an agent | `node dashboard.mjs import <agent>` |
| Install this skill into an agent | `node dashboard.mjs skill <agent>` |

Agent config files: omp `~/.omp/agent/mcp.json`, Claude Code `~/.claude.json`, Codex `~/.codex/config.toml`, Antigravity `~/.gemini/config/mcp_config.json`. Every write leaves `<file>.bak-<timestamp>`. Restart the agent after install/uninstall.

## Answering questions about MCP traffic
- "What did the SQL MCP run / return?" → read today's `~/.mcp-manager/logs/*.jsonl`, filter `dir == "call"` and `server`; `args.query` is the SQL, `result` is what the AI received, `raw` (present only when masking changed something) is the original.
- Switching SQL server mid-session → call `mgr_switch_sql_server`; add profiles in the dashboard (SQL profiles tab).
- HTTP/remote MCP servers cannot be proxied; they stay untouched.
