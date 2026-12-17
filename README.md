# MCP Manager

Proxy + dashboard for MCP servers, shared by **omp, Claude Code, Codex and Antigravity**.

- See every tool call: the SQL a database MCP ran and the rows it returned, **before** the data reaches the AI provider.
- Mask sensitive data (column names, regex) before it leaves the machine.
- Switch SQL Server profiles inside a running session (`mgr_switch_sql_server`).
- Add/edit/enable MCP servers once; install them into any agent.

```
agent ─► node proxy.mjs <server> ─► real MCP server
              │ log + mask
              ▼
   ~/.mcp-manager/logs ─► dashboard (http://127.0.0.1:4500)
```

## Install (each machine)
Needs Node.js 18+ and git.

```sh
git clone https://github.com/GbN223/mcp-manager.git ~/mcp-manager
cd ~/mcp-manager
node dashboard.mjs setup            # every detected agent
# or: node dashboard.mjs setup omp codex
```
Windows: double-click **Setup.cmd** instead (also creates a Desktop shortcut).

`setup` imports stdio MCP servers from the agents' configs, points those agents at the proxy, and installs the `mcp-manager` skill. Restart the agents afterwards. Keep the folder where it is: agent configs reference `proxy.mjs` by absolute path.

Update: `git pull` — your data in `~/.mcp-manager/` is untouched.

### Claude Code plugin (optional: `/mcp-manager` command + skill)
```sh
claude plugin marketplace add GbN223/mcp-manager
claude plugin install mcp-manager@mcp-manager
```
Still run `setup` from the cloned folder so the proxy path stays stable across plugin updates.

## Daily use
- Dashboard: Desktop shortcut **MCP Manager**, `Open MCP Manager.cmd`, `./open.sh` or `node dashboard.mjs open`. Each run creates a new access code (stored in `~/.mcp-manager/dashboard.token`) and opens the link that carries it; `serve` prints that link instead. Other programs and users on the machine cannot use the dashboard API without it.
- Tabs: **Call log** (arguments / sent to AI, results shown as tables), **Agents** (install/uninstall per agent), **MCP servers**, **SQL profiles**, **Data masking**.

## Commands
| Command | Does |
|---|---|
| `open` / `serve` | dashboard + browser / dashboard only |
| `setup [agent...]` | import + install proxy + install skill |
| `agents` | list agents, config files, proxied servers |
| `import [agent...]` | import stdio MCP servers |
| `install <agent...>` / `uninstall <agent...>` | route through proxy / restore original commands |
| `skill <agent...>` | install the skill into the agent's skills folder |

Agents and files:

| Agent | MCP config | Skills |
|---|---|---|
| omp | `~/.omp/agent/mcp.json` | `~/.omp/agent/skills` |
| Claude Code | `~/.claude.json` (user scope) | `~/.claude/skills` |
| Codex | `~/.codex/config.toml` | `~/.codex/skills` |
| Antigravity | `~/.gemini/config/mcp_config.json` | `~/.gemini/config/skills` |

Every write leaves `<file>.bak-<timestamp>`.

## Data
`~/.mcp-manager/config.json` (servers, SQL profiles **with passwords**, masking rules) and `logs/` (masked tool output) stay local and are git-ignored. On macOS/Linux they are created owner-only (`0700`/`0600`). Set `MCP_MANAGER_HOME` to move them. Remote/HTTP MCP servers cannot be proxied and are left as they are.

## License
MIT
